package system

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Mergemat/celare/internal/config"
	"github.com/Mergemat/celare/internal/daemon"
	"github.com/Mergemat/celare/internal/netconf"
	"github.com/Mergemat/celare/internal/node"
	"github.com/Mergemat/celare/internal/packetstats"
	"github.com/Mergemat/celare/internal/xrayconf"
	"golang.org/x/sys/unix"
)

const corePath = "/Library/PrivilegedHelperTools/continuity-core"

type PacketEngine interface {
	Engine
	Check() error
}

type PacketPlan struct {
	interfaceIndex      int
	Node                node.Node
	Interface, Tun, DNS string
	routing             []byte
}

// Keep this in sync with Continuity's relay.ValidResolverIP. Go considers
// several special-use networks global unicast even though the gateway cannot
// serve them. Check them before launching the core or changing any routes.
var packetDNSExcluded = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"), netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"), netip.MustParsePrefix("2001::/23"),
	netip.MustParsePrefix("2001:db8::/32"), netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("3fff::/20"),
}
var packetDNSGlobalV6 = netip.MustParsePrefix("2000::/3")

func validPacketResolverIP(ip netip.Addr) bool {
	if ip.Is4In6() || ip.Zone() != "" || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.Is6() && !packetDNSGlobalV6.Contains(ip) {
		return false
	}
	for _, p := range packetDNSExcluded {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

func packetPlan(s daemon.Spec, n node.Node, sess *session) (PacketPlan, error) {
	if err := n.ValidateContinuity(); err != nil {
		return PacketPlan{}, err
	}
	if s.Default == "" {
		s.Default = config.Proxy
	}
	if s.FullTunnel && (s.Default != config.Proxy || len(s.Rules) != 0) {
		return PacketPlan{}, errors.New("full-tunnel mode conflicts with routing rules")
	}
	if errs := (config.Config{Default: s.Default, Rules: s.Rules}).Check(); len(errs) != 0 {
		return PacketPlan{}, errors.New("invalid Continuity routing policy, run celare config check")
	}
	servers := s.DNS
	if len(servers) == 0 {
		servers = config.DefaultDNS
	}
	if len(servers) != 1 {
		return PacketPlan{}, errors.New("continuity requires one DNS-over-HTTPS resolver")
	}
	ip, err := packetDNS(servers[0])
	if err != nil {
		return PacketPlan{}, err
	}
	plan := PacketPlan{Node: n, Interface: sess.Interface, interfaceIndex: sess.uplink.Index, Tun: sess.Tun, DNS: ip}
	if s.Default == config.Proxy && len(s.Rules) == 0 {
		return plan, nil
	}
	for i, r := range s.Rules {
		if r.DNS != "" && r.Action == config.Proxy {
			if _, err := packetDNS(r.DNS); err != nil {
				return PacketPlan{}, fmt.Errorf("proxy DNS for rule %d: %w", i+1, err)
			}
		}
	}
	// Node probes measure the gateway in isolation, with no direct routes.
	// Only a live shared session creates the routing child and its TUN.
	if sess.Tun != "" {
		plan.routing, err = xrayconf.Config(xrayconf.Plan{
			Node: n, Default: s.Default, Rules: s.Rules, DNS: servers,
			TUN:           &xrayconf.TUN{Name: sess.Tun, MTU: 1500},
			BindInterface: sess.Interface, LogLevel: "none",
		})
		if err != nil {
			return PacketPlan{}, err
		}
	}
	return plan, nil
}

func packetDNS(server string) (string, error) {
	u, err := url.Parse(server)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Host == "" || u.Path != "/dns-query" || u.RawPath != "" || u.ForceQuery || u.RawQuery != "" || strings.Contains(server, "#") || strings.HasSuffix(u.Host, ":") || u.Port() != "" && u.Port() != "443" {
		return "", errors.New("continuity requires https://IP/dns-query")
	}
	ip, err := netip.ParseAddr(u.Hostname())
	if err != nil || ip.Is6() != strings.HasPrefix(u.Host, "[") || !validPacketResolverIP(ip) {
		return "", errors.New("continuity requires a public resolver IP")
	}
	return ip.String(), nil
}

// A fixed executable runs as the service's owning user, with no inherited
// credentials or environment from launchd. Only it opens the user's keys.
func PacketLauncher(configDir string, owner int, stats *packetstats.History, router StartRouter) func(PacketPlan) (PacketEngine, error) {
	return func(plan PacketPlan) (PacketEngine, error) {
		if err := checkServiceIdentity(configDir, plan.Node, owner); err != nil {
			return nil, err
		}
		cred, err := packetCredential(owner)
		if err != nil {
			return nil, err
		}
		if len(plan.routing) != 0 {
			return startRoutedPacket(plan, corePath, configDir, cred, stats.Writer(), router)
		}
		dev, err := openPacketDevice(plan.Tun)
		if err != nil {
			return nil, err
		}
		return startPacket(plan, dev, corePath, configDir, cred, stats.Writer())
	}
}

func packetCredential(owner int) (*syscall.Credential, error) {
	account, err := user.LookupId(strconv.Itoa(owner))
	if err != nil {
		return nil, err
	}
	gid, err := strconv.ParseUint(account.Gid, 10, 32)
	if err != nil {
		return nil, err
	}
	uid, err := strconv.ParseUint(account.Uid, 10, 32)
	if err != nil || uid != uint64(owner) || gid == 0 {
		return nil, errors.New("invalid continuity owner")
	}
	for path := corePath; path != "/"; path = filepath.Dir(path) {
		info, err := os.Lstat(path)
		if err != nil {
			return nil, fmt.Errorf("check continuity-core installation: %w", err)
		}
		mode := info.Mode()
		protected := info.Sys().(*syscall.Stat_t).Uid == 0 && mode.Perm()&0022 == 0 && mode&(os.ModeSymlink|os.ModeSetuid|os.ModeSetgid) == 0
		valid := info.IsDir()
		if path == corePath {
			valid = mode.IsRegular() && mode.Perm()&1 != 0
		}
		if !protected || !valid {
			return nil, errors.New("continuity-core needs a root-owned executable and protected installation directory")
		}
	}
	return &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}, nil
}

func openPacketDevice(name string) (*os.File, error) {
	i, err := strconv.ParseUint(strings.TrimPrefix(name, "utun"), 10, 31)
	if err != nil || name != "utun"+strconv.FormatUint(i, 10) {
		return nil, errors.New("invalid tunnel name")
	}
	const control = 2
	fd, err := unix.Socket(unix.AF_SYSTEM, unix.SOCK_DGRAM, control)
	if err != nil {
		return nil, err
	}
	unix.CloseOnExec(fd)
	ok := false
	defer func() {
		if !ok {
			unix.Close(fd)
		}
	}()
	var info unix.CtlInfo
	copy(info.Name[:], "com.apple.net.utun_control")
	if err = unix.IoctlCtlInfo(fd, &info); err != nil {
		return nil, err
	}
	if err = unix.Connect(fd, &unix.SockaddrCtl{ID: info.Id, Unit: uint32(i) + 1}); err != nil {
		return nil, err
	}
	if err = unix.SetNonblock(fd, true); err != nil {
		return nil, err
	}
	for _, args := range [][]string{{name, "inet", "169.254.10.2", netconf.TunnelDNS, "mtu", "1500", "up"}, {name, "inet6", "fd00:ce1a::2", "prefixlen", "128", "alias"}} {
		if out, err := Exec("/sbin/ifconfig", args...); err != nil {
			return nil, fmt.Errorf("configure packet interface: %w (%s)", err, strings.TrimSpace(out))
		}
	}
	ok = true
	return os.NewFile(uintptr(fd), name), nil
}

type packetProcess struct {
	cmd   *exec.Cmd
	in    io.WriteCloser
	ready chan struct{}
	done  chan struct{}
	once  sync.Once
}

func (p PacketPlan) coreConfig(configDir string) map[string]any {
	base := filepath.Join(configDir, "continuity", p.Node.Username)
	cfg := map[string]any{
		"identity":           filepath.Join(base, "device"),
		"server_certificate": filepath.Join(base, "gateway.pem"),
		"interface":          p.Interface,
		"remote":             net.JoinHostPort(p.Node.Address, strconv.Itoa(p.Node.Port)),
		"alternate_remote":   p.Node.Packet.Alternate,
		"udp":                p.Node.Packet.UDP,
		"queue_start":        p.Node.Packet.QueueStart,
		"dns_https_ip":       p.DNS,
		"dns_link_local":     true,
		"stats":              p.Tun != "",
	}
	if p.Node.Packet.Extended {
		cfg["extended_ports"] = true
	}
	if p.Node.Packet.UDPRepair {
		cfg["udp_repair"] = true
	}
	if p.Node.Packet.UDPStream {
		cfg["udp_stream"] = true
	}
	if p.Node.Packet.UDPRetry {
		cfg["udp_retry"] = true
	}
	return cfg
}

// startPacket takes ownership of dev including on errors. Production callers
// supply the fixed installation path and a non-root credential.
func startPacket(p PacketPlan, dev *os.File, binary, configDir string, cred *syscall.Credential, diagnostics io.Writer) (PacketEngine, error) {
	return startPacketContext(context.Background(), p, dev, binary, configDir, cred, diagnostics)
}

// The request owns startup only. A committed session outlives its caller.
func startPacketContext(ctx context.Context, p PacketPlan, dev *os.File, binary, configDir string, cred *syscall.Credential, diagnostics io.Writer) (PacketEngine, error) {
	defer dev.Close()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := p.Node.ValidateContinuity(); err != nil {
		return nil, err
	}
	cfg := p.coreConfig(configDir)
	mode := "--managed"
	if len(p.routing) != 0 {
		mode = "--managed-flows"
	}
	cmd := exec.Command(binary, mode)
	cmd.Dir = "/"
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: cred}
	cmd.Env = []string{"PATH=/usr/bin:/bin"}
	cmd.ExtraFiles = []*os.File{dev}
	// Discard stderr for isolated probes. Never forward arbitrary child
	// output to the daemon log or wait forever on inherited stderr.
	cmd.Stderr = diagnostics
	cmd.WaitDelay = 500 * time.Millisecond
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		in.Close()
		return nil, err
	}
	if err = cmd.Start(); err != nil {
		in.Close()
		out.Close()
		return nil, err
	}
	proc := &packetProcess{cmd: cmd, in: in, done: make(chan struct{}), ready: make(chan struct{}, 1)}
	go func() {
		scan := bufio.NewScanner(out)
		for scan.Scan() {
			if scan.Text() != "continuity-ready-v1" {
				break
			}
			select {
			case proc.ready <- struct{}{}:
			default:
				proc.cmd.Process.Kill()
			}
		}
		out.Close()
		cmd.Wait()
		close(proc.done)
	}()
	if err = json.NewEncoder(in).Encode(cfg); err == nil {
		err = proc.wait(ctx)
	}
	if err != nil {
		if ctx.Err() != nil {
			_ = cmd.Process.Kill()
		}
		proc.Close()
		return nil, err
	}
	return proc, nil
}
func (p *packetProcess) wait(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-p.done:
		return errors.New("continuity-core exited before gateway confirmation")
	case <-time.After(8 * time.Second):
		return errors.New("continuity gateway check timed out")
	case <-p.ready:
		return nil
	}
}
func (p *packetProcess) Check() error {
	if _, err := io.WriteString(p.in, "check\n"); err != nil {
		return err
	}
	return p.wait(context.Background())
}
func (p *packetProcess) Done() <-chan struct{} { return p.done }
func (p *packetProcess) Close() error {
	p.once.Do(func() {
		p.in.Close()
		select {
		case <-p.done:
		case <-time.After(2 * time.Second):
			p.cmd.Process.Kill()
			<-p.done
		}
	})
	return nil
}
