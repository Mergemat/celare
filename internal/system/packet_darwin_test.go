package system

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/Mergemat/celare/internal/config"
	"github.com/Mergemat/celare/internal/daemon"
	"github.com/Mergemat/celare/internal/netconf"
	"github.com/Mergemat/celare/internal/node"
)

func simulatedTunnel(t *testing.T) *Tunnel {
	t.Helper()
	return &Tunnel{
		Routes: func() ([]netconf.Route, error) {
			return []netconf.Route{{Interface: "lo0", Gateway: "127.0.0.1", Scoped: true}}, nil
		},
		Interfaces:  func() ([]string, error) { return []string{"lo0"}, nil },
		ChangeRoute: func(bool, RouteSpec) error { return nil },
		SetDNS:      func(bool) error { return nil },
		CanReach:    func(string, int, string) error { t.Fatal("external TCP preflight"); return nil },
		StartEngine: func([]byte) (Engine, error) { t.Fatal("legacy engine started"); return nil, nil },
		RestorePath: filepath.Join(t.TempDir(), "restore.json"),
	}
}

func TestPacketUDPRepairConfig(t *testing.T) {
	for _, opts := range []string{"", "?udp=1", "?udp=1&repair=1"} {
		n, err := node.ParseLink("continuity://test@127.0.0.1:443" + opts)
		if err != nil {
			t.Fatal(err)
		}
		plan := PacketPlan{Node: n}
		got, present := plan.coreConfig(t.TempDir())["udp_repair"]
		if present != (opts == "?udp=1&repair=1") || present && got != true {
			t.Errorf("opts %q gave udp_repair=%v, present=%v", opts, got, present)
		}
	}
}

// The external fixture provides two application stacks, a real authenticated
// loopback gateway and an inherited utun socket pair. No root operations.
func TestManagedPacketDriver(t *testing.T) {
	file := os.Getenv("CELARE_PACKET_FIXTURE")
	if file == "" {
		t.Skip("requires the packet fixture")
	}
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGTERM)
	defer signal.Stop(stop)
	dev := os.NewFile(3, "app-packets")
	defer dev.Close()
	var cfg struct {
		Identity, Remote string
		Alternate        string `json:"alternate_remote"`
		Extended         bool   `json:"extended_ports"`
		UDPRepair        bool   `json:"udp_repair"`
		Certificate      string `json:"server_certificate"`
	}
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(b, &cfg); err != nil {
		t.Fatal(err)
	}
	host, _, err := net.SplitHostPort(cfg.Remote)
	if err != nil || !net.ParseIP(host).IsLoopback() {
		t.Fatal("requires a local gateway")
	}
	opts := "?udp=1&queue=1"
	if cfg.Alternate != "" {
		other, _, err := net.SplitHostPort(cfg.Alternate)
		if err != nil || !net.ParseIP(other).IsLoopback() {
			t.Fatal("requires a local backup")
		}
		opts += "&alt=" + url.QueryEscape(cfg.Alternate)
	}
	if cfg.Extended {
		opts += "&ports=1"
	}
	if cfg.UDPRepair {
		opts += "&repair=1"
	}
	n, err := node.ParseLink("continuity://test@" + cfg.Remote + opts + "#local")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	keys := filepath.Join(dir, "continuity", "test")
	if err = os.MkdirAll(keys, 0700); err != nil {
		t.Fatal(err)
	}
	for name, source := range map[string]string{"device.pem": cfg.Identity + ".pem", "device.key": cfg.Identity + ".key", "gateway.pem": cfg.Certificate} {
		if err = os.Symlink(source, filepath.Join(keys, name)); err != nil {
			t.Fatal(err)
		}
	}
	tunnel := simulatedTunnel(t)
	if cfg.Alternate != "" {
		tunnel.Routes = func() ([]netconf.Route, error) {
			return []netconf.Route{
				{Interface: "lo0", Gateway: "127.0.0.1", Scoped: true},
				{Interface: "lo0", Gateway: "::1", IPv6: true, Scoped: true},
			}, nil
		}
	}
	lost := make(chan struct{})
	tunnel.OnEngineExit = func() { close(lost) }
	var process PacketEngine
	tunnel.StartPacket = func(plan PacketPlan) (PacketEngine, error) {
		if plan.Node.Address != host || plan.Node.Packet.Alternate != cfg.Alternate {
			return nil, errors.New("packet fixture did not preserve configured gateway order")
		}
		process, err = startPacket(plan, dev, os.Getenv("CELARE_PACKET_BINARY"), dir, nil)
		return process, err
	}
	if err = tunnel.Start(daemon.Spec{Node: n, Default: config.Proxy}); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := tunnel.Stop(); err != nil {
			t.Fatal(err)
		}
	}()
	select {
	case <-stop:
		// The main two transfers have completed. Exercise the isolated probe
		// as well while the authenticated gateway is still running.
		verifyPacketProbe(t, n, dir)
		// Simulate an unexpected exit after the app transfers are complete.
		if err := process.(*packetProcess).cmd.Process.Kill(); err != nil {
			t.Fatal(err)
		}
		select {
		case <-lost:
		case <-time.After(2 * time.Second):
			t.Fatal("missing engine failure notification")
		}
		if !tunnel.EngineExited() {
			t.Fatal("failed engine still marked healthy")
		}
	case <-process.Done():
		t.Fatal("child exited before shutdown")
	case <-time.After(18 * time.Second):
		t.Fatal("fixture did not finish")
	}
}

type failingCore struct{ done chan struct{} }

func (f failingCore) Check() error          { return errors.New("gateway unreachable") }
func (f failingCore) Close() error          { close(f.done); return nil }
func (f failingCore) Done() <-chan struct{} { return f.done }
func TestPacketRollback(t *testing.T) {
	n, err := node.ParseLink("continuity://test@[::1]:443?alt=127.0.0.1:443")
	if err != nil {
		t.Fatal(err)
	}
	tunnel := simulatedTunnel(t)
	routes, dns := 0, false
	tunnel.ChangeRoute = func(add bool, spec RouteSpec) error {
		if add {
			routes++
		} else {
			routes--
		}
		return nil
	}
	tunnel.SetDNS = func(on bool) error { dns = on; return nil }
	f := failingCore{make(chan struct{})}
	starts := 0
	tunnel.StartPacket = func(plan PacketPlan) (PacketEngine, error) {
		starts++
		if plan.Node.Address != "127.0.0.1" || plan.Node.Packet.Alternate != "[::1]:443" || plan.DNS != "1.1.1.1" {
			t.Fatal("wrong fallback or resolver")
		}
		return f, nil
	}
	for _, s := range []daemon.Spec{{Node: n, Default: config.Direct}, {Node: n, Default: config.Proxy, Rules: []config.Rule{{Action: config.Block}}}, {Node: n, Default: config.Proxy, DNS: []string{"https://example.com/dns-query"}}} {
		if tunnel.Start(s) == nil || starts != 0 {
			t.Fatal("unsupported policy silently ignored")
		}
	}
	if tunnel.Start(daemon.Spec{Node: n, Default: config.Proxy}) == nil || starts != 1 || routes != 0 || dns || tunnel.TunName() != "" {
		t.Fatal("failed check left active state")
	}
	if _, err := os.Stat(tunnel.RestorePath); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("stale restore file")
	}
	select {
	case <-f.done:
	default:
		t.Fatal("core not stopped")
	}
}

func verifyPacketProbe(t *testing.T, n node.Node, dir string) {
	t.Helper()
	plan := PacketPlan{Node: n, Interface: "lo0", DNS: "1.1.1.1"}
	p, err := openPacketProbe(plan, dir, os.Getenv("CELARE_PACKET_BINARY"))
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	hosts := []string{"1.1.1.1:443", "[2606:4700:4700::1111]:443"}
	if n.Packet.Extended {
		hosts = append(hosts, "1.1.1.1:22", "[2606:4700:4700::1111]:8443")
	}
	for _, host := range []string{"1.1.1.1:53", "1.1.1.1:0", "1.1.1.1:65536", "1.1.1.1:25"} {
		if c, err := p.DialContext(ctx, "tcp", host); err == nil {
			c.Close()
			t.Fatalf("probe accepted %s", host)
		}
	}
	for _, host := range hosts {
		c, err := p.DialContext(ctx, "tcp", host)
		if err != nil {
			t.Fatal(err)
		}
		c.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err = io.WriteString(c, "probe"); err != nil {
			t.Fatal(err)
		}
		var b [5]byte
		if _, err = io.ReadFull(c, b[:]); err != nil || string(b[:]) != "probe" {
			t.Fatalf("probe echo: %v", err)
		}
		c.Close()
	}
	// The fixture only echoes bytes and cannot authenticate as a DoH server.
	// The host must not send the request through a default resolver instead.
	if c, err := p.DialContext(ctx, "tcp", "absent.test:443"); err == nil {
		c.Close()
		t.Fatal("accepted invalid DNS transport")
	}
	if ctx.Err() != nil {
		t.Fatal("failed DNS lookup hung")
	}
	// A clean EOF on the control pipe must end the child without SIGKILL.
	child := p.core.(*packetProcess)
	if err := child.in.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-child.Done():
		if !child.cmd.ProcessState.Success() {
			t.Fatal("unexpected shutdown error")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("child outlived parent control pipe")
	}
	p.Close()
	select {
	case <-p.core.Done():
	default:
		t.Fatal("probe core orphaned")
	}
}
