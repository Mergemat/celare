package system

import (
	"bytes"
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
	"github.com/Mergemat/celare/internal/packetstats"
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

func TestPacketUDPOptions(t *testing.T) {
	for _, opts := range []string{"", "?udp=1", "?udp=1&repair=1", "?udp=1&stream=1", "?udp=1&retry=1", "?session=1", "?session=1&udp=1"} {
		n, err := node.ParseLink("continuity://test@127.0.0.1:443" + opts)
		if err != nil {
			t.Fatal(err)
		}
		plan := PacketPlan{Node: n}
		cfg := plan.coreConfig(t.TempDir())
		for key, want := range map[string]bool{
			"session":    opts == "?session=1" || opts == "?session=1&udp=1",
			"udp_repair": opts == "?udp=1&repair=1",
			"udp_stream": opts == "?udp=1&stream=1",
			"udp_retry":  opts == "?udp=1&retry=1",
		} {
			got, present := cfg[key]
			if present != want || present && got != true {
				t.Errorf("opts %q gave %s=%v, present=%v", opts, key, got, present)
			}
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
		Session          bool `json:"session"`
		Identity, Remote string
		Alternate        string `json:"alternate_remote"`
		Extended         bool   `json:"extended_ports"`
		UDPRepair        bool   `json:"udp_repair"`
		UDPStream        bool   `json:"udp_stream"`
		UDPRetry         bool   `json:"udp_retry"`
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
	if cfg.Session {
		opts = "?udp=1&session=1"
	}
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
	if os.Getenv("CONTINUITY_PACKET_STREAM") == "1" && !cfg.UDPStream {
		t.Fatal("fixture did not request UDP stream mode")
	}
	if cfg.UDPStream {
		opts += "&stream=1"
	}
	if !cfg.Session && os.Getenv("CONTINUITY_PACKET_RETRY") == "1" && !cfg.UDPRetry {
		t.Fatal("fixture did not request UDP retry mode")
	}
	if cfg.UDPRetry {
		opts += "&retry=1"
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
	// Authenticate the separate routed core after the traffic fixture.
	// Its startup is an independent session and must stay out of the
	// application connection count. Cancel its startup context at readiness.
	verifyRouted := func() {
		if cfg.Alternate != "" || cfg.UDPRepair || cfg.UDPRetry || cfg.Extended {
			return
		}
		ctx, cancel := context.WithCancel(t.Context())
		plan, err := packetPlan(daemon.Spec{Node: n, Default: config.Proxy, Rules: []config.Rule{{Action: config.Block, Network: "udp", Port: "443"}}}, n, &session{Interface: "lo0", Tun: "utun70"})
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		prepared, err := prepareRoutedPacket(ctx, plan, os.Getenv("CELARE_PACKET_BINARY"), dir, nil, nil, func([]byte, *os.File, int) (Engine, error) { t.Fatal("no TUN before authentication"); return nil, nil })
		cancel()
		if err != nil {
			t.Fatal(err)
		}
		err = prepared.core.Check()
		prepared.discard()
		if err != nil {
			t.Fatalf("prepared session did not survive request: %v", err)
		}
	}
	lost := make(chan struct{})
	tunnel.OnEngineExit = func() { close(lost) }
	stats := packetstats.New(t.Context())
	var process PacketEngine
	tunnel.StartPacket = func(plan PacketPlan) (PacketEngine, error) {
		if plan.Node.Address != host || plan.Node.Packet.Alternate != cfg.Alternate {
			return nil, errors.New("packet fixture did not preserve configured gateway order")
		}
		// Only this isolated test tees the core's own output back to the
		// companion fixture for its existing transport assertions.
		diagnostics := io.MultiWriter(stats.Writer(), os.Stderr)
		process, err = startPacket(plan, dev, os.Getenv("CELARE_PACKET_BINARY"), dir, nil, diagnostics)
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
		// Let the extended and opt-in modes report active UDP flows.
		// The baseline still exercises abrupt exit with no final flush.
		graceful := cfg.Extended || cfg.UDPRepair || cfg.UDPStream || cfg.UDPRetry
		child := process.(*packetProcess)
		if graceful {
			err = child.in.Close()
		} else {
			err = child.cmd.Process.Kill()
		}
		if err != nil {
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
		// Each IPv4/IPv6 pair exercises one TCP and two UDP flows per
		// address. Extended ports add a second pair.
		tcpFlows := uint64(2)
		if cfg.Extended {
			tcpFlows += 2
		}
		var udpFlows uint64
		if graceful {
			udpFlows = 2 * tcpFlows
		}
		before := waitPacketReports(t, stats, tcpFlows, udpFlows)
		verifyRouted()
		if before.TCP.LastH2+before.TCP.LastH3 == 0 {
			t.Fatal("missing TCP transport counts")
		}
		if graceful && ((before.UDP.RepairFlows > 0) != cfg.UDPRepair ||
			(before.UDP.RepairBytesReceived > 0) != cfg.UDPRepair) {
			t.Fatal("unexpected repair negotiation or overhead")
		}
		if cfg.UDPStream && before.UDP.StreamFlows != before.UDP.Established || !cfg.UDPStream && before.UDP.StreamFlows != 0 {
			t.Fatal("unexpected UDP stream negotiation")
		}
		if cfg.UDPStream && os.Getenv("CONTINUITY_PACKET_H2") == "1" && before.UDP.StreamH2Flows != before.UDP.Established {
			t.Fatal("expected all established UDP streams to use HTTP/2")
		}
		if cfg.UDPRetry {
			if before.UDP.RetryFlows != before.UDP.Established || before.UDP.RetryExtraBytes == 0 {
				t.Fatal("missing UDP retry negotiation or header overhead")
			}
		} else if before.UDP.RetryFlows != 0 {
			t.Fatal("unexpected UDP retry negotiation")
		}
		// Also collect the replacement's reports separately so late reports
		// from the first child cannot satisfy the reconnect assertion.
		replacement := packetstats.New(t.Context())
		verifyPacketProbe(t, n, dir, io.MultiWriter(stats.Writer(), replacement.Writer()))
		second := waitPacketReports(t, replacement, tcpFlows, 0)
		after := waitPacketReports(t, stats, before.TCP.Flows+second.TCP.Flows, udpFlows)
		if !after.FirstReport.Equal(before.FirstReport) || !after.LastReport.After(before.LastReport) ||
			after.UDP.Received < before.UDP.Received {
			t.Fatal("lost flow reports across core replacement")
		}
		b, err := json.Marshal(after)
		if err != nil {
			t.Fatal(err)
		}
		for _, secret := range []string{host, cfg.Identity, cfg.Certificate, dir, "device.key", "1.1.1.1", "2606:4700:4700::1111", "probe", "absent.test"} {
			if bytes.Contains(b, []byte(secret)) {
				t.Fatal("diagnostics disclosed private fixture data")
			}
		}
	case <-process.Done():
		t.Fatal("child exited before shutdown")
	case <-time.After(18 * time.Second):
		t.Fatal("fixture did not finish")
	}
}

// Decoding runs independently of the child exit watcher.
func waitPacketReports(t *testing.T, h *packetstats.History, tcpFlows, udpFlows uint64) *packetstats.Summary {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for {
		s := h.Snapshot()
		if s != nil && !s.Incomplete && s.TCP.Flows >= tcpFlows &&
			s.UDP.Established >= udpFlows && s.UDP.Sent >= udpFlows && s.UDP.Received >= udpFlows {
			return s
		}
		if time.Now().After(deadline) {
			t.Fatalf("expected at least %d TCP and %d UDP flow reports, got %+v", tcpFlows, udpFlows, s)
		}
		time.Sleep(time.Millisecond)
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
	for _, s := range []daemon.Spec{{Node: n, Default: config.Action("invalid")}, {Node: n, Default: config.Proxy, Rules: []config.Rule{{Action: config.Block}}}, {Node: n, Default: config.Proxy, DNS: []string{"https://example.com/dns-query"}}} {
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

func verifyPacketProbe(t *testing.T, n node.Node, dir string, diagnostics io.Writer) {
	t.Helper()
	plan := PacketPlan{Node: n, Interface: "lo0", DNS: "1.1.1.1", Tun: "mock"}
	p, err := openPacketProbe(plan, dir, os.Getenv("CELARE_PACKET_BINARY"), diagnostics)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	// Keep independent deadlines so one slow loopback flow cannot
	// consume the next flow's allowance or mask a failed DNS check.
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
	if ctx.Err() != nil {
		t.Fatal("port validation exceeded its deadline")
	}
	cancel()
	for _, host := range hosts {
		dial, done := context.WithTimeout(t.Context(), 2*time.Second)
		c, err := p.DialContext(dial, "tcp", host)
		done()
		if err != nil {
			t.Fatalf("probe dial %s: %v", host, err)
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
	dns, stop := context.WithTimeout(t.Context(), 4*time.Second)
	defer stop()
	c, err := p.DialContext(dns, "tcp", "absent.test:443")
	if err == nil {
		c.Close()
		t.Fatal("accepted invalid DNS transport")
	}
	var failed *net.DNSError
	if dns.Err() != nil || !errors.As(err, &failed) || failed.Timeout() {
		t.Fatalf("expected a prompt DNS refusal from the echo fixture, got %v (deadline: %v)", err, dns.Err())
	}
	stop()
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

func TestManagedPacketDiagnostics(t *testing.T) {
	// The background reader inherits stderr until we close the mock device.
	// A child exit must still reach the watcher during that interval.
	dir := t.TempDir()
	script := filepath.Join(dir, "fake-core")
	const contents = `#!/bin/sh
read -r config
echo 'private diagnostic' >&2
echo '{"udp":true,"established":true,"durationMs":42,"recovered":3}' >&2
echo continuity-ready-v1
read -r command
/bin/cat <&3 >/dev/null &
exit 0
`
	if err := os.WriteFile(script, []byte(contents), 0700); err != nil {
		t.Fatal(err)
	}
	n, err := node.ParseLink("continuity://test@127.0.0.1:443?udp=1&repair=1")
	if err != nil {
		t.Fatal(err)
	}
	dev, release, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer release.Close()
	h := packetstats.New(t.Context())
	p, err := startPacket(PacketPlan{Node: n, Tun: "mock"}, dev, script, dir, nil, h.Writer())
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if _, err := io.WriteString(p.(*packetProcess).in, "exit\n"); err != nil {
		t.Fatal(err)
	}
	select {
	case <-p.Done():
	case <-time.After(3 * time.Second):
		release.Close()
		t.Fatal("inherited stderr blocked process shutdown")
	}
	if s := h.Snapshot(); s == nil || s.UDP.Recovered != 3 || s.UDP.Attempts != 1 {
		t.Fatal("missing managed statistics")
	}
}

func TestFlowCoreSelection(t *testing.T) {
	n, err := node.ParseLink("continuity://test@127.0.0.1:8444?flow=1&udp=1&ports=1")
	if err != nil {
		t.Fatal(err)
	}
	plan := PacketPlan{Node: n, Interface: "en0", DNS: "1.1.1.1"}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if resolved, err := filepath.EvalSymlinks(self); err == nil {
		self = resolved
	}
	cmd, err := plan.coreCommand()
	if err != nil || cmd.binary != self || len(cmd.args) != 3 || cmd.args[0] != "service" || cmd.args[1] != "flow" || cmd.args[2] != "--managed-flows" {
		t.Fatalf("wrong Flow command: %+v, err=%v", cmd, err)
	}
	cfg := plan.coreConfig(t.TempDir())
	if cfg["udp"] != true || cfg["remote"] != "127.0.0.1:8444" || cfg["extended_ports"] != true {
		t.Fatal("lost profile options")
	}
	for _, k := range []string{"queue_start", "udp_retry", "udp_repair", "udp_stream", "session", "flow", "dns_link_local", "dns_https_ip"} {
		if _, ok := cfg[k]; ok {
			t.Error("unexpected wire option", k)
		}
	}
	plan.Node.Packet.Flow = false
	cmd, err = plan.coreCommand()
	if err != nil || cmd.binary != corePath || len(cmd.args) != 1 || cmd.args[0] != "--managed" {
		t.Fatalf("changed existing profile command: %+v, err=%v", cmd, err)
	}
}

func TestFlowAlwaysUsesSocketBridge(t *testing.T) {
	n, err := node.ParseLink("continuity://test@127.0.0.1:8444?flow=1&udp=1")
	if err != nil {
		t.Fatal(err)
	}
	if !UsesTCP(n) {
		t.Error("Flow/2 gateway runs over TCP")
	}
	for _, full := range []bool{false, true} {
		spec := daemon.Spec{Node: n, Default: config.Proxy, FullTunnel: full}
		p, err := packetPlan(spec, n, &session{Interface: "lo0", Tun: "utun7"})
		if err != nil || len(p.routing) == 0 {
			t.Fatalf("missing routing child, full=%t: %v", full, err)
		}
		if _, err := openFlowProbe(t.Context(), PacketPlan{Node: n, DNS: "127.0.0.1"}, t.TempDir(), coreCommand{}, nil); err == nil || err.Error() != "invalid probe resolver" {
			t.Fatal("invalid resolver passed", err)
		}
	}
}
