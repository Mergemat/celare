package system_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Mergemat/celare/internal/config"
	"github.com/Mergemat/celare/internal/daemon"
	"github.com/Mergemat/celare/internal/netconf"
	"github.com/Mergemat/celare/internal/node"
	"github.com/Mergemat/celare/internal/system"
)

const netstatOut = `Internet:
Destination        Gateway            Flags               Netif Expire
default            192.168.1.1        UGScg                 en0
`

const serviceOrderOut = `(1) Wi-Fi
(Hardware Port: Wi-Fi, Device: en0)
`

// fakeRunner records system effects, independent of their native encoding.
type fakeRunner struct {
	netstat  string
	ran      []string
	failWhen string
}

func (r *fakeRunner) has(effect string) bool { return slices.Contains(r.ran, effect) }

func (r *fakeRunner) route(add bool, spec system.RouteSpec) error {
	op := "delete"
	if add {
		op = "add"
	}
	line := fmt.Sprintf("%s %s via %s scoped=%v", op, spec.Prefix, spec.Interface, spec.Scoped)
	r.ran = append(r.ran, line)
	if add && r.failWhen != "" && strings.Contains(line, r.failWhen) {
		return errors.New("route: File exists")
	}
	return nil
}

func (r *fakeRunner) dns(enabled bool) error {
	r.ran = append(r.ran, fmt.Sprintf("dns %v", enabled))
	return nil
}

type fakeEngine struct {
	configs []string
	closed  int
	last    *runningEngine
}

func (e *fakeEngine) start(cfg []byte) (system.Engine, error) {
	e.configs = append(e.configs, string(cfg))
	e.last = &runningEngine{onClose: func() { e.closed++ }, done: make(chan struct{})}
	return e.last, nil
}

type runningEngine struct {
	onClose func()
	done    chan struct{}
	once    sync.Once
}

func (r *runningEngine) Close() error {
	r.onClose()
	r.crash()
	return nil
}

// crash ends the engine without Close, as a panic would.
func (r *runningEngine) crash() { r.once.Do(func() { close(r.done) }) }

func (r *runningEngine) Done() <-chan struct{} { return r.done }

func newTunnel(t *testing.T, r *fakeRunner, e *fakeEngine) (*system.Tunnel, string) {
	t.Helper()
	state := filepath.Join(t.TempDir(), "restore.json")
	return &system.Tunnel{
		Routes:      func() ([]netconf.Route, error) { return netconf.ParseDefaultRoutes(r.netstat), nil },
		Interfaces:  func() ([]string, error) { return []string{"lo0", "en0", "utun0", "utun4"}, nil },
		ChangeRoute: r.route,
		SetDNS:      r.dns,
		StartEngine: e.start,
		CanReach:    func(string, int, string) error { return nil },
		Lookup: func(host string) ([]net.IP, error) {
			return []net.IP{net.ParseIP("203.0.113.9")}, nil
		},
		RestorePath: state,
	}, state
}

var tokyo = daemon.Spec{
	NodeName: "tokyo",
	Node: node.Node{
		Protocol: "trojan", Address: "tokyo.example.test", Port: 443, Password: "pw",
		Security: node.Security{Type: "tls"},
	},
	Default: config.Proxy,
}

func TestIPv6ServerUsesIPv6UpstreamWithAnotherVPNConnected(t *testing.T) {
	r := &fakeRunner{netstat: `Internet:
default 240.0.0.10 UGScg utun4
default 192.168.1.1 UGScI en0
Internet6:
default fe80::1%en0 UGcIg en0
`}
	e := &fakeEngine{}
	tun, _ := newTunnel(t, r, e)
	spec := tokyo
	spec.Node.Address = "2001:db8::1"
	tun.CanReach = func(host string, port int, iface string) error {
		if iface != "en0" {
			return fmt.Errorf("IPv6 server has no route over %s", iface)
		}
		return nil
	}
	if err := tun.Start(spec); err != nil {
		t.Fatal(err)
	}
	if tun.Interface() != "en0" {
		t.Fatalf("bound to %s, want en0", tun.Interface())
	}
	if err := tun.Stop(); err != nil {
		t.Fatal(err)
	}
	for _, effect := range r.ran {
		if strings.Contains(effect, "via utun4") || strings.Contains(effect, "::/0") {
			t.Fatalf("changed another VPN or the existing IPv6 default: %v", r.ran)
		}
	}
}

func TestIPv6DefaultPreservedBeforeCapturingIPv6Traffic(t *testing.T) {
	r := &fakeRunner{netstat: `Internet:
default 192.168.1.1 UGScI en0
Internet6:
default fe80::1%en0 UGc en0
`}
	e := &fakeEngine{}
	tun, _ := newTunnel(t, r, e)
	spec := tokyo
	spec.Node.Address = "2001:db8::1"
	if err := tun.Start(spec); err != nil {
		t.Fatal(err)
	}
	if len(r.ran) == 0 || r.ran[0] != "add ::/0 via en0 scoped=true" {
		t.Fatalf("IPv6 upstream must be preserved before capture: %v", r.ran)
	}
	if err := tun.Stop(); err != nil {
		t.Fatal(err)
	}
	if !r.has("delete ::/0 via en0 scoped=true") {
		t.Fatalf("owned IPv6 route leaked: %v", r.ran)
	}
}

func TestStartRoutesIntoAFreshUtunAndBindsToWiFi(t *testing.T) {
	r := &fakeRunner{netstat: netstatOut}
	e := &fakeEngine{}
	tun, restore := newTunnel(t, r, e)
	if err := tun.Start(tokyo); err != nil {
		t.Fatal(err)
	}
	if !r.has("add 0.0.0.0/0 via en0 scoped=true") || !r.has("add 0.0.0.0/1 via utun5 scoped=false") || !r.has("add ::/1 via utun5 scoped=false") || !r.has("dns true") {
		t.Fatalf("missing tunnel setup: %v", r.ran)
	}
	if r.ran[0] != "add 0.0.0.0/0 via en0 scoped=true" || r.ran[len(r.ran)-1] != "dns true" {
		t.Fatalf("upstream must be pinned first and DNS changed last: %v", r.ran)
	}

	var cfg struct {
		Inbounds []struct {
			Settings struct{ Name string } `json:"settings"`
		} `json:"inbounds"`
		Outbounds []struct {
			Tag      string `json:"tag"`
			Settings struct {
				Address string `json:"address"`
			} `json:"settings"`
			StreamSettings struct {
				Sockopt     struct{ Interface string } `json:"sockopt"`
				TLSSettings struct {
					ServerName string `json:"serverName"`
				} `json:"tlsSettings"`
			} `json:"streamSettings"`
		} `json:"outbounds"`
	}
	if err := json.Unmarshal([]byte(e.configs[0]), &cfg); err != nil {
		t.Fatal(err)
	}
	proxy := cfg.Outbounds[0]
	if cfg.Inbounds[0].Settings.Name != "utun5" {
		t.Errorf("tun inbound name %q, want utun5", cfg.Inbounds[0].Settings.Name)
	}
	if proxy.StreamSettings.Sockopt.Interface != "en0" {
		t.Errorf("proxy bound to %q, want en0", proxy.StreamSettings.Sockopt.Interface)
	}
	// The server's domain is resolved before DNS moves into the tunnel;
	// otherwise Xray would need the tunnel to find the tunnel. The domain
	// stays the TLS server name.
	if got := proxy.Settings.Address; got != "203.0.113.9" {
		t.Errorf("proxy address %q, want the pre-resolved 203.0.113.9", got)
	}
	if got := proxy.StreamSettings.TLSSettings.ServerName; got != "tokyo.example.test" {
		t.Errorf("TLS server name %q, want tokyo.example.test", got)
	}
	if _, err := os.Stat(restore); err != nil {
		t.Errorf("no restore file while up: %v", err)
	}
}

func TestStopRestoresDNSAndRemovesRoutes(t *testing.T) {
	r := &fakeRunner{netstat: netstatOut}
	e := &fakeEngine{}
	tun, restore := newTunnel(t, r, e)
	if err := tun.Start(tokyo); err != nil {
		t.Fatal(err)
	}
	r.ran = nil
	if err := tun.Stop(); err != nil {
		t.Fatal(err)
	}
	if r.ran[0] != "dns false" || !r.has("delete 0.0.0.0/1 via utun5 scoped=false") || !r.has("delete 8000::/1 via utun5 scoped=false") || !r.has("delete 0.0.0.0/0 via en0 scoped=true") {
		t.Fatalf("DNS must be restored before routes are removed: %v", r.ran)
	}

	if e.closed != 1 {
		t.Errorf("engine closed %d times, want 1", e.closed)
	}
	if _, err := os.Stat(restore); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("restore file still present after stop: %v", err)
	}
}

func TestCaptureBeforeStartReturns(t *testing.T) {
	for _, tc := range []struct {
		name     string
		warning  system.CaptureWarning
		resolves bool
	}{
		{"missing route", system.CaptureRoutesMissing, false},
		{"upstream DNS", system.CaptureDNSChanged, false},
		{"lost TUN", system.CaptureTunnelMissing, false},
		{"down", system.CaptureTunnelDown, false},
		{"unavailable", "unknown", false},
		{"settled", system.CaptureRoutesMissing, true},
		{"engine exited", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &fakeRunner{netstat: netstatOut}
			e := &fakeEngine{}
			tun, restore := newTunnel(t, r, e)
			attempts := 0
			tun.InspectCapture = func(name string) system.CaptureWarning {
				attempts++
				if name != "utun5" || tun.TunName() != "" || !r.has("dns true") || r.has("dns false") {
					t.Fatal("verification out of order")
				}
				if tc.name == "engine exited" {
					e.last.crash()
				}
				if attempts > 1 && tc.resolves {
					return ""
				}
				return tc.warning
			}
			err := tun.Start(tokyo)
			if tc.resolves {
				if err != nil || attempts != 2 || tun.TunName() != "utun5" {
					t.Fatalf("transient failure: attempts=%d, err=%v", attempts, err)
				}
				if err := tun.Stop(); err != nil {
					t.Fatal(err)
				}
			} else if !errors.Is(err, daemon.ErrCaptureUnavailable) || attempts == 0 || attempts > 3 {
				t.Fatalf("capture checks=%d, err=%v", attempts, err)
			}
			if e.closed != 1 || tun.Interface() != "" || !r.has("dns false") || !r.has("delete ::/1 via utun5 scoped=false") {
				t.Fatalf("leaked provisional session: %v", r.ran)
			}
			if _, err := os.Stat(restore); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("recovery data retained after successful rollback")
			}
		})
	}
}

func TestFailedRouteReleasesOnlyInstalledRoutes(t *testing.T) {
	r := &fakeRunner{netstat: netstatOut, failWhen: "128.0.0.0/1"}
	e := &fakeEngine{}
	tun, restore := newTunnel(t, r, e)
	err := tun.Start(tokyo)
	if err == nil || !strings.Contains(err.Error(), "File exists") {
		t.Fatalf("err = %v, want the route error", err)
	}
	if !slices.Equal(r.ran, []string{
		"add 0.0.0.0/0 via en0 scoped=true",
		"add 0.0.0.0/1 via utun5 scoped=false",
		"add 128.0.0.0/1 via utun5 scoped=false",
		"delete 0.0.0.0/1 via utun5 scoped=false",
		"delete 0.0.0.0/0 via en0 scoped=true",
	}) {
		t.Errorf("unexpected effects after rejected route: %v", r.ran)
	}
	if e.closed != 1 {
		t.Errorf("engine closed %d times, want 1", e.closed)
	}
	if _, err := os.Stat(restore); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("restore file left behind: %v", err)
	}
}

// After a crash the daemon restarts and finds the restore file: the
// system must get its routes and DNS back before anything else.
func TestStartCannotTakeOverExistingDNS(t *testing.T) {
	r := &fakeRunner{netstat: netstatOut}
	e := new(fakeEngine)
	tun, _ := newTunnel(t, r, e)
	conflict := errors.New("occupied DNS key")
	tun.SetDNS = func(enable bool) error {
		if !enable {
			t.Fatal("removed unowned DNS")
		}
		return conflict
	}
	if err := tun.Start(tokyo); !errors.Is(err, conflict) || e.closed != 1 || !r.has("delete ::/1 via utun5 scoped=false") || tun.TunName() != "" {
		t.Fatalf("DNS conflict: %v, changes %v", err, r.ran)
	}
}

func TestPartialRollbackSurvivesCleanupFailure(t *testing.T) {
	for _, failed := range []string{"0.0.0.0/1", "128.0.0.0/1", "8000::/1"} {
		t.Run(failed, func(t *testing.T) {
			r := &fakeRunner{netstat: netstatOut, failWhen: failed}
			e := new(fakeEngine)
			tun, restore := newTunnel(t, r, e)
			busy := errors.New("cannot remove scoped route")
			tun.ChangeRoute = func(add bool, spec system.RouteSpec) error {
				if !add && spec.Scoped {
					return busy
				}
				return r.route(add, spec)
			}
			if err := tun.Start(tokyo); !errors.Is(err, busy) || strings.Contains(err.Error(), "changes undone") || e.closed != 1 {
				t.Fatalf("lost cleanup failure: %v", err)
			}
			data, err := os.ReadFile(restore)
			if err != nil {
				t.Fatal(err)
			}
			r.ran = nil
			if err := tun.Start(tokyo); !errors.Is(err, busy) || len(e.configs) != 1 {
				t.Fatalf("started over unresolved cleanup: %v", err)
			}
			if b, err := os.ReadFile(restore); err != nil || string(b) != string(data) {
				t.Fatal("overwrote prior state")
			}
			fresh := &system.Tunnel{ChangeRoute: r.route, SetDNS: r.dns, RestorePath: restore}
			if err := fresh.Recover(); err != nil {
				t.Fatal(err)
			}
			if r.has("dns false") || r.has("delete "+failed+" via utun5 scoped=false") || !r.has("delete 0.0.0.0/0 via en0 scoped=true") {
				t.Fatalf("recovery touched unowned state: %v", r.ran)
			}
		})
	}
}

func TestRecoverUndoesACrashedSession(t *testing.T) {
	r := &fakeRunner{netstat: netstatOut}
	e := &fakeEngine{}
	crashed, restore := newTunnel(t, r, e)
	if err := crashed.Start(tokyo); err != nil {
		t.Fatal(err)
	}
	r.ran = nil
	fresh := &system.Tunnel{ChangeRoute: r.route, SetDNS: r.dns, RestorePath: restore}
	if err := fresh.Recover(); err != nil {
		t.Fatal(err)
	}
	if len(r.ran) != 6 || !r.has("dns false") {
		t.Errorf("recover ran %v, want the five route deletes and the DNS restore", r.ran)
	}
	if _, err := os.Stat(restore); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("restore file still present after recover: %v", err)
	}
}

func TestStartWithoutNetworkExplainsWhy(t *testing.T) {
	r := &fakeRunner{netstat: "Internet:\n"}
	tun, _ := newTunnel(t, r, &fakeEngine{})
	err := tun.Start(tokyo)
	if err == nil || !strings.Contains(err.Error(), "connect Wi-Fi or Ethernet") {
		t.Fatalf("err = %v, want it to ask for Wi-Fi or Ethernet", err)
	}
}

// With V2Box connected, celare goes out through it like any other app:
// no refusal, the server connection is bound to V2Box's tunnel, and DNS is
// overridden only for this session.
func TestStartGoesOutThroughAnotherVPN(t *testing.T) {
	r := &fakeRunner{netstat: "Internet:\ndefault  link#29  UCSg  utun4\ndefault  192.168.1.1  UGScIg  en0\n"}
	e := &fakeEngine{}
	tun, _ := newTunnel(t, r, e)
	var reachedVia string
	tun.CanReach = func(_ string, _ int, iface string) error { reachedVia = iface; return nil }
	if err := tun.Start(tokyo); err != nil {
		t.Fatal(err)
	}
	if reachedVia != "utun4" {
		t.Errorf("checked the server via %q, want utun4", reachedVia)
	}
	if !strings.Contains(e.configs[0], `"interface": "utun4"`) {
		t.Errorf("outbounds not bound to utun4:\n%s", e.configs[0])
	}
	if !r.has("dns true") {
		t.Errorf("ran %v, want the temporary DNS override", r.ran)
	}
	if tun.Interface() != "utun4" {
		t.Errorf("Interface() = %q, want utun4", tun.Interface())
	}
	// Without a default scoped to utun4, Xray's bound connections would
	// follow the tunnel's own routes back into it.
	if !r.has("add 0.0.0.0/0 via utun4 scoped=true") {
		t.Errorf("ran %v, want a default route scoped to utun4", r.ran)
	}
}

// macOS's own scoped default is used as it is and left in place on stop.
func TestStartKeepsAnExistingScopedDefault(t *testing.T) {
	r := &fakeRunner{netstat: netstatOut + "default            192.168.1.1        UGScIg                en0\n"}
	tun, _ := newTunnel(t, r, &fakeEngine{})
	if err := tun.Start(tokyo); err != nil {
		t.Fatal(err)
	}
	if err := tun.Stop(); err != nil {
		t.Fatal(err)
	}
	for _, cmd := range r.ran {
		if strings.Contains(cmd, "scoped=true") {
			t.Errorf("touched the system's scoped default: %v", cmd)
		}
	}
}

// A server that only fails once the routes are in must not leave the
// machine routed into a dead tunnel.
func TestStartUndoesWhenTheServerStopsAnsweringOnceRouted(t *testing.T) {
	r := &fakeRunner{netstat: netstatOut}
	e := &fakeEngine{}
	tun, restore := newTunnel(t, r, e)
	checks := 0
	tun.CanReach = func(string, int, string) error {
		if checks++; checks > 1 {
			return errors.New("i/o timeout")
		}
		return nil
	}
	err := tun.Start(tokyo)
	if err == nil || !strings.Contains(err.Error(), "once traffic was routed into the tunnel") {
		t.Fatalf("err = %v, want the post-route reach failure", err)
	}
	if !r.has("dns false") {
		t.Errorf("ran %v, want DNS restored", r.ran)
	}
	if e.closed != 1 || tun.Interface() != "" {
		t.Errorf("engine closed %d times, interface %q; want it stopped", e.closed, tun.Interface())
	}
	if _, err := os.Stat(restore); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("restore file left behind: %v", err)
	}
}

// An unreachable server must be found before touching routes and DNS,
// and the error must keep the cause.
func TestStartFailsFastWhenTheServerIsUnreachable(t *testing.T) {
	r := &fakeRunner{netstat: netstatOut}
	e := &fakeEngine{}
	tun, _ := newTunnel(t, r, e)
	var asked string
	tun.CanReach = func(host string, port int, iface string) error {
		asked = fmt.Sprintf("%s:%d via %s", host, port, iface)
		return errors.New("connect: connection refused")
	}
	err := tun.Start(tokyo)
	if err == nil || !strings.Contains(err.Error(), "can't reach the server") || !strings.Contains(err.Error(), "connection refused") {
		t.Fatalf("err = %v, want it to say the server is unreachable and keep the cause", err)
	}
	if asked != "203.0.113.9:443 via en0" {
		t.Errorf("checked %q, want the resolved server via en0", asked)
	}
	if len(r.ran) != 0 || len(e.configs) != 0 {
		t.Errorf("changed the system anyway: ran %v, started %d engines", r.ran, len(e.configs))
	}
}

func TestFailedDNSCleanupKeepsRestoreFileForRetry(t *testing.T) {
	r := &fakeRunner{netstat: netstatOut}
	e := &fakeEngine{}
	tun, restore := newTunnel(t, r, e)
	if err := tun.Start(tokyo); err != nil {
		t.Fatal(err)
	}
	tun.SetDNS = func(bool) error { return errors.New("configd unavailable") }
	if err := tun.Stop(); err == nil || !strings.Contains(err.Error(), "configd unavailable") {
		t.Fatalf("lost DNS error: %v", err)
	}
	if e.closed != 1 {
		t.Fatal("cleanup left engine running")
	}
	if _, err := os.Stat(restore); err != nil {
		t.Fatalf("lost recovery data: %v", err)
	}
	tun.SetDNS = r.dns
	if err := tun.Recover(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(restore); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("restore file remains: %v", err)
	}
}

// An engine that dies leaves routes and DNS pointing at a dead utun, so
// the tunnel must say so; closing it on purpose is no such news.
func TestTunnelReportsAnEngineThatExitsOnItsOwn(t *testing.T) {
	r := &fakeRunner{netstat: netstatOut}
	e := &fakeEngine{}
	tun, _ := newTunnel(t, r, e)
	exits := make(chan struct{}, 1)
	tun.OnEngineExit = func() { exits <- struct{}{} }

	if err := tun.Start(tokyo); err != nil {
		t.Fatal(err)
	}
	if tun.EngineExited() {
		t.Fatal("engine reported exited while running")
	}
	e.last.crash()
	select {
	case <-exits:
	case <-time.After(5 * time.Second):
		t.Fatal("the engine's exit was not reported")
	}
	if !tun.EngineExited() {
		t.Error("EngineExited = false after the engine died")
	}

	if err := tun.Stop(); err != nil {
		t.Fatal(err)
	}
	if err := tun.Start(tokyo); err != nil {
		t.Fatal(err)
	}
	if err := tun.Stop(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-exits:
		t.Error("stopping the tunnel was reported as the engine exiting")
	case <-time.After(100 * time.Millisecond):
	}
	if tun.EngineExited() {
		t.Error("EngineExited = true while down")
	}
}

// Xray's direct outbound is bound to the uplink like the proxy, so the
// uplink needs a scoped default in every family it has a gateway for, not
// only the server's; recovering from a crash removes them all.
func TestDirectTrafficKeepsAScopedDefaultInEveryFamily(t *testing.T) {
	for _, server := range []string{"203.0.113.9", "2001:db8::1"} {
		t.Run(server, func(t *testing.T) {
			r := &fakeRunner{netstat: "Internet:\ndefault 192.168.1.1 UGScg en0\nInternet6:\ndefault fe80::1%en0 UGcg en0\n"}
			tun, restore := newTunnel(t, r, &fakeEngine{})
			spec := tokyo
			spec.Node.Address = server
			if err := tun.Start(spec); err != nil {
				t.Fatal(err)
			}
			if !r.has("add 0.0.0.0/0 via en0 scoped=true") || !r.has("add ::/0 via en0 scoped=true") {
				t.Fatalf("want scoped defaults for both families: %v", r.ran)
			}
			r.ran = nil
			fresh := &system.Tunnel{ChangeRoute: r.route, SetDNS: r.dns, RestorePath: restore}
			if err := fresh.Recover(); err != nil {
				t.Fatal(err)
			}
			if !r.has("delete 0.0.0.0/0 via en0 scoped=true") || !r.has("delete ::/0 via en0 scoped=true") {
				t.Fatalf("recover left a scoped default behind: %v", r.ran)
			}
		})
	}
}

// A session left by 0.2.6 recorded its one scoped default under its old name.
func TestRecoverRemovesTheScopedDefaultOfAnOlderSession(t *testing.T) {
	r := &fakeRunner{}
	restore := filepath.Join(t.TempDir(), "restore.json")
	old := `{"tun":"utun5","interface":"en0","address":"203.0.113.9","scopedRoute":{"prefix":"0.0.0.0/0","interface":"en0","gateway":"192.168.1.1","scoped":true}}`
	if err := os.WriteFile(restore, []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	fresh := &system.Tunnel{ChangeRoute: r.route, SetDNS: r.dns, RestorePath: restore}
	if err := fresh.Recover(); err != nil {
		t.Fatal(err)
	}
	if !r.has("delete 0.0.0.0/0 via en0 scoped=true") {
		t.Fatalf("recover left the old session's scoped default: %v", r.ran)
	}
}

func TestHTTPTransportFamily(t *testing.T) {
	for _, tc := range []struct {
		network, alpn string
		tcp           bool
	}{
		{"masque", "h2", true}, {"masque", "h3", false}, {"xhttp", "h3", false}, {"xhttp", "h3,h2", true}, {"xhttp", "h2", true},
	} {
		n := node.Node{
			Protocol:  "vless",
			Transport: node.Transport{Type: tc.network, Mode: "packet-up"},
			Security:  node.Security{Type: "tls", ALPN: strings.Split(tc.alpn, ",")},
		}
		if tc.network == "masque" {
			n.Protocol = "masque"
			n.Transport.Mode = ""
		}
		if system.UsesTCP(n) != tc.tcp {
			t.Errorf("incorrect TCP check for %+v", tc)
		}
	}
}

func TestHostnameUsesRoutableFamilyAndRetainsServerName(t *testing.T) {
	v4 := netconf.Route{Interface: "en0", Gateway: "192.0.2.1"}
	v6 := netconf.Route{Interface: "en4", Gateway: "fe80::1%en4", IPv6: true}
	ours := netconf.Route{Interface: "utun7"}
	const host = "vpn.example.test"
	for _, tc := range []struct {
		routes  []netconf.Route
		address string
		want    netconf.Route
	}{
		{[]netconf.Route{v6, v4}, "192.0.2.9", v4},
		{[]netconf.Route{ours, v6}, "2001:db8::42", v6},
		{[]netconf.Route{v4}, "192.0.2.9", v4},
	} {
		calls := 0
		tun := system.Tunnel{
			Routes: func() ([]netconf.Route, error) { return tc.routes, nil },
			Lookup: func(name string) ([]net.IP, error) {
				calls++
				if name != host {
					t.Fatal("unexpected lookup")
				}
				return []net.IP{nil, net.ParseIP("2001:db8::42"), net.ParseIP("192.0.2.9"), net.ParseIP("192.0.2.10")}, nil
			},
		}
		n := tokyo.Node
		n.Address = host
		n.Security.Type, n.Security.SNI = "tls", ""
		n.Transport.Type, n.Transport.Authority = "grpc", ""
		got, route, err := tun.ResolveUpstream(n, "utun7")
		if err != nil || calls != 1 || route != tc.want || got.Address != tc.address || got.Security.SNI != host || got.Transport.Authority != host {
			t.Fatalf("selected %s over %s, lookups=%d, err=%v", got.Address, route.Interface, calls, err)
		}
	}
}
