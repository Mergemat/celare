package cli

import (
	"context"
	"errors"
	"net"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Mergemat/celare/internal/config"
	"github.com/Mergemat/celare/internal/daemon"
	"github.com/Mergemat/celare/internal/netconf"
	"github.com/Mergemat/celare/internal/node"
	"github.com/Mergemat/celare/internal/system"
)

type routeReading struct {
	routes    []netconf.Route
	err       error
	afterRead func()
}

// Run the actual watcher and session lifecycle on a virtual clock. Return
// only synthetic routes, including the scoped defaults added by Start.
func TestWatchContinuityAcrossAddressFamilies(t *testing.T) {
	a := netconf.Route{Interface: "en0", Gateway: "fe80::1%en0", IPv6: true}
	b := netconf.Route{Interface: "en0", Gateway: "fe80::2%en0", IPv6: true}
	c := netconf.Route{Interface: "en0", Gateway: "fe80::3%en0", IPv6: true}
	v4 := netconf.Route{Interface: "en0", Gateway: "172.20.10.1"}
	ethernet := netconf.Route{Interface: "en2", Gateway: "192.168.1.1"}
	const dual = "continuity://laptop@[2001:db8::1]:8443?alt=192.0.2.10:8443"
	for _, scenario := range []string{"handoff", "warning and move", "failed cleanup", "restored", "replacement dies", "gateway", "stale route", "stale session", "disconnect", "single family", "hostname", "dual hostname"} {
		t.Run(scenario, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				var sample atomic.Pointer[routeReading]
				var lookups, attempts atomic.Int32
				var started atomic.Bool
				es := &engines{}
				n, err := node.ParseLink(dual)
				if err != nil {
					t.Fatal(err)
				}
				if scenario == "single family" {
					n.Packet.Alternate = ""
				}
				hostname := scenario == "hostname" || scenario == "dual hostname"
				if hostname {
					n = node.Node{Protocol: "trojan", Address: "name.test", Port: 443, Password: "pw", Security: node.Security{Type: "tls"}}
				}
				sample.Store(&routeReading{routes: []netconf.Route{a, v4}})
				var scoped []netconf.Route
				tunnel := &system.Tunnel{
					RestorePath: filepath.Join(t.TempDir(), "restore.json"),
					Routes: func() ([]netconf.Route, error) {
						r := sample.Load()
						routes := append(append([]netconf.Route{}, r.routes...), scoped...)
						if r.afterRead != nil {
							r.afterRead()
						}
						return routes, r.err
					},
					Interfaces: func() ([]string, error) { return []string{"en0", "en2", "utun3"}, nil },
					ChangeRoute: func(add bool, s system.RouteSpec) error {
						if s.Scoped {
							if add {
								scoped = append(scoped, netconf.Route{Interface: s.Interface, Gateway: s.Gateway, IPv6: s.Prefix.Addr().Is6(), Scoped: true})
							} else {
								scoped = nil
							}
						}
						return nil
					},
					SetDNS: func(on bool) error {
						if !on && scenario == "failed cleanup" {
							return errors.New("test cleanup error")
						}
						return nil
					},
					InspectCapture: func(string) system.CaptureWarning {
						if scenario == "warning and move" && started.Load() && es.count() == 1 {
							return system.CaptureRoutesMissing
						}
						return ""
					},
					CanReach: func(string, int, string) error { return nil },
					Lookup: func(string) ([]net.IP, error) {
						lookups.Add(1)
						ips := []net.IP{net.ParseIP("192.0.2.10")}
						if scenario == "dual hostname" {
							ips = append(ips, net.ParseIP("2001:db8::2"))
						}
						return ips, nil
					},
					StartEngine: es.start,
					StartPacket: func(system.PacketPlan) (system.PacketEngine, error) {
						attempt := attempts.Add(1)
						if attempt == 2 && scenario == "restored" {
							return nil, errors.New("test temporary start failure")
						}
						e, err := es.start(nil)
						if scenario == "replacement dies" && attempt == 2 {
							e.Close()
						}
						return e.(*fakeEngine), err
					},
				}
				defer func() { cancel(); synctest.Wait(); tunnel.Stop() }()
				d := daemon.New(tunnel, wallClock{}, noProbe{})
				saved := &daemon.Spec{NodeName: "saved", Node: n, Default: config.Proxy, FullTunnel: n.Protocol == node.Continuity}
				if err := d.Resume(ctx, saved); err != nil {
					t.Fatal(err)
				}
				started.Store(true)
				go watchTunnel(ctx, d, tunnel, nil)
				synctest.Wait()
				wait := func(want int) {
					t.Helper()
					time.Sleep(5 * time.Second)
					synctest.Wait()
					if es.count() != want {
						t.Fatalf("got %d starts, want %d", es.count(), want)
					}
					if hostname && int(lookups.Load()) != want || !hostname && lookups.Load() != 0 {
						t.Fatalf("%d DNS lookups for %d starts", lookups.Load(), want)
					}
				}
				poll := func(want int, r ...netconf.Route) {
					t.Helper()
					sample.Store(&routeReading{routes: r})
					wait(want)
				}
				switch scenario {
				case "failed cleanup":
					poll(1, b)
					poll(1, b)
					if d.Current() != nil || d.Recovery() != nil {
						t.Fatal("cleanup did not detach")
					}
					assertWarnings(t, d, "reconnecting", "retries_ended")
				case "replacement dies":
					poll(1, b)
					poll(3, b)
					if d.Current() != saved || d.Recovery() != nil {
						t.Fatal("replacement engine did not recover")
					}
					assertWarnings(t, d, "reconnecting", "session_restarted")
				case "warning and move", "restored":
					poll(1, b)
					assertWarnings(t, d)
					poll(2, b)
					poll(2, b)
					if _, _, w, _ := tunnel.RuntimeInfo(); w != "" || d.Current() != saved {
						t.Fatal("handoff did not reattach")
					}
					if scenario == "restored" {
						assertWarnings(t, d, "reconnecting", "session_restarted")
					} else {
						assertWarnings(t, d, "routes_missing", "reconnecting", "session_restarted")
					}
				case "handoff":
					// A scoped v6 route installed by Celare survives the move.
					// Only the new IPv4 default is real.
					poll(1, v4)
					poll(2, v4)
					assertWarnings(t, d, "reconnecting", "session_restarted")
					if tunnel.ServerAddress() != "192.0.2.10" {
						t.Fatal("did not switch to the pinned IPv4 alternate")
					}
					poll(2, v4)
					poll(2, v4, a)
					poll(3, v4, a)
					if tunnel.ServerAddress() != n.Address {
						t.Fatal("did not restore the preferred IPv6 endpoint")
					}
					poll(4, ethernet)
					assertWarnings(t, d, "reconnecting", "session_restarted", "reconnecting", "session_restarted", "reconnecting", "session_restarted")
					if tunnel.Interface() != "en2" {
						t.Fatal("did not switch interfaces immediately")
					}
				case "gateway":
					equivalent := a
					equivalent.Gateway = "fe80::1"
					poll(1, equivalent)
					poll(1, equivalent)
					poll(1, b)
					sample.Store(&routeReading{err: errors.New("routes unavailable")})
					wait(1)
					poll(1, b)
					poll(1, a)
					poll(1, b)
					poll(1, c)
					poll(2, c)
					poll(2, c)
					poll(2, c)
				case "stale route":
					poll(1, b)
					sample.Store(&routeReading{routes: []netconf.Route{b}, afterRead: func() {
						sample.Store(&routeReading{routes: []netconf.Route{a}})
					}})
					wait(1)
					assertWarnings(t, d)
					poll(1, b)
					poll(2, b)
				case "stale session":
					poll(1, b)
					sample.Store(&routeReading{routes: []netconf.Route{a}})
					if err := d.Restart("new session", func() bool { return true }); err != nil {
						t.Fatal(err)
					}
					poll(2, b)
					poll(3, b)
				case "disconnect":
					poll(1, b)
					sample.Store(&routeReading{routes: []netconf.Route{b}, afterRead: func() {
						if _, err := d.Apply(ctx, daemon.Request{Action: daemon.Disconnect}); err != nil {
							t.Error(err)
						}
					}})
					wait(1)
					poll(1, ethernet)
					assertWarnings(t, d)
					if d.Current() != nil || d.Recovery() != nil || tunnel.Interface() != "" {
						t.Fatal("reconnected after disconnect")
					}
				case "single family":
					ours := netconf.Route{Interface: tunnel.TunName(), IPv6: true, Gateway: "fe80::1"}
					poll(1, ours, ethernet)
					assertWarnings(t, d)
					sample.Store(&routeReading{err: errors.New("snapshot unavailable")})
					wait(1)
					poll(1, ours, ethernet)
					assertWarnings(t, d)
					poll(1, ours, ethernet)
					assertWarnings(t, d, "uplink_missing")
					poll(1, netconf.Route{Interface: "utun1", IPv6: true, Gateway: "link#99"})
					poll(1, netconf.Route{Interface: "utun1", IPv6: true, Gateway: "link#99"})
					poll(1, a)
					assertWarnings(t, d, "uplink_missing")
					poll(1, a)
					assertWarnings(t, d, "uplink_missing", "uplink_returned")
				case "dual hostname":
					if tunnel.ServerAddress() != "192.0.2.10" {
						t.Fatal("unexpected dual-stack preference")
					}
					poll(1, a)
					poll(2, a)
					if tunnel.ServerAddress() != "2001:db8::2" {
						t.Fatal("did not recover on IPv6-only uplink")
					}
					// A returning route must not interrupt a working session.
					poll(2, a, v4)
					poll(2, a, v4)
					poll(2, v4)
					poll(3, v4)
					if tunnel.ServerAddress() != "192.0.2.10" {
						t.Fatal("did not recover on IPv4-only uplink")
					}
					assertWarnings(t, d, "reconnecting", "session_restarted", "reconnecting", "session_restarted")
				case "hostname":
					poll(1)
					poll(1)
					assertWarnings(t, d, "uplink_missing")
					poll(1, v4)
					poll(1, v4)
					assertWarnings(t, d, "uplink_missing", "uplink_returned")
					poll(1, a)
					poll(1, a)
					poll(1, b, v4)
					poll(1, b, v4)
					home := netconf.Route{Interface: "en0", Gateway: "192.168.1.1"}
					poll(1, home)
					poll(2, home)
					poll(3, ethernet)
				}
				for _, e := range d.Events(0) {
					if strings.Contains(e.Message, "fe80:") || strings.Contains(e.Message, "192.168.") || strings.Contains(e.Message, "172.20.") {
						t.Fatal("gateway in daemon event")
					}
				}
			})
		})
	}
}

func TestRouteFailureLabels(t *testing.T) {
	v4 := netconf.Route{Interface: "en0", Gateway: "192.0.2.1"}
	v6 := netconf.Route{Interface: "en0", Gateway: "fe80::1%en0", IPv6: true}
	ours := netconf.Route{Interface: "utun7", IPv6: true}
	for _, tc := range []struct {
		address string
		routes  []netconf.Route
		reason  string
	}{
		{"2001:db8::42", []netconf.Route{ours, v4}, "no_ipv6_route"},
		{"192.0.2.42", []netconf.Route{v6}, "no_ipv4_route"},
		{"2001:db8::42", []netconf.Route{ours}, "no_default_route"},
		{"192.0.2.42", nil, "no_default_route"},
	} {
		s := system.Tunnel{Routes: func() ([]netconf.Route, error) { return tc.routes, nil }}
		_, _, err := s.ResolveUpstream(node.Node{Address: tc.address}, "utun7")
		if err == nil || routeFailure(err).Reason != tc.reason {
			t.Errorf("want %s, got %v", tc.reason, err)
		}
	}
	if routeFailure(errors.New(system.ErrNoIPv6Route.Error())).Reason != "" {
		t.Error("untrusted text classified as a local route failure")
	}
}
