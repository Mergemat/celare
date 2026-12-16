package cli

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Mergemat/celare/internal/config"
	"github.com/Mergemat/celare/internal/daemon"
	"github.com/Mergemat/celare/internal/netconf"
	"github.com/Mergemat/celare/internal/node"
	"github.com/Mergemat/celare/internal/system"
)

// A scope repair for the unused family must not reauthenticate the
// current gateway or disturb a managed tunnel.
type managedScopeCore struct {
	*fakeEngine
	t *testing.T
}

func (*managedScopeCore) CanRebind() bool { return true }
func (c *managedScopeCore) Rebind(string, int, string, func() bool) error {
	c.t.Error("unnecessary rebind")
	return errors.New("unexpected move")
}

// Feed the real service watcher simulated macOS route notifications.
// Zero-index fixtures in uplink_test.go cover conservative restarts.
func TestWatchContinuityKeepsSession(t *testing.T) {
	for _, mode := range []string{"full", "rules", "polling", "failed write", "engine exit", "capture lost", "disconnect", "reused interface", "flap", "interface flap", "offline", "offline exit", "single family", "managed scope failure"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				v4 := netconf.Route{Index: 7, Interface: "en0", Gateway: "192.0.2.1"}
				v6 := netconf.Route{Index: 7, Interface: "en0", Gateway: "fe80::1%en0", IPv6: true}
				moved := v4
				moved.Gateway = "192.0.2.2"
				real := []netconf.Route{v4, v6}
				owned := map[bool]netconf.Route{}
				adds, deletes, split, dns := 0, 0, 0, 0
				hints := make(chan struct{}, 4)
				es := new(engines)
				inject := false
				tun := &system.Tunnel{
					RestorePath: filepath.Join(t.TempDir(), "restore.json"),
					UplinkHints: hints,
					Routes: func() ([]netconf.Route, error) {
						routes := slices.Clone(real)
						for _, r := range owned {
							routes = append(routes, r)
						}
						return routes, nil
					},
					Interfaces: func() ([]string, error) { return []string{"en0", "utun1"}, nil },
					ChangeRoute: func(add bool, spec system.RouteSpec) error {
						if !spec.Scoped {
							split++
							return nil
						}
						ipv6 := spec.Prefix.Addr().Is6()
						if add {
							if inject {
								inject = false
								if mode == "failed write" || mode == "managed scope failure" {
									return errors.New("test rejected scope")
								}
								if mode == "engine exit" {
									es.last().Close()
								}
							}
							if _, dup := owned[ipv6]; dup {
								t.Error("duplicate scope")
							}
							adds++
							owned[ipv6] = netconf.Route{Index: real[0].Index, Interface: spec.Interface, Gateway: spec.Gateway, IPv6: ipv6, Scoped: true}
						} else {
							if r, ok := owned[ipv6]; ok && r.Gateway != spec.Gateway {
								t.Error("removed a replacement route")
							}
							deletes++
							delete(owned, ipv6)
						}
						return nil
					},
					SetDNS: func(bool) error { dns++; return nil },
					InspectCapture: func(string) system.CaptureWarning {
						if inject && mode == "capture lost" {
							inject = false
							return system.CaptureDNSChanged
						}
						return ""
					},
					CanReach: func(string, int, string) error { return nil },
					StartPacket: func(system.PacketPlan) (system.PacketEngine, error) {
						e, err := es.start(nil)
						if mode == "managed scope failure" {
							return &managedScopeCore{e.(*fakeEngine), t}, err
						}
						return e.(*fakeEngine), err
					},
				}
				defer func() { cancel(); synctest.Wait(); tun.Stop() }()
				d := daemon.New(tun, wallClock{}, noProbe{})
				n, err := node.ParseLink("continuity://laptop@[2001:db8::1]:8443?alt=192.0.2.10:8443")
				if err != nil {
					t.Fatal(err)
				}
				target := &daemon.Spec{NodeName: "saved", Node: n, Default: config.Proxy, FullTunnel: mode != "rules"}
				if mode == "rules" {
					target.Rules = []config.Rule{{Action: config.Block, Domains: []string{"domain:blocked.test"}}}
				}
				if mode == "single family" {
					target.Node.Packet.Alternate = ""
					target.FullTunnel = false
					target.Rules = []config.Rule{{Action: config.Direct, Domains: []string{"domain:direct.test"}}}
				}
				if err := d.Resume(ctx, target); err != nil {
					t.Fatal(err)
				}
				if mode == "polling" {
					tun.UplinkHints = nil
				}
				real = []netconf.Route{moved}
				if mode == "managed scope failure" {
					real = []netconf.Route{v6}
				}
				if mode == "interface flap" {
					real[0].Interface, real[0].Index = "en2", 9
				}
				if mode == "reused interface" {
					real[0].Index++
				}
				inject = mode == "capture lost" || mode == "failed write" || mode == "engine exit"
				go watchTunnel(ctx, d, tun, nil)
				synctest.Wait()
				old := es.last()
				wait := func(span time.Duration) { synctest.Wait(); time.Sleep(span); synctest.Wait() }
				check := func(addr string, na, nd int) {
					t.Helper()
					if adds != na || deletes != nd || split != 4 || dns != 1 || es.last() != old || es.count() != 1 || d.Current() != target || tun.ServerAddress() != addr || d.Recovery() != nil {
						t.Fatalf("starts=%d adds=%d deletes=%d split=%d dns=%d address=%s", es.count(), adds, deletes, split, dns, tun.ServerAddress())
					}
					assertWarnings(t, d)
				}
				check(n.Address, 2, 0)
				hints <- struct{}{}
				if mode == "polling" {
					wait(10 * time.Second)
					check("192.0.2.10", 3, 2)
					return
				}
				wait(250 * time.Millisecond)
				check(n.Address, 2, 0)
				switch mode {
				case "managed scope failure":
					wait(350 * time.Millisecond)
					check(n.Address, 2, 1)
					real, inject = []netconf.Route{v4, v6}, true
					hints <- struct{}{}
					wait(3 * time.Second)
					check(n.Address, 2, 1)
					if _, _, _, w := tun.RuntimeInfo(); w != system.UplinkRejected {
						t.Fatal("missing scope failure warning", w)
					}
					wait(8 * time.Second)
					check(n.Address, 3, 1)
					if _, _, _, w := tun.RuntimeInfo(); w != "" {
						t.Fatal("stale scope failure warning", w)
					}
					return
				case "single family":
					wait(time.Second)
					assertWarnings(t, d, "uplink_missing")
					if len(owned) != 1 || owned[false].Gateway != moved.Gateway || es.count() != 1 || dns != 1 || tun.ServerAddress() != n.Address {
						t.Fatal("direct route did not follow Wi-Fi while the IPv6 endpoint was unreachable")
					}
					real = []netconf.Route{moved, v6}
					hints <- struct{}{}
					wait(time.Second)
					assertWarnings(t, d, "uplink_missing", "uplink_returned")
					if len(owned) != 2 || es.count() != 1 || d.Current() != target {
						t.Fatal("failed to restore IPv6 on the same session")
					}
					return
				case "offline", "offline exit":
					real = nil
					hints <- struct{}{}
					wait(300 * time.Millisecond)
					assertWarnings(t, d)
					wait(360 * time.Millisecond)
					assertWarnings(t, d, "uplink_missing")
					wait(11 * time.Second)
					assertWarnings(t, d, "uplink_missing")
					real = []netconf.Route{v4, v6}
					if mode == "offline exit" {
						old.Close()
						hints <- struct{}{}
						wait(11 * time.Second)
						assertWarnings(t, d, "uplink_missing", "reconnecting", "session_restarted")
						return
					}
					hints <- struct{}{}
					wait(510 * time.Millisecond)
					assertWarnings(t, d, "uplink_missing", "uplink_returned")
					if es.count() != 1 || dns != 1 || split != 4 || adds != 2 || deletes != 0 {
						t.Fatal("network loss disturbed tunnel")
					}
					return
				case "flap", "interface flap":
					real = []netconf.Route{v4, v6}
					hints <- struct{}{}
					wait(time.Second)
					check(n.Address, 2, 0)
					return
				case "disconnect":
					if _, err := d.Apply(ctx, daemon.Request{Action: daemon.Disconnect}); err != nil {
						t.Fatal(err)
					}
					wait(time.Second)
					if d.Current() != nil || es.count() != 1 || len(owned) > 0 || adds != 2 {
						t.Fatal("repaired a detached session")
					}
					return
				case "reused interface", "failed write", "engine exit", "capture lost":
					wait(350 * time.Millisecond)
					if es.count() != 2 || d.Current() != target || d.Recovery() != nil || tun.ServerAddress() != "192.0.2.10" || len(owned) != 1 {
						t.Fatalf("fallback failed, starts=%d", es.count())
					}
					return
				}
				hints <- struct{}{}
				wait(260 * time.Millisecond)
				check("192.0.2.10", 3, 2)
				// Return to dual stack. The IPv4 route is still good.
				real = []netconf.Route{moved, v6}
				hints <- struct{}{}
				wait(550 * time.Millisecond)
				check(n.Address, 4, 2)
				// A new IPv4 gateway affects direct rules even though
				// the configured gateway prefers IPv6.
				real = []netconf.Route{v4, v6}
				hints <- struct{}{}
				wait(550 * time.Millisecond)
				check(n.Address, 5, 3)
				// Sleep may drop only our v6 route.
				delete(owned, true)
				hints <- struct{}{}
				wait(550 * time.Millisecond)
				check(n.Address, 6, 3)
				// A different scoped route now belongs to macOS.
				delete(owned, false)
				moved.Scoped = true
				real = []netconf.Route{v4, v6, moved}
				hints <- struct{}{}
				wait(550 * time.Millisecond)
				check(n.Address, 6, 3)
				data, err := os.ReadFile(tun.RestorePath)
				if err != nil || strings.Contains(string(data), v4.Gateway) || strings.Contains(string(data), moved.Gateway) || !strings.Contains(string(data), v6.Gateway) {
					t.Fatal("bad recovery ownership")
				}
				if _, err := d.Apply(ctx, daemon.Request{Action: daemon.Disconnect}); err != nil {
					t.Fatal(err)
				}
				if deletes != 4 || split != 8 || dns != 2 || len(owned) > 0 {
					t.Fatal("cleanup touched external state or left work behind")
				}
			})
		})
	}
}
