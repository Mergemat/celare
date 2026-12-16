package cli

import (
	"context"
	"errors"
	"path/filepath"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Mergemat/celare/internal/daemon"
	"github.com/Mergemat/celare/internal/netconf"
	"github.com/Mergemat/celare/internal/node"
	"github.com/Mergemat/celare/internal/system"
)

func TestContinuityBackoffWake(t *testing.T) {
	for _, scenario := range []string{"returned", "no route", "other family", "already online", "disconnect", "read failure", "fallback", "late loss"} {
		t.Run(scenario, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				var online atomic.Bool
				var starts atomic.Int32
				hints := make(chan struct{}, 3)
				unavailable := scenario == "already online" || scenario == "late loss"
				online.Store(unavailable)
				var engine *fakeEngine
				tunnel := &system.Tunnel{
					RestorePath: filepath.Join(t.TempDir(), "restore.json"), UplinkHints: hints,
					Routes: func() ([]netconf.Route, error) {
						if !online.Load() {
							return nil, nil
						}
						if scenario == "read failure" {
							return nil, errors.New("no snapshot")
						}
						if scenario == "other family" {
							return []netconf.Route{{Index: 5, Interface: "en0", IPv6: true, Gateway: "fe80::1%en0"}}, nil
						}
						// This fixture has no mutable kernel table. Include the
						// system scope so a later poll sees a stable route.
						return []netconf.Route{
							{Index: 5, Interface: "en0", Gateway: "192.0.2.1"},
							{Index: 5, Interface: "en0", Gateway: "192.0.2.1", Scoped: true},
						}, nil
					},
					Interfaces:  func() ([]string, error) { return []string{"en0"}, nil },
					ChangeRoute: func(bool, system.RouteSpec) error { return nil },
					SetDNS:      func(bool) error { return nil },
					StartPacket: func(system.PacketPlan) (system.PacketEngine, error) {
						starts.Add(1)
						if unavailable {
							return nil, errors.New("test unresponsive server")
						}
						engine = &fakeEngine{done: make(chan struct{})}
						return engine, nil
					},
				}
				defer func() { cancel(); synctest.Wait(); tunnel.Stop() }()
				d := daemon.New(tunnel, wallClock{}, noProbe{})
				n, err := node.ParseLink("continuity://unit@192.0.2.89:8443")
				if err != nil {
					t.Fatal(err)
				}
				saved := &daemon.Spec{Node: n, NodeName: "saved", FullTunnel: true}
				if d.Resume(ctx, saved) == nil {
					t.Fatal("unexpected connection")
				}
				go watchTunnel(ctx, d, tunnel, nil)
				synctest.Wait()
				// Failed at 1, 3, 7, 15, 31 and 63 seconds. The next scheduled
				// attempt is almost a minute away.
				time.Sleep(64 * time.Second)
				synctest.Wait()
				before := starts.Load()
				if scenario == "late loss" {
					online.Store(false)
					time.Sleep(6 * time.Second)
					synctest.Wait()
					unavailable = false
				}
				if scenario == "disconnect" {
					if _, err := d.Apply(ctx, daemon.Request{Action: daemon.Disconnect}); err != nil {
						t.Fatal(err)
					}
				}
				online.Store(scenario != "no route")
				if scenario == "fallback" {
					close(hints)
				} else {
					for range 3 {
						hints <- struct{}{}
					}
				}
				synctest.Wait()
				time.Sleep(100 * time.Millisecond)
				synctest.Wait()
				if starts.Load() != before {
					t.Fatal("did not debounce network changes")
				}
				if scenario == "fallback" {
					time.Sleep(5 * time.Second)
				} else {
					time.Sleep(200 * time.Millisecond)
				}
				synctest.Wait()
				if scenario == "returned" || scenario == "fallback" || scenario == "late loss" {
					if d.Current() != saved || starts.Load() != before+1 || d.Recovery() != nil {
						t.Fatalf("no retry after route returned, %d starts", starts.Load())
					}
					assertWarnings(t, d, "reconnecting", "session_restarted")
					if scenario == "returned" {
						// A minute of uptime after an accelerated restart clears
						// the backoff, even before the original deadline ages out.
						time.Sleep(61 * time.Second)
						synctest.Wait()
						if starts.Load() != 1 {
							t.Fatal("unexpected restart while the route was stable")
						}
						engine.Close()
						hints <- struct{}{}
						synctest.Wait()
						time.Sleep(time.Second)
						synctest.Wait()
						if d.Current() != saved || starts.Load() != 2 {
							t.Fatal("early retry left a stale restart deadline")
						}
					}
				} else if starts.Load() != before || d.Current() != nil {
					t.Fatalf("unwarranted restart during backoff, %d starts", starts.Load())
				}
			})
		})
	}
}
