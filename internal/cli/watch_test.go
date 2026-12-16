package cli

import (
	"context"
	"errors"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Mergemat/celare/internal/api"
	"github.com/Mergemat/celare/internal/config"
	"github.com/Mergemat/celare/internal/daemon"
	"github.com/Mergemat/celare/internal/netconf"
	"github.com/Mergemat/celare/internal/node"
	"github.com/Mergemat/celare/internal/system"
)

// engines hands out engines that can die on their own.
type engines struct {
	mu      sync.Mutex
	started []*fakeEngine
}

type fakeEngine struct {
	done chan struct{}
	once sync.Once
}

func (e *fakeEngine) Close() error          { e.once.Do(func() { close(e.done) }); return nil }
func (e *fakeEngine) Done() <-chan struct{} { return e.done }

func (es *engines) start([]byte) (system.Engine, error) {
	es.mu.Lock()
	defer es.mu.Unlock()
	e := &fakeEngine{done: make(chan struct{})}
	es.started = append(es.started, e)
	return e, nil
}

func (es *engines) count() int {
	es.mu.Lock()
	defer es.mu.Unlock()
	return len(es.started)
}

func (es *engines) last() *fakeEngine {
	es.mu.Lock()
	defer es.mu.Unlock()
	return es.started[len(es.started)-1]
}

type noProbe struct{}

func (noProbe) Probe(context.Context, string) error { return nil }

// A crashed engine leaves the tunnel up on paper but carrying nothing;
// the service must bring it back without being asked, and must not
// mistake a disconnect for a crash.
func TestWatchTunnelRestartsAnEngineThatDies(t *testing.T) {
	es := &engines{}
	exits := make(chan struct{}, 1)
	tunnel := &system.Tunnel{
		StartEngine: es.start,
		Lookup:      func(string) ([]net.IP, error) { return []net.IP{net.ParseIP("203.0.113.9")}, nil },
		CanReach:    func(string, int, string) error { return nil },
		RestorePath: filepath.Join(t.TempDir(), "restore.json"),
		Routes: func() ([]netconf.Route, error) {
			return []netconf.Route{{Interface: "en0", Gateway: "192.168.1.1"}}, nil
		},
		Interfaces:  func() ([]string, error) { return []string{"lo0", "en0"}, nil },
		ChangeRoute: func(bool, system.RouteSpec) error { return nil },
		SetDNS:      func(bool) error { return nil },
		OnEngineExit: func() {
			select {
			case exits <- struct{}{}:
			default:
			}
		},
	}
	d := daemon.New(tunnel, wallClock{}, noProbe{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go watchTunnel(ctx, d, tunnel, exits)

	tokyo := &daemon.Spec{NodeName: "tokyo", Default: config.Proxy, Node: node.Node{
		Protocol: "trojan", Address: "203.0.113.9", Port: 443, Password: "pw", Security: node.Security{Type: "tls"},
	}}
	if _, err := d.Apply(ctx, daemon.Request{Action: daemon.Connect, Spec: tokyo}); err != nil {
		t.Fatal(err)
	}
	es.last().Close() // dies without the tunnel stopping it
	deadline := time.Now().Add(5 * time.Second)
	// Engine launch precedes route installation, the final reachability
	// check and publication of the recovered session.
	for (es.count() < 2 || d.Current() != tokyo) && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if es.count() != 2 || tunnel.EngineExited() {
		t.Fatalf("%d engines started, exited = %v; want a second, running engine", es.count(), tunnel.EngineExited())
	}
	if st := d.Tunnel(); st.State != "up" || st.Node != "tokyo" {
		t.Errorf("tunnel = %+v, want up on tokyo", st)
	}

	if _, err := d.Apply(ctx, daemon.Request{Action: daemon.Disconnect}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	if es.count() != 2 {
		t.Errorf("%d engines started after a disconnect, want no restart", es.count())
	}
}

func TestRestartDelayBacksOffAnEngineThatKeepsDying(t *testing.T) {
	var r restartDelay
	now := time.Date(2026, 10, 23, 12, 0, 0, 0, time.UTC)
	var got []time.Duration
	for range 9 {
		wait := r.next(now)
		got = append(got, wait)
		now = now.Add(wait + time.Second) // dies a second after each restart
	}
	want := []time.Duration{0, time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second, 16 * time.Second, 32 * time.Second, time.Minute, time.Minute}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("waits = %v, want %v", got, want)
		}
	}
	// Running a while counts as recovered.
	if wait := r.next(now.Add(2 * time.Minute)); wait != 0 {
		t.Errorf("wait after two quiet minutes = %s, want 0", wait)
	}
}

func (e *fakeEngine) Check() error { return nil }

// Use a virtual clock with real daemon/session transitions. No network,
// resolver, route, DNS or installed helper is consulted by this fixture.
func TestWatchRecovery(t *testing.T) {
	for _, scenario := range []string{"resume", "network move", "crash", "switch", "disconnect", "shutdown"} {
		t.Run(scenario, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				exits := make(chan struct{}, 1)
				var engine atomic.Pointer[fakeEngine]
				var attempts atomic.Int32
				starts := attempts.Load
				var offline, moved atomic.Bool
				offline.Store(scenario == "resume")
				iface := func() string {
					if moved.Load() {
						return "en1"
					}
					return "en0"
				}
				tunnel := &system.Tunnel{
					RestorePath: filepath.Join(t.TempDir(), "restore.json"),
					Routes: func() ([]netconf.Route, error) {
						return []netconf.Route{{Interface: iface(), Gateway: "192.168.1.1"}}, nil
					},
					Interfaces:  func() ([]string, error) { return []string{"en0", "en1"}, nil },
					ChangeRoute: func(bool, system.RouteSpec) error { return nil },
					SetDNS:      func(bool) error { return nil },
					StartPacket: func(system.PacketPlan) (system.PacketEngine, error) {
						attempts.Add(1)
						if offline.Load() {
							return nil, errors.New("gateway unavailable")
						}
						e := &fakeEngine{done: make(chan struct{})}
						engine.Store(e)
						return e, nil
					},
					OnEngineExit: func() { exits <- struct{}{} },
				}
				defer func() { cancel(); synctest.Wait(); tunnel.Stop() }()
				d := daemon.New(tunnel, wallClock{}, noProbe{})
				n, err := node.ParseLink("continuity://laptop@192.0.2.10:8443")
				if err != nil {
					t.Fatal(err)
				}
				saved := &daemon.Spec{NodeName: "saved", Node: n, FullTunnel: true}
				if err := d.Resume(ctx, saved); (err != nil) != offline.Load() {
					t.Fatalf("resume: %v", err)
				}
				go watchTunnel(ctx, d, tunnel, exits)
				synctest.Wait()
				switch scenario {
				case "resume":
				case "network move":
					moved.Store(true)
					offline.Store(true)
					time.Sleep(5 * time.Second)
				default:
					engine.Load().Close()
					synctest.Wait()
					if starts() != 2 || d.Current() != saved {
						t.Fatalf("first restart: %d starts, %+v", starts(), d.Tunnel())
					}
					engine.Load().Close() // second crash must not spin
				}
				synctest.Wait()
				before := starts()
				if scenario == "resume" || scenario == "network move" {
					assertWarnings(t, d, "reconnecting")
				} else {
					assertWarnings(t, d, "reconnecting", "session_restarted", "reconnecting")
				}
				if s := d.Tunnel(); s.State != "down" || !s.Recovering || s.Node != "" || d.Recovery() != saved {
					t.Fatalf("lost requested session: %+v", s)
				}
				var status strings.Builder
				printTunnel(&status, api.Tunnel{TunnelState: d.Tunnel()})
				if !strings.Contains(status.String(), "down · reconnecting") {
					t.Fatal(status.String())
				}
				time.Sleep(999 * time.Millisecond)
				synctest.Wait()
				if starts() != before {
					t.Fatalf("retry fired too soon: %d -> %d", before, starts())
				}
				switch scenario {
				case "switch", "disconnect", "shutdown":
					var want *daemon.Spec
					if scenario == "shutdown" {
						cancel()
					} else {
						req := daemon.Request{Action: daemon.Disconnect}
						if scenario == "switch" {
							want = &daemon.Spec{NodeName: "new", Node: n}
							req = daemon.Request{Action: daemon.Connect, Spec: want}
							before++
						}
						if _, err := d.Apply(ctx, req); err != nil {
							t.Fatal(err)
						}
					}
					time.Sleep(2 * time.Minute)
					synctest.Wait()
					if scenario != "shutdown" {
						assertWarnings(t, d, "reconnecting", "session_restarted", "reconnecting", "retries_ended")
					}
					if starts() != before || d.Current() != want {
						t.Fatalf("stale retry: %d -> %d, %+v", before, starts(), d.Tunnel())
					}
				default:
					offline.Store(false)
					time.Sleep(time.Millisecond)
					synctest.Wait()
					if scenario == "crash" {
						assertWarnings(t, d, "reconnecting", "session_restarted", "reconnecting", "session_restarted")
					} else {
						assertWarnings(t, d, "reconnecting", "session_restarted")
					}
					if starts() != before+1 || d.Current() != saved || d.Recovery() != nil || !d.Tunnel().FullTunnel || tunnel.Interface() != iface() {
						t.Fatalf("did not recover committed request: %d -> %d, %+v", before, starts(), d.Tunnel())
					}
				}
			})
		})
	}
}
