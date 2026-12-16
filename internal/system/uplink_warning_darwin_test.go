package system

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Mergemat/celare/internal/daemon"
	"github.com/Mergemat/celare/internal/netconf"
	"github.com/Mergemat/celare/internal/node"
)

func TestManagedUplinkWarnings(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n, err := node.ParseLink("continuity://private@[2001:db8::1]:8443?alt=192.0.2.10:8443&udp=1&stream=1")
		if err != nil {
			t.Fatal(err)
		}
		v4 := netconf.Route{Index: 7, Interface: "en0", Gateway: "192.0.2.1"}
		v6 := netconf.Route{Index: 7, Interface: "en0", Gateway: "fe80::1%en0", IPv6: true}
		next := netconf.Route{Index: 9, Interface: "en2", Gateway: "198.51.100.1"}
		live := []netconf.Route{v4, v6}
		var routeErr error
		var own []RouteSpec
		var attempt, dns, split int
		var outcome error
		old := &rebindStub{routedStub: &routedStub{done: make(chan struct{})}}
		old.attempt = func(name string, index int, ip string, verify func() bool) error {
			attempt++
			if !verify() {
				t.Fatal("unexpected verification failure")
			}
			return outcome
		}
		tun := simulatedTunnel(t)
		tun.StartPacket = func(PacketPlan) (PacketEngine, error) { return old, nil }
		tun.Routes = func() ([]netconf.Route, error) {
			routes := slices.Clone(live)
			for _, s := range own {
				routes = append(routes, netconf.Route{Index: s.Index, Interface: s.Interface, Gateway: s.Gateway, IPv6: s.Prefix.Addr().Is6(), Scoped: true})
			}
			return routes, routeErr
		}
		tun.ChangeRoute = func(add bool, r RouteSpec) error {
			if !r.Scoped {
				split++
				return nil
			}
			if add {
				own = append(own, r)
			} else {
				i := slices.Index(own, r)
				if i < 0 {
					t.Fatal("unowned scope")
				}
				own = slices.Delete(own, i, i+1)
			}
			return nil
		}
		tun.SetDNS = func(bool) error { dns++; return nil }
		tun.InspectCapture = func(string) CaptureWarning { return "" }
		if err := tun.Start(daemon.Spec{Node: n, FullTunnel: true}); err != nil {
			t.Fatal(err)
		}
		defer tun.Stop()
		var log strings.Builder
		tun.Logf = func(format string, args ...any) { fmt.Fprintf(&log, format, args...) }
		defer func() { tun.Logf = nil }()
		observe := func(want RouteStatus) {
			t.Helper()
			change, route := tun.PollUplink(n)
			if route != want {
				t.Fatalf("route %v want %v", route, want)
			}
			if change.session != nil && !tun.RepairUplink(n, change) {
				t.Fatal("unexpected teardown")
			}
		}
		check := func(want UplinkWarning) {
			t.Helper()
			_, _, capture, got := tun.RuntimeInfo()
			if capture != "" || got != want || dns != 1 || split != 4 || tun.EngineExited() {
				t.Fatalf("status got %q want %q, capture %q DNS %d split %d", got, want, capture, dns, split)
			}
		}
		// A momentary loss and an unknown sample cannot create a warning.
		live = nil
		observe(RouteMissing)
		routeErr = errors.New("sample unavailable")
		observe(RouteUnknown)
		time.Sleep(3 * time.Second)
		check("")
		routeErr = nil
		observe(RouteMissing)
		time.Sleep(350 * time.Millisecond)
		observe(RouteMissing)
		check("")
		time.Sleep(2 * time.Second)
		check(UplinkUnavailable)
		routeErr = errors.New("sample unavailable")
		observe(RouteUnknown)
		check(UplinkUnavailable)
		routeErr = nil
		live = []netconf.Route{v4, v6}
		observe(RoutePresent)
		check("")
		// Same interface and index. A new gateway, then each single-family
		// network, must not tear down capture or reassign the controller.
		v4.Gateway = "192.0.2.3"
		for _, real := range [][]netconf.Route{{v4, v6}, {v4}, {v6}, {v4, v6}} {
			live = real
			observe(RoutePresent)
			check("")
			want := n.Address
			if len(real) == 1 && !real[0].IPv6 {
				want = "192.0.2.10"
			}
			if tun.ServerAddress() != want || len(own) != len(live) {
				t.Fatal("wrong same-device repair")
			}
		}
		// Refresh once after a confirmed outage, then each time the
		// selected family changes. An unused gateway does not qualify.
		if attempt != 3 {
			t.Fatal("unexpected same-device reauthorizations", attempt)
		}
		attempt, outcome = 0, errRebindRejected
		// A return to the original path also clears a failed move.
		live = []netconf.Route{next}
		observe(RoutePresent)
		check("")
		time.Sleep(2 * time.Second)
		check(UplinkRejected)
		live = []netconf.Route{v4, v6}
		observe(RoutePresent)
		check("")
		time.Sleep(5 * time.Second)
		// A device lacking a valid index must not cause a blind restart.
		bad := next
		bad.Index = 0
		live = []netconf.Route{bad}
		observe(RoutePresent)
		time.Sleep(2 * time.Second)
		check(UplinkRejected)
		if attempt != 1 {
			t.Fatal("used an invalid index")
		}
		// A later successful retry clears the warning.
		live = []netconf.Route{next}
		time.Sleep(5 * time.Second)
		outcome = nil
		observe(RoutePresent)
		check("")
		if tun.Interface() != "en2" || attempt != 2 {
			t.Fatal("retry did not commit")
		}
		// A missed commit cannot be resolved by a route read or a late reply.
		outcome = errRebindUncertain
		live = []netconf.Route{v4, v6}
		observe(RoutePresent)
		check(UplinkUncertain)
		time.Sleep(time.Minute)
		observe(RoutePresent)
		live = []netconf.Route{bad}
		observe(RoutePresent)
		check(UplinkUncertain)
		if attempt != 3 {
			t.Fatal("retried ambiguous commit")
		}
		for _, private := range []string{"en0", "en2", "utun", "198.51", "192.0.2", "2001:db8", "private", "8443"} {
			if strings.Contains(log.String(), private) {
				t.Fatal("uplink diagnostic included configuration")
			}
		}
	})
}

// Legacy cores can report missing routes without control commands. A
// different gateway on the same adapter still uses ordinary scope repair.
func TestPassiveContinuityWarning(t *testing.T) {
	for _, mode := range []string{"legacy", "dual", "other"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				n, err := node.ParseLink("continuity://test@[2001:db8::1]:8443")
				if err != nil {
					t.Fatal(err)
				}
				if mode == "dual" {
					n.Packet.Alternate = "192.0.2.10:8443"
				}
				if mode == "other" {
					n = node.Node{Protocol: "trojan", Address: n.Address, Port: 443}
				}
				a := netconf.Route{Interface: "en0", Index: 7, Gateway: "fe80::1%en0", IPv6: true, Scoped: true}
				b := a
				b.Gateway = "fe80::2%en0"
				v4 := netconf.Route{Interface: "en0", Index: 7, Gateway: "192.0.2.1", Scoped: true}
				e := &routedStub{done: make(chan struct{})}
				defer e.Close()
				s := &session{Tun: "utun8", Interface: "en0", Address: n.Address, uplink: a, engine: e}
				tun := simulatedTunnel(t)
				tun.session = s
				tun.InspectCapture = func(string) CaptureWarning { return "" }
				var live []netconf.Route
				tun.Routes = func() ([]netconf.Route, error) { return live, nil }
				sample := func(routes ...netconf.Route) {
					t.Helper()
					live = routes
					c, _ := tun.PollUplink(n)
					if c.refresh || s.refreshPending {
						t.Fatal("attempted to reauthenticate a legacy core")
					}
					if c.session != nil && (!c.repair || !tun.RepairUplink(n, c)) {
						t.Fatal("unexpected restart")
					}
				}
				check := func(want UplinkWarning) {
					t.Helper()
					if _, _, _, got := tun.RuntimeInfo(); got != want {
						t.Fatalf("got %q want %q", got, want)
					}
				}
				var lost []netconf.Route
				if mode != "dual" {
					lost = []netconf.Route{v4}
				}
				for _, gap := range []time.Duration{time.Second, 30 * time.Second} {
					sample(lost...)
					time.Sleep(350 * time.Millisecond)
					sample(lost...)
					check("")
					time.Sleep(gap)
					if gap >= 2*time.Second && mode != "other" {
						check(UplinkUnavailable)
					} else {
						check("")
					}
					next := b
					if mode == "dual" {
						next = v4
					}
					if mode == "other" {
						next = a
					}
					sample(next)
					check("")
					if routeIdentity(s.uplink) != routeIdentity(next) {
						t.Fatal("stale default")
					}
					sample(a)
					time.Sleep(10 * time.Second)
					check("")
				}
			})
		})
	}
}
