package system

import (
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

func TestRollbackScopeWhenAcknowledgementIsLost(t *testing.T) {
	for _, tc := range []struct {
		problem error
		want    int
	}{{unix.EEXIST, 1}, {errRouteUnconfirmed, 2}} {
		var removed []RouteSpec
		s := &session{Tun: "utun6"}
		plan := tunnelRoutes(s.Tun)
		tun := Tunnel{ChangeRoute: func(add bool, spec RouteSpec) error {
			if !add {
				removed = append(removed, spec)
			} else if spec == plan[1] {
				return tc.problem
			}
			return nil
		}}
		if err := tun.setRoutes(true, s); !errors.Is(err, tc.problem) {
			t.Fatal(err)
		}
		if err := tun.setRoutes(false, s); err != nil {
			t.Fatal(err)
		}
		slices.Reverse(removed)
		if !slices.Equal(removed, plan[:tc.want]) {
			t.Errorf("problem %v removed %v", tc.problem, removed)
		}
	}
}

func TestIPv6ScopedGateway(t *testing.T) {
	m, err := routeMessage(true, RouteSpec{Prefix: netip.MustParsePrefix("::/0"), Interface: "en0", Gateway: "fe80::1%en0", Scoped: true}, 7)
	if err != nil {
		t.Fatal(err)
	}
	b, err := m.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	msgs, err := route.ParseRIB(route.RIBTypeRoute, b)
	if err != nil {
		t.Fatal(err)
	}
	gw := msgs[0].(*route.RouteMessage).Addrs[unix.RTAX_GATEWAY].(*route.Inet6Addr)
	if gw.ZoneID != 7 || gw.IP != netip.MustParseAddr("fe80::1").As16() {
		t.Fatalf("gateway = %+v, want fe80::1 on interface 7", gw)
	}
}

// Exercise the kernel's routing socket parser on an unused documentation
// network, and compare to the independently implemented route utility.
func TestRouteSocketIntegration(t *testing.T) {
	if os.Getenv("CELARE_SYSTEM_TEST") != "1" || os.Geteuid() != 0 {
		t.Skip("requires CELARE_SYSTEM_TEST=1 and root")
	}
	for _, prefix := range []string{"198.51.100.0/24", "2001:db8:ce1a::/48"} {
		t.Run(prefix, func(t *testing.T) {
			spec := RouteSpec{Prefix: netip.MustParsePrefix(prefix), Interface: "lo0", Scoped: true}
			start := time.Now()
			if err := ChangeRoute(true, spec); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { ChangeRoute(false, spec) })
			t.Logf("add: %s", time.Since(start))
			family := "-inet"
			if spec.Prefix.Addr().Is6() {
				family = "-inet6"
			}
			out, err := exec.Command("route", "-n", "get", family, "-ifscope", "lo0", spec.Prefix.Addr().Next().String()).CombinedOutput()
			if err != nil || !strings.Contains(string(out), "interface: lo0") {
				t.Fatalf("kernel route: %s (%v)", out, err)
			}
			start = time.Now()
			if err := ChangeRoute(false, spec); err != nil {
				t.Fatal(err)
			}
			t.Logf("delete: %s", time.Since(start))
			// Deleting an already absent route is how crash recovery behaves.
			if err := ChangeRoute(false, spec); err != nil {
				t.Fatal(err)
			}
		})
	}
}
