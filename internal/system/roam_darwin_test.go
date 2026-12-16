package system

import (
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/Mergemat/celare/internal/netconf"
	"github.com/Mergemat/celare/internal/node"
	"golang.org/x/sys/unix"
)

func TestScopedRouteIdentity(t *testing.T) {
	spec := RouteSpec{Prefix: netip.MustParsePrefix("::/0"), Interface: "en0", Index: 8, Scoped: true}
	r := netconf.Route{IPv6: true, Interface: "en0", Index: 8, Scoped: true}
	for _, tc := range []struct {
		own, reported string
		index         int
		ok            bool
	}{
		{"", "en0", 8, true}, {"", "link#8", 8, true}, {"", "link#9", 8, false}, {"", "link#8", 9, false},
		{"fe80::1%en0", "fe80::1", 8, true}, {"fe80::1", "fe80::2", 8, false}, {"fe80::1", "fe80::1", 9, false},
	} {
		spec.Gateway, r.Gateway, r.Index = tc.own, tc.reported, tc.index
		if ownsScope(spec, r) != tc.ok {
			t.Errorf("scope mismatch %+v", tc)
		}
	}
}

func TestRepairUplinkJournal(t *testing.T) {
	for _, name := range []string{"rejected", "unconfirmed", "delete failed", "gone before change", "gone after write", "journal unavailable", "gateway changed twice", "scope lost"} {
		t.Run(name, func(t *testing.T) {
			n, err := node.ParseLink("continuity://test@192.0.2.5:8443")
			if err != nil {
				t.Fatal(err)
			}
			old := netconf.Route{Index: 7, Interface: "en0", Gateway: "192.0.2.1"}
			moved := old
			moved.Gateway = "192.0.2.2"
			original := MissingScopedDefaults([]netconf.Route{old}, "en0")
			final := MissingScopedDefaults([]netconf.Route{moved}, "en0")
			live := old
			live.Scoped = true
			routes := []netconf.Route{moved, live}
			es := &routedStub{done: make(chan struct{})}
			defer es.Close()
			s := &session{Tun: "utun8", Interface: "en0", Address: n.Address, ScopedRoutes: original, uplink: old, engine: es}
			disk := filepath.Join(t.TempDir(), "restore.json")
			readJournal := func() []RouteSpec {
				t.Helper()
				b, err := os.ReadFile(disk)
				if err != nil {
					t.Fatal(err)
				}
				var got session
				if json.Unmarshal(b, &got) != nil || got.Tun != s.Tun {
					t.Fatal("missing base routes")
				}
				return got.ScopedRoutes
			}
			var writes int
			tun := &Tunnel{RestorePath: disk, session: s, InspectCapture: func(string) CaptureWarning { return "" }, Routes: func() ([]netconf.Route, error) { return routes, nil }}
			tun.ChangeRoute = func(add bool, spec RouteSpec) error {
				writes++
				if !slices.Contains(readJournal(), spec) {
					t.Fatal("route write before recovery journal")
				}
				if !add {
					if name == "delete failed" {
						return errors.New("route busy")
					}
					routes = routes[:1]
					return nil
				}
				if name == "rejected" {
					return unix.EEXIST
				}
				if name == "unconfirmed" {
					return errRouteUnconfirmed
				}
				now := moved
				now.Scoped = true
				switch name {
				case "gone after write":
					routes = nil
				case "scope lost":
				case "gateway changed twice":
					routes[0].Gateway = "192.0.2.3"
					routes = append(routes, now)
				default:
					routes = append(routes, now)
				}
				return nil
			}
			if err := tun.writeRestore(s); err != nil {
				t.Fatal(err)
			}
			change := tun.UplinkChange(n)
			if !change.repair {
				t.Fatal("no plan for genuine change")
			}
			if name == "gone before change" {
				routes = nil
			}
			if name == "journal unavailable" {
				tun.RestorePath = filepath.Join(t.TempDir(), "missing", "restore.json")
			}
			keep := tun.RepairUplink(n, change)
			want, wantWrites := final, 2
			switch name {
			case "gone before change":
				want, wantWrites = original, 0
			case "delete failed":
				want, wantWrites = original, 1
			case "journal unavailable":
				want, wantWrites = nil, 1
			case "rejected":
				want = nil
			}
			if keep != (name == "gone before change" || name == "gone after write") || s.uplink != old || writes != wantWrites {
				t.Fatalf("keep=%v writes=%d", keep, writes)
			}
			if !slices.Equal(s.ScopedRoutes, want) {
				t.Fatalf("unexpected live ownership: %+v", s.ScopedRoutes)
			}
			if name != "journal unavailable" && !slices.Equal(readJournal(), want) {
				t.Fatalf("unexpected recovery ownership: %+v", readJournal())
			}
		})
	}
}
