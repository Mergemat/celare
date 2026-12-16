package system

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestUplinkHintsCanStopWhileIdle(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	events := UplinkHints(ctx)
	if events == nil {
		t.Skip("routing socket subscription unavailable")
	}
	cancel()
	timer := time.NewTimer(2 * time.Second)
	defer timer.Stop()
	for {
		select {
		case _, ok := <-events:
			if !ok {
				return
			}
		case <-timer.C:
			t.Fatal("stuck reading idle notifications")
		}
	}
}

func TestUplinkEvent(t *testing.T) {
	for _, tc := range []struct {
		prefix string
		hint   bool
	}{
		{"0.0.0.0/0", true}, {"::/0", true}, {"192.0.2.0/24", false}, {"2001:db8::/64", false},
	} {
		for _, add := range []bool{true, false} {
			r := RouteSpec{Prefix: netip.MustParsePrefix(tc.prefix), Interface: "en0", Scoped: true}
			m, err := routeMessage(add, r, 7)
			if err != nil {
				t.Fatal(err)
			}
			b, err := m.Marshal()
			if err != nil {
				t.Fatal(err)
			}
			if uplinkEvent(b) != tc.hint {
				t.Errorf("wrong hint for %s", tc.prefix)
			}
			b[2]++
			if uplinkEvent(b) {
				t.Error("unexpected protocol version")
			}
		}
	}
	for _, kind := range []byte{unix.RTM_NEWADDR, unix.RTM_DELADDR, unix.RTM_IFINFO} {
		if !uplinkEvent([]byte{4, 0, unix.RTM_VERSION, kind}) {
			t.Error("lost interface change")
		}
	}
	if uplinkEvent([]byte{1, 0, unix.RTM_VERSION}) || uplinkEvent([]byte{4, 0, unix.RTM_VERSION, unix.RTM_ADD}) {
		t.Error("malformed header")
	}
}
