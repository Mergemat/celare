package system

import (
	"bytes"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Mergemat/celare/internal/netconf"
	"github.com/Mergemat/celare/internal/node"
)

func TestUniqueSource(t *testing.T) {
	var assigned []net.Addr
	add := func(raw string) { assigned = append(assigned, &net.IPNet{IP: net.ParseIP(raw)}) }
	add("127.0.0.1")
	add("fe80::1")
	add("169.254.5.7")
	add("192.168.1.4")
	add("2001:db8::2")
	if uniqueSource(assigned, false).String() != "192.168.1.4" || uniqueSource(assigned, true).String() != "2001:db8::2" {
		t.Fatal("mixed families")
	}
	if uniqueSource(append(assigned, &net.IPAddr{}), false).IsValid() {
		t.Fatal("unexpected address type treated as evidence")
	}
	add("2001:db8::3")
	add("192.168.1.6")
	if uniqueSource(assigned, true).IsValid() || uniqueSource(assigned, false).IsValid() || uniqueSource(nil, false).IsValid() {
		t.Fatal("ambiguous source")
	}
}

func TestRebindSameAdapter(t *testing.T) {
	for _, mode := range []string{"gateway", "source", "legacy", "drift", "denied", "lost commit", "lost control", "scope only", "vanished", "capture", "unconfirmed", "brief outage", "old source"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				n, err := node.ParseLink("continuity://synthetic@192.0.2.8:8443?udp=1&stream=1")
				if err != nil {
					t.Fatal(err)
				}
				old := netconf.Route{Interface: "en0", Index: 7, Gateway: "192.0.2.1", Scoped: true}
				actual := old
				before := netip.MustParseAddr("10.4.0.8")
				src := before
				core := &rebindStub{routedStub: &routedStub{done: make(chan struct{})}}
				defer core.Close()
				direct := &directStub{}
				s := &session{Tun: "utun7", Interface: "en0", Address: n.Address, uplink: old, source: before, engine: core, rebind: core, direct: direct}
				tun := &Tunnel{session: s, RestorePath: filepath.Join(t.TempDir(), "restore.json")}
				var attempts, writes, reads int
				var capture CaptureWarning
				tun.InspectCapture = func(string) CaptureWarning { return capture }
				tun.UplinkSource = func(r netconf.Route) netip.Addr { reads++; return src }
				tun.Routes = func() ([]netconf.Route, error) {
					if actual.Interface == "" {
						return nil, nil
					}
					rows := []netconf.Route{actual}
					if writes > 0 {
						scoped := actual
						scoped.Scoped = true
						rows = append(rows, scoped)
					}
					return rows, nil
				}
				tun.ChangeRoute = func(add bool, spec RouteSpec) error {
					if !add || spec.Interface != "en0" || spec.Index != 7 || !spec.Scoped || spec.Gateway != actual.Gateway {
						t.Fatal("unexpected route write")
					}
					writes++
					if mode == "unconfirmed" {
						return errRouteUnconfirmed
					}
					return nil
				}
				core.attempt = func(name string, index int, preferred string, verify func() bool) error {
					attempts++
					if name != "en0" || index != 7 || preferred != n.Address {
						t.Fatal("wrong binding")
					}
					if attempts == 1 {
						switch mode {
						case "denied":
							return errRebindRejected
						case "lost control":
							return errRebindControl
						case "drift":
							src = netip.MustParseAddr("10.4.0.9")
						case "vanished":
							actual = netconf.Route{}
						case "capture":
							capture = CaptureDNSChanged
						}
					}
					if !verify() {
						if mode == "drift" || mode == "vanished" || mode == "capture" {
							return errRebindRejected
						}
						t.Fatal("unexpected abort")
					}
					if mode == "lost commit" {
						return errRebindUncertain
					}
					return nil
				}
				switch mode {
				case "brief outage":
					actual = netconf.Route{}
					for range 2 {
						if c, status := tun.PollUplink(n); c.session != nil || status != RouteMissing {
							t.Fatal("missing route did not stay passive")
						}
						time.Sleep(400 * time.Millisecond)
					}
					actual = old
					if c, status := tun.PollUplink(n); c.session != nil || status != RoutePresent || s.refreshPending {
						t.Fatal("rebound after a short flap")
					}
					return
				case "old source":
					src = netip.MustParseAddr("10.4.0.7")
					proposal, _ := tun.PollUplink(n)
					src = before
					if !proposal.refresh || !tun.RepairUplink(n, proposal) || attempts != 0 {
						t.Fatal("used stale observation")
					}
					return
				case "source":
					src = netip.Addr{}
					if c, _ := tun.PollUplink(n); c.session != nil || s.source != before {
						t.Fatal("unknown source changed binding")
					}
					src = netip.MustParseAddr("10.4.0.7")
				case "scope only":
					actual.Scoped = false
				case "legacy":
					s.rebind = nil
					src = netip.MustParseAddr("10.4.0.7")
					actual.Gateway = "192.0.2.2"
				default:
					actual.Gateway = "192.0.2.2"
					actual.Scoped = mode != "unconfirmed"
				}
				c, _ := tun.PollUplink(n)
				if !c.repair || c.Ready(UplinkChange{}) || !c.Ready(tun.UplinkChange(n)) || !tun.RepairUplink(n, c) {
					t.Fatal("invalid repair or fallback restart")
				}
				data, e := os.ReadFile(tun.RestorePath)
				if e != nil || bytes.Contains(data, []byte("10.4.")) || len(direct.commands) != 0 || tun.EngineExited() {
					t.Fatal("privacy or binding changed", e)
				}
				switch mode {
				case "source", "gateway":
					if attempts != 1 || s.uplink.Gateway != actual.Gateway || s.source != src || tun.UplinkChange(n).session != nil {
						t.Fatal("missing or repeated commit")
					}
				case "scope only", "legacy":
					if attempts != 0 || mode == "legacy" && reads != 0 || mode == "scope only" && writes != 1 {
						t.Fatal("unnecessary refresh")
					}
				case "unconfirmed":
					if attempts != 0 || writes != 1 || len(s.ScopedRoutes) != 1 {
						t.Fatal("unconfirmed write or bad journal")
					}
				default:
					if attempts != 1 || s.source != before || s.uplink.Gateway != old.Gateway {
						t.Fatal("published rejected target")
					}
					time.Sleep(2 * time.Second)
					if mode == "lost control" || mode == "lost commit" {
						time.Sleep(time.Minute)
						if !tun.RepairUplink(n, c) || attempts != 1 || s.uplinkWarning() != UplinkUncertain {
							t.Fatal("retried ambiguous commit")
						}
					} else if s.uplinkWarning() != UplinkRejected {
						t.Fatal("missing refusal warning")
					}
					if mode == "denied" {
						if !tun.RepairUplink(n, c) || attempts != 1 {
							t.Fatal("backoff missing")
						}
						time.Sleep(4 * time.Second)
						if !tun.RepairUplink(n, c) || attempts != 2 || s.uplinkWarning() != "" || s.uplink.Gateway != actual.Gateway {
							t.Fatal("retry failed")
						}
					}
				}
			})
		})
	}
}
