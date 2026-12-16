package system

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Mergemat/celare/internal/config"
	"github.com/Mergemat/celare/internal/daemon"
	"github.com/Mergemat/celare/internal/netconf"
	"github.com/Mergemat/celare/internal/node"
	"golang.org/x/sys/unix"
)

func TestRebindController(t *testing.T) {
	for _, mode := range []string{"legacy", "full", "flows", "denied", "bad reply", "commit rejected", "no ack", "unknown ack", "drift", "bad name", "bad IP", "pair replaced"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			binary := filepath.Join(dir, "helper")
			version := "continuity-ready-v2"
			if mode == "legacy" {
				version = "continuity-ready-v1"
			}
			plan := PacketPlan{Interface: "en0", Tun: "utun7"}
			n, err := node.ParseLink("continuity://test@192.0.2.10:443")
			if err != nil {
				t.Fatal(err)
			}
			plan.Node = n
			var checks int
			plan.recheck = func() error {
				checks++
				if mode == "pair replaced" && checks == 2 {
					return errors.New("pair replaced")
				}
				return nil
			}
			entry := "--managed"
			if mode == "flows" {
				entry = "--managed-flows"
				plan.routing = []byte("flows")
			}
			script := `#!/bin/sh
set -eu
[ "$1" = "` + entry + `" ]
[ "$CONTINUITY_MANAGED_REBIND" = 1 ]
read -r cfg
echo "` + version + `"
while IFS= read -r cmd; do
 echo "$cmd" >> "${0%/*}/seen"
 case "$cmd" in
 check) echo "` + version + `" ;;
 "prepare en2 9 192.0.2.10")
  case "` + mode + `" in
  denied) echo continuity-rejected-v1 ;;
  "bad reply") echo not-a-reply ;;
  *) echo continuity-prepared-v1 ;;
  esac ;;
 abort) echo continuity-aborted-v1 ;;
 commit)
  case "` + mode + `" in
  "commit rejected") echo continuity-rejected-v1 ;;
  "no ack") exec 1>&- ;;
  "unknown ack") echo invalid ;;
  *) echo continuity-committed-v1 ;;
  esac ;;
 *) exit 3 ;;
 esac
done
`
			if err = os.WriteFile(binary, []byte(script), 0700); err != nil {
				t.Fatal(err)
			}
			dev, peer, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer peer.Close()
			child, err := startPacket(plan, dev, binary, dir, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer child.Close()
			if err = child.Check(); err != nil {
				t.Fatal(err)
			}
			c := controllerFor(child)
			iface, addr := "en2", n.Address
			if mode == "bad name" {
				iface = "en2\ncommit"
			}
			if mode == "bad IP" {
				addr = "192.0.2.10\ncommit"
			}
			commands := "check\n"
			if mode == "legacy" {
				if c != nil {
					t.Fatal("old core advertised rebind")
				}
			} else {
				if c == nil {
					t.Fatal("v2 missing")
				}
				err = c.Rebind(iface, 9, addr, func() bool { return mode != "drift" })
				if mode != "bad name" && mode != "bad IP" {
					commands += "prepare en2 9 192.0.2.10\n"
				}
				switch mode {
				case "pair replaced", "drift":
					commands += "abort\n"
				case "full", "flows", "commit rejected", "no ack", "unknown ack":
					commands += "commit\n"
				}
				if (err == nil) != (mode == "full" || mode == "flows") || errors.Is(err, errRebindUncertain) != (mode == "no ack" || mode == "unknown ack") || errors.Is(err, errRebindControl) != (mode == "bad reply") {
					t.Fatalf("result %v", err)
				}
				if mode == "bad reply" || mode == "no ack" || mode == "unknown ack" {
					if c.Rebind("en2", 9, n.Address, func() bool { return true }) == nil {
						t.Fatal("reused failed channel")
					}
				}
			}
			seen, err := os.ReadFile(filepath.Join(dir, "seen"))
			if err != nil || string(seen) != commands {
				t.Fatalf("commands %q expected %q: %v", seen, commands, err)
			}
			select {
			case <-child.Done():
				t.Fatal("controller killed child")
			default:
			}
		})
	}
}

type rebindStub struct {
	*routedStub
	attempt func(string, int, string, func() bool) error
}

func (r *rebindStub) CanRebind() bool { return true }
func (r *rebindStub) Rebind(name string, index int, ip string, verify func() bool) error {
	return r.attempt(name, index, ip, verify)
}

type directStub struct {
	commands []string
	mode     string
}

func (d *directStub) DirectCommand(command string) (bool, error) {
	d.commands = append(d.commands, command)
	switch {
	case d.mode == "mixed reject" && strings.HasPrefix(command, "prepare"):
		return false, nil
	case d.mode == "mixed prepare lost" && strings.HasPrefix(command, "prepare"), d.mode == "mixed commit lost" && strings.HasPrefix(command, "commit"):
		return false, errors.New("router acknowledgment lost")
	}
	return true, nil
}
func TestRebindTopology(t *testing.T) {
	for _, mode := range []string{"dual", "v4 only", "v6 only", "renumbered", "native scope", "rules", "blocked default", "direct rule", "direct default", "legacy", "denied", "no ack", "write rejected", "write unconfirmed", "failed cleanup", "journal unavailable", "capture lost", "route changed", "route gone", "engine exited", "third interface", "mixed", "mixed retain", "mixed reject", "mixed abort", "mixed denied", "mixed prepare lost", "mixed commit lost", "mixed unknown", "mixed legacy DNS"} {
		t.Run(mode, func(t *testing.T) {
			n, err := node.ParseLink("continuity://test@[2001:db8::1]:8443?alt=192.0.2.10:9443")
			if err != nil {
				t.Fatal(err)
			}
			spec := daemon.Spec{Node: n, Default: config.Proxy}
			mixed := strings.HasPrefix(mode, "mixed")
			resolver := "192.0.2.53"
			if mode == "mixed legacy DNS" {
				resolver = "tcp://local.invalid"
			}
			if mixed {
				spec.Rules = []config.Rule{{Action: config.Block, Port: "88"}, {Action: config.Direct, Domains: []string{"domain:local.invalid"}, DNS: resolver}, {Action: config.Proxy, Port: "80"}}
			}
			dc := &directStub{mode: mode}
			switch mode {
			case "rules":
				spec.Rules = []config.Rule{{Action: config.Block, Port: "443"}}
			case "blocked default":
				spec.Default = config.Block
				spec.Rules = []config.Rule{{Action: config.Proxy, Port: "443"}}
			case "direct rule":
				spec.Rules = []config.Rule{{Action: config.Direct, Port: "443"}}
			case "direct default":
				spec.Default = config.Direct
			}
			pair := func(iface string, index int) []netconf.Route {
				return []netconf.Route{{Interface: iface, Index: index, Gateway: "192.0.2.1"}, {Interface: iface, Index: index, Gateway: "fe80::1%" + iface, IPv6: true}}
			}
			live := pair("en0", 7)
			next := pair("en2", 9)
			wantIP := n.Address
			switch mode {
			case "v4 only":
				next = next[:1]
				wantIP = "192.0.2.10"
			case "v6 only":
				next = next[1:]
			case "renumbered":
				next = pair("en0", 9)
			case "native scope":
				next[0].Scoped = true
			}
			var keep netconf.Route
			if mode == "mixed retain" {
				keep = live[1]
				keep.Scoped = true
				live = append(live, keep)
			}
			expected := MissingScopedDefaults(next, next[0].Interface)
			original := MissingScopedDefaults(live, "en0")
			var owned []RouteSpec
			tun := simulatedTunnel(t)
			path := tun.RestorePath
			read := func() session {
				t.Helper()
				b, e := os.ReadFile(path)
				var s session
				if e != nil || json.Unmarshal(b, &s) != nil || s.Tun == "" || len(s.ScopedRoutes) > 4 {
					t.Fatal("invalid recovery record", e)
				}
				return s
			}
			tun.Routes = func() ([]netconf.Route, error) {
				routes := slices.Clone(live)
				for _, s := range owned {
					routes = append(routes, netconf.Route{Interface: s.Interface, Index: s.Index, Gateway: s.Gateway, IPv6: s.Prefix.Addr().Is6(), Scoped: true})
				}
				return routes, nil
			}
			var dns, split, attempts, starts, writes int
			var inject bool
			var warning CaptureWarning
			tun.InspectCapture = func(string) CaptureWarning { return warning }
			tun.SetDNS = func(bool) error { dns++; return nil }
			tun.ChangeRoute = func(add bool, route RouteSpec) error {
				if !route.Scoped {
					split++
					return nil
				}
				writes++
				if !slices.Contains(read().ScopedRoutes, route) {
					t.Fatal("missing journal before route write", route)
				}
				if add {
					if slices.Contains(owned, route) {
						t.Fatal("duplicate route")
					}
					if inject && len(owned) == 3 && mode == "write rejected" {
						return unix.EEXIST
					}
					owned = append(owned, route)
					if inject && len(owned) == 4 && mode == "write unconfirmed" {
						return errRouteUnconfirmed
					}
				} else {
					if inject && (mode == "third interface" || mode == "failed cleanup") {
						return errors.New("busy")
					}
					i := slices.Index(owned, route)
					if i < 0 {
						t.Fatal("deleting unowned route", route)
					}
					owned = slices.Delete(owned, i, i+1)
				}
				return nil
			}
			old := &rebindStub{routedStub: &routedStub{done: make(chan struct{})}}
			old.attempt = func(name string, index int, address string, verify func() bool) error {
				attempts++
				if name != next[0].Interface || index != 9 || address != wantIP || !slices.Equal(owned, append(slices.Clone(original), expected...)) || tun.Interface() != "en0" || dns != 1 || split != 4 {
					t.Fatal("lost old binding before commit", name, index, address, owned)
				}
				switch mode {
				case "denied", "failed cleanup", "mixed denied":
					return errRebindRejected
				case "no ack":
					return errRebindUncertain
				case "capture lost", "mixed abort":
					warning = CaptureDNSChanged
				case "engine exited":
					old.Close()
				case "route changed":
					live = pair("en3", 10)
				case "route gone":
					live = nil
				}
				if !verify() {
					return errRebindRejected
				}
				if mode == "mixed unknown" {
					return errRebindUncertain
				}
				return nil
			}
			tun.StartPacket = func(p PacketPlan) (PacketEngine, error) {
				starts++
				if mode == "legacy" {
					return old.routedStub, nil
				}
				if len(p.routing) != 0 {
					r := joinEngines(old, &routedStub{done: make(chan struct{})})
					if mixed {
						r.direct = dc
					}
					return r, nil
				}
				return old, nil
			}
			if err := tun.Start(spec); err != nil {
				t.Fatal(err)
			}
			defer func() {
				inject = false
				tun.RestorePath = path
				if err := tun.Stop(); err != nil || len(owned) != 0 || dns != 2 || split != 8 {
					t.Fatal("cleanup", err, owned)
				}
			}()
			live = next
			if mode == "mixed retain" {
				live = append(slices.Clone(next), keep)
			}
			inject = true
			if mode == "journal unavailable" {
				tun.RestorePath = filepath.Join(t.TempDir(), "missing", "restore.json")
			}
			c := tun.UplinkChange(n)
			retained := tun.RepairUplink(n, c)
			legacy := strings.HasPrefix(mode, "direct") || mode == "legacy" || mode == "mixed legacy DNS"
			if retained == legacy {
				t.Fatal("wrong capability gate", retained)
			}
			if mixed {
				want := "prepare en2 9"
				switch mode {
				case "mixed", "mixed commit lost":
					want += ",commit 0"
				case "mixed retain":
					want += ",commit 6"
				case "mixed abort":
					want += ",abort"
				case "mixed denied", "mixed legacy DNS":
					want = ""
				}
				if strings.Join(dc.commands, ",") != want {
					t.Fatalf("direct got %v want %q", dc.commands, want)
				}
				uncertain := mode == "mixed unknown" || strings.HasSuffix(mode, " lost")
				if tun.session.uncertain != uncertain {
					t.Fatal("uncertain acknowledgment", tun.session.uncertain)
				}
			}
			committed := slices.Contains([]string{"mixed", "mixed retain", "mixed commit lost", "dual", "v4 only", "v6 only", "renumbered", "rules", "blocked default", "native scope", "third interface"}, mode)
			want := original
			bound, ip := "en0", n.Address
			if committed {
				want, bound, ip = expected, next[0].Interface, wantIP
			}
			if mode == "mixed commit lost" || mode == "mixed unknown" {
				want = append(slices.Clone(original), expected...)
			}
			if mode == "third interface" || mode == "failed cleanup" || mode == "no ack" {
				want = append(slices.Clone(original), expected...)
				before := writes
				live = pair("en3", 10)
				tun.session.retryAfter = tun.session.retryAfter.Add(-10 * time.Second)
				if !tun.RepairUplink(n, tun.UplinkChange(n)) || mode == "no ack" && writes != before {
					t.Fatal("unexpected retry")
				}
			}
			if !slices.Equal(owned, want) || !slices.Equal(read().ScopedRoutes, want) || !slices.Equal(tun.session.ScopedRoutes, want) || tun.Interface() != bound || tun.ServerAddress() != ip || split != 4 || dns != 1 || starts != 1 {
				t.Fatalf("changed capture, ownership, or address: iface=%s ip=%s split=%d dns=%d count=%d scopes=%+v", tun.Interface(), tun.ServerAddress(), split, dns, starts, owned)
			}
			if mode != "engine exited" && tun.EngineExited() {
				t.Fatal("engine exit")
			}
			if legacy || mode == "write rejected" || mode == "write unconfirmed" || mode == "journal unavailable" {
				if attempts != 0 {
					t.Fatal("premature prepare")
				}
			} else if attempts != 1 {
				t.Fatal("wrong prepare count", attempts)
			}
		})
	}
}

func TestDirectPolicy(t *testing.T) {
	for dns, want := range map[string]bool{
		"": true, "192.0.2.53": true, "tcp://[2001:db8::53]:53": true, "https://192.0.2.53/dns-query": true,
		"localhost": false, "https://dns.invalid": false, "tcp+local://192.0.2.53": false, "https+local://192.0.2.53": false, "tcp://user@192.0.2.53": false, "0.0.0.0": false, "ff02::1": false,
	} {
		d, m := directPolicy(daemon.Spec{Rules: []config.Rule{{Action: config.Direct, DNS: dns}}})
		if !d || m != want {
			t.Errorf("%q got %v %v", dns, d, m)
		}
	}
	if d, m := directPolicy(daemon.Spec{Default: config.Direct}); !d || !m {
		t.Fatal("missing direct default")
	}
	if d, m := directPolicy(daemon.Spec{Default: config.Proxy}); d || m {
		t.Fatal("activated on proxy")
	}
}
