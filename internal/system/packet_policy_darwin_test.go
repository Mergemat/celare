package system

import (
	"errors"
	"net"
	"os"
	"testing"

	"github.com/Mergemat/celare/internal/config"
	"github.com/Mergemat/celare/internal/daemon"
	"github.com/Mergemat/celare/internal/library"
	"github.com/Mergemat/celare/internal/netconf"
	"github.com/Mergemat/celare/internal/node"
)

func TestPacketResolverAddresses(t *testing.T) {
	n, err := node.ParseLink("continuity://device@[2001:db8::42]:8443")
	if err != nil {
		t.Fatal(err)
	}
	spec := daemon.Spec{Node: n, Default: config.Proxy}
	for host, want := range map[string]string{
		"1.1.1.1":                    "1.1.1.1",
		"[2606:4700:4700::1111]:443": "2606:4700:4700::1111",
	} {
		spec.DNS = []string{"https://" + host + "/dns-query"}
		plan, err := packetPlan(spec, n, &session{})
		if err != nil || plan.DNS != want {
			t.Fatalf("resolver %s: got %q, %v", host, plan.DNS, err)
		}
	}
	for _, host := range []string{
		"0.1.2.3", "10.0.0.1", "100.64.0.1", "127.0.0.1", "169.254.10.1", "192.0.0.1", "192.0.2.1",
		"192.88.99.1", "198.18.0.1", "198.51.100.1", "203.0.113.1", "240.0.0.1",
		"[::ffff:1.1.1.1]", "[64:ff9b::a00:1]", "[2001::1]", "[2001:db8::1]", "[2002::1]",
		"[3fff::1]", "[fc00::1]", "[2606:4700:4700::1111%25en0]",
	} {
		spec.DNS = []string{"https://" + host + "/dns-query"}
		if _, err := packetPlan(spec, n, &session{}); err == nil {
			t.Errorf("accepted unreachable resolver %q", host)
		}
	}
}

func TestPacketPolicyRequiresLocalConsent(t *testing.T) {
	n, err := node.ParseLink("continuity://device@[2001:db8::42]:8443?alt=192.0.2.42:8443")
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Config{
		Default: config.Direct,
		Rules: []config.Rule{
			{Action: config.Direct, Domains: []string{"domain:local.test"}, DNS: "192.168.1.1"},
			{Action: config.Block, Port: "25"},
		},
		DNS: []string{"192.168.1.1"},
	}
	for _, e := range []library.Entry{
		{Node: n, Source: "config"},
		{Node: n, Source: "subscription:example", FullTunnel: true},
	} {
		spec := daemon.SpecFor(cfg, e)
		if _, err := packetPlan(spec, n, &session{}); err == nil || spec.FullTunnel {
			t.Fatalf("ignored global policy for source %q without local consent", e.Source)
		}
	}

	spec := daemon.SpecFor(cfg, library.Entry{Node: n, Source: "config", FullTunnel: true})
	if !spec.FullTunnel || spec.Default != config.Proxy || len(spec.Rules) != 0 {
		t.Fatal("full tunnel retained global policy")
	}
	t.Run("gateway check fails", func(t *testing.T) { checkPacketPolicyRollback(t, spec, false) })
	t.Run("IPv6 route fails", func(t *testing.T) { checkPacketPolicyRollback(t, spec, true) })
}

func checkPacketPolicyRollback(t *testing.T, spec daemon.Spec, failIPv6 bool) {
	// Model a host with only IPv4 service. Selecting the alternate gateway
	// must preserve the DNS policy and capture both IP families.
	tun := simulatedTunnel(t)
	tun.Lookup = func(host string) ([]net.IP, error) {
		t.Fatalf("host resolver asked for %q", host)
		return nil, nil
	}
	tun.Routes = func() ([]netconf.Route, error) {
		return []netconf.Route{{Interface: "en0", Gateway: "192.0.2.1", Scoped: true}}, nil
	}
	active := map[string]bool{}
	dns, installed := false, false
	var capture string
	routeFailure := errors.New("IPv6 route unavailable")
	tun.ChangeRoute = func(add bool, r RouteSpec) error {
		if dns || r.Interface != capture || r.Scoped || r.Gateway != "" {
			t.Fatalf("unexpected route transition with DNS enabled=%t: %+v", dns, r)
		}
		if add && failIPv6 && r.Prefix.String() == "8000::/1" {
			return routeFailure
		}
		if add {
			active[r.Prefix.String()] = true
		} else {
			delete(active, r.Prefix.String())
		}
		return nil
	}
	tun.SetDNS = func(on bool) error {
		if !on && !dns {
			return nil
		}
		for _, prefix := range []string{"0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"} {
			if !active[prefix] {
				t.Fatalf("DNS transition before complete capture or after route removal: %s", prefix)
			}
		}
		dns = on
		installed = installed || on
		return nil
	}
	core := failingCore{done: make(chan struct{})}
	tun.StartPacket = func(plan PacketPlan) (PacketEngine, error) {
		capture = plan.Tun
		c := plan.coreConfig(t.TempDir())
		if c["remote"] != "192.0.2.42:8443" || c["alternate_remote"] != "[2001:db8::42]:8443" ||
			c["interface"] != "en0" || c["dns_https_ip"] != "1.1.1.1" || c["dns_link_local"] != true {
			t.Fatal("wrong gateway or DNS settings after switching address families")
		}
		return core, nil
	}
	if err := tun.Start(spec); err == nil || errors.Is(err, routeFailure) != failIPv6 {
		t.Fatalf("unexpected startup result: %v", err)
	}
	select {
	case <-core.done:
	default:
		t.Fatal("startup failure did not close the core")
	}
	if installed == failIPv6 || len(active) != 0 || dns || tun.TunName() != "" {
		t.Fatalf("unexpected rollback: DNS installed=%t active=%t, routes=%v, tun=%q", installed, dns, active, tun.TunName())
	}
	if _, err := os.Stat(tun.RestorePath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unexpected restore file after rollback: %v", err)
	}
}
