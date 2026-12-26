package system

import (
	"testing"

	"github.com/Mergemat/celare/internal/config"
	"github.com/Mergemat/celare/internal/daemon"
	"github.com/Mergemat/celare/internal/library"
	"github.com/Mergemat/celare/internal/netconf"
	"github.com/Mergemat/celare/internal/node"
)

func TestFlowPreferenceAndResolver(t *testing.T) {
	n, err := node.ParseLink("continuity://dev@192.0.2.3:8444?flow=1&udp=1&alt=[2001:db8::3]:8444&prefer=ipv6&dns=https%3A%2F%2F9.9.9.9%2Fdns-query&cover=example.org&cover_port=4433&service_port=9443")
	if err != nil {
		t.Fatal(err)
	}
	v4 := netconf.Route{Interface: "en0", Gateway: "192.0.2.1"}
	v6 := netconf.Route{Interface: "en4", Gateway: "fe80::1%en4", IPv6: true}
	for _, tc := range []struct {
		routes []netconf.Route
		want   string
	}{
		{[]netconf.Route{v4, v6}, "2001:db8::3"},
		{[]netconf.Route{v4}, "192.0.2.3"},
	} {
		got, _, err := chooseUplink(n, "", tc.routes, "")
		if err != nil || got.Address != tc.want {
			t.Fatal(got, err)
		}
		for _, full := range []bool{false, true} {
			cfg := config.Config{DNS: []string{"https://1.0.0.1/dns-query"}, Default: config.Direct}
			spec := daemon.SpecFor(cfg, library.Entry{Node: got, Source: "config", FullTunnel: full})
			plan, err := packetPlan(spec, got, &session{Interface: "en0"})
			if err != nil || plan.DNS != "9.9.9.9" || plan.coreConfig("/tmp")["cover_sni"] != "example.org" || plan.Node.Packet.CoverPort != 4433 || plan.Node.Packet.ServicePort != 9443 || (spec.Default == config.Proxy) != full {
				t.Fatal(plan, err)
			}
		}
	}
}

func TestInvalidFlowSettings(t *testing.T) {
	const base = "continuity://dev@192.0.2.3:8444?"
	for _, suffix := range []string{"prefer=ipv4", "flow=1&prefer=ipv4", "flow=1&alt=[2001:db8::3]:8444&prefer=bad", "dns=https://1.1.1.1/dns-query", "flow=1&dns=https://127.0.0.1/dns-query", "flow=1&cover_port=443", "flow=1&cover=example.org&cover_port=65536", "flow=1&service_port=1023", "flow=1&service_port=08444"} {
		if _, err := node.ParseLink(base + suffix); err == nil {
			t.Errorf("accepted %s", suffix)
		}
	}
}
