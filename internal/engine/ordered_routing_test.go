package engine_test

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Mergemat/celare/internal/config"
	"github.com/Mergemat/celare/internal/engine"
	"github.com/Mergemat/celare/internal/node"
	"github.com/Mergemat/celare/internal/xrayconf"
)

func orderedRouting(t *testing.T, port int, rules []config.Rule) []byte {
	t.Helper()
	n, err := node.ParseLink("continuity://fixture@192.0.2.10:8443?udp=1&ports=1")
	if err != nil {
		t.Fatal(err)
	}
	plan := xrayconf.Plan{Node: n, Default: config.Block, Rules: rules, LogLevel: "none", SOCKSPort: port}
	if port == 0 {
		plan.TUN = &xrayconf.TUN{Name: "utun9", MTU: 1500}
	}
	cfg, err := xrayconf.Config(plan)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

// A real Host header over a literal SOCKS connection exercises the same
// dispatcher as the TUN. No root privileges, DNS or external traffic.
func TestContinuitySniffedDomainAndCIDRRespectRuleOrder(t *testing.T) {
	var hits atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer origin.Close()
	deny := config.Rule{Action: config.Block, Domains: []string{"full:blocked.invalid"}}
	suffix := config.Rule{Action: config.Proxy, Domains: []string{"domain:private.invalid"}}
	direct := config.Rule{Action: config.Direct, IPs: []string{"127.0.0.0/8"}}
	for _, tc := range []struct {
		name, host string
		rules      []config.Rule
		want       bool
	}{
		{"prior domain blocks", "blocked.invalid", []config.Rule{deny, direct}, false},
		{"absolute domain blocks", "blocked.invalid.", []config.Rule{deny, direct}, false},
		{"absolute domain with port blocks", "BLOCKED.invalid.:8080", []config.Rule{deny, direct}, false},
		{"absolute child stays on proxy", "www.private.invalid.", []config.Rule{suffix, direct}, false},
		{"absolute apex stays on proxy", "private.invalid.", []config.Rule{suffix, direct}, false},
		{"exact does not include child", "child.blocked.invalid.", []config.Rule{deny, direct}, true},
		{"suffix does not include sibling", "notprivate.invalid.", []config.Rule{suffix, direct}, true},
		{"IP rule still first", "blocked.invalid.", []config.Rule{direct, deny}, true},
		{"unrelated domain keeps original IP", "other.invalid", []config.Rule{deny, direct}, true},
		{"prior explicit IP wins", "blocked.invalid", []config.Rule{direct, deny}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			port := freePort(t)
			startEngine(t, string(orderedRouting(t, port, tc.rules)))
			client := socksClient(t, port)
			client.Timeout = 2 * time.Second
			req, err := http.NewRequestWithContext(t.Context(), "GET", origin.URL, nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Host = tc.host
			before := hits.Load()
			resp, err := client.Do(req)
			if resp != nil {
				resp.Body.Close()
			}
			if got := hits.Load() - before; (got == 1) != tc.want || (err == nil) != tc.want || got > 1 {
				t.Fatalf("direct requests = %d, wanted direct = %v, error = %v", got, tc.want, err)
			}
		})
	}
}

func TestExplainContinuityMatchesBothNameAndLiteral(t *testing.T) {
	for _, ip := range []string{"203.0.113.10", "2001:db8::1"} {
		deny := config.Rule{Action: config.Block, Network: "tcp", Domains: []string{"domain:protected.invalid"}}
		direct := config.Rule{Action: config.Direct, IPs: []string{ip}}
		for _, tc := range []struct {
			name, host, network, action string
			rules                       []config.Rule
		}{
			{"name first", "protected.invalid", "tcp", "block", []config.Rule{deny, direct}},
			{"absolute name", "A.protected.invalid.", "tcp", "block", []config.Rule{deny, direct}},
			{"absolute IP first", "protected.invalid.", "tcp", "direct", []config.Rule{direct, deny}},
			{"absolute other protocol", "protected.invalid.", "udp", "direct", []config.Rule{deny, direct}},
			{"address first", "protected.invalid", "tcp", "direct", []config.Rule{direct, deny}},
			{"unknown name", "unrelated.invalid", "tcp", "direct", []config.Rule{deny, direct}},
			{"port or transport mismatch", "protected.invalid", "udp", "direct", []config.Rule{deny, direct}},
			{"no CIDR match", "unrelated.invalid", "tcp", "block", []config.Rule{{Action: config.Direct, IPs: []string{"192.0.2.8/32"}}}},
		} {
			t.Run(ip+"/"+tc.name, func(t *testing.T) {
				d, err := engine.Explain(orderedRouting(t, 0, tc.rules), engine.Query{Target: ip, Domain: tc.host, Network: tc.network})
				if err != nil || d.Outbound != tc.action || d.SniffOverride || d.RoutedBy != "ip+domain" || len(d.IPs) != 1 || d.IPs[0] != ip {
					t.Errorf("got %+v, error %v, want %s with original address", d, err, tc.action)
				}
			})
		}
	}
}

// localhost would resolve to a direct loopback rule via the system
// resolver. The configured DNS belongs to the proxy. Explaining a rule
// must never ask the system for that name, even if the port doesn't match.
func TestExplainKeepsCustomResolverLocalNamesPrivate(t *testing.T) {
	for _, expr := range []string{"full:localhost", "full:localhost.", "regexp:^localhost$"} {
		t.Run(expr, func(t *testing.T) {
			cfg, err := xrayconf.Config(xrayconf.Plan{Node: routingTestNode, Default: config.Proxy, TUN: &xrayconf.TUN{Name: "utun8", MTU: 1500},
				Rules: []config.Rule{
					{Action: config.Proxy, Domains: []string{expr}, Port: "8443", DNS: "https://1.1.1.1/dns-query"},
					{Action: config.Direct, IPs: []string{"127.0.0.0/8", "::1/128"}},
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			for _, q := range []engine.Query{
				{Target: "localhost"}, {Target: "203.0.113.7", Domain: "localhost"},
				{Target: "localhost."}, {Target: "203.0.113.7", Domain: "LOCALHOST."},
			} {
				d, err := engine.Explain(cfg, q)
				if err != nil || len(d.IPs) != 0 || d.ResolverTag != "rule-1-dns" || d.Outbound != "proxy" {
					t.Errorf("protected %v returned %+v, error %v", q, d, err)
				}
			}
		})
	}
}
