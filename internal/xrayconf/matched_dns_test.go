package xrayconf_test

import (
	"net"
	"sync/atomic"
	"testing"

	"github.com/Mergemat/celare/internal/config"
	"github.com/Mergemat/celare/internal/node"
	"github.com/Mergemat/celare/internal/xrayconf"
	dns "github.com/xtls/xray-core/app/dns/types"
	"github.com/xtls/xray-core/core"
	"golang.org/x/net/dns/dnsmessage"
)

// Only the first matching DNS rule may see a name. Ordinary global
// resolvers still support ordered fallback when no DNS rule matches.
func TestMatchedDNSDoesNotFallThrough(t *testing.T) {
	a, first := localResolver(t, 1)
	b, second := localResolver(t, 2)
	ct, err := node.ParseLink("continuity://fixture@192.0.2.10:8443")
	if err != nil {
		t.Fatal(err)
	}
	vless := tlsVLESS
	vless.Address = "127.0.0.1"
	for _, n := range []node.Node{ct, vless} {
		t.Run(n.Protocol, func(t *testing.T) {
			cfg := renderConfig(t, xrayconf.Plan{
				Node: n, Default: config.Direct, LogLevel: "none",
				Rules: []config.Rule{
					{Action: config.Direct, Domains: []string{"domain:private.test"}, DNS: a},
					{Action: config.Direct, Domains: []string{"domain:overlap.private.test"}, DNS: b},
				},
				DNS: []string{b, a},
			})
			client := startDNS(t, cfg)
			for _, tc := range []struct {
				host   string
				want   string
				n1, n2 int32
			}{
				{"ok.private.test", "192.0.2.1", 1, 0},
				{"empty.private.test", "", 1, 0},
				{"failed.overlap.private.test", "", 1, 0},
				{"ok.other.test", "192.0.2.2", 0, 1},
				{"retry.other.test", "192.0.2.1", 1, 1},
			} {
				first.Store(0)
				second.Store(0)
				checkLookup(t, client, tc.host, tc.want)
				if first.Load() != tc.n1 || second.Load() != tc.n2 {
					t.Errorf("%s: resolver query counts (%d, %d), want (%d, %d)", tc.host, first.Load(), second.Load(), tc.n1, tc.n2)
				}
			}
		})
	}
}

func TestMatchedProxyDNSDoesNotRetryDirect(t *testing.T) {
	// Without its private channel the Continuity placeholder rejects every
	// proxy request. Neither the overlapping direct rule nor the global
	// resolver may receive a query when the proxy cannot resolve it.
	b, queries := localResolver(t, 2)
	target, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { target.Close() })
	var bypass atomic.Bool
	go func() {
		for {
			conn, err := target.Accept()
			if err != nil {
				return
			}
			bypass.Store(true)
			conn.Close()
		}
	}()
	ct, err := node.ParseLink("continuity://fixture@192.0.2.10:8443")
	if err != nil {
		t.Fatal(err)
	}
	cfg := renderConfig(t, xrayconf.Plan{
		Node: ct, Default: config.Direct, LogLevel: "none",
		Rules: []config.Rule{
			{Action: config.Proxy, Domains: []string{"domain:private.test"}, DNS: "https://" + target.Addr().String() + "/dns-query"},
			{Action: config.Direct, Domains: []string{"domain:overlap.private.test"}, DNS: b},
		},
		DNS: []string{b},
	})
	client := startDNS(t, cfg)
	checkLookup(t, client, "a.overlap.private.test", "")
	checkLookup(t, client, "b.private.test", "")
	if bypass.Load() {
		t.Fatal("proxy resolver was contacted directly")
	}
	if got := queries.Load(); got != 0 {
		t.Fatalf("private names reached direct resolver %d times", got)
	}
	checkLookup(t, client, "c.other.test", "192.0.2.2")
}

// An explicit direct resolver still takes precedence over a blocked
// default. A block rule cannot declare a resolver of its own.
func TestMatchedDNSWithBlockDefault(t *testing.T) {
	server, queries := localResolver(t, 1)
	rules := []config.Rule{
		{Action: config.Block, Domains: []string{"full:blocked.test"}},
		{Action: config.Direct, Domains: []string{"domain:private.test"}, DNS: server},
	}
	cfg := renderConfig(t, xrayconf.Plan{Node: tlsVLESS, Default: config.Block, LogLevel: "none", Rules: rules, DNS: []string{server}})
	client := startDNS(t, cfg)
	checkLookup(t, client, "allowed.private.test", "192.0.2.1")
	if queries.Load() != 1 {
		t.Fatal("direct DNS rule did not reach its resolver")
	}
	rules[0].DNS = server
	if problems := (config.Config{Default: config.Block, Rules: rules}).Check(); len(problems) != 1 || problems[0].Field != "rule[1].dns" {
		t.Fatalf("invalid block resolver accepted: %v", problems)
	}
}

func startDNS(t *testing.T, cfg []byte) dns.Client {
	t.Helper()
	instance, err := core.StartInstance("json", cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { instance.Close() })
	return instance.DNS()
}

func checkLookup(t *testing.T, client dns.Client, host, want string) {
	t.Helper()
	ips, _, err := client.LookupIP(host, dns.IPOption{IPv4Enable: true})
	if want == "" {
		if err == nil || len(ips) != 0 {
			t.Errorf("%s unexpectedly resolved to %v, %v", host, ips, err)
		}
	} else if err != nil || len(ips) != 1 || ips[0].String() != want {
		t.Errorf("%s: got %v, %v, want %s", host, ips, err, want)
	}
}

func localResolver(t *testing.T, id byte) (string, *atomic.Int32) {
	t.Helper()
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	var count atomic.Int32
	go func() {
		var buf [2048]byte
		for {
			n, addr, err := conn.ReadFrom(buf[:])
			if err != nil {
				return
			}
			count.Add(1)
			var req dnsmessage.Message
			if req.Unpack(buf[:n]) != nil || len(req.Questions) != 1 {
				continue
			}
			q := req.Questions[0]
			reply := dnsmessage.Message{Header: dnsmessage.Header{ID: req.ID, Response: true, Authoritative: true}, Questions: req.Questions}
			switch name := q.Name.String(); {
			case id == 1 && name == "empty.private.test.":
			case id == 1 && name == "failed.overlap.private.test.", id == 2 && name == "retry.other.test.":
				reply.RCode = dnsmessage.RCodeServerFailure
			default:
				reply.Answers = []dnsmessage.Resource{{
					Header: dnsmessage.ResourceHeader{Name: q.Name, Class: q.Class, TTL: 60},
					Body:   &dnsmessage.AResource{A: [4]byte{192, 0, 2, id}},
				}}
			}
			if response, err := reply.Pack(); err == nil {
				conn.WriteTo(response, addr)
			}
		}
	}()
	return "udp://" + conn.LocalAddr().String(), &count
}
