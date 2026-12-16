package system

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/Mergemat/celare/internal/config"
	"github.com/Mergemat/celare/internal/daemon"
	"github.com/Mergemat/celare/internal/node"
	"github.com/Mergemat/celare/internal/xrayconf"
)

func TestContinuitySharedPolicyMatchesCelare(t *testing.T) {
	n, err := node.ParseLink("continuity://device@192.0.2.20:8443?ports=1&udp=1")
	if err != nil {
		t.Fatal(err)
	}
	s := daemon.Spec{Node: n, Default: config.Proxy, Rules: []config.Rule{
		{Action: config.Block, Network: "udp", Port: "443"},
		{Action: config.Direct, Domains: []string{"domain:lan.example"}, IPs: []string{"10.0.0.0/8"}, DNS: "192.168.1.1"},
		{Action: config.Proxy, Domains: []string{"geosite:cn"}, DNS: "https://1.1.1.1/dns-query"},
		{Action: config.Direct, IPs: []string{"geoip:private"}, Port: "80,1000-1100"},
	}}
	sess := &session{Interface: "en0", Tun: "utun70"}
	for _, d := range []config.Action{config.Proxy, config.Direct, config.Block} {
		s.Default = d
		plan, err := packetPlan(s, n, sess)
		if err != nil {
			t.Fatal(err)
		}
		orig, err := xrayconf.Config(xrayconf.Plan{Node: node.Node{Protocol: "trojan", Address: "192.0.2.2", Port: 443, Password: "sample"}, Default: d, Rules: s.Rules, DNS: config.DefaultDNS, TUN: &xrayconf.TUN{Name: sess.Tun, MTU: 1500}, BindInterface: sess.Interface})
		if err != nil {
			t.Fatal(err)
		}
		var a, b struct {
			Routing struct {
				DomainStrategy string
				Rules          json.RawMessage
			}
			DNS       json.RawMessage
			Outbounds []struct {
				Tag            string
				StreamSettings *struct{ Sockopt *struct{ Interface string } }
			}
			Inbounds []struct {
				Sniffing struct {
					RouteOnly   bool
					IPsExcluded []string
				}
			}
		}
		if json.Unmarshal(orig, &a) != nil || json.Unmarshal(plan.routing, &b) != nil ||
			len(a.Routing.Rules) == 0 || !bytes.Equal(a.Routing.Rules, b.Routing.Rules) ||
			!bytes.Equal(a.DNS, b.DNS) || b.Outbounds[0].Tag != string(d) {
			t.Fatalf("routing drift with default %s", d)
		}
		// Only the shared packet router already has the original literal
		// IP as well as a name. Match both without a second resolution.
		if a.Routing.DomainStrategy != "IPIfNonMatch" || b.Routing.DomainStrategy != "AsIs" ||
			!b.Inbounds[0].Sniffing.RouteOnly || len(b.Inbounds[0].Sniffing.IPsExcluded) != 0 {
			t.Fatal("unexpected target handling")
		}
		for _, o := range b.Outbounds {
			if o.Tag == "direct" && (o.StreamSettings == nil || o.StreamSettings.Sockopt == nil || o.StreamSettings.Sockopt.Interface != sess.Interface) {
				t.Fatal("direct traffic unbound")
			}
			if o.Tag == "proxy" && o.StreamSettings != nil {
				t.Fatal("proxy unexpectedly owns a physical interface")
			}
		}
		if bytes.Contains(plan.routing, []byte(n.Address)) {
			t.Fatal("routing config contains gateway")
		}
	}
	// Dedicated packet mode needs neither a router nor a policy channel.
	s.Default = config.Proxy
	s.Rules = nil
	p, err := packetPlan(s, n, sess)
	if err != nil || len(p.routing) != 0 {
		t.Fatal("plain tunnel started router")
	}
	s.Default = config.Direct
	p, err = packetPlan(s, n, sess)
	if err != nil || len(p.routing) == 0 {
		t.Fatal("lost direct default")
	}
	s.FullTunnel = true
	if _, err := packetPlan(s, n, sess); err == nil {
		t.Fatal("inconsistent full tunnel")
	}
}

func TestContinuityRejectsUnsupportedDNSBeforeLaunch(t *testing.T) {
	n, _ := node.ParseLink("continuity://device@192.0.2.20:8443")
	for _, bad := range []string{"8.8.8.8", "https://[::1]/dns-query", "https://[1.1.1.1]/dns-query", "https://1.1.1.1/dns-query#", "https://1.1.1.1/dns-query?", "https://1.1.1.1:/dns-query", "https://1.1.1.1/dns%2dquery", "https://1.1.1.1:888/dns-query"} {
		s := daemon.Spec{Node: n, Default: config.Proxy, Rules: []config.Rule{{Action: config.Proxy, Domains: []string{"full:example.test"}, DNS: bad}}}
		if _, err := packetPlan(s, n, &session{Tun: "utun1"}); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

type routedStub struct {
	done chan struct{}
	once sync.Once
}

func (r *routedStub) Done() <-chan struct{} { return r.done }
func (r *routedStub) Close() error          { r.once.Do(func() { close(r.done) }); return nil }
func (r *routedStub) Check() error          { return nil }
func TestContinuityStopsWhenEitherChildExits(t *testing.T) {
	for _, exit := range []int{0, 1} {
		child := []*routedStub{{done: make(chan struct{})}, {done: make(chan struct{})}}
		r := joinEngines(child[0], child[1])
		if err := r.Check(); err != nil {
			t.Fatal(err)
		}
		child[exit].Close()
		select {
		case <-r.Done():
		case <-time.After(time.Second):
			t.Fatal("lost child exit")
		}
		if r.Check() == nil {
			t.Fatal("dead process reported ready")
		}
		if r.Close() != nil || r.Close() != nil {
			t.Fatal("close failed")
		}
		select {
		case <-child[1-exit].done:
		default:
			t.Fatal("sibling survived cleanup")
		}
	}
}

func TestContinuitySharedRoutingStartFailure(t *testing.T) {
	n, _ := node.ParseLink("continuity://device@192.0.2.20:8443")
	dir := t.TempDir()
	script := dir + "/fake-core"
	if err := os.WriteFile(script, []byte("#!/bin/sh\n[ \"$1\" = --managed-flows ] || exit 4\nread -r line || exit 5\necho continuity-ready-v1\ncat >/dev/null\ntouch \"${0%/*}/closed\"\n"), 0700); err != nil {
		t.Fatal(err)
	}
	p := PacketPlan{Node: n, Tun: "utun20", Interface: "en0", routing: []byte("fixture")}
	want := errors.New("policy unavailable")
	_, err := startRoutedPacket(p, script, dir, nil, nil, func(cfg []byte, fd *os.File, _ int) (Engine, error) {
		if !bytes.Equal(cfg, p.routing) || fd == nil {
			t.Fatal("missing config or bridge")
		}
		return nil, want
	})
	if !errors.Is(err, want) {
		t.Fatal(err)
	}
	if _, err := os.Stat(dir + "/closed"); err != nil {
		t.Fatal("core survived router start failure")
	}
}
