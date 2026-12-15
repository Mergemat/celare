package xrayconf_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Mergemat/celare/internal/config"
	"github.com/Mergemat/celare/internal/node"
	"github.com/Mergemat/celare/internal/xrayconf"
)

func TestLocalSOCKSBinding(t *testing.T) {
	pin := strings.Repeat("a1", 32)
	n, err := node.ParseLink("localsocks://[::1]:12100?pcs=" + pin)
	if err != nil {
		t.Fatal(err)
	}
	raw := renderConfig(t, xrayconf.Plan{Node: n, BindInterface: "en7", TUN: &xrayconf.TUN{Name: "utun99", MTU: 1500}, Default: config.Proxy})
	var cfg struct {
		Outbounds []xrayconf.OutboundObject
		Inbounds  []struct{ Sniffing struct{ RouteOnly bool } }
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	if len(cfg.Inbounds) != 1 || !cfg.Inbounds[0].Sniffing.RouteOnly {
		t.Fatal("local relay lost literal address")
	}
	proxy, direct := cfg.Outbounds[0], cfg.Outbounds[1]
	if proxy.Protocol != "socks" || proxy.StreamSettings.Sockopt != nil || proxy.StreamSettings.Security != "tls" || proxy.StreamSettings.TLSSettings.PinnedPeerCertSHA256 != pin {
		t.Fatal("local TLS or loopback binding lost")
	}
	if direct.StreamSettings.Sockopt.Interface != "en7" {
		t.Fatal("direct lost physical binding")
	}
	n.Address = "192.0.2.1"
	if _, err := xrayconf.Outbound(n, "proxy"); err == nil {
		t.Fatal("remote address rendered as local")
	}
}
