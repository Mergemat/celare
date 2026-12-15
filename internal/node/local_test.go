package node_test

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/Mergemat/celare/internal/node"
)

func TestLocalSOCKS(t *testing.T) {
	pin := strings.Repeat("aB", 32)
	for _, host := range []string{"127.0.0.1", "[::1]"} {
		u := "localsocks://" + host + ":17890?pcs=" + pin + "#Lab"
		n, err := node.ParseLink(u)
		if err != nil || n.Name != "Lab" || n.Protocol != node.LocalSOCKS || n.Security.Type != "tls" || n.Port != 17890 {
			t.Fatal("bad local link", err)
		}
		if got, err := n.LocalPin(); err != nil || got[31] != 0xab {
			t.Fatal("bad pin")
		}
		for _, raw := range []string{u, base64.StdEncoding.EncodeToString([]byte(u))} {
			if ns, problems := node.ParseSubscription([]byte(raw)); len(ns) != 0 || len(problems) != 1 {
				t.Fatal("remote subscription supplied local service")
			}
		}
	}
	for _, bad := range []string{
		"192.0.2.1:1080?pcs=" + pin, "localhost:1080?pcs=" + pin, "[::]:1080?pcs=" + pin, "127.0.0.1:0?pcs=" + pin, "127.0.0.1:65536?pcs=" + pin,
		"user@127.0.0.1:1080?pcs=" + pin, "127.0.0.1:1080/?pcs=" + pin, "127.0.0.1:1080?pcs=" + pin + "&allowInsecure=1",
		"127.0.0.1:1080", "127.0.0.1:1080?pcs=" + pin + "&pcs=" + pin, "127.0.0.1:1080?pcs=" + pin[:62] + "zz",
	} {
		if _, err := node.ParseLink("localsocks://" + bad); err == nil {
			t.Fatal("invalid local link accepted", bad)
		}
	}
}

func TestQueuedLocalSOCKS(t *testing.T) {
	link := "localsocks://127.0.0.1:15890?pcs=" + strings.Repeat("ab", 32)
	n, err := node.ParseLink(link + "&queue=1")
	if err != nil || len(n.Security.ALPN) != 1 || n.Security.ALPN[0] != node.LocalQueueALPN {
		t.Fatal("missing explicit queue negotiation", err)
	}
	if nodes, _ := node.ParseSubscription([]byte(link + "&queue=1")); len(nodes) != 0 {
		t.Fatal("remote queued service")
	}
	n.Security.ALPN = []string{"h2"}
	if _, err := n.LocalPin(); err == nil {
		t.Fatal("unsupported local ALPN")
	}
	for _, suffix := range []string{"&queue", "&queue=0", "&queue=2", "&queue=1&queue=1", "&queue=1&extra=1", "&alpn=socks-queue/1"} {
		if _, err := node.ParseLink(link + suffix); err == nil {
			t.Fatal("invalid queue option", suffix)
		}
	}
}
