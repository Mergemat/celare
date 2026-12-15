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
