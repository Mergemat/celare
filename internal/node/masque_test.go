package node_test

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/Mergemat/celare/internal/node"
)

func TestMasqueLink(t *testing.T) {
	for _, tc := range []struct{ suffix, alpn, path string }{
		{"", "h3", ""}, {"/tunnel?alpn=h2", "h2", "/tunnel"}, {"?path=%2Fcustom", "h3", "/custom"},
	} {
		n, err := node.ParseLink("masque://alice%40example.test:p%3Ass@[2001:db8::1]:443" + tc.suffix)
		if err != nil {
			t.Fatal(err)
		}
		if n.Protocol != "masque" || n.Username != "alice@example.test" || n.Password != "p:ss" ||
			n.Address != "2001:db8::1" || n.Transport.Path != tc.path || n.Security.Type != "tls" ||
			len(n.Security.ALPN) != 1 || n.Security.ALPN[0] != tc.alpn {
			t.Fatal("incorrect MASQUE link")
		}
		r := n.Redacted()
		if r.Username != "<redacted>" || r.Password != "<redacted>" {
			t.Fatal("credentials exposed")
		}
	}
	for _, uri := range []string{
		"masque://example.test:443",
		"masque://u:secret@:443",
		"masque://u:secret@host:65536",
		"masque://alice@example.test:443",
		"masque://a%3Ab:secret@example.test:443",
		"masque://a:secret@example.test:443?security=none",
		"masque://a:secret@example.test:443?type=ws",
		"masque://a:secret@example.test:443?alpn=h3,h2",
		"masque://a:secret@example.test:443?alpn=http/1.1",
	} {
		if _, err := node.ParseLink(uri); err == nil || strings.Contains(err.Error(), "secret") {
			t.Error("expected safe validation error")
		}
	}
}

func TestVMessReality(t *testing.T) {
	payload := `{"add":"example.test","port":"443","net":"grpc","tls":"reality","pbk":"key","sid":"abcd","spx":"/test","type":"multi"}`
	n, err := node.ParseLink("vmess://" + base64.StdEncoding.EncodeToString([]byte(payload)))
	if err != nil || n.Security.PublicKey != "key" || n.Security.ShortID != "abcd" || n.Security.SpiderX != "/test" || n.Transport.Mode != "multi" {
		t.Fatal("VMess REALITY fields were lost", err)
	}
}
