package node_test

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"

	"github.com/Mergemat/celare/internal/node"
)

func TestRedactedOmitsRawXraySettings(t *testing.T) {
	for _, tc := range []struct{ name, fm, extra string }{
		{"nested credentials", `{"udp":[{"settings":{"password":"secret-mask"}}]}`,
			`{"downloadSettings":{"headers":{"Authorization":"Bearer secret-token","Cookie":"secret-cookie"}}}`},
		{"malformed JSON", `{"password":"secret-mask"`, `secret-token`},
		{"absent", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := url.Values{"type": {"xhttp"}, "fm": {tc.fm}, "extra": {tc.extra}}
			n, err := node.ParseLink("trojan://secret-password@example.test:443?" + q.Encode() + "#Lab")
			if err != nil {
				t.Fatal(err)
			}
			r := n.Redacted()
			raw, err := json.Marshal(r)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(raw), "secret-") || r.Finalmask != "" || r.Transport.Extra != "" {
				t.Fatal("default node output exposed raw settings or credentials")
			}
			if r.Name != "Lab" || r.Address != "example.test" || r.Transport.Type != "xhttp" || r.Password != "<redacted>" {
				t.Fatal("expected node metadata and a redacted password")
			}
			if n.Finalmask != tc.fm || n.Transport.Extra != tc.extra || n.Password != "secret-password" {
				t.Fatal("original node must retain the exact settings for --reveal")
			}
		})
	}
}
