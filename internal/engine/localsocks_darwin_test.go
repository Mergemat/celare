package engine_test

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Mergemat/celare/internal/node"
	"github.com/Mergemat/celare/internal/system"
)

// A companion fixture redirects both synthetic destinations to its own
// loopback echo servers. No system routes or real utun are created here.
func TestLocalSOCKSCompanion(t *testing.T) {
	raw := os.Getenv("CELARE_TEST_LOCALSOCKS")
	if raw == "" {
		t.Skip("requires a local SOCKS fixture")
	}
	n, err := node.ParseLink(raw)
	if err != nil || n.Protocol != node.LocalSOCKS {
		t.Fatal("invalid local test endpoint")
	}
	if err := system.CheckLocalSOCKS(n); err != nil {
		t.Fatal(err)
	}
	bad := n
	bad.Security.PinnedPeerCertSHA256 = []string{strings.Repeat("0", 64)}
	if system.CheckLocalSOCKS(bad) == nil {
		t.Fatal("wrong pin passed preflight")
	}
	apps, _ := startNodeTUN(t, n, "lo0")
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://1.1.1.1/", nil)
	if err != nil {
		t.Fatal(err)
	}
	// The fixture accepts the literal IP only. A sniffed HTTP Host must not
	// replace that address when local SOCKS is selected.
	req.Host = "example.test"
	res, err := appClient(apps).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, 128))
	res.Body.Close()
	if err != nil || string(body) != "proxied" {
		t.Fatal("wrong TCP response", err)
	}
	t.Log("TCP response verified")
	if len(n.Security.ALPN) > 0 {
		// The local fixture serves synthetic HTTP on both ports. No real IP traffic.
		queued, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://1.1.1.1:443/", nil)
		if err != nil {
			t.Fatal(err)
		}
		res, err := appClient(apps).Do(queued)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(io.LimitReader(res.Body, 128))
		res.Body.Close()
		if err != nil || string(body) != "proxied" {
			t.Fatal("bad queued reply", err)
		}
	}
	c, err := apps.DialContext(ctx, "udp", "1.1.1.1:443")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	var b [2048]byte
	for _, size := range []int{8, 1200, 1350} {
		payload := bytes.Repeat([]byte{42}, size)
		if _, err := c.Write(payload); err != nil {
			t.Fatal(err)
		}
		n, err := c.Read(b[:])
		if err != nil || !bytes.Equal(b[:n], payload) {
			t.Fatalf("UDP %d returned %d bytes, %v", size, n, err)
		}
	}
	t.Log("UDP datagrams verified")
}
