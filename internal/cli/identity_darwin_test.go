package cli_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestNodesListContinuityExpiry(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("only the device owner can read the pairing deadline")
	}
	h := newHarness(t)
	if code, env := h.runJSON("nodes", "add", "--full-tunnel", fullLink); code != 0 {
		t.Fatal(env.Error)
	}
	dir := filepath.Join(h.dir, "continuity", "private-device")
	now := time.Now().UTC().Truncate(time.Second)
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	save := func(name string, end time.Time) {
		t.Helper()
		cert := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-48 * time.Hour), NotAfter: end}
		der, err := x509.CreateCertificate(rand.Reader, cert, cert, pub, key)
		if err != nil {
			t.Fatal(err)
		}
		write(t, filepath.Join(dir, name), string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})))
	}
	write(t, filepath.Join(dir, "device.key"), "opaque-test-key")
	save("device.pem", now.Add(90*24*time.Hour))
	for _, tc := range []struct {
		days int
		verb string
	}{{14, ""}, {7, "expires"}, {-1, "expired"}} {
		end := now.AddDate(0, 0, tc.days)
		save("gateway.pem", end)
		code, env := h.runJSON("nodes", "list")
		var rows []struct {
			Name                string
			FullTunnel          bool
			ContinuityExpiresAt *time.Time
		}
		if code != 0 || json.Unmarshal(env.Data, &rows) != nil || len(rows) != 3 ||
			rows[0].ContinuityExpiresAt != nil || rows[2].ContinuityExpiresAt != nil ||
			rows[1].Name != "Gateway" || !rows[1].FullTunnel || rows[1].ContinuityExpiresAt == nil || !rows[1].ContinuityExpiresAt.Equal(end) {
			t.Fatalf("incorrect node deadlines: %s", env.Data)
		}
		code, text, _ := h.run("nodes", "list")
		if code != 0 || strings.Contains(text+string(env.Data), "private-device") || strings.Contains(text+string(env.Data), "opaque-test-key") {
			t.Fatalf("list failed or exposed identity details: %s", text)
		}
		if tc.verb == "" {
			if len(env.Warnings) != 0 || strings.Contains(text, "warning:") {
				t.Fatalf("premature warning: %s", text)
			}
		} else if len(env.Warnings) != 1 || !strings.Contains(text, env.Warnings[0]) ||
			!strings.Contains(text, tc.verb+" at "+end.Format("2006-01-02 15:04:05 UTC")) || !strings.Contains(text, "Mac and gateway") {
			t.Fatalf("missing deadline or renewal advice: %s", text)
		}
	}
	write(t, filepath.Join(dir, "device.pem"), "invalid")
	if code, env := h.runJSON("nodes", "list"); code != 0 || len(env.Warnings) != 0 || strings.Contains(string(env.Data), "continuityExpiresAt") {
		t.Fatalf("bad certificate must only omit its deadline: %s", env.Data)
	}
}

func TestNodesListIncludesSecondEndpointOnlyOnPairedNode(t *testing.T) {
	h := newHarness(t)
	link := strings.Replace(fullLink, "?stream", "?alt=%5B2001%3Adb8%3A%3A4%5D%3A8443&stream", 1)
	if code, env := h.runJSON("nodes", "add", link); code != 0 {
		t.Fatal(env.Error)
	}
	code, env := h.runJSON("nodes", "list")
	var rows []struct{ Name, ContinuityAlternate string }
	if code != 0 || json.Unmarshal(env.Data, &rows) != nil || len(rows) != 3 || strings.Contains(string(env.Data), "private-device") {
		t.Fatal("bad node list or exposed device ID")
	}
	found := false
	for _, row := range rows {
		if row.Name == "Gateway" {
			found = true
			if row.ContinuityAlternate != "[2001:db8::4]:8443" {
				t.Fatal("missing alternate address")
			}
		} else if row.ContinuityAlternate != "" {
			t.Fatal("alternate exposed on unrelated node")
		}
	}
	if !found {
		t.Fatal("missing gateway")
	}
}
