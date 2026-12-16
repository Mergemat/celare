package system

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Mergemat/celare/internal/daemon"
	"github.com/Mergemat/celare/internal/node"
	"golang.org/x/sys/unix"
)

const identityTestDevice = "private-test-device"

func testCertificate(t *testing.T, now time.Time, ips ...string) []byte {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature}
	if len(ips) == 0 {
		ips = []string{"192.0.2.1"}
	}
	for _, ip := range ips {
		leaf.IPAddresses = append(leaf.IPAddresses, net.ParseIP(ip))
	}
	raw, err := x509.CreateCertificate(rand.Reader, leaf, leaf, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw})
}

func savedIdentity(t *testing.T, now time.Time) (string, string, node.Node) {
	t.Helper()
	cfg := filepath.Join(t.TempDir(), "config with spaces")
	dir := filepath.Join(cfg, "continuity", identityTestDevice)
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	// Deliberately opaque. The metadata check must not parse a device key.
	for name, data := range map[string][]byte{
		"device.key":  []byte("private-test-key"),
		"device.pem":  testCertificate(t, now),
		"gateway.pem": testCertificate(t, now),
	} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	n, err := node.ParseLink("continuity://" + identityTestDevice + "@192.0.2.1:8443")
	if err != nil {
		t.Fatal(err)
	}
	return cfg, dir, n
}

func TestContinuityGatewayCoversBothFamilies(t *testing.T) {
	now := time.Now()
	cfg, dir, n := savedIdentity(t, now)
	owner := uint32(os.Geteuid())
	n.Packet.Alternate = "[2001:db8::1]:8443"
	for _, reverse := range []bool{false, true} {
		if reverse {
			n.Address, n.Packet.Alternate = "2001:db8::1", "192.0.2.1:8443"
		}
		for _, ips := range [][]string{{"192.0.2.1"}, {"2001:db8::1"}, {"192.0.2.1", "2001:db8::2"}, {"192.0.2.1", "2001:db8::1"}} {
			if err := os.WriteFile(filepath.Join(dir, "gateway.pem"), testCertificate(t, now, ips...), 0600); err != nil {
				t.Fatal(err)
			}
			err := checkContinuityIdentity(cfg, n, owner, now)
			want := len(ips) == 2 && ips[1] == "2001:db8::1"
			if (err == nil) != want {
				t.Errorf("reverse=%t, %v: %v", reverse, ips, err)
			}
			if err != nil && (strings.Contains(err.Error(), cfg) || strings.Contains(err.Error(), n.Username) || strings.Contains(err.Error(), n.Address) || strings.Contains(err.Error(), "2001:db8:") || strings.Contains(err.Error(), "192.0.2.")) {
				t.Fatal("sensitive identity in error")
			}
		}
	}
}

func TestContinuityIdentityPermissions(t *testing.T) {
	now := time.Now()
	owner := uint32(os.Geteuid())
	cfg, dir, n := savedIdentity(t, now)
	if err := checkContinuityIdentity(cfg, n, owner, now); err != nil {
		t.Fatal(err)
	}
	for path, mode := range map[string]os.FileMode{
		cfg: 0755, filepath.Dir(dir): 0755, filepath.Join(dir, "device.key"): 0400,
		filepath.Join(dir, "gateway.pem"): 0644, filepath.Join(dir, "device.pem"): 0644,
	} {
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
	}
	if err := checkContinuityIdentity(cfg, n, owner, now); err != nil {
		t.Fatalf("manual profile: %v", err)
	}
	if err := checkContinuityIdentity(cfg, n, owner+1, now); err == nil {
		t.Fatal("accepted a different device owner's files")
	}
	n.Username = "../other"
	if err := checkContinuityIdentity(cfg, n, owner, now); err == nil {
		t.Fatal("accepted traversal")
	}
}

func TestContinuityExpiry(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("only the device owner can read the pairing deadline")
	}
	now := time.Now().UTC().Truncate(time.Second)
	for _, role := range []string{"device", "gateway"} {
		cfg, dir, n := savedIdentity(t, now)
		// The earlier deadline must remain available for an expired pair.
		for _, end := range []time.Time{now.Add(30 * time.Minute), now.Add(-time.Hour)} {
			data := testCertificate(t, end.Add(-time.Hour))
			if err := os.WriteFile(filepath.Join(dir, role+".pem"), data, 0600); err != nil {
				t.Fatal(err)
			}
			if got := ContinuityExpiry(cfg, n); got == nil || !got.Equal(end) {
				t.Fatalf("earlier %s deadline: got %v, want %v", role, got, end)
			}
		}
	}
}

func TestContinuityIdentityRejectsUnsafeFiles(t *testing.T) {
	for _, tc := range []struct {
		path, change string
		mode         os.FileMode
	}{
		{"../..", "link", 0}, {"..", "link", 0}, {".", "link", 0},
		{"../..", "mode", 0775}, {"..", "mode", 0702}, {".", "mode", 0750},
		{"device.key", "mode", 0640}, {"device.key", "mode", 0604}, {"device.key", "mode", 0660},
		{"device.pem", "mode", 0664}, {"gateway.pem", "mode", 0646},
		{"device.key", "hardlink", 0}, {"device.key", "link", 0}, {"device.pem", "link", 0}, {"gateway.pem", "link", 0},
		{"device.key", "fifo", 0}, {"gateway.pem", "fifo", 0}, {"device.pem", "directory", 0},
		{"device.key", "missing", 0}, {"gateway.pem", "missing", 0}, {"device.pem", "missing", 0},
	} {
		t.Run(tc.path+"/"+tc.change, func(t *testing.T) {
			now := time.Now()
			cfg, dir, n := savedIdentity(t, now)
			path := filepath.Join(dir, tc.path)
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			switch tc.change {
			case "mode":
				must(os.Chmod(path, tc.mode))
			case "hardlink":
				must(os.Link(path, path+"-alias"))
			case "link":
				must(os.Rename(path, path+"-real"))
				must(os.Symlink(path+"-real", path))
			case "fifo":
				must(os.Remove(path))
				must(unix.Mkfifo(path, 0600))
			case "directory":
				must(os.Remove(path))
				must(os.Mkdir(path, 0700))
			case "missing":
				must(os.Remove(path))
			}
			err := checkContinuityIdentity(cfg, n, uint32(os.Geteuid()), now)
			if err == nil || strings.Contains(err.Error(), cfg) || strings.Contains(err.Error(), identityTestDevice) {
				t.Fatalf("expected a private rejection, got %v", err)
			}
			if end := ContinuityExpiry(cfg, n); end != nil {
				t.Fatalf("reported expiry for unsafe files: %v", end)
			}
		})
	}
}

func TestContinuityIdentityCertificateErrors(t *testing.T) {
	now := time.Now()
	for _, role := range []string{"device", "gateway"} {
		for kind, data := range map[string][]byte{
			"has expired":      testCertificate(t, now.Add(-24*time.Hour)),
			"is not valid yet": testCertificate(t, now.Add(24*time.Hour)),
			"invalid":          []byte("private-test-key"),
			"extra":            append(testCertificate(t, now), []byte("private-test-key")...),
			"oversized":        append(testCertificate(t, now), bytes.Repeat([]byte(" "), identityFileLimit)...),
		} {
			t.Run(role+"/"+kind, func(t *testing.T) {
				cfg, dir, n := savedIdentity(t, now)
				if err := os.WriteFile(filepath.Join(dir, role+".pem"), data, 0600); err != nil {
					t.Fatal(err)
				}
				err := checkContinuityIdentity(cfg, n, uint32(os.Geteuid()), now)
				want := "Invalid Continuity " + role + " certificate"
				if kind == "has expired" || kind == "is not valid yet" {
					want = "Continuity " + role + " certificate " + kind
				}
				if err == nil || !strings.HasPrefix(err.Error(), want) || strings.Contains(err.Error(), cfg) ||
					strings.Contains(err.Error(), "private-test-key") || strings.Contains(err.Error(), identityTestDevice) {
					t.Fatalf("expected a private %q error, got %v", want, err)
				}
			})
		}
	}
}

func TestTrialSourceCertificateWindow(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	for _, role := range []string{"device", "gateway"} {
		cfg, dir, n := savedIdentity(t, now)
		// testCertificate makes a leaf with a one-hour lifetime after its test time.
		end := now.Add(3 * time.Second)
		if err := os.WriteFile(filepath.Join(dir, role+".pem"), testCertificate(t, end.Add(-time.Hour)), 0600); err != nil {
			t.Fatal(err)
		}
		for _, window := range []time.Duration{0, time.Second, 3 * time.Second, time.Minute} {
			_, err := checkedPairFor(cfg, n, uint32(os.Geteuid()), now, window)
			if window < 3*time.Second {
				if err != nil {
					t.Fatalf("still valid: %v", err)
				}
			} else if err == nil || !strings.Contains(err.Error(), role+" certificate expires before") {
				t.Fatalf("missed %s expiry in %v: %v", role, window, err)
			}
		}
	}
}

// All public entry points must reject a bad saved pairing before account
// lookup, helper discovery, opening a utun or starting a subprocess.
func TestContinuityIdentityCheckedBeforeLaunch(t *testing.T) {
	owner := os.Geteuid()
	if owner == 0 {
		t.Skip("probes require a non-root account")
	}
	now := time.Now()
	cfg, dir, n := savedIdentity(t, now)
	preflight := IdentityPreflight(cfg, owner)
	if err := preflight(n, 0); err != nil {
		t.Fatalf("valid identity: %v", err)
	}
	if err := IdentityPreflight(cfg, owner+1)(n, 0); err == nil {
		t.Fatal("accepted a different owner's identity")
	}
	if err := os.WriteFile(filepath.Join(dir, "gateway.pem"), testCertificate(t, now.Add(-24*time.Hour)), 0600); err != nil {
		t.Fatal(err)
	}
	const want = "Continuity gateway certificate has expired"
	if err := preflight(n, 0); err == nil || !strings.HasPrefix(err.Error(), want) {
		t.Fatalf("switch missed the expired gateway certificate: %v", err)
	}
	if err := preflight(node.Node{Protocol: "trojan"}, time.Minute); err != nil {
		t.Fatalf("unrelated node: %v", err)
	}
	launch := PacketLauncher(cfg, owner, nil, nil)
	for _, routing := range [][]byte{nil, []byte("{}")} {
		if p, err := launch(PacketPlan{Node: n, routing: routing}); p != nil || err == nil || !strings.HasPrefix(err.Error(), want) {
			t.Fatalf("service missed the expired gateway certificate: %v", err)
		}
	}
	if p, err := OpenPacketProbe(daemon.Spec{Node: n}, "invalid-test-device", cfg); p != nil || err == nil || !strings.HasPrefix(err.Error(), want) {
		t.Fatalf("probe missed the expired gateway certificate: %v", err)
	}
}
