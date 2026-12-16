package api

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Mergemat/celare/internal/daemon"
	"github.com/Mergemat/celare/internal/node"
)

type checkTransport func(*http.Request) (*http.Response, error)

func (f checkTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type checkTunnel struct {
	dead  bool
	fault error
}

func (*checkTunnel) Start(daemon.Spec) error                     { return nil }
func (*checkTunnel) Stop() error                                 { return nil }
func (f *checkTunnel) EngineExited() bool                        { return f.dead }
func (f *checkTunnel) VerifyCapture() error                      { return f.fault }
func (*checkTunnel) Now() time.Time                              { return time.Now() }
func (*checkTunnel) AfterFunc(time.Duration, func()) func() bool { return func() bool { return true } }

func TestActiveProbeTunnel(t *testing.T) {
	f := &checkTunnel{}
	d := daemon.New(f, f, nil)
	info := &SystemInfo{Interface: "en0", Tun: "utun9"}
	server := &Server{Daemon: d, System: func() *SystemInfo { return info }}
	handler := server.Handler()
	var last []byte
	c := &Client{http: &http.Client{Transport: checkTransport(func(r *http.Request) (*http.Response, error) {
		body, err := io.ReadAll(r.Body)
		if err != nil || bytes.Contains(body, []byte("sampleSecret")) || bytes.Contains(body, []byte("2001:db8:")) || bytes.Equal(body, last) {
			t.Fatal("expected a fresh private comparison")
		}
		last = body
		r.Body = io.NopCloser(bytes.NewReader(body))
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code == 200 && w.Body.String() != "\"utun9\"\n" && w.Body.String() != "\"\"\n" {
			t.Fatal("unexpected response data")
		}
		return w.Result(), nil
	})}}
	spec := daemon.Spec{NodeName: "home", Node: node.Node{Protocol: "trojan", Address: "192.0.2.1", Port: 443, Password: "sampleSecret"}}
	check := func(s daemon.Spec, want string) {
		t.Helper()
		if got := c.ActiveProbeTunnel(t.Context(), s); got != want {
			t.Fatalf("TUN %q, want %q", got, want)
		}
	}
	check(spec, "")
	req := daemon.Request{Action: daemon.Connect, Spec: &spec}
	if _, err := d.Apply(t.Context(), req); err != nil {
		t.Fatal(err)
	}
	check(spec, info.Tun)
	check(spec, info.Tun)
	changed := spec
	changed.Node.Address = "192.0.2.2"
	check(changed, "")
	changed = spec
	changed.Node.Password = "replaced"
	check(changed, "")
	changed = spec
	changed.DNS = []string{"https://192.0.2.3/dns-query"}
	check(changed, "")
	f.dead = true
	check(spec, "")
	f.dead = false
	f.fault = errors.New("unknown capture")
	check(spec, "")
	f.fault = nil
	info.CaptureWarning = "routes_missing"
	check(spec, "")
	info.CaptureWarning = ""
	info.UplinkWarning = "uplink_uncertain"
	check(spec, "")
	info.UplinkWarning = ""
	d.Preflight = func(node.Node, time.Duration) error { check(spec, ""); return nil }
	req.ConfirmWithin = time.Minute
	if _, err := d.Apply(t.Context(), req); err != nil {
		t.Fatal(err)
	}
	check(spec, "")
	if _, err := d.Confirm(""); err != nil {
		t.Fatal(err)
	}
	check(spec, info.Tun)
	// Keep the comparison bound to the exact alternate on a same-name edit.
	dual := spec
	dual.Node = node.Node{Protocol: node.Continuity, Username: "sampleSecret", Address: "192.0.2.1", Port: 8443, Packet: node.PacketOptions{Alternate: "[2001:db8::1]:8443"}}
	if _, err := d.Apply(t.Context(), daemon.Request{Action: daemon.Connect, Spec: &dual}); err != nil {
		t.Fatal(err)
	}
	check(dual, info.Tun)
	changed = dual
	changed.Node.Packet.Alternate = "[2001:db8::2]:8443"
	check(changed, "")
	changed.Node.Packet.Alternate = ""
	check(changed, "")
	handler = http.NotFoundHandler()
	check(dual, "")
}
