package system

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"net"
	"testing"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

// Marshal exactly the routes Celare installs, then model a routing table
// dump with Darwin's compact AF_UNSPEC masks. Never read the machine's RIB.
func captureRIB(t *testing.T, compact bool) []route.Message {
	t.Helper()
	var all []byte
	for _, spec := range tunnelRoutes("utun7") {
		m, err := routeMessage(true, spec, 7)
		if err != nil {
			t.Fatal(err)
		}
		m.Type = unix.RTM_GET
		b, err := m.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		if compact {
			size, n := unix.SizeofSockaddrInet4, 5
			if spec.Prefix.Addr().Is6() {
				size, n = unix.SizeofSockaddrInet6, 9
			}
			start := len(b) - size
			b[start], b[start+1] = byte(n), unix.AF_UNSPEC
			b = b[:start+(n+3)&^3]
			binary.NativeEndian.PutUint16(b[:2], uint16(len(b)))
		}
		all = append(all, b...)
	}
	msgs, err := parseCaptureRIB(all)
	if err != nil || len(msgs) != 4 {
		t.Fatalf("RIB length %d, err %v", len(msgs), err)
	}
	return msgs
}

func TestCaptureRoutes(t *testing.T) {
	ifaces := []net.Interface{{Name: "en0", Index: 1, Flags: net.FlagUp}, {Name: "utun7", Index: 7, Flags: net.FlagUp}}
	check := func(msgs []route.Message, err error, want CaptureWarning) {
		t.Helper()
		got := inspectCapture("utun7", ifaces, func() ([]route.Message, error) { return msgs, err })
		if got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
	}
	check(captureRIB(t, false), nil, "")
	check(captureRIB(t, true), nil, "")
	check(nil, nil, captureUnknown)
	check([]route.Message{nil}, nil, captureUnknown)
	check([]route.Message{&route.RouteMessage{}}, nil, captureUnknown)
	check(captureRIB(t, true), errors.New("partial"), captureUnknown)
	// A real macOS dump can carry per-row errors alongside the four /1s.
	unrelated := &route.RouteMessage{Flags: unix.RTF_UP, Index: 1, Err: unix.ESRCH}
	host := &route.RouteMessage{Flags: unix.RTF_UP | unix.RTF_HOST, Index: 7, Err: unix.ESRCH}
	prefix := &route.RouteMessage{Flags: unix.RTF_UP, Index: 7, Err: unix.ESRCH}
	tbl := captureRIB(t, true)
	check(append([]route.Message{unrelated, host}, tbl...), nil, "")
	check(append([]route.Message{unrelated, host}, tbl[1:]...), nil, CaptureRoutesMissing)
	check(append([]route.Message{prefix}, tbl...), nil, "")
	check(append([]route.Message{prefix}, tbl[1:]...), nil, captureUnknown)
	for i := range 4 {
		msgs := captureRIB(t, true)
		msgs[i] = msgs[(i+1)%4] // duplicated route cannot replace the missing half
		check(msgs, nil, CaptureRoutesMissing)
	}
	for _, flags := range []int{0, unix.RTF_UP | unix.RTF_REJECT, unix.RTF_UP | unix.RTF_HOST, unix.RTF_UP | unix.RTF_IFSCOPE, unix.RTF_UP | unix.RTF_BLACKHOLE} {
		msgs := captureRIB(t, true)
		msgs[2].(*route.RouteMessage).Flags = flags
		check(msgs, nil, CaptureRoutesMissing)
	}
	msgs := captureRIB(t, true)
	m := msgs[0].(*route.RouteMessage)
	m.Index = 8
	check(msgs, nil, CaptureRoutesMissing)
	m.Index = 7
	m.Addrs[unix.RTAX_NETMASK] = &route.Inet4Addr{} // /0
	check(msgs, nil, CaptureRoutesMissing)
	m.Addrs[unix.RTAX_NETMASK] = nil
	check(msgs, nil, captureUnknown)
	ifaces[1].Flags = 0
	check(nil, nil, CaptureTunnelDown)
	ifaces = ifaces[:1]
	check(nil, nil, CaptureTunnelMissing)
	ifaces = nil
	check(nil, nil, captureUnknown)
}

func captureSession() *session {
	return &session{Tun: "utun7", Interface: "en0", engine: &routedStub{done: make(chan struct{})}}
}

func TestCaptureDebounce(t *testing.T) {
	var sample CaptureWarning
	sess := captureSession()
	tunnel := &Tunnel{session: sess, InspectCapture: func(string) CaptureWarning { return sample }}
	before, _ := json.Marshal(sess)
	for i, tt := range []struct{ sample, want CaptureWarning }{
		{CaptureTunnelMissing, ""}, {captureUnknown, ""}, {CaptureTunnelMissing, ""},
		{CaptureTunnelDown, ""}, {CaptureTunnelDown, CaptureTunnelDown},
		{captureUnknown, CaptureTunnelDown}, {CaptureRoutesMissing, CaptureTunnelDown},
		{CaptureRoutesMissing, CaptureRoutesMissing}, {"", ""},
		{CaptureDNSChanged, ""}, {captureUnknown, ""}, {CaptureDNSChanged, ""},
		{CaptureDNSChanged, CaptureDNSChanged}, {"", ""}, {CaptureTunnelMissing, ""},
		{CaptureTunnelMissing, CaptureTunnelMissing},
	} {
		sample = tt.sample
		tunnel.PollCapture()
		iface, tun, warning, _ := tunnel.RuntimeInfo()
		if iface != "en0" || tun != "utun7" || warning != tt.want {
			t.Fatalf("sample %d: got %s, %s, %q, want %q", i, iface, tun, warning, tt.want)
		}
	}
	after, _ := json.Marshal(sess)
	if string(before) != string(after) {
		t.Fatal("diagnostic changed persisted session")
	}
	sess.engine.Close()
	if _, _, w, _ := tunnel.RuntimeInfo(); w != "" {
		t.Fatal("dead engine still reporting a capture warning")
	}
}

// A slow query must not block status or attach to a new session reusing
// the interface name. A disconnect must remain final.
func TestCaptureObsoleteResult(t *testing.T) {
	for _, next := range []*session{nil, captureSession()} {
		started, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
		old := captureSession()
		old.lastCapture = CaptureRoutesMissing
		tunnel := &Tunnel{session: old, InspectCapture: func(string) CaptureWarning {
			close(started)
			<-release
			return CaptureRoutesMissing
		}}
		go func() { defer close(done); tunnel.PollCapture() }()
		<-started
		tunnel.RuntimeInfo()
		tunnel.mu.Lock()
		tunnel.session = next
		tunnel.mu.Unlock()
		close(release)
		<-done
		if _, _, w, _ := tunnel.RuntimeInfo(); w != "" || old.captureWarning != "" || next != nil && next.lastCapture != "" {
			t.Fatal("stale result survived session change")
		}
	}
}

func TestCaptureVerificationUsesCurrentReading(t *testing.T) {
	s := captureSession()
	var sample CaptureWarning
	tun := &Tunnel{session: s, InspectCapture: func(string) CaptureWarning { return sample }}
	for _, warning := range []CaptureWarning{CaptureTunnelMissing, CaptureTunnelDown, CaptureRoutesMissing, CaptureDNSChanged, captureUnknown, ""} {
		sample = warning
		if (tun.VerifyCapture() == nil) != (sample == "") {
			t.Fatalf("unexpected verification for %q", warning)
		}
		if _, _, w, _ := tun.RuntimeInfo(); w != "" {
			t.Fatal("trial changed watch history")
		}
	}
	s.engine.Close()
	if tun.VerifyCapture() == nil {
		t.Fatal("verified a failed engine")
	}
	tun.session = nil
	if tun.VerifyCapture() == nil {
		t.Fatal("verified a missing session")
	}
}

func TestDarwinRouteErrorAndUsage(t *testing.T) {
	m, err := routeMessage(true, tunnelRoutes("utun7")[0], 7)
	if err != nil {
		t.Fatal(err)
	}
	m.Type = unix.RTM_GET
	b, err := m.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	// The Darwin ABI places rtm_errno at 24 and rtm_use at 28.
	binary.NativeEndian.PutUint32(b[28:], uint32(unix.EHOSTDOWN))
	second := append([]byte(nil), b...)
	binary.NativeEndian.PutUint32(second[24:], uint32(unix.ESRCH))
	rows, err := parseCaptureRIB(append(b, second...))
	if err != nil || len(rows) != 2 {
		t.Fatal(err)
	}
	if rows[0].(*route.RouteMessage).Err != nil || !errors.Is(rows[1].(*route.RouteMessage).Err, unix.ESRCH) {
		t.Fatal("usage counter replaced the actual route status")
	}
	for _, bad := range [][]byte{b[:2], b[:len(b)-1], make([]byte, unix.SizeofRtMsghdr)} {
		if _, err := parseCaptureRIB(bad); err == nil {
			t.Fatal("accepted malformed route")
		}
	}
}
