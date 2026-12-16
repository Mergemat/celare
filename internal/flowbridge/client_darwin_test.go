package flowbridge

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func unixConn(t *testing.T, f *os.File) *net.UnixConn {
	t.Helper()
	conn, err := net.FileConn(f)
	f.Close()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	return conn.(*net.UnixConn)
}

func fixture(t *testing.T) (*Client, *net.UnixConn) {
	t.Helper()
	engine, core, err := Pair()
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []*os.File{engine, core} {
		fdflags, err := unix.FcntlInt(f.Fd(), unix.F_GETFD, 0)
		if err != nil || fdflags&unix.FD_CLOEXEC == 0 {
			t.Fatalf("missing close-on-exec: %d %v", fdflags, err)
		}
		flags, err := unix.FcntlInt(f.Fd(), unix.F_GETFL, 0)
		if err != nil || flags&unix.O_NONBLOCK == 0 {
			t.Fatalf("blocking socket: %d %v", flags, err)
		}
	}
	client, err := New(engine)
	if err != nil {
		core.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	return client, unixConn(t, core)
}

// Receive the actual SCM_RIGHTS transfer independently of the sender.
func receive(t *testing.T, control *net.UnixConn) ([]byte, *net.UnixConn) {
	t.Helper()
	var header [21]byte
	var oob [128]byte
	n, oobn, flags, _, err := control.ReadMsgUnix(header[:], oob[:])
	if err != nil || flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC) != 0 {
		t.Fatalf("read request: flags %d, %v", flags, err)
	}
	msgs, err := unix.ParseSocketControlMessage(oob[:oobn])
	if err != nil || len(msgs) != 1 {
		t.Fatalf("want one control message, got %d, %v", len(msgs), err)
	}
	fds, err := unix.ParseUnixRights(&msgs[0])
	if err != nil || len(fds) != 1 {
		for _, fd := range fds {
			unix.Close(fd)
		}
		t.Fatalf("want one descriptor, got %d, %v", len(fds), err)
	}
	return header[:n], unixConn(t, os.NewFile(uintptr(fds[0]), "test-core"))
}

type result struct {
	conn net.Conn
	err  error
}

func begin(ctx context.Context, client *Client, dst netip.AddrPort, udp bool) <-chan result {
	done := make(chan result, 1)
	go func() {
		conn, err := client.Dial(ctx, dst, udp)
		done <- result{conn, err}
	}()
	return done
}

func wait(t *testing.T, done <-chan result, want error) net.Conn {
	t.Helper()
	select {
	case r := <-done:
		if r.conn != nil {
			t.Cleanup(func() { r.conn.Close() })
		}
		if !errors.Is(r.err, want) || (r.conn == nil) != (want != nil) {
			t.Fatalf("dial returned (%T, %v), want error %v", r.conn, r.err, want)
		}
		if r.conn != nil {
			if err := r.conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
				t.Fatal(err)
			}
			if _, ok := r.conn.(net.PacketConn); ok {
				t.Fatal("exposed a packet socket")
			}
			if _, ok := r.conn.(syscall.Conn); ok {
				t.Fatal("exposed a raw socket")
			}
		}
		return r.conn
	case <-time.After(3 * time.Second):
		t.Fatal("dial did not return")
		return nil
	}
}

func write(t *testing.T, conn net.Conn, data []byte) {
	t.Helper()
	n, err := conn.Write(data)
	if err != nil || n != len(data) {
		t.Fatalf("write %d/%d: %v", n, len(data), err)
	}
}

func TestStream(t *testing.T) {
	client, control := fixture(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	dst := netip.MustParseAddrPort("192.0.2.10:443")
	done := begin(ctx, client, dst, false)
	header, peer := receive(t, control)
	if !bytes.Equal(header, []byte{1, 6, 1, 187, 192, 0, 2, 10}) || peer.LocalAddr().Network() != "unix" {
		t.Fatalf("wrong request: %x, %s", header, peer.LocalAddr().Network())
	}
	write(t, peer, []byte("\x01first"))
	conn := wait(t, done, nil)
	cancel()
	client.Close()
	if conn.RemoteAddr().(*net.TCPAddr).AddrPort() != dst || conn.LocalAddr().Network() != "tcp" {
		t.Fatal("wrong logical endpoints")
	}
	write(t, conn, []byte("request"))
	if err := conn.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if b, err := io.ReadAll(peer); err != nil || string(b) != "request" {
		t.Fatalf("half-close: %q, %v", b, err)
	}
	write(t, peer, []byte("last"))
	peer.Close()
	if b, err := io.ReadAll(conn); err != nil || string(b) != "firstlast" {
		t.Fatalf("lost stream bytes: %q, %v", b, err)
	}
}

func TestDatagrams(t *testing.T) {
	client, control := fixture(t)
	dst := netip.MustParseAddrPort("[2001:db8::8]:8443")
	done := begin(t.Context(), client, dst, true)
	header, peer := receive(t, control)
	want := []byte{1, 17, 32, 251, 32, 1, 13, 184, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 8}
	if !bytes.Equal(header, want) || peer.LocalAddr().Network() != "unixgram" {
		t.Fatalf("wrong request: %x, %s", header, peer.LocalAddr().Network())
	}
	write(t, peer, []byte{1})
	conn := wait(t, done, nil)
	if conn.RemoteAddr().(*net.UDPAddr).AddrPort() != dst || conn.LocalAddr().Network() != "udp" {
		t.Fatal("wrong logical endpoints")
	}
	if _, ok := conn.(interface{ CloseWrite() error }); ok {
		t.Fatal("UDP cannot half-close")
	}
	packets := [][]byte{[]byte("first"), bytes.Repeat([]byte{0xbe}, 65507), []byte("last")}
	for _, pair := range [][2]net.Conn{{conn, peer}, {peer, conn}} {
		for _, p := range packets {
			write(t, pair[0], p)
		}
		for _, p := range packets {
			var b [65536]byte
			n, err := pair[1].Read(b[:])
			if err != nil || !bytes.Equal(b[:n], p) {
				t.Fatalf("received datagram %d/%d: %v", n, len(p), err)
			}
		}
	}
}

func TestConcurrent(t *testing.T) {
	client, control := fixture(t)
	const count = 48
	pending := make([]<-chan result, count)
	peers := make([]*net.UnixConn, count)
	for i := range pending {
		dst := netip.AddrPortFrom(netip.MustParseAddr("192.0.2.20"), uint16(2000+i))
		pending[i] = begin(t.Context(), client, dst, i%2 == 1)
	}
	// Deliberately withhold all acknowledgements until all requests arrive.
	for range pending {
		h, p := receive(t, control)
		if len(h) != 8 {
			t.Fatal("wrong request length")
		}
		i := int(binary.BigEndian.Uint16(h[2:])) - 2000
		if i < 0 || i >= count || peers[i] != nil || (h[1] == 17) != (i%2 == 1) {
			t.Fatalf("unexpected request: %x", h)
		}
		peers[i] = p
	}
	for i, p := range peers {
		write(t, p, []byte{1})
		write(t, p, []byte{byte(i)})
	}
	for i, done := range pending {
		conn := wait(t, done, nil)
		var payload [1]byte
		if n, err := conn.Read(payload[:]); n != 1 || err != nil || payload[0] != byte(i) {
			t.Fatalf("crossed flows for %d: %v, %v", i, payload, err)
		}
	}
}

func TestRejectInvalid(t *testing.T) {
	client, control := fixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	for _, s := range []string{"192.0.2.1:0", "192.0.2.1:53", "[2001:db8::1]:53", "[::ffff:192.0.2.1]:443", "[2001:db8::1%en0]:443", "0.0.0.0:80", "[::]:443"} {
		for _, udp := range []bool{true, false} {
			if conn, err := client.Dial(ctx, netip.MustParseAddrPort(s), udp); err == nil || conn != nil || ctx.Err() != nil {
				t.Fatalf("invalid destination accepted or sent to core: %s", s)
			}
		}
	}
	if _, err := client.Dial(ctx, netip.AddrPort{}, false); err == nil || ctx.Err() != nil {
		t.Fatal("invalid address")
	}
	cancel()
	wait(t, begin(ctx, client, netip.MustParseAddrPort("192.0.2.1:443"), false), context.Canceled)
	control.SetReadDeadline(time.Now().Add(10 * time.Millisecond))
	if _, err := control.Read(make([]byte, 20)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("unexpected control activity: %v", err)
	}
}

func TestRejectBadControl(t *testing.T) {
	if _, err := New(nil); err == nil {
		t.Fatal("accepted nil control")
	}
	wrong, peer, err := socketPair(unix.SOCK_STREAM)
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	if _, err := New(wrong); err == nil {
		t.Fatal("accepted stream as control")
	}
	if _, err := wrong.Stat(); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("control descriptor leaked: %v", err)
	}
}

func TestNoAcknowledgement(t *testing.T) {
	client, control := fixture(t)
	dst := netip.MustParseAddrPort("192.0.2.1:443")
	// Even if the receiving process silently drops the descriptor, its
	// sender keeps a reference until the admission deadline. Early EOF
	// would mean the Darwin descriptor race was reintroduced.
	silent, stop := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer stop()
	done := begin(silent, client, dst, false)
	_, peer := receive(t, control)
	peer.Close()
	wait(t, done, context.DeadlineExceeded)
	for _, tc := range []struct {
		udp bool
		ack []byte
	}{{false, []byte{0}}, {true, []byte{0}}, {false, []byte{2}}, {true, []byte{1, 0}}} {
		done := begin(t.Context(), client, dst, tc.udp)
		_, peer := receive(t, control)
		write(t, peer, tc.ack)
		wait(t, done, errRejected)
		peer.Close()
	}
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	done = begin(ctx, client, dst, true)
	receive(t, control)
	wait(t, done, context.DeadlineExceeded)
}

func TestCancelAndClose(t *testing.T) {
	client, control := fixture(t)
	dst := netip.MustParseAddrPort("192.0.2.1:443")
	ctx, cancel := context.WithCancel(t.Context())
	done := begin(ctx, client, dst, false)
	_, peer := receive(t, control)
	cancel()
	wait(t, done, context.Canceled)
	if _, err := peer.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("cancel left socket open: %v", err)
	}
	tcp := begin(t.Context(), client, dst, false)
	udp := begin(t.Context(), client, dst, true)
	receive(t, control)
	receive(t, control)
	if client.Close() != nil || client.Close() != nil {
		t.Fatal("close is not idempotent")
	}
	wait(t, tcp, net.ErrClosed)
	wait(t, udp, net.ErrClosed)
	wait(t, begin(t.Context(), client, dst, false), net.ErrClosed)
}

// Fill the Darwin unixgram queue without handing out descriptors. The next
// transfer must retry on ENOBUFS and remain interruptible while doing so.
func fillControl(t *testing.T, client *Client) int {
	t.Helper()
	count := 0
	for _, size := range []int{1 << 15, 256, 8} {
		msg := make([]byte, size)
		for {
			err := unix.Sendmsg(int(client.control.Fd()), msg, nil, nil, unix.MSG_DONTWAIT)
			if err == unix.ENOBUFS || err == unix.EAGAIN {
				break
			}
			if err != nil || count > 1<<14 {
				t.Fatalf("filling queue: %v", err)
			}
			count++
		}
	}
	return count
}

func waitForWriter(t *testing.T, client *Client) {
	t.Helper()
	for deadline := time.Now().Add(time.Second); len(client.writer) == 0; {
		if time.Now().After(deadline) {
			t.Fatal("writer did not block")
		}
		time.Sleep(time.Millisecond)
	}
}

func TestBlockedControl(t *testing.T) {
	client, control := fixture(t)
	dst := netip.MustParseAddrPort("192.0.2.1:443")
	count := fillControl(t, client)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := begin(ctx, client, dst, false)
	waitForWriter(t, client)
	other, stop := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer stop()
	wait(t, begin(other, client, dst, true), context.DeadlineExceeded)
	cancel()
	wait(t, done, context.Canceled)

	// An interrupted transfer cannot poison the next one.
	next := begin(t.Context(), client, dst, true)
	var discard [1 << 15]byte
	for range count {
		if _, err := control.Read(discard[:]); err != nil {
			t.Fatal(err)
		}
	}
	_, peer := receive(t, control)
	write(t, peer, []byte{1})
	wait(t, next, nil)
}

func TestControlPeerGone(t *testing.T) {
	client, control := fixture(t)
	control.Close()
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	conn, err := client.Dial(ctx, netip.MustParseAddrPort("192.0.2.99:443"), false)
	if conn != nil || err == nil || ctx.Err() != nil {
		t.Fatalf("closed control must fail promptly: %T %v", conn, err)
	}
}

func TestCloseWhileBlocked(t *testing.T) {
	client, _ := fixture(t)
	fillControl(t, client)
	dst := netip.MustParseAddrPort("192.0.2.99:443")
	done := begin(t.Context(), client, dst, false)
	waitForWriter(t, client)
	queued := begin(t.Context(), client, dst, true)
	client.Close()
	wait(t, done, net.ErrClosed)
	wait(t, queued, net.ErrClosed)
}

func TestDatagramBackpressure(t *testing.T) {
	client, control := fixture(t)
	done := begin(t.Context(), client, netip.MustParseAddrPort("192.0.2.8:8443"), true)
	_, peer := receive(t, control)
	write(t, peer, []byte{1})
	conn := wait(t, done, nil)
	payload := bytes.Repeat([]byte{4}, 32768)
	// Fill the kernel queue directly, then exercise the connected wrapper.
	for {
		_, err := conn.(*datagram).Conn.Write(payload)
		if errors.Is(err, unix.ENOBUFS) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := conn.SetWriteDeadline(time.Now().Add(5 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if n, err := conn.Write(payload); n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("saturated UDP queue: %d, %v", n, err)
	}
	if err := conn.SetWriteDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if n, err := peer.Read(make([]byte, len(payload))); n != len(payload) || err != nil {
		t.Fatalf("drain peer: %d, %v", n, err)
	}
	write(t, conn, payload)
}
