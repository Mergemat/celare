package engine

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"syscall"
	"testing"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/transport/internet"
	"golang.org/x/sys/unix"
)

// Xray's dialer hooks belong to a dedicated child, including in tests.
func TestDirectUplink(t *testing.T) {
	if os.Getenv("CELARE_TEST_DIRECT_UPLINK") != "1" {
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestDirectUplink$")
		cmd.Env = append(os.Environ(), "CELARE_TEST_DIRECT_UPLINK=1")
		if b, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v\n%s", err, b)
		}
		return
	}
	lo, err := net.InterfaceByName("lo0")
	if err != nil {
		t.Fatal(err)
	}
	d := new(directDialer)
	if err = d.install(lo.Index); err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	peer, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	opt := &internet.SocketConfig{Interface: lo.Name}
	tcp := xnet.TCPDestination(xnet.ParseAddress("127.0.0.1"), xnet.Port(l.Addr().(*net.TCPAddr).Port))
	udp := xnet.UDPDestination(tcp.Address, xnet.Port(peer.LocalAddr().(*net.UDPAddr).Port))
	dial := func(tag string, dst xnet.Destination) net.Conn {
		ctx := session.ContextWithInbound(t.Context(), &session.Inbound{Tag: tag})
		c, err := d.Dial(ctx, nil, dst, opt)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		if opt.Interface != lo.Name {
			t.Fatal("shared outbound mutated")
		}
		return c
	}
	blocked := func(ctx context.Context) {
		if c, err := d.Dial(ctx, nil, tcp, opt); err == nil {
			c.Close()
			t.Fatal("unexpected direct dial")
		}
	}
	// Verify the actual kernel binding, even for IPv4 over a dual-stack UDP socket.
	bound := func(c syscall.Conn, want bool) {
		t.Helper()
		raw, err := c.SyscallConn()
		if err != nil {
			t.Fatal(err)
		}
		var got int
		var e error
		err = raw.Control(func(fd uintptr) {
			level, key := unix.IPPROTO_IP, unix.IP_BOUND_IF
			if addr, _ := unix.Getsockname(int(fd)); addr != nil {
				if _, ok := addr.(*unix.SockaddrInet6); ok {
					level, key = unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF
				}
			}
			got, e = unix.GetsockoptInt(int(fd), level, key)
		})
		if want && (err != nil || e != nil || got != lo.Index) || !want && !errors.Is(err, net.ErrClosed) {
			t.Fatalf("want bound %t got %d %v %v", want, got, err, e)
		}
	}
	app := dial("tun-in", tcp).(*directTCP)
	dns := dial("rule-1-dns", tcp).(*directTCP)
	packet := dial("tun-in", udp).(*xnet.PacketConnWrapper).PacketConn.(*directUDP).PacketConn.(*net.UDPConn)
	for _, c := range []syscall.Conn{app, dns, packet} {
		bound(c, true)
	}
	prepare := fmt.Sprintf("prepare %s %d", lo.Name, lo.Index)
	if d.command("commit 4") || d.command("abort") || d.command("prepare lo0 0") || !d.command(prepare) || d.command(prepare) || d.command("commit 7") {
		t.Fatal("accepted invalid sequence")
	}
	blocked(t.Context())
	if !d.command("abort") {
		t.Fatal("lost abort")
	}
	for _, c := range []syscall.Conn{app, dns, packet} {
		bound(c, true)
	}
	// A retained source applies only to the old generation's TUN TCP.
	if !d.command(prepare) || !d.command("commit 4") {
		t.Fatal("handoff rejected")
	}
	bound(app, true)
	bound(packet, false)
	bound(dns, false)
	next := dial("tun-in", tcp).(*directTCP)
	if !d.command(prepare) || !d.command("commit 4") {
		t.Fatal("return rejected")
	}
	bound(app, false)
	bound(next, true)
	if !d.command(prepare) || !d.command("commit 0") {
		t.Fatal("switch without old scope rejected")
	}
	bound(next, false)
	if len(d.live) != 0 {
		t.Fatal("stale descriptors")
	}
	if !d.command(prepare) {
		t.Fatal("cannot prepare")
	}
	d.lookup = func(string) (*net.Interface, error) { return nil, errDirectUnavailable }
	if d.command("commit 4") {
		t.Fatal("accepted vanished device")
	}
	blocked(t.Context())
	if !d.command("abort") {
		t.Fatal("abort refused")
	}
	blocked(t.Context())
}
