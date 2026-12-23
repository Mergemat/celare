// Package flowbridge hands connected, anonymous Unix sockets to the Continuity
// core. Only the core can open an onward connection.
package flowbridge

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// Pair returns the two ends of the private control channel for ExtraFiles.
func Pair() (engine, core *os.File, err error) {
	return socketPair(unix.SOCK_DGRAM)
}

func socketPair(kind int) (*os.File, *os.File, error) {
	// Darwin lacks SOCK_CLOEXEC. Don't let a concurrent fork inherit an end.
	syscall.ForkLock.RLock()
	defer syscall.ForkLock.RUnlock()
	fds, err := unix.Socketpair(unix.AF_UNIX, kind, 0)
	if err != nil {
		return nil, nil, err
	}
	for _, fd := range fds {
		if err := configure(fd, kind); err != nil {
			unix.Close(fds[0])
			unix.Close(fds[1])
			return nil, nil, err
		}
	}
	return os.NewFile(uintptr(fds[0]), "flow-engine"), os.NewFile(uintptr(fds[1]), "flow-core"), nil
}

func configure(fd, kind int) error {
	if _, err := unix.FcntlInt(uintptr(fd), unix.F_SETFD, unix.FD_CLOEXEC); err != nil {
		return err
	}
	if err := unix.SetNonblock(fd, true); err != nil {
		return err
	}
	if kind == unix.SOCK_STREAM {
		// Darwin defaults to 8 KiB for AF_UNIX stream buffers, throttling high-speed
		// local IPC between the router and packet core. Raise to 512 KiB (fallback 256 KiB).
		for _, sz := range []int{512 << 10, 256 << 10, 128 << 10} {
			if unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_SNDBUF, sz) == nil {
				break
			}
		}
		for _, sz := range []int{512 << 10, 256 << 10, 128 << 10} {
			if unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, sz) == nil {
				break
			}
		}
		return nil
	}
	if kind != unix.SOCK_DGRAM {
		return nil
	}
	// Darwin defaults to 2 KiB for unixgram sends. Allow a full UDP datagram burst.
	if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_SNDBUF, 1<<18); err != nil {
		if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_SNDBUF, 1<<16); err != nil {
			return err
		}
	}
	if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, 1<<19); err != nil {
		return unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, 1<<17)
	}
	return nil
}

// Client serializes descriptor transfers, but waits for each acknowledgement
// on that flow's own socket so a slow dial cannot block other destinations.
type Client struct {
	control *os.File
	writer  chan struct{}
	ctx     context.Context
	cancel  context.CancelFunc
}

// New takes ownership of control, including on error.
func New(control *os.File) (*Client, error) {
	if control == nil {
		return nil, os.ErrInvalid
	}
	fd := int(control.Fd())
	kind, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_TYPE)
	if err == nil {
		local, _ := unix.Getsockname(fd)
		peer, _ := unix.Getpeername(fd)
		l, _ := local.(*unix.SockaddrUnix)
		r, _ := peer.(*unix.SockaddrUnix)
		if kind != unix.SOCK_DGRAM || l == nil || r == nil || l.Name != "" || r.Name != "" {
			err = errors.New("flow control requires a private Unix datagram pair")
		}
	}
	if err == nil {
		// ExtraFiles clears close-on-exec on the inherited endpoint.
		_, err = unix.FcntlInt(uintptr(fd), unix.F_SETFD, unix.FD_CLOEXEC)
	}
	if err != nil {
		control.Close()
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &Client{control: control, writer: make(chan struct{}, 1), ctx: ctx, cancel: cancel}, nil
}

// Close releases the channel and cancels pending dials. The caller owns any
// connections already returned by Dial.
func (c *Client) Close() error {
	c.cancel()
	err := c.control.Close()
	if errors.Is(err, os.ErrClosed) {
		return nil
	}
	return err
}

func (c *Client) send(ctx context.Context, header []byte, remote *os.File) error {
	raw, err := c.control.SyscallConn()
	if err != nil {
		return err
	}
	rights := unix.UnixRights(int(remote.Fd()))
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		var n int
		var sendErr error
		// WriteMsgUnix rejects connected unixgram sockets. Keep this single
		// sendmsg nonblocking even when the core's descriptor queue is full.
		err = raw.Control(func(fd uintptr) {
			n, sendErr = unix.SendmsgN(int(fd), header, rights, nil, unix.MSG_DONTWAIT)
		})
		if err != nil {
			return err
		}
		switch sendErr {
		case nil:
			if n != len(header) {
				return io.ErrShortWrite
			}
			return nil
		case unix.EINTR:
			continue
		case unix.ENOBUFS, unix.EAGAIN:
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(time.Millisecond):
			}
		default:
			return sendErr
		}
	}
}

func (c *Client) offer(ctx context.Context, dst netip.AddrPort, udp bool) (net.Conn, *os.File, error) {
	select {
	case <-ctx.Done():
		return nil, nil, ctx.Err()
	case c.writer <- struct{}{}:
		defer func() { <-c.writer }()
	}
	kind, network := unix.SOCK_STREAM, byte(unix.IPPROTO_TCP)
	if udp {
		kind, network = unix.SOCK_DGRAM, unix.IPPROTO_UDP
	}
	local, remote, err := socketPair(kind)
	if err != nil {
		return nil, nil, err
	}
	defer local.Close()
	conn, err := net.FileConn(local)
	if err != nil {
		remote.Close()
		return nil, nil, err
	}
	header := binary.BigEndian.AppendUint16([]byte{1, network}, dst.Port())
	if err := c.send(ctx, append(header, dst.Addr().AsSlice()...), remote); err != nil {
		remote.Close()
		conn.Close()
		return nil, nil, err
	}
	return conn, remote, nil
}

var errRejected = errors.New("flow rejected by core")

// Dial requests one TCP stream or one connected UDP flow to a numeric
// destination. DNS has a separate path and cannot be sent as an ordinary flow.
func (c *Client) Dial(ctx context.Context, dst netip.AddrPort, udp bool) (net.Conn, error) {
	ip := dst.Addr()
	if !ip.IsGlobalUnicast() || ip.Is4In6() || ip.Zone() != "" || dst.Port() == 0 || dst.Port() == 53 {
		return nil, errors.New("invalid flow destination")
	}
	if c.ctx.Err() != nil {
		return nil, net.ErrClosed
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	stop := context.AfterFunc(c.ctx, cancel)
	defer stop()
	conn, remote, err := c.offer(ctx, dst, udp)
	if err == nil {
		// Keep the transferred endpoint alive until the receiver confirms
		// ownership. On Darwin, closing it immediately after sendmsg can
		// disconnect a socket in flight. A silent peer is bounded by ctx.
		defer remote.Close()
		// Close wakes a blocked read. Disarm the callback before handing
		// ownership to the caller, even if the context expires as we return.
		interrupt := context.AfterFunc(ctx, func() { conn.Close() })
		var ack [2]byte
		buf := ack[:1] // TCP may already have data following the ACK.
		if udp {
			buf = ack[:] // reject oversized ACK datagrams
		}
		n, readErr := conn.Read(buf)
		interrupt()
		err = readErr
		if err == nil && (n != 1 || ack[0] != 1) {
			err = errRejected
		}
	}
	if c.ctx.Err() != nil {
		err = net.ErrClosed
	} else if ctx.Err() != nil {
		err = ctx.Err()
	}
	if err != nil {
		if conn != nil {
			conn.Close()
		}
		return nil, err
	}
	localIP := netip.IPv4Unspecified()
	if ip.Is6() {
		localIP = netip.IPv6Unspecified()
	}
	local := netip.AddrPortFrom(localIP, 0)
	if udp {
		return &datagram{flow{conn, net.UDPAddrFromAddrPort(local), net.UDPAddrFromAddrPort(dst)}}, nil
	}
	return &stream{flow{conn, net.TCPAddrFromAddrPort(local), net.TCPAddrFromAddrPort(dst)}}, nil
}

// Expose only connected I/O. Xray uses the logical peer for routing checks;
// the underlying Unix socket must not be mistaken for a PacketConn or raw IP fd.
type flow struct {
	net.Conn
	local, remote net.Addr
}

func (f *flow) LocalAddr() net.Addr  { return f.local }
func (f *flow) RemoteAddr() net.Addr { return f.remote }

type stream struct{ flow }

func (s *stream) CloseWrite() error {
	return s.Conn.(*net.UnixConn).CloseWrite()
}

type datagram struct{ flow }

func (d *datagram) Write(p []byte) (int, error) {
	// A burst can fill the peer queue. Darwin reports ENOBUFS instead of
	// EAGAIN, so netpoll won't wait. Only retry wholly unsent datagrams.
	for retries := 0; ; retries++ {
		n, err := d.Conn.Write(p)
		if n != 0 || !errors.Is(err, unix.ENOBUFS) || retries >= 48 {
			return n, err
		}
		time.Sleep(time.Millisecond)
	}
}
