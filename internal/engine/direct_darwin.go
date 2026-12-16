package engine

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"syscall"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/transport/internet"
	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/proto"
)

var errDirectUnavailable = errors.New("direct interface unavailable")

type directDevice struct {
	name  string
	index int
}

// The dedicated --continuity-flows process owns exactly one router. Install
// the hooks once, before starting Xray. Proxy traffic uses flowbridge and
// never reaches the system dialer. No daemon or ordinary Xray engine is
// affected.
type directDialer struct {
	internet.DefaultSystemDialer
	mu       sync.Mutex
	original string
	current  *directDevice
	pending  *directDevice
	live     map[io.Closer]directSocket
	lookup   func(string) (*net.Interface, error)
}

type directSocket struct {
	device *directDevice
	family int // 4 or 6 only for user TCP, never DNS or UDP
}

func (d *directDialer) install(index int) error {
	iface, err := net.InterfaceByIndex(index)
	if err != nil || iface.Flags&net.FlagUp == 0 {
		return errDirectUnavailable
	}
	d.lookup = net.InterfaceByName
	d.original = iface.Name
	d.current = &directDevice{iface.Name, index}
	d.live = make(map[io.Closer]directSocket)
	if err := internet.RegisterDialerController(d.bind); err != nil {
		return err
	}
	internet.UseAlternativeSystemDialer(d)
	return nil
}

func (d *directDialer) check(b *directDevice) *net.Interface {
	iface, err := d.lookup(b.name)
	if err != nil || iface.Index != b.index || iface.Name != b.name || iface.Flags&net.FlagUp == 0 {
		return nil
	}
	return iface
}

// Intercept only the system dialer used by the configured direct outbound.
// Clone its options so a parallel request cannot observe our modification.
// The callback below replaces the static sockopt interface, retaining
// Xray's ordinary TCP, UDP, timeout and packet behavior.
func (d *directDialer) Dial(ctx context.Context, src xnet.Address, dst xnet.Destination, opt *internet.SocketConfig) (net.Conn, error) {
	if opt == nil || opt.Interface != d.original || dst.Address == nil || !dst.Address.Family().IsIP() {
		return nil, errDirectUnavailable
	}
	d.mu.Lock()
	active, paused := d.current, d.pending != nil
	d.mu.Unlock()
	if paused {
		return nil, errDirectUnavailable
	}
	options := proto.Clone(opt).(*internet.SocketConfig)
	options.Interface = ""
	conn, err := d.DefaultSystemDialer.Dial(ctx, src, dst, options)
	if err != nil {
		return nil, err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.current == active && d.pending == nil {
		s := directSocket{device: active}
		switch c := conn.(type) {
		case *net.TCPConn:
			if inbound := session.InboundFromContext(ctx); inbound != nil && inbound.Tag == "tun-in" {
				s.family = 6
				if dst.Address.IP().To4() != nil {
					s.family = 4
				}
			}
			wrapped := &directTCP{c, d}
			d.live[wrapped] = s
			return wrapped, nil
		case *xnet.PacketConnWrapper:
			// Freedom checks the concrete wrapper to read and write UDP endpoints.
			wrapped := &directUDP{c.PacketConn, d}
			c.PacketConn = wrapped
			d.live[wrapped] = s
			return c, nil
		}
	}
	conn.Close()
	return nil, errDirectUnavailable
}

type directTCP struct {
	*net.TCPConn
	d *directDialer
}

func (c *directTCP) Close() error { c.d.forget(c); return c.TCPConn.Close() }

type directUDP struct {
	net.PacketConn
	d *directDialer
}

func (c *directUDP) Close() error          { c.d.forget(c); return c.PacketConn.Close() }
func (d *directDialer) forget(c io.Closer) { d.mu.Lock(); delete(d.live, c); d.mu.Unlock() }

// A dual-stack UDP socket uses IPV6_BOUND_IF even for mapped IPv4.
func (d *directDialer) bind(network, _ string, raw syscall.RawConn) error {
	level, key := unix.IPPROTO_IP, unix.IP_BOUND_IF
	switch network {
	case "tcp4", "udp4":
	case "tcp6", "udp6":
		level, key = unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF
	default:
		return errDirectUnavailable
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.pending != nil || d.check(d.current) == nil {
		return errDirectUnavailable
	}
	var bindErr error
	if err := raw.Control(func(fd uintptr) { bindErr = unix.SetsockoptInt(int(fd), level, key, d.current.index) }); err != nil {
		return err
	}
	return bindErr
}

func (d *directDialer) stage(name string, index int) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	b := &directDevice{name, index}
	if d.pending != nil || index <= 0 || d.check(b) == nil {
		return false
	}
	d.pending = b
	return true
}

func (d *directDialer) finish(commit bool, retain int) bool {
	d.mu.Lock()
	if d.pending == nil {
		d.mu.Unlock()
		return false
	}
	if !commit {
		d.pending = nil
		d.mu.Unlock()
		return true
	}
	// A failed commit leaves direct dials suspended until explicit restart.
	if d.check(d.pending) == nil {
		d.mu.Unlock()
		return false
	}
	old := d.current
	var sources map[netip.Addr]bool
	if dev := d.check(old); dev != nil && retain != 0 {
		if addrs, err := dev.Addrs(); err == nil {
			sources = make(map[netip.Addr]bool)
			for _, a := range addrs {
				if ip, ok := a.(*net.IPNet); ok {
					if src, ok := netip.AddrFromSlice(ip.IP); ok {
						sources[src.Unmap()] = true
					}
				}
			}
		}
	}
	d.current, d.pending = d.pending, nil
	var retire []io.Closer
	for c, s := range d.live {
		if retain != 0 && s.device == old && s.family == retain {
			if tcp, ok := c.(*directTCP); ok {
				if local, ok := tcp.LocalAddr().(*net.TCPAddr); ok && sources[local.AddrPort().Addr().Unmap()] {
					continue
				}
			}
		}
		retire = append(retire, c)
		delete(d.live, c)
	}
	d.mu.Unlock()
	for _, c := range retire {
		c.Close()
	}
	return true
}

func (d *directDialer) command(line string) bool {
	parts := strings.Split(line, " ")
	if line == "abort" {
		return d.finish(false, 0)
	}
	if len(parts) == 3 && parts[0] == "prepare" {
		index, err := strconv.Atoi(parts[2])
		return err == nil && d.stage(parts[1], index)
	}
	if len(parts) == 2 && parts[0] == "commit" {
		retain, err := strconv.Atoi(parts[1])
		return err == nil && (retain == 0 || retain == 4 || retain == 6) && d.finish(true, retain)
	}
	return false
}

func (d *directDialer) serve(reader *bufio.Reader, out io.Writer) {
	scan := bufio.NewScanner(reader)
	for scan.Scan() {
		reply := directRejected
		if d.command(scan.Text()) {
			reply = directAccepted
		}
		if _, err := fmt.Fprintln(out, reply); err != nil {
			return
		}
	}
}
