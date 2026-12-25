package system

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Mergemat/celare/internal/daemon"
	"github.com/Mergemat/celare/internal/netconf"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
)

// PacketProbe plays the application side of an isolated utun. It has no
// host network dialer. The child uses the same interface binding, credentials
// and gateway permission checks as a live connection.
type PacketProbe struct {
	flow     *flowProbe
	extended bool
	ctx      context.Context
	cancel   context.CancelFunc
	core     PacketEngine
	wire     *os.File
	stack    *stack.Stack
	nic      *channel.Endpoint
	workers  sync.WaitGroup
	once     sync.Once
}

func OpenPacketProbe(spec daemon.Spec, iface, dir string) (*PacketProbe, error) {
	return OpenPacketProbeContext(context.Background(), spec, iface, dir)
}

// OpenPacketProbeContext lets the owner cancel while an isolated core starts.
// After readiness the caller owns the probe and must still close it.
func OpenPacketProbeContext(ctx context.Context, spec daemon.Spec, iface, dir string) (*PacketProbe, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if os.Geteuid() == 0 {
		return nil, errors.New("run the continuity probe as the device owner")
	}
	plan, err := packetPlan(spec, spec.Node, &session{Interface: iface})
	if err != nil {
		return nil, err
	}
	if err := checkContinuityIdentity(dir, plan.Node, uint32(os.Geteuid()), time.Now()); err != nil {
		return nil, err
	}
	target, err := plan.coreCommand()
	if err != nil {
		return nil, err
	}
	return openPacketProbeCommand(ctx, plan, dir, target, nil)
}

func openPacketProbe(plan PacketPlan, dir, binary string, diagnostics io.Writer) (*PacketProbe, error) {
	return openPacketProbeContext(context.Background(), plan, dir, binary, diagnostics)
}

func openPacketProbeContext(startup context.Context, plan PacketPlan, dir, binary string, diagnostics io.Writer) (*PacketProbe, error) {
	return openPacketProbeCommand(startup, plan, dir, plan.scriptCommand(binary), diagnostics)
}

func openPacketProbeCommand(startup context.Context, plan PacketPlan, dir string, target coreCommand, diagnostics io.Writer) (*PacketProbe, error) {
	if plan.Node.Packet.Flow {
		return openFlowProbe(startup, plan, dir, target, diagnostics)
	}
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM, 0)
	if err != nil {
		return nil, err
	}
	for _, fd := range fds {
		unix.CloseOnExec(fd)
		if err := unix.SetNonblock(fd, true); err != nil {
			unix.Close(fds[0])
			unix.Close(fds[1])
			return nil, err
		}
	}
	child := os.NewFile(uintptr(fds[0]), "packet-child")
	wire := os.NewFile(uintptr(fds[1]), "packet-host")
	core, err := startPacketCommand(startup, plan, child, target, dir, nil, diagnostics)
	if err != nil {
		wire.Close()
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := stack.New(stack.Options{NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol}, TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol}})
	p := &PacketProbe{extended: plan.Node.Packet.Extended, ctx: ctx, cancel: cancel, core: core, wire: wire, stack: s, nic: channel.New(512, 1500, "")}
	if e := s.CreateNIC(1, p.nic); e != nil {
		p.Close()
		return nil, errors.New(e.String())
	}
	for _, local := range []string{"169.254.10.2/32", "fd00:ce1a::2/128"} {
		addr := netip.MustParsePrefix(local)
		proto := ipv4.ProtocolNumber
		if addr.Addr().Is6() {
			proto = ipv6.ProtocolNumber
		}
		if e := s.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: proto, AddressWithPrefix: addr}, stack.AddressProperties{}); e != nil {
			p.Close()
			return nil, errors.New(e.String())
		}
	}
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}, {Destination: header.IPv6EmptySubnet, NIC: 1}})
	p.workers.Go(func() { defer cancel(); p.receive() })
	p.workers.Go(func() { defer cancel(); p.send() })
	p.workers.Go(func() {
		select {
		case <-core.Done():
			cancel()
		case <-ctx.Done():
		}
		wire.Close()
	})
	return p, nil
}
func (p *PacketProbe) Close() error {
	p.once.Do(func() {
		p.cancel()
		if p.flow != nil {
			p.flow.close()
			p.core.Close()
			return
		}
		p.wire.Close()
		p.workers.Wait()
		p.stack.Destroy()
		p.nic.Close()
		p.core.Close()
	})
	return nil
}
func (p *PacketProbe) receive() {
	var b [1505]byte
	for {
		n, err := p.wire.Read(b[:])
		if err != nil {
			return
		}
		if n < 24 || n > 1504 {
			continue
		}
		proto := ipv4.ProtocolNumber
		family := binary.BigEndian.Uint32(b[:])
		if family == unix.AF_INET6 && b[4]>>4 == 6 && n >= 44 {
			proto = ipv6.ProtocolNumber
		} else if family != unix.AF_INET || b[4]>>4 != 4 {
			continue
		}
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(bytes.Clone(b[4:n]))})
		p.nic.InjectInbound(proto, pkt)
		pkt.DecRef()
	}
}
func (p *PacketProbe) send() {
	var b [1504]byte
	for {
		pkt := p.nic.ReadContext(p.ctx)
		if pkt == nil {
			return
		}
		v := pkt.ToView()
		pkt.DecRef()
		size := copy(b[4:], v.AsSlice())
		v.Release()
		family := uint32(unix.AF_INET)
		if b[4]>>4 == 6 {
			family = unix.AF_INET6
		}
		binary.BigEndian.PutUint32(b[:], family)
		for i := 0; ; i++ {
			n, err := p.wire.Write(b[:4+size])
			if n == 0 && errors.Is(err, unix.ENOBUFS) && i < 48 {
				if i < 8 {
					runtime.Gosched()
				} else {
					time.Sleep(time.Millisecond)
				}
				continue
			}
			if err != nil || n != 4+size {
				return
			}
			break
		}
	}
}
func (p *PacketProbe) dialIP(ctx context.Context, ip netip.Addr, port uint16) (net.Conn, error) {
	if p.flow != nil {
		return p.flow.dial(ctx, ip, port)
	}
	proto := ipv4.ProtocolNumber
	if ip.Is6() {
		proto = ipv6.ProtocolNumber
	}
	c, err := gonet.DialContextTCP(ctx, p.stack, tcpip.FullAddress{NIC: 1, Addr: ip, Port: port}, proto)
	if err != nil {
		return nil, err
	}
	return c, nil
}

func (p *PacketProbe) DialContext(parent context.Context, network, addr string) (net.Conn, error) {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	stop := context.AfterFunc(p.ctx, cancel)
	defer stop()
	host, port, err := net.SplitHostPort(addr)
	n, parseErr := strconv.ParseUint(port, 10, 16)
	if err != nil || network != "tcp" || parseErr != nil || n == 0 || n == 53 || strconv.FormatUint(n, 10) != port || !p.extended && n != 443 && n != 80 {
		return nil, errors.New("invalid or disabled continuity probe port")
	}
	target := uint16(n)
	if ip, e := netip.ParseAddr(host); e == nil {
		return p.dialIP(ctx, ip, target)
	}
	// A stream returned by Dial makes the Go resolver use DNS over TCP.
	resolver := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return p.dialIP(ctx, netip.MustParseAddr(netconf.TunnelDNS), 53)
	}}
	ips, err := resolver.LookupNetIP(ctx, "ip", strings.TrimSuffix(host, ".")+".")
	if err != nil {
		return nil, err
	}
	for _, ip := range ips {
		conn, e := p.dialIP(ctx, ip.Unmap(), target)
		if e == nil {
			return conn, nil
		}
		err = e
	}
	if err == nil {
		err = io.EOF
	}
	return nil, err
}
