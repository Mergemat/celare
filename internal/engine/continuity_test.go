package engine

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Mergemat/celare/internal/config"
	"github.com/Mergemat/celare/internal/node"
	"github.com/Mergemat/celare/internal/xrayconf"
	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
)

type flowTestDial func(context.Context, netip.AddrPort, bool) (net.Conn, error)

func (f flowTestDial) Dial(ctx context.Context, d netip.AddrPort, u bool) (net.Conn, error) {
	return f(ctx, d, u)
}

func flowConfig(t *testing.T, def config.Action, rules ...config.Rule) []byte {
	t.Helper()
	n, err := node.ParseLink("continuity://fixture@192.0.2.10:8443?udp=1&ports=1")
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := xrayconf.Config(xrayconf.Plan{Node: n, Default: def, Rules: rules, DNS: config.DefaultDNS, LogLevel: "none"})
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(cfg, []byte(n.Username)) || bytes.Contains(cfg, []byte(n.Address)) {
		t.Fatal("routing process received the gateway identity")
	}
	return cfg
}

// Use the real dispatcher and rule engine, without changing system routes.
func exchangeFlow(t *testing.T, e *Engine, dst xnet.Destination, want string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	c, err := core.Dial(ctx, e.instance, dst)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	done := make(chan string, 1)
	go func() {
		if _, err := c.Write([]byte("ping")); err != nil {
			done <- ""
			return
		}
		b := make([]byte, 48)
		n, _ := c.Read(b)
		done <- string(b[:n])
	}()
	select {
	case <-ctx.Done():
		t.Fatal("flow did not finish")
	case got := <-done:
		if got != want {
			t.Fatalf("%s: received %q, want %q", dst, got, want)
		}
	}
}

func TestContinuityRoutesAndBlocksBeforeDial(t *testing.T) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	local := l.Addr().(*net.TCPAddr)
	var localCount atomic.Int32
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			localCount.Add(1)
			c.SetDeadline(time.Now().Add(2 * time.Second))
			var req [4]byte
			if _, err := io.ReadFull(c, req[:]); err == nil {
				_, _ = c.Write([]byte("direct"))
			}
			c.Close()
		}
	}()
	var count atomic.Int32
	mock := flowTestDial(func(_ context.Context, dst netip.AddrPort, udp bool) (net.Conn, error) {
		count.Add(1)
		if dst.Addr().IsLoopback() {
			return nil, errors.New("deliberate handoff failure")
		}
		a, b := net.Pipe()
		go func() {
			defer b.Close()
			b.SetDeadline(time.Now().Add(2 * time.Second))
			var req [4]byte
			if _, err := io.ReadFull(b, req[:]); err == nil && string(req[:]) == "ping" {
				if udp {
					_, _ = b.Write([]byte("udp " + dst.String()))
				} else {
					_, _ = b.Write([]byte("tcp " + dst.String()))
				}
			}
		}()
		return a, nil
	})
	localDestination := xnet.TCPDestination(xnet.IPAddress(local.IP), xnet.Port(local.Port))
	cfg := flowConfig(t, config.Proxy,
		config.Rule{Action: config.Direct, IPs: []string{"127.0.0.1/32"}},
		config.Rule{Action: config.Block, Network: "udp", Port: "443"},
		config.Rule{Action: config.Block, Domains: []string{"full:blocked.invalid"}},
	)
	e, err := start(cfg, mock)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	exchangeFlow(t, e, localDestination, "direct")
	for _, ip := range []string{"203.0.113.2", "2001:db8::7"} {
		addr := xnet.ParseAddress(ip)
		exchangeFlow(t, e, xnet.UDPDestination(addr, 443), "")
		exchangeFlow(t, e, xnet.TCPDestination(addr, 443), "tcp "+net.JoinHostPort(ip, "443"))
		exchangeFlow(t, e, xnet.UDPDestination(addr, 123), "udp "+net.JoinHostPort(ip, "123"))
	}
	exchangeFlow(t, e, xnet.TCPDestination(xnet.DomainAddress("blocked.invalid"), 80), "")
	if count.Load() != 4 || localCount.Load() != 1 {
		t.Fatalf("private %d direct %d", count.Load(), localCount.Load())
	}
	// Even a working local destination must be inaccessible if the matching
	// policy selects a dead core, or if the isolated rendering lacks a core.
	for _, bridge := range []flowDialer{mock, nil} {
		e, err := start(flowConfig(t, config.Direct, config.Rule{Action: config.Proxy, IPs: []string{"127.0.0.1/32"}}), bridge)
		if err != nil {
			t.Fatal(err)
		}
		exchangeFlow(t, e, localDestination, "")
		e.Close()
	}
	if count.Load() != 5 || localCount.Load() != 1 {
		t.Fatalf("fallback detected: private %d direct %d", count.Load(), localCount.Load())
	}
}

func TestContinuityDatagramsAreDistinctAndPinned(t *testing.T) {
	dst := netip.MustParseAddrPort("203.0.113.2:5555")
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()
	left.SetDeadline(time.Now().Add(time.Second))
	right.SetDeadline(time.Now().Add(time.Second))
	writer := flowDatagrams{left, dst}
	message := func(s string) *buf.Buffer { b := buf.New(); b.WriteString(s); return b }
	result := make(chan error, 1)
	go func() { result <- writer.WriteMultiBuffer(buf.MultiBuffer{message("one"), message("two")}) }()
	for _, want := range []string{"one", "two"} {
		var b [12]byte
		n, err := right.Read(b[:])
		if err != nil || string(b[:n]) != want {
			t.Fatalf("datagram %q: %v", b[:n], err)
		}
	}
	if err := <-result; err != nil {
		t.Fatal(err)
	}
	msg := message("three")
	other := xnet.UDPDestination(xnet.ParseAddress("203.0.113.3"), 5555)
	msg.UDP = &other
	if err := writer.WriteMultiBuffer(buf.MultiBuffer{msg}); err == nil {
		t.Fatal("accepted another destination")
	}
	for _, bad := range []xnet.Destination{
		{}, xnet.TCPDestination(xnet.DomainAddress("no-host-resolver.invalid"), 80),
		xnet.UDPDestination(xnet.ParseAddress("1.1.1.1"), 53),
		xnet.TCPDestination(xnet.ParseAddress("1.1.1.1"), 0),
	} {
		if _, err := flowAddress(bad); err == nil {
			t.Error("accepted invalid flow")
		}
	}
}
