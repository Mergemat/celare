package system

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"time"

	"github.com/Mergemat/celare/internal/flowbridge"
	"github.com/Mergemat/celare/internal/netconf"
)

// Share the live socket interface. The isolated probe cannot use macOS DNS,
// proxy environment variables, or a direct network dialer.
type flowProbe struct {
	bridge   *flowbridge.Client
	resolver netip.AddrPort
	doh      *http.Transport
	ctx      context.Context
}

func openFlowProbe(startup context.Context, plan PacketPlan, dir string, target coreCommand, diagnostics io.Writer) (*PacketProbe, error) {
	ip, err := netip.ParseAddr(plan.DNS)
	if err != nil || !validPacketResolverIP(ip) {
		return nil, errors.New("invalid probe resolver")
	}
	host, child, err := flowbridge.Pair()
	if err != nil {
		return nil, err
	}
	bridge, err := flowbridge.New(host)
	if err != nil {
		child.Close()
		return nil, err
	}
	core, err := startPacketCommand(startup, plan, child, target, dir, nil, diagnostics)
	if err != nil {
		bridge.Close()
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	f := &flowProbe{bridge: bridge, resolver: netip.AddrPortFrom(ip, 443), ctx: ctx}
	f.doh = &http.Transport{
		ForceAttemptHTTP2:      true,
		MaxConnsPerHost:        2,
		IdleConnTimeout:        30 * time.Second,
		DisableCompression:     true,
		MaxResponseHeaderBytes: 16384,
		TLSHandshakeTimeout:    7 * time.Second,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if addr != f.resolver.String() || network != "tcp" {
				return nil, errors.New("unexpected probe resolver")
			}
			return f.bridge.Dial(ctx, f.resolver, false)
		}}
	go func() {
		select {
		case <-core.Done():
			cancel()
		case <-ctx.Done():
		}
	}()
	// Pre-warm the DoH HTTP/2 connection during Open so latency probes measure
	// one target request (comparable to Xray) instead of two cold TLS handshakes.
	f.warmDoH(startup)
	return &PacketProbe{flow: f, core: core, ctx: ctx, cancel: cancel, extended: plan.Node.Packet.Extended}, nil
}

// warmDoH establishes and caches the HTTP/2 connection to the DoH resolver
// using a minimal root NS query. Failures are ignored so offline fixtures work.
func (f *flowProbe) warmDoH(parent context.Context) {
	ctx, cancel := context.WithTimeout(parent, 2*time.Second)
	defer cancel()
	// Minimal RFC 1035 DNS query: ID=0x0001, RD=1, QDCOUNT=1, QNAME=".", QTYPE=NS(2), QCLASS=IN(1).
	query := []byte{0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x01}
	const mime = "application/dns-message"
	req, err := http.NewRequestWithContext(ctx, "POST", "https://"+f.resolver.String()+"/dns-query", bytes.NewReader(query))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", mime)
	req.Header.Set("Accept", mime)
	resp, err := f.doh.RoundTrip(req)
	if err != nil {
		return
	}
	io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	resp.Body.Close()
}

func (f *flowProbe) close() {
	f.doh.CloseIdleConnections()
	f.bridge.Close()
}

func (f *flowProbe) dial(ctx context.Context, ip netip.Addr, port uint16) (net.Conn, error) {
	if port != 53 {
		return f.bridge.Dial(ctx, netip.AddrPortFrom(ip, port), false)
	}
	if ip.String() != netconf.TunnelDNS {
		return nil, errors.New("invalid virtual resolver address")
	}
	local, remote := net.Pipe()
	go f.resolve(ctx, remote)
	return local, nil
}

// Translate one length-prefixed DNS query to DoH. The Go resolver checks
// the transaction ID, question and response before using any addresses.
func (f *flowProbe) resolve(parent context.Context, c net.Conn) {
	defer c.Close()
	ctx, cancel := context.WithTimeout(parent, 8*time.Second)
	defer cancel()
	stop := context.AfterFunc(f.ctx, cancel)
	defer stop()
	interrupt := context.AfterFunc(ctx, func() { c.Close() })
	defer interrupt()
	var size [2]byte
	if _, err := io.ReadFull(c, size[:]); err != nil {
		return
	}
	query := make([]byte, binary.BigEndian.Uint16(size[:]))
	if _, err := io.ReadFull(c, query); err != nil || len(query) < 12 {
		return
	}
	req, err := http.NewRequestWithContext(ctx, "POST", "https://"+f.resolver.String()+"/dns-query", bytes.NewReader(query))
	if err != nil {
		return
	}
	const mime = "application/dns-message"
	req.Header.Set("Content-Type", mime)
	req.Header.Set("Accept", mime)
	resp, err := f.doh.RoundTrip(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != mime {
		return
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 65536))
	if err != nil || len(b) < 12 || len(b) > 65535 {
		return
	}
	c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(b))), b...))
}
