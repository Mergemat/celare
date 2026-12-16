package engine

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"

	"github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/signal"
	"github.com/xtls/xray-core/common/task"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/proxy/freedom"
	"github.com/xtls/xray-core/transport/internet"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/emptypb"
)

// The routing child has one private channel to the device owner's core.
// No machine-wide dialer hook, local listener or certificate is needed.
type flowDialer interface {
	Dial(context.Context, netip.AddrPort, bool) (net.Conn, error)
}
type flowKey struct{}
type continuityOutbound struct {
	flows  flowDialer
	policy *policy.Instance
}

const continuityType = "celare.private.Continuity"

func init() {
	// Register a stateless creator once, before any engine instances exist.
	// The descriptor belongs to a single instance and never enters JSON.
	core.ProxyOutbounds[continuityType] = core.ProxyOutboundCreator{
		NewConfig: func() proto.Message { return new(emptypb.Empty) },
		Build: func(ctx context.Context, _ proto.Message, deps proxy.Dependencies) (proxy.Outbound, error) {
			d, ok := ctx.Value(flowKey{}).(flowDialer)
			if !ok || d == nil {
				return nil, errors.New("missing private Continuity channel")
			}
			return &continuityOutbound{flows: d, policy: deps.Policy}, nil
		},
	}
}

// Replace only the proxy placeholder. Other outbounds, their ordering,
// DNS tags and the rule table stay exactly as Celare rendered them.
func attachContinuity(cfg *core.Config) error {
	var target *serial.TypedMessage
	for _, out := range cfg.Outbound {
		if out.Tag != "proxy" {
			continue
		}
		msg := out.ProxySettings
		if target != nil || msg == nil || msg.Type != serial.GetMessageType((*freedom.Config)(nil)) {
			return errors.New("unexpected Continuity outbound")
		}
		var deny freedom.Config
		if err := proto.Unmarshal(msg.Value, &deny); err != nil || len(deny.Firewall) != 1 || deny.Firewall[0].Action != freedom.RuleAction_Block {
			return errors.New("missing deny-all Continuity placeholder")
		}
		target = msg
	}
	if target == nil {
		return errors.New("missing Continuity outbound")
	}
	target.Type, target.Value = continuityType, nil
	return nil
}

func flowAddress(dst xnet.Destination) (netip.AddrPort, error) {
	// Route-only sniffing keeps the address that the application connected
	// to. A domain here must never fall back to the system resolver.
	if dst.Address == nil || !dst.Address.Family().IsIP() || dst.Network != xnet.Network_TCP && dst.Network != xnet.Network_UDP || dst.Port == 0 || dst.Port == 53 {
		return netip.AddrPort{}, errors.New("expected a routed IP flow")
	}
	ip, ok := netip.AddrFromSlice(dst.Address.IP())
	if !ok || ip.Is4In6() {
		return netip.AddrPort{}, errors.New("invalid routed IP")
	}
	return netip.AddrPortFrom(ip, uint16(dst.Port)), nil
}

// Process deliberately ignores the system dialer. A rejected or broken
// Continuity flow fails here, including when a direct route would work.
func (o *continuityOutbound) Process(ctx context.Context, link *buf.Link, _ internet.Dialer) error {
	out := session.OutboundsFromContext(ctx)
	if len(out) == 0 || out[len(out)-1] == nil {
		return errors.New("missing routed destination")
	}
	hop := out[len(out)-1]
	hop.Name = "continuity"
	dst, err := flowAddress(hop.Target)
	if err != nil {
		return err
	}
	udp := hop.Target.Network == xnet.Network_UDP
	conn, err := o.flows.Dial(ctx, dst, udp)
	if err != nil {
		return err
	}
	defer conn.Close()
	timeouts := o.policy.ForLevel(0).Timeouts
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	timer := signal.CancelAfterInactivity(ctx, cancel, timeouts.ConnectionIdle)
	copyUp := func() error {
		defer timer.SetTimeout(timeouts.DownlinkOnly)
		if udp {
			return buf.Copy(link.Reader, flowDatagrams{conn, dst}, buf.UpdateActivity(timer))
		}
		if err := buf.Copy(link.Reader, buf.NewWriter(conn), buf.UpdateActivity(timer)); err != nil {
			return err
		}
		if c, ok := conn.(interface{ CloseWrite() error }); ok {
			return c.CloseWrite()
		}
		return nil
	}
	copyDown := func() error {
		defer timer.SetTimeout(timeouts.UplinkOnly)
		var reader buf.Reader
		if udp {
			reader = buf.NewPacketReader(conn)
		} else {
			reader = buf.NewReader(conn)
		}
		return buf.Copy(reader, link.Writer, buf.UpdateActivity(timer))
	}
	return task.Run(ctx, copyUp, task.OnSuccess(copyDown, task.Close(link.Writer)))
}

// UDP transfers exactly one message per buffer, never a stream of coalesced
// payloads. A different destination must first go through routing again.
type flowDatagrams struct {
	conn net.Conn
	dst  netip.AddrPort
}

func (w flowDatagrams) WriteMultiBuffer(batch buf.MultiBuffer) error {
	defer buf.ReleaseMulti(batch)
	for _, b := range batch {
		if b.UDP != nil {
			if dst, err := flowAddress(*b.UDP); err != nil || b.UDP.Network != xnet.Network_UDP || dst != w.dst {
				return errors.New("Continuity datagram destination changed")
			}
		}
		if n, err := w.conn.Write(b.Bytes()); err != nil {
			return err
		} else if n != int(b.Len()) {
			return io.ErrShortWrite
		}
	}
	return nil
}
