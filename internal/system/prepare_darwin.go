package system

import (
	"context"
	"errors"
	"maps"

	"github.com/Mergemat/celare/internal/daemon"
	"github.com/Mergemat/celare/internal/netconf"
	"github.com/Mergemat/celare/internal/node"
	"github.com/Mergemat/celare/internal/packetstats"
)

var errUplinkChanged = errors.New("Continuity network changed during connection. Try again")

// PrepareSwitch authenticates shared routing before an explicit change.
// Packet-only sessions need a real device and use the ordinary launch path.
func (t *Tunnel) PrepareSwitch(configDir string, owner int, stats *packetstats.History, router StartRouter) func(context.Context, daemon.Spec) (*daemon.Prepared, error) {
	return func(ctx context.Context, s daemon.Spec) (*daemon.Prepared, error) {
		return t.prepare(s, func(plan PacketPlan) (*preparedRouted, error) {
			before, err := servicePair(configDir, plan.Node, owner)
			if err != nil {
				return nil, err
			}
			cred, err := packetCredential(owner)
			if err != nil {
				return nil, err
			}
			p, err := prepareRoutedPacket(ctx, plan, corePath, configDir, cred, stats.Writer(), router)
			if err != nil {
				return nil, err
			}
			p.recheck = func() error {
				after, err := servicePair(configDir, plan.Node, owner)
				if err != nil {
					return err
				}
				if before != after {
					return errors.New("Continuity pairing changed during connection. Try again")
				}
				return nil
			}
			return p, nil
		})
	}
}

func (t *Tunnel) prepare(s daemon.Spec, launch func(PacketPlan) (*preparedRouted, error)) (*daemon.Prepared, error) {
	if s.Node.Protocol != node.Continuity {
		return nil, nil
	}
	n, up, err := t.ResolveUpstream(s.Node, t.TunName())
	if err != nil {
		return nil, err
	}
	// Validate routing without reserving an interface. Start computes the
	// actual TUN name and routing configuration again after Stop.
	ifaces, err := t.interfaceNames()
	if err != nil {
		return nil, err
	}
	plan, err := packetPlan(s, n, &session{Tun: netconf.FreeTunName(ifaces), Interface: up.Interface, uplink: up})
	if err != nil || len(plan.routing) == 0 {
		return nil, err
	}
	// coreConfig contains only scalar values. Compare the exact inputs
	// consumed by the core, including the uplink, both IPs and DNS.
	want := plan.coreConfig("")
	p, err := launch(plan)
	if err != nil {
		return nil, err
	}
	// The handshake can span a network change. Check again before Stop,
	// including a different default gateway on the very same interface.
	current, route, err := t.ResolveUpstream(s.Node, t.TunName())
	if err != nil {
		p.discard()
		return nil, err
	}
	if current.Address != n.Address || current.Packet.Alternate != n.Packet.Alternate || routeIdentity(route) != routeIdentity(up) {
		p.discard()
		return nil, errUplinkChanged
	}
	if err := p.ready(); err != nil {
		p.discard()
		return nil, err
	}
	return &daemon.Prepared{
		Discard: p.discard,
		Start: func() error {
			// Release any unclaimed resources before an ordinary rollback.
			defer p.discard()
			return t.start(s, func(actual PacketPlan) (PacketEngine, error) {
				if up.Index != actual.interfaceIndex || !maps.Equal(want, actual.coreConfig("")) {
					return nil, errUplinkChanged
				}
				return p.attach(actual)
			})
		},
	}, nil
}
