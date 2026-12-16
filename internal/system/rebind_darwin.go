package system

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/Mergemat/celare/internal/netconf"
	"github.com/Mergemat/celare/internal/node"
)

var (
	errRebindControl   = errors.New("Continuity control channel unavailable")
	errRebindRejected  = errors.New("Continuity declined the uplink change")
	errRebindUncertain = errors.New("Continuity uplink commit was not acknowledged")
)

// Rebind is optional. A v1 core exits on unknown commands. A v2 core
// authenticates the proposed uplink while serving the old one, then
// calls verify immediately before its bounded, local commit.
type uplinkController interface {
	CanRebind() bool
	Rebind(iface string, index int, preferred string, verify func() bool) error
}

type directController interface{ DirectCommand(string) (bool, error) }

func controllerFor(core PacketEngine) uplinkController {
	if r, ok := core.(*routedPacket); ok {
		core = r.core
	}
	if c, ok := core.(uplinkController); ok && c.CanRebind() {
		return c
	}
	return nil
}

func validRebindTarget(iface string, index int, address string) bool {
	ip, err := netip.ParseAddr(address)
	if index <= 0 || !netconf.IsPhysical(iface) || len(iface) > 15 || err != nil || ip.Zone() != "" || ip.Is4In6() {
		return false
	}
	for _, r := range iface {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.') {
			return false
		}
	}
	return true
}

func hasDeferredScopes(s session) bool {
	for _, spec := range s.ScopedRoutes {
		if spec.Interface != s.Interface || spec.Index != s.uplink.Index {
			return true
		}
	}
	return false
}

// Called only under the daemon's operation lock. Keep split routes, DNS,
// the app stack and the original bound defaults through authentication.
// A refusal is handled here, never by falling through to Stop and Start.
func (t *Tunnel) moveUplink(n node.Node, c UplinkChange, s session) bool {
	if s.uncertain || time.Now().Before(s.retryAfter) {
		return true
	}
	if n.Protocol != node.Continuity || !netconf.IsPhysical(s.Interface) || s.uplink.Index <= 0 {
		return false
	}
	if t.VerifyCapture() != nil || t.UplinkChange(n) != c {
		return true
	}

	// Keep at most two families on each of the old and new devices.
	// Retry leftover deletions before adding on any third interface.
	cleanup := hasDeferredScopes(s)
	previous := slices.Clone(s.ScopedRoutes)
	committed := false
	keepBoth := false
	defer func() {
		if !keepBoth {
			for i, spec := range slices.Backward(s.ScopedRoutes) {
				if spec.Interface == s.Interface && spec.Index == s.uplink.Index {
					continue
				}
				if t.changeRoute(false, spec) == nil {
					s.ScopedRoutes = slices.Delete(s.ScopedRoutes, i, i+1)
				}
			}
		}
		if t.writeRestore(&s) != nil {
			t.logf("could not narrow the uplink recovery record")
		}
		// Route writes also generate watcher notifications. Do not let a
		// rejected endpoint create an authentication loop on its own.
		s.retryAfter = time.Time{}
		if !committed && !cleanup || hasDeferredScopes(s) {
			s.retryAfter = time.Now().Add(5 * time.Second)
			t.logf("kept the running tunnel after an incomplete uplink change")
		}
		t.mu.Lock()
		defer t.mu.Unlock()
		live := c.session
		live.ScopedRoutes = s.ScopedRoutes
		live.uncertain, live.retryAfter = s.uncertain, s.retryAfter
		if committed {
			live.rejectedSince = time.Time{}
			live.refreshPending = false
			live.source = c.source
		} else if !cleanup && live.rejectedSince.IsZero() {
			live.rejectedSince = time.Now()
		}
		live.Interface, live.Address, live.uplink = s.Interface, s.Address, s.uplink
	}()
	if cleanup || !validRebindTarget(c.next.Interface, c.next.Index, c.address) {
		return true
	}
	for _, spec := range c.want {
		if spec == (RouteSpec{}) {
			continue
		}
		if spec.Index != c.next.Index || spec.Interface != c.next.Interface {
			return true
		}
		s.ScopedRoutes = append(s.ScopedRoutes, spec)
		if t.writeRestore(&s) != nil {
			s.ScopedRoutes = s.ScopedRoutes[:len(s.ScopedRoutes)-1]
			return true
		}
		if err := t.changeRoute(true, spec); err != nil {
			if !errors.Is(err, errRouteUnconfirmed) {
				s.ScopedRoutes = s.ScopedRoutes[:len(s.ScopedRoutes)-1]
			}
			return true
		}
	}
	var retain int
	verify := func() bool {
		if t.VerifyCapture() != nil {
			return false
		}
		routes, err := t.routes()
		if err != nil {
			return false
		}
		// An old scope can outlive its default route. It must not masquerade
		// as a working network or shadow the other pinned IP family.
		routes = slices.DeleteFunc(slices.Clone(routes), func(r netconf.Route) bool {
			return slices.ContainsFunc(previous, func(spec RouteSpec) bool { return ownsScope(spec, r) })
		})
		// An existing direct TCP stream may retain its original device
		// only with an independently installed scoped route to the same
		// gateway. The child also checks the local address and interface.
		retain = 0
		if s.direct != nil && slices.ContainsFunc(routes, func(r netconf.Route) bool { return r.Scoped && routeIdentity(r) == routeIdentity(s.uplink) }) {
			retain = 4
			if s.uplink.IPv6 {
				retain = 6
			}
		}
		target := s
		target.Interface, target.Address, target.uplink = c.next.Interface, c.address, c.next
		target.source, target.refreshPending, target.missingConfirmed = c.source, false, false
		target.ScopedRoutes = target.ScopedRoutes[len(previous):]
		return c.matches(t.observeUplink(target, n, routes))
	}
	if !verify() {
		return true
	}
	staged := false
	err := s.rebind.Rebind(c.next.Interface, c.next.Index, netip.MustParseAddr(c.address).String(), func() bool {
		// Stage the router only after CT authenticates the new path. Keep
		// new direct dials suspended across the two local commits.
		if s.direct != nil {
			ok, e := s.direct.DirectCommand(fmt.Sprintf("prepare %s %d", c.next.Interface, c.next.Index))
			if e != nil {
				s.uncertain = true
				return false
			}
			if !ok {
				return false
			}
			staged = true
		}
		return verify()
	})
	if errors.Is(err, errRebindControl) {
		s.uncertain = true
	}
	if errors.Is(err, errRebindUncertain) {
		keepBoth, s.uncertain = true, true
		return true
	}
	// Record the known proxy binding even if the router subsequently
	// fails to confirm its decision. A lost router commit can mean either
	// binding. Keep both recovery records and forbid further moves.
	if err == nil {
		committed = true
		s.Interface, s.Address, s.uplink = c.next.Interface, c.address, c.next
	}
	if staged {
		command := "abort"
		if err == nil {
			command = fmt.Sprintf("commit %d", retain)
		}
		if ok, e := s.direct.DirectCommand(command); !ok || e != nil {
			keepBoth, s.uncertain = committed, true
			return true
		}
	}
	return true
}
