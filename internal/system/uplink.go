package system

import (
	"slices"
	"strings"

	"github.com/Mergemat/celare/internal/netconf"
	"github.com/Mergemat/celare/internal/node"
)

// UplinkChange identifies a route change for one running session. Its zero
// value means that there is no usable evidence of a change.
type UplinkChange struct {
	session *session
	next    netconf.Route
	address string
	// Identify Celare's scopes that survived a handoff, and the current
	// defaults missing from the system, in IPv4 then IPv6 order.
	present [2]RouteSpec
	want    [2]RouteSpec
	repair  bool
	missing bool // Only direct traffic has a route on the bound interface.
}

// Ready evaluates the polling policy. A change on the same interface
// needs two matching observations for the same session. The watcher can
// require a second sample for faster interface notifications too.
func (c UplinkChange) Ready(previous UplinkChange) bool {
	return c.session != nil && (c.session.Interface != c.next.Interface || c == previous)
}

// UplinkChange compares the route used at Start with the one a fresh Start
// would choose. Reuse pinned addresses so a poll never triggers DNS.
func (t *Tunnel) UplinkChange(n node.Node) UplinkChange {
	change, _ := t.PollUplink(n)
	return change
}

// RouteStatus describes only the local default route to the saved IP
// families. It makes no claim about a working internet connection.
type RouteStatus uint8

const (
	RouteUnknown RouteStatus = iota
	RoutePresent
	RouteMissing
)

// PollUplink shares the same route snapshot between recovery and history.
// A missing route is worth reporting even when there is nowhere to move.
func (t *Tunnel) PollUplink(n node.Node) (UplinkChange, RouteStatus) {
	t.mu.Lock()
	s := t.session
	if s == nil {
		t.mu.Unlock()
		return UplinkChange{}, RouteUnknown
	}
	snapshot := *s
	snapshot.ScopedRoutes = slices.Clone(s.ScopedRoutes)
	t.mu.Unlock()
	routes, err := t.routes()
	if err != nil {
		return UplinkChange{}, RouteUnknown
	}
	plan, changed := observeUplink(snapshot, n, routes)
	status := RoutePresent
	if plan.next == (netconf.Route{}) || plan.missing {
		status = RouteMissing
	}
	if !changed {
		return UplinkChange{}, status
	}
	plan.session = s
	return plan, status
}

// No physical defaults means no repair. One family can still carry
// direct traffic while the pinned gateway's family is unavailable.
func observeUplink(s session, n node.Node, routes []netconf.Route) (UplinkChange, bool) {
	bound, owned := routeIdentity(s.uplink), s.ScopedRoutes
	// Defaults we installed can survive a network change. Only the
	// remaining routes are evidence of a usable network.
	var change UplinkChange
	routes = slices.DeleteFunc(slices.Clone(routes), func(r netconf.Route) bool {
		if r.Interface == s.Tun || r.Interface == "" || r.Gateway == "" {
			return true
		}
		for _, spec := range owned {
			if ownsScope(spec, r) {
				change.present[scopeIndex(spec)] = spec
				return true
			}
		}
		return false
	})
	if _, ok := netconf.PhysicalDefault(routes); !ok {
		return UplinkChange{}, false
	}
	if n.Protocol != node.Continuity {
		n.Address = s.Address
	}
	selected, next, err := chooseUplink(n, s.otherFamily, routes, s.Tun)
	if err != nil {
		// A single-family endpoint may be unreachable while direct rules
		// still need an updated scoped default on the same device. Keep
		// the endpoint and report it missing until its own family returns.
		if n.Protocol != node.Continuity || n.Packet.Alternate != "" || err != ErrNoIPv4Route && err != ErrNoIPv6Route {
			return UplinkChange{}, false
		}
		other, ok := netconf.Upstream(routes, s.Tun, !bound.IPv6)
		if !ok || other.Interface != bound.Interface || other.Index != bound.Index {
			return UplinkChange{}, false
		}
		change.missing = true
		next, selected.Address = bound, s.Address
	}
	change.next, change.address = routeIdentity(next), selected.Address
	changed := change.next != bound
	if n.Protocol == node.Continuity && bound.Index > 0 && next.Index == bound.Index &&
		next.Interface == bound.Interface && netconf.IsPhysical(next.Interface) {
		change.repair = true
		for _, spec := range MissingScopedDefaults(routes, next.Interface) {
			i := scopeIndex(spec)
			if prev := change.present[i]; prev != (RouteSpec{}) && gateway(prev.Gateway) == gateway(spec.Gateway) {
				spec = prev
			}
			change.want[i] = spec
		}
		// An owned route may disappear on wake or be replaced by macOS.
		// A family unused by the gateway may still carry direct traffic.
		changed = changed || change.present != change.want
		for _, spec := range owned {
			changed = changed || change.present[scopeIndex(spec)] != spec
		}
	}
	return change, changed
}

// A link-local zone can be missing on the scoped copy of the same route.
// The interface already identifies the link.
func gateway(s string) string {
	ip, _, _ := strings.Cut(s, "%")
	return ip
}

func routeIdentity(r netconf.Route) netconf.Route {
	r.Gateway = gateway(r.Gateway)
	r.Scoped = false
	return r
}
