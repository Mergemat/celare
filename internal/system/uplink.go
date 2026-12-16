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
}

// Ready keeps interface moves immediate. A gateway or address-family change
// on the same device needs two matching polls for the same session.
func (c UplinkChange) Ready(previous UplinkChange) bool {
	return c.session != nil && (c.session.Interface != c.next.Interface || c == previous)
}

// UplinkChange compares the route used at Start with the one a fresh Start
// would choose. Reuse pinned addresses so a poll never triggers DNS.
func (t *Tunnel) UplinkChange(n node.Node) UplinkChange {
	t.mu.Lock()
	s := t.session
	t.mu.Unlock()
	if s == nil {
		return UplinkChange{}
	}
	routes, err := t.routes()
	if err != nil {
		return UplinkChange{}
	}
	// During a handoff our scoped defaults may outlive the real uplink.
	// Stop removes those before the next Start selects an address family.
	routes = slices.DeleteFunc(slices.Clone(routes), func(r netconf.Route) bool {
		if r.Interface == s.Tun || r.Interface == "" || r.Gateway == "" {
			return true
		}
		return r.Scoped && slices.ContainsFunc(s.ScopedRoutes, func(own RouteSpec) bool {
			return own.Interface == r.Interface && own.Prefix.Addr().Is6() == r.IPv6 &&
				(own.Gateway == "" || gateway(own.Gateway) == gateway(r.Gateway))
		})
	})
	if _, ok := netconf.PhysicalDefault(routes); !ok {
		return UplinkChange{}
	}
	if n.Protocol != node.Continuity {
		n.Address = s.Address
	}
	_, next, err := chooseUplink(n, s.otherFamily, routes, s.Tun)
	if err != nil {
		return UplinkChange{}
	}
	next, bound := routeIdentity(next), routeIdentity(s.uplink)
	if next == bound {
		return UplinkChange{}
	}
	return UplinkChange{session: s, next: next}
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
