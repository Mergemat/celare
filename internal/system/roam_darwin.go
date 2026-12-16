package system

import (
	"errors"
	"slices"
	"strconv"

	"github.com/Mergemat/celare/internal/netconf"
	"github.com/Mergemat/celare/internal/node"
)

func scopeIndex(spec RouteSpec) int {
	if spec.Prefix.Addr().Is6() {
		return 1
	}
	return 0
}

func ownsScope(spec RouteSpec, r netconf.Route) bool {
	if !r.Scoped || spec.Index > 0 && spec.Index != r.Index || spec.Interface != r.Interface || spec.Prefix.Addr().Is6() != r.IPv6 {
		return false
	}
	if spec.Gateway == "" {
		return r.Gateway == r.Interface || spec.Index > 0 && r.Gateway == "link#"+strconv.Itoa(spec.Index)
	}
	return gateway(spec.Gateway) == gateway(r.Gateway)
}

// RepairUplink runs only after the watcher has confirmed the observation
// again under the daemon operation lock. Both children bind their sockets
// to the interface index. A new gateway on that interface does not require
// another utun, a resolver change or a new Continuity session.
func (t *Tunnel) RepairUplink(n node.Node, change UplinkChange) bool {
	if !change.repair || t.InspectCapture == nil {
		return false
	}
	t.mu.Lock()
	s := t.session
	if s == nil || s != change.session {
		t.mu.Unlock()
		return false
	}
	// Journal an independent copy. Publish the actual ownership even
	// when repair fails, so Stop can unwind exactly what remains.
	next := *s
	t.mu.Unlock()
	if t.VerifyCapture() != nil {
		return false
	}
	if t.UplinkChange(n) != change {
		// No changes yet. Let the watcher debounce the new observation.
		return true
	}
	var owned []RouteSpec
	for _, spec := range change.present {
		if spec != (RouteSpec{}) {
			owned = append(owned, spec)
		}
	}
	commit := false
	defer func() {
		t.mu.Lock()
		defer t.mu.Unlock()
		s.ScopedRoutes = owned
		if commit {
			s.Address, s.uplink = next.Address, next.uplink
		}
	}()
	journal := func(specs []RouteSpec) bool {
		next.ScopedRoutes = specs
		return t.writeRestore(&next) == nil
	}
	// Drop ownership of vanished or system-replaced routes before any
	// attempt to recreate them. Never remove a different scoped default.
	if !slices.Equal(owned, next.ScopedRoutes) && !journal(owned) {
		return false
	}
	for i, old := range change.present {
		want := change.want[i]
		if old == want {
			continue
		}
		if old != (RouteSpec{}) {
			if t.changeRoute(false, old) != nil {
				return false
			}
			pos := slices.Index(owned, old)
			owned = slices.Delete(owned, pos, pos+1)
			if !journal(owned) {
				return false
			}
		}
		if want != (RouteSpec{}) {
			planned := append(slices.Clone(owned), want)
			if !journal(planned) {
				return false
			}
			if err := t.changeRoute(true, want); err != nil {
				if errors.Is(err, errRouteUnconfirmed) {
					owned = planned
				} else {
					journal(owned)
				}
				return false
			}
			owned = planned
		}
	}
	// Confirm the bound routes actually exist as well as the split
	// routes and resolver. An engine exit falls back to normal recovery.
	routes, err := t.routes()
	if err != nil || t.VerifyCapture() != nil {
		return false
	}
	next.Address, next.uplink, next.ScopedRoutes = change.address, change.next, owned
	verified, changed := observeUplink(next, n, routes)
	if verified.next == (netconf.Route{}) {
		// A second disassociation can leave no defaults while the
		// interface comes back. Keep the tunnel and the old endpoint.
		// Each mutation above already recorded its actual ownership.
		return true
	}
	if changed || !verified.repair || verified.address != change.address {
		return false
	}
	if !journal(owned) {
		return false
	}
	commit = true
	t.logf("updated the uplink on %s without restarting the tunnel", next.Interface)
	return true
}
