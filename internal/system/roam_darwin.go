package system

import (
	"errors"
	"net/netip"
	"slices"
	"strconv"
	"time"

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
// to the interface index. A new path on that same device needs fresh
// managed transports but no replacement utun, resolver or routing child.
func (t *Tunnel) RepairUplink(n node.Node, change UplinkChange) bool {
	if t.InspectCapture == nil {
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
	next.ScopedRoutes = slices.Clone(s.ScopedRoutes)
	t.mu.Unlock()
	if next.rebind != nil && (next.uncertain || !change.repair || hasDeferredScopes(next)) {
		return t.moveUplink(n, change, next)
	}
	if !change.repair {
		return false
	}
	// A failed repair of a secondary family must not postpone an
	// authenticated move if the primary route subsequently disappears.
	retry := next.retryAfter
	if !change.refresh {
		retry = next.scopeRetryAfter
	}
	if next.rebind != nil && time.Now().Before(retry) {
		return true
	}
	// A managed session must retain capture even when the only
	// change is a secondary family returning to the same interface.
	return t.repairScopes(n, change, next) || next.rebind != nil
}

func (t *Tunnel) repairScopes(n node.Node, change UplinkChange, next session) bool {
	s := change.session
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
			s.Address, s.uplink, s.source = next.Address, next.uplink, next.source
			s.scopeRetryAfter = time.Time{}
			if !change.missing {
				s.rejectedSince = time.Time{}
			}
			if change.refresh {
				s.refreshPending = false
				s.retryAfter = time.Time{}
			}
		} else if next.rebind != nil {
			retry := time.Now().Add(5 * time.Second)
			if change.refresh {
				s.uncertain = next.uncertain
				s.retryAfter = retry
			} else {
				s.scopeRetryAfter = retry
			}
			if s.rejectedSince.IsZero() {
				s.rejectedSince = time.Now()
			}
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
	next.refreshPending, next.missingConfirmed = false, false
	if change.refresh || change.source.IsValid() {
		next.source = change.source
	}
	verified, changed := t.observeUplink(next, n, routes)
	if verified.next == (netconf.Route{}) {
		// A second disassociation can leave no defaults while the
		// interface comes back. Keep the tunnel and the old endpoint.
		// Each mutation above already recorded its actual ownership.
		return true
	}
	if changed || !verified.repair || verified.address != change.address || verified.next != change.next {
		return false
	}
	if !journal(owned) {
		return false
	}
	if change.refresh {
		// The direct router remains bound to this exact name and index. The
		// scoped defaults must follow the kernel even when CT rejects the
		// move. Never restore a stale gateway or restart the capture stack.
		verify := func() bool {
			if t.VerifyCapture() != nil {
				return false
			}
			routes, err := t.routes()
			if err != nil {
				return false
			}
			return change.matches(t.observeUplink(next, n, routes))
		}
		if !validRebindTarget(change.next.Interface, change.next.Index, change.address) || verified.missing || verified.source != change.source {
			return true
		}
		err := next.rebind.Rebind(change.next.Interface, change.next.Index, netip.MustParseAddr(change.address).String(), verify)
		if err != nil {
			next.uncertain = errors.Is(err, errRebindUncertain) || errors.Is(err, errRebindControl)
			return true
		}
	}
	commit = true
	t.logf("updated the uplink without restarting the tunnel")
	return true
}
