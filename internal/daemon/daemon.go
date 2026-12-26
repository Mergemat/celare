// Package daemon owns the tunnel's lifecycle. Every change to it is a
// Change with an id. A change can be provisional: unless it is confirmed
// in time, or if a probe through the new tunnel fails, the daemon puts
// the previous tunnel back by itself. That is what lets an agent switch
// nodes over the very connection it is using without stranding itself.
package daemon

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/Mergemat/celare/internal/config"
	"github.com/Mergemat/celare/internal/library"
	"github.com/Mergemat/celare/internal/node"
)

// Spec is a fully resolved tunnel: a node plus the policy from
// config.toml at the time. Reverting restores a Spec exactly, even if
// config.toml has been edited since.
type Spec struct {
	NodeName   string
	Node       node.Node
	FullTunnel bool
	Default    config.Action
	Rules      []config.Rule
	DNS        []string
}

// SpecFor resolves routing once, from the same configuration as the entry.
// The daemon and isolated probes use this snapshot without editing config.toml.
func SpecFor(cfg config.Config, e library.Entry) Spec {
	s := Spec{NodeName: e.Name, Node: e.Node, Default: cfg.Default, Rules: cfg.Rules, DNS: cfg.DNS}
	if s.Default == "" {
		s.Default = config.Proxy
	}
	if e.FullTunnel && e.Source == "config" && e.Node.Protocol == node.Continuity {
		s.FullTunnel = true
		s.Default, s.Rules = config.Proxy, nil
		s.DNS = append([]string(nil), config.DefaultDNS...)
	}
	if e.Node.Packet.Flow && e.Node.Packet.DNS != "" && e.Node.Protocol == node.Continuity {
		s.DNS = []string{e.Node.Packet.DNS}
	}
	return s
}

// Tunnel brings a Spec up on the system and takes it down. Stop detaches
// the session even if cleanup returns an error.
type Tunnel interface {
	Start(Spec) error
	Stop() error
}

type Clock interface {
	Now() time.Time
	// AfterFunc runs f after d; the returned func cancels it.
	AfterFunc(d time.Duration, f func()) (stop func() bool)
}

// Prober checks that traffic flows through the current tunnel.
type Prober interface {
	Probe(ctx context.Context, url string) error
}

type Action string

const (
	Connect    Action = "connect"
	Disconnect Action = "disconnect"
	Apply      Action = "apply"
)

type State string

const (
	Planned   State = "planned" // a dry run; nothing changed
	Pending   State = "pending" // applied, waiting for confirmation
	Committed State = "committed"
	Reverted  State = "reverted"
	Failed    State = "failed" // applying or reverting the change failed
)

// Request asks for a change. Spec nil means down.
type Request struct {
	Action Action
	Spec   *Spec
	// TryFrom requires a timed switch from this active profile to a
	// different profile using the saved global rules.
	TryFrom string
	// ConfirmWithin, when set, reverts the change unless it is confirmed
	// before it elapses.
	ConfirmWithin time.Duration
	// Probe, when set, is fetched through the new tunnel; failure
	// reverts the change at once.
	Probe  string
	DryRun bool
}

// Endpoint is one side of a change; nil means the tunnel is down.
type Endpoint struct {
	Node       string `json:"node"`
	FullTunnel bool   `json:"fullTunnel,omitempty"`
}

type Change struct {
	ID        string     `json:"id"`
	Action    Action     `json:"action"`
	State     State      `json:"state"`
	From      *Endpoint  `json:"from"`
	To        *Endpoint  `json:"to"`
	Diff      Diff       `json:"diff"`
	Probe     string     `json:"probe,omitempty"`
	CreatedAt time.Time  `json:"createdAt"`
	Deadline  *time.Time `json:"deadline,omitempty"`
	SettledAt *time.Time `json:"settledAt,omitempty"`
	// Reason explains a reverted or failed change.
	Reason string `json:"reason,omitempty"`

	from, to *Spec
	trial    bool // an explicit TryFrom must never fall back to the candidate
	stop     func() bool
}

// TunnelState is the running state.
type TunnelState struct {
	State      string    `json:"state"` // "up" or "down"
	Recovering bool      `json:"recovering,omitempty"`
	Node       string    `json:"node,omitempty"`
	FullTunnel bool      `json:"fullTunnel,omitempty"`
	Since      time.Time `json:"since"`
	Pending    *Change   `json:"pending,omitempty"`
}

// Event is something that happened, in order. Seq only grows.
type Event struct {
	Seq     int64     `json:"seq"`
	Time    time.Time `json:"time"`
	Kind    string    `json:"kind"` // change.committed, change.pending, change.reverted, change.failed, tunnel.restarted
	Change  string    `json:"change,omitempty"`
	Message string    `json:"message"`
}

// Errors callers can branch on.
var (
	ErrTrialUnavailable   = errors.New("cannot start a trial from the current connection with these settings")
	ErrPending            = errors.New("a change is pending")
	ErrNothingPending     = errors.New("no change is pending")
	ErrNotPending         = errors.New("change is not pending")
	ErrNotFound           = errors.New("no such change")
	ErrProbeFailed        = errors.New("traffic check failed")
	ErrCaptureUnavailable = errors.New("tunnel settings could not be verified")
	ErrProbeWithoutTunnel = errors.New("traffic checks need a VPN connection")
	ErrProbeTarget        = errors.New("check target failed")
	ErrProbeURL           = errors.New("traffic checks need an absolute HTTP or HTTPS URL")
	ErrStartFailed        = errors.New("tunnel failed to start")
)

const (
	keepChanges = 50
	keepEvents  = 200
	// probeTimeout bounds the traffic check; a working tunnel answers
	// in a second or two, even through another VPN.
	probeTimeout = 10 * time.Second
)

// Prepared holds an authenticated replacement until an explicit switch.
// Discard releases any resources that Start did not transfer to the tunnel.
// Both callbacks run serially under the same lock as Stop and Start.
type Prepared struct {
	Start   func() error
	Discard func()
}

type Daemon struct {
	tunnel Tunnel
	clock  Clock
	prober Prober

	// Preflight checks a node locally before a switch. Only a trial's
	// rollback target must remain valid for the confirmation period.
	Preflight func(node.Node, time.Duration) error
	// Prepare can acquire a replacement while the previous routes are
	// still live. A nil result requests the ordinary Start path.
	Prepare func(context.Context, Spec) (*Prepared, error)

	// OnSettled receives the committed intent. Losing connectivity while
	// resuming it does not count as a request to disconnect.
	OnSettled func(*Spec)

	// op serializes transitions; mu guards the fields below so reads stay
	// responsive while a transition or probe runs.
	op sync.Mutex
	mu sync.Mutex

	current  *Spec // attached until Stop, even if the engine has died
	recovery *Spec // automatic restart target while detached
	since    time.Time
	pending  *Change
	changes  []*Change // oldest first
	events   []Event
	recent   []WarningEvent
	seq      int64
}

func New(t Tunnel, c Clock, p Prober) *Daemon {
	return &Daemon{tunnel: t, clock: c, prober: p, since: c.Now()}
}

func endpoint(s *Spec) *Endpoint {
	if s == nil {
		return nil
	}
	return &Endpoint{Node: s.NodeName, FullTunnel: s.FullTunnel}
}

func describe(s *Spec) string {
	if s == nil {
		return "down"
	}
	return s.NodeName
}

func newID() string {
	b := make([]byte, 3)
	rand.Read(b)
	return "c" + hex.EncodeToString(b)
}

// Apply performs (or with DryRun, plans) a change. Whatever happens, the
// tunnel is in a known state when it returns and the change says which.
func (d *Daemon) Apply(ctx context.Context, r Request) (Change, error) {
	return d.apply(ctx, r, false)
}

// Resume restores a committed tunnel even if Wi-Fi is still starting.
// Only a saved request authorizes retrying a failed first start.
func (d *Daemon) Resume(ctx context.Context, spec *Spec) error {
	_, err := d.apply(ctx, Request{Action: Connect, Spec: spec}, true)
	return err
}

func (d *Daemon) apply(ctx context.Context, r Request, resume bool) (Change, error) {
	d.op.Lock()
	defer d.op.Unlock()

	d.mu.Lock()
	pending, previous := d.pending, d.requestedLocked()
	d.mu.Unlock()

	// The menu can stay open across a config edit, a reconnect or a change
	// made in Terminal. Check the resolved target and the actual running
	// session together before preparing or stopping either tunnel.
	if r.TryFrom != "" && (pending == nil || r.DryRun) {
		if r.Action != Connect || r.ConfirmWithin <= 0 || r.Spec == nil || r.Spec.FullTunnel ||
			r.Spec.NodeName == r.TryFrom || previous == nil || previous.NodeName != r.TryFrom ||
			d.Current() != previous || (!r.DryRun && d.verifyTrial(previous) != nil) {
			return Change{}, ErrTrialUnavailable
		}
	}

	// Only the origin belongs in change history. Keep the full request,
	// including any token in its path or query, local to this operation.
	var origin string
	if r.Probe != "" {
		if r.Spec == nil || r.Action == Disconnect {
			return Change{}, ErrProbeWithoutTunnel
		}
		u, err := url.Parse(r.Probe)
		if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") {
			return Change{}, ErrProbeURL
		}
		origin = u.Scheme + "://" + u.Host
	}

	c := &Change{
		ID:        newID(),
		Action:    r.Action,
		From:      endpoint(previous),
		To:        endpoint(r.Spec),
		Diff:      diffSpecs(previous, r.Spec),
		Probe:     origin,
		CreatedAt: d.clock.Now(),
		from:      previous,
		to:        r.Spec,
		trial:     r.TryFrom != "",
	}
	if r.DryRun {
		c.State = Planned
		return *c, nil
	}
	if pending != nil {
		return Change{}, fmt.Errorf("%w: %s (%s) until %s; run `celare confirm %s` to keep it or `celare revert %s` to undo it first",
			ErrPending, pending.ID, pending.Action, pending.Deadline.Format(time.RFC3339), pending.ID, pending.ID)
	}

	if !resume && previous != nil && r.Spec != nil && d.Preflight != nil {
		if r.TryFrom != "" {
			if err := d.Preflight(previous.Node, r.ConfirmWithin); err != nil {
				return Change{}, fmt.Errorf("%w. The current profile may not reconnect. %w", ErrTrialUnavailable, err)
			}
		}
		if err := d.Preflight(r.Spec.Node, 0); err != nil {
			return Change{}, fmt.Errorf("%w: %s: %w", ErrStartFailed, describe(r.Spec), err)
		}
	}

	var prepared *Prepared
	if !resume && r.Spec != nil && d.Prepare != nil && d.Current() != nil {
		if err := ctx.Err(); err != nil {
			return Change{}, err
		}
		p, err := d.Prepare(ctx, *r.Spec)
		if err != nil {
			return Change{}, fmt.Errorf("%w: %s: %w", ErrStartFailed, describe(r.Spec), err)
		}
		if p != nil {
			defer p.Discard()
			prepared = p
		}
	}
	// Preparation can span a client cancellation or the old engine's
	// exit, even when it falls back to an ordinary (unprepared) start.
	if prepared != nil || r.TryFrom != "" {
		if err := ctx.Err(); err != nil {
			return Change{}, err
		}
	}
	if r.TryFrom != "" && d.Current() != previous {
		return Change{}, ErrTrialUnavailable
	}

	// A failed manual reconnect during backoff must not cancel the
	// previous, already committed retry or authorize a changed snapshot.
	var retry *Spec
	if resume && previous == nil {
		retry = r.Spec
	} else if previous != nil && r.Spec != nil {
		retry = d.Recovery()
	}
	d.setRecovery(nil)
	if err := d.switchPrepared(r.Spec, prepared); err != nil {
		if retry != nil && errors.Is(err, ErrStartFailed) && d.Current() == nil {
			d.setRecovery(retry)
		}
		d.settle(c, Failed, err.Error(), fmt.Sprintf("%s %s failed: %v", c.Action, describe(r.Spec), err))
		return *c, err
	}
	if r.Probe != "" {
		// The check runs to the end even if the caller hangs up: giving up
		// early would revert a tunnel that works.
		pctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), probeTimeout)
		captureErr := d.verifyTrial(r.Spec)
		var err error
		if captureErr == nil {
			err = d.prober.Probe(pctx, r.Probe)
			// Even when the fetch failed, distinguish local capture loss
			// from a server failure before considering any diagnostics.
			captureErr = d.verifyTrial(r.Spec)
		}
		cancel()
		if captureErr != nil {
			err = fmt.Errorf("%w: %s", ErrCaptureUnavailable, captureErr)
		} else if err != nil {
			if safe := strings.ReplaceAll(err.Error(), r.Probe, origin); safe != err.Error() {
				err = errors.New(safe)
			}
		}
		if err != nil {
			probeErr := fmt.Errorf("%w for %s (%w)", ErrProbeFailed, describe(r.Spec), err)
			if err := d.rollback(c, probeErr.Error()); err != nil {
				return *c, errors.Join(probeErr, err)
			}
			return *c, fmt.Errorf("%w; reverted to %s", probeErr, describe(previous))
		}
	}
	// Preparation and the traffic check precede the confirmation
	// clock. If they consumed the original's remaining validity, go
	// back now while it may still be possible to reconnect.
	if c.trial && d.Preflight != nil {
		if err := d.Preflight(previous.Node, r.ConfirmWithin); err != nil {
			failed := fmt.Errorf("%w. The previous profile may not reconnect at the deadline. %w", ErrTrialUnavailable, err)
			if restore := d.rollback(c, failed.Error()); restore != nil {
				return *c, errors.Join(failed, restore)
			}
			return *c, fmt.Errorf("%w. Reverted to %s", failed, describe(previous))
		}
	}
	if r.ConfirmWithin > 0 {
		deadline := d.clock.Now().Add(r.ConfirmWithin)
		c.State, c.Deadline = Pending, &deadline
		c.stop = d.clock.AfterFunc(r.ConfirmWithin, func() { d.expire(c, r.ConfirmWithin) })
		d.mu.Lock()
		d.pending = c
		d.changes = appendCapped(d.changes, c)
		d.recordLocked("change.pending", c.ID, fmt.Sprintf("%s switched to %s; reverts to %s at %s unless confirmed",
			c.ID, describe(r.Spec), describe(previous), deadline.Format(time.RFC3339)))
		d.mu.Unlock()
		return *c, nil
	}
	d.settle(c, Committed, "", fmt.Sprintf("%s switched to %s", c.ID, describe(r.Spec)))
	return *c, nil
}

// Pending changes are already visible in the history. Publish all final
// fields and the event together so readers never see a partial transition.
func (d *Daemon) settle(c *Change, state State, reason, msg string) {
	now := d.clock.Now()
	d.mu.Lock()
	c.State, c.Reason, c.SettledAt = state, reason, &now
	if d.pending == c {
		d.pending = nil // already in the history since it became pending
	} else {
		d.changes = appendCapped(d.changes, c)
	}
	requested := d.requestedLocked()
	d.recordLocked("change."+string(state), c.ID, msg)
	d.mu.Unlock()
	if d.OnSettled != nil {
		d.OnSettled(requested)
	}
}

func appendCapped(cs []*Change, c *Change) []*Change {
	cs = append(cs, c)
	if len(cs) > keepChanges {
		cs = cs[len(cs)-keepChanges:]
	}
	return cs
}

// switchTo runs under op. Stop detaches the session before cleanup and
// Start can take time, so only publish a tunnel after Start succeeds.
func (d *Daemon) switchTo(to *Spec) error {
	return d.switchPrepared(to, nil)
}

func (d *Daemon) switchPrepared(to *Spec, prepared *Prepared) error {
	d.mu.Lock()
	from := d.current
	d.mu.Unlock()
	if from != nil {
		d.setCurrent(nil)
		if err := d.tunnel.Stop(); err != nil {
			return fmt.Errorf("stop %s: %w; the tunnel is down", describe(from), err)
		}
	}
	if to == nil {
		return nil
	}
	start := func() error { return d.tunnel.Start(*to) }
	if prepared != nil {
		start = prepared.Start
	}
	if err := start(); err != nil {
		startErr := fmt.Errorf("%w: %s: %w", ErrStartFailed, describe(to), err)
		if from == nil {
			return fmt.Errorf("%w; the tunnel is down", startErr)
		}
		if err := d.tunnel.Start(*from); err != nil {
			return fmt.Errorf("%w; restoring %s also failed (%w), so the tunnel is down", startErr, describe(from), err)
		}
		d.setCurrent(from)
		return fmt.Errorf("%w; restored %s", startErr, describe(from))
	}
	d.setCurrent(to)
	return nil
}

func (d *Daemon) requestedLocked() *Spec {
	if d.current != nil {
		return d.current
	}
	return d.recovery
}

func (d *Daemon) setCurrent(s *Spec) {
	d.mu.Lock()
	d.current, d.since = s, d.clock.Now()
	if s != nil {
		d.recovery = nil
	}
	d.mu.Unlock()
}

func (d *Daemon) setRecovery(s *Spec) {
	d.mu.Lock()
	d.recovery = s
	d.mu.Unlock()
}

func (d *Daemon) expire(c *Change, after time.Duration) {
	d.op.Lock()
	defer d.op.Unlock()
	d.mu.Lock()
	still := d.pending == c
	d.mu.Unlock()
	if !still {
		return
	}
	d.rollback(c, fmt.Sprintf("not confirmed within %s", after))
}

// An empty reason denotes a manual request. Only legacy changes may
// fall back to the candidate if the previous profile cannot start.
func (d *Daemon) rollback(c *Change, reason string) error {
	recovering := d.Recovery() != nil
	d.setRecovery(nil)
	var err error
	if recovering || c.trial {
		// Detach first so switchTo cannot restart an expired trial and
		// persist it as the user's choice. A dead engine also needs cleanup.
		err = d.switchTo(nil)
	}
	if err == nil {
		err = d.switchTo(c.from)
	}
	if err != nil {
		if recovering && !c.trial && errors.Is(err, ErrStartFailed) {
			// The old committed profile is still wanted, never the expired candidate.
			d.setRecovery(c.from)
		}
		err = fmt.Errorf("rollback to %s failed: %w", describe(c.from), err)
		detail := err.Error()
		if reason != "" {
			detail = reason + "; " + detail
		}
		d.settle(c, Failed, detail, c.ID+" "+detail)
		return err
	}
	if reason == "" {
		d.settle(c, Reverted, "reverted on request", fmt.Sprintf("%s reverted to %s on request", c.ID, describe(c.from)))
	} else {
		d.settle(c, Reverted, reason, fmt.Sprintf("%s reverted to %s: %s", c.ID, describe(c.from), reason))
	}
	return nil
}

// resolvePending finds the change id names (empty: the pending one) and
// checks it is the pending one.
func (d *Daemon) resolvePending(id string) (*Change, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if id == "" {
		if d.pending == nil {
			return nil, ErrNothingPending
		}
		return d.pending, nil
	}
	if d.pending != nil && d.pending.ID == id {
		return d.pending, nil
	}
	for _, c := range d.changes {
		if c.ID == id {
			return nil, fmt.Errorf("%w: %s is %s", ErrNotPending, id, c.State)
		}
	}
	return nil, fmt.Errorf("%w: %s; run `celare changes` for recent ids", ErrNotFound, id)
}

// verifyTrial runs under op. An HTTP response can arrive through the
// ordinary network if the VPN loses its routes during the request.
func (d *Daemon) verifyTrial(spec *Spec) error {
	if spec == nil {
		return nil
	}
	if d.Current() != spec {
		return errors.New("the tunnel is down")
	}
	if checker, ok := d.tunnel.(interface{ VerifyCapture() error }); ok {
		return checker.VerifyCapture()
	}
	return nil
}

// Confirm keeps a pending change. id "" means whichever is pending.
func (d *Daemon) Confirm(id string) (Change, error) {
	d.op.Lock()
	defer d.op.Unlock()
	c, err := d.resolvePending(id)
	if err != nil {
		return Change{}, err
	}
	// A restart can lose a provisional tunnel. Leave its rollback timer
	// armed instead of committing a connection that no longer exists.
	if err := d.verifyTrial(c.to); err != nil {
		return Change{}, fmt.Errorf("%w: cannot confirm %s (%v). Rollback is still pending", ErrStartFailed, c.ID, err)
	}
	if !d.clock.Now().Before(*c.Deadline) {
		return Change{}, fmt.Errorf("%w: deadline elapsed for %s", ErrNotPending, c.ID)
	}
	c.stop()
	d.settle(c, Committed, "", fmt.Sprintf("%s confirmed; %s kept", c.ID, describe(c.to)))
	return *c, nil
}

// Revert undoes a pending change now. id "" means whichever is pending.
func (d *Daemon) Revert(id string) (Change, error) {
	d.op.Lock()
	defer d.op.Unlock()
	c, err := d.resolvePending(id)
	if err != nil {
		return Change{}, err
	}
	c.stop()
	err = d.rollback(c, "")
	return *c, err
}

// Restart reuses the exact requested spec. Recheck the caller's observation
// under op so a late retry cannot undo a disconnect, switch or rollback.
func (d *Daemon) Restart(reason string, needed func() bool) error {
	return d.RestartObserved(context.Background(), reason, needed, nil, nil)
}

// RestartObserved lets a guarded route repair keep the current session.
// All callbacks run under op. starting runs only before an actual restart.
func (d *Daemon) RestartObserved(ctx context.Context, reason string, needed, keep func() bool, starting func()) error {
	d.op.Lock()
	defer d.op.Unlock()
	d.mu.Lock()
	target, pending := d.requestedLocked(), d.pending
	d.mu.Unlock()
	expired := func() bool {
		return ctx.Err() != nil || pending != nil && !d.clock.Now().Before(*pending.Deadline)
	}
	if target == nil || !needed() || expired() {
		return nil
	}
	// Route acknowledgements can outlast a pending trial. Let its
	// scheduled rollback or service shutdown own the next transition.
	if keep != nil && (keep() || expired()) {
		return nil
	}
	if starting != nil {
		starting()
	}
	d.setRecovery(target)
	err := d.switchTo(target)
	// Stop failures require cleanup. Do not stack a new session on top.
	if err != nil && !errors.Is(err, ErrStartFailed) {
		d.setRecovery(nil)
	}
	if err != nil {
		d.record("tunnel.restarted", "", fmt.Sprintf("restarting %s (%s) failed: %v", describe(target), reason, err))
		return err
	}
	d.record("tunnel.restarted", "", fmt.Sprintf("restarted %s: %s", describe(target), reason))
	return nil
}

// Inspect the engine even before the watcher receives its exit event.
// Call the system tunnel without mu and check that Stop didn't detach
// the sampled session in between. EngineExited is false after Stop.
func (d *Daemon) snapshot() (st TunnelState, current, recovery *Spec) {
	d.mu.Lock()
	for {
		current, st.Since = d.current, d.since
		if current == nil {
			recovery = d.recovery
			break
		}
		d.mu.Unlock()
		engine, ok := d.tunnel.(interface{ EngineExited() bool })
		dead := ok && engine.EngineExited()
		d.mu.Lock()
		if current != d.current || st.Since != d.since {
			continue
		}
		if dead {
			current, recovery = nil, current
		}
		break
	}
	if d.pending != nil {
		p := *d.pending
		st.Pending = &p
	}
	d.mu.Unlock()
	st.State, st.Recovering = "down", recovery != nil
	if current != nil {
		st.State, st.Node, st.FullTunnel = "up", current.NodeName, current.FullTunnel
	}
	return st, current, recovery
}

// ProbeCandidate skips a busy transition (including uncommitted traffic
// checks), pending confirmation, recovery, engine failure or capture fault.
func (d *Daemon) ProbeCandidate() *Spec {
	if !d.op.TryLock() {
		return nil
	}
	defer d.op.Unlock()
	state, spec, _ := d.snapshot()
	if spec == nil || state.Pending != nil || d.verifyTrial(spec) != nil {
		return nil
	}
	return spec
}

// Current returns the running spec, nil when down.
func (d *Daemon) Current() *Spec {
	_, current, _ := d.snapshot()
	return current
}

// Recovery identifies the exact session eligible for an automatic restart.
func (d *Daemon) Recovery() *Spec {
	_, _, recovery := d.snapshot()
	return recovery
}

func (d *Daemon) record(kind, change, msg string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.recordLocked(kind, change, msg)
}

func (d *Daemon) recordLocked(kind, change, msg string) {
	d.seq++
	d.events = append(d.events, Event{Seq: d.seq, Time: d.clock.Now(), Kind: kind, Change: change, Message: msg})
	if len(d.events) > keepEvents {
		d.events = d.events[len(d.events)-keepEvents:]
	}
}

func (d *Daemon) Tunnel() TunnelState {
	st, _, _ := d.snapshot()
	return st
}

// Change returns a change from the history.
func (d *Daemon) Change(id string) (Change, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, c := range d.changes {
		if c.ID == id {
			return *c, true
		}
	}
	return Change{}, false
}

// Changes returns recent changes, newest first.
func (d *Daemon) Changes() []Change {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]Change, 0, len(d.changes))
	for i := len(d.changes) - 1; i >= 0; i-- {
		out = append(out, *d.changes[i])
	}
	return out
}

// Events returns the events with Seq greater than after, oldest first.
func (d *Daemon) Events(after int64) []Event {
	d.mu.Lock()
	defer d.mu.Unlock()
	var out []Event
	for _, e := range d.events {
		if e.Seq > after {
			out = append(out, e)
		}
	}
	return out
}
