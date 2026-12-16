package daemon_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Mergemat/celare/internal/daemon"
	"github.com/Mergemat/celare/internal/node"
)

// Stop detaches the session before cleanup, even when cleanup fails.
type transitionTunnel struct {
	fakeTunnel
	onStop  func() error
	onStart func(daemon.Spec) error
}

func (f *transitionTunnel) Stop() error {
	if err := f.fakeTunnel.Stop(); err != nil {
		return err
	}
	if f.onStop != nil {
		return f.onStop()
	}
	return nil
}

func (f *transitionTunnel) Start(s daemon.Spec) error {
	if f.onStart != nil {
		if err := f.onStart(s); err != nil {
			return err
		}
	}
	return f.fakeTunnel.Start(s)
}

func checkDown(t *testing.T, d *daemon.Daemon) {
	t.Helper()
	if st := d.Tunnel(); st.State != "down" || st.Node != "" || st.FullTunnel || d.Current() != nil {
		t.Errorf("expected no running tunnel, got %+v", st)
	}
}

func TestSwitchPreflightPreservesSession(t *testing.T) {
	tun, clock := &transitionTunnel{}, &fakeClock{}
	d := daemon.New(tun, clock, nil)
	active := spec("working")
	connect(t, d, daemon.Request{Action: daemon.Connect, Spec: active})
	tun.onStop = func() error { t.Fatal("stopped the current VPN"); return nil }
	tun.onStart = func(daemon.Spec) error { t.Fatal("started another VPN"); return nil }
	d.OnSettled = func(*daemon.Spec) { t.Fatal("changed the saved target") }
	invalid := errors.New("expired certificate")
	calls := 0
	d.Preflight = func(n node.Node, _ time.Duration) error {
		calls++
		if n.Protocol != node.Continuity {
			t.Fatalf("wrong candidate: %v", n.Protocol)
		}
		return invalid
	}
	before := d.Tunnel()
	for _, action := range []daemon.Action{daemon.Connect, daemon.Apply} {
		next := spec("candidate")
		if action == daemon.Apply {
			next = spec(active.NodeName)
		}
		next.Node.Protocol = node.Continuity
		for _, confirm := range []time.Duration{0, time.Minute} {
			r := daemon.Request{Action: action, Spec: next, ConfirmWithin: confirm, DryRun: true}
			if c := connect(t, d, r); c.State != daemon.Planned {
				t.Fatalf("dry run: %+v", c)
			}
			r.DryRun = false
			c, err := d.Apply(t.Context(), r)
			if !errors.Is(err, invalid) || !errors.Is(err, daemon.ErrStartFailed) || c.ID != "" {
				t.Fatalf("%s with confirm %v: %+v, %v", action, confirm, c, err)
			}
		}
	}
	if calls != 4 || d.Tunnel() != before || d.Current() != active || len(d.Changes()) != 1 || len(clock.fires) != 0 {
		t.Fatalf("preflights=%d, tunnel=%+v, changes=%d, timers=%d", calls, d.Tunnel(), len(d.Changes()), len(clock.fires))
	}
}

func TestSwitchPreflightPreservesRecovery(t *testing.T) {
	d, tun, _ := newDaemon(t)
	saved := spec("saved")
	tun.failFor = saved.NodeName
	invalid := errors.New("missing identity")
	d.Preflight = func(node.Node, time.Duration) error { return invalid }
	if err := d.Resume(t.Context(), saved); !errors.Is(err, daemon.ErrStartFailed) || d.Recovery() != saved {
		t.Fatalf("expected deferred resume: %v, %+v", err, d.Tunnel())
	}
	if _, err := d.Apply(t.Context(), daemon.Request{Action: daemon.Connect, Spec: spec("broken")}); !errors.Is(err, invalid) || d.Recovery() != saved {
		t.Fatalf("lost recovery target: %v, %+v", err, d.Tunnel())
	}
	tun.failFor = ""
	if err := d.Restart("online", func() bool { return true }); err != nil || d.Current() != saved {
		t.Fatalf("restart: %v, %+v", err, d.Tunnel())
	}
	connect(t, d, daemon.Request{Action: daemon.Disconnect})
	checkDown(t, d)
}

func TestSwitchPreflightRespectsPendingChange(t *testing.T) {
	d, _, clock := newDaemon(t)
	active, trial := spec("active"), spec("trial")
	connect(t, d, daemon.Request{Action: daemon.Connect, Spec: active})
	d.Preflight = func(n node.Node, _ time.Duration) error {
		if n.Name != trial.NodeName {
			t.Fatalf("unexpected preflight of %s", n.Name)
		}
		return nil
	}
	connect(t, d, daemon.Request{Action: daemon.Connect, Spec: trial, ConfirmWithin: time.Minute})
	if _, err := d.Apply(t.Context(), daemon.Request{Action: daemon.Connect, Spec: spec("other")}); !errors.Is(err, daemon.ErrPending) {
		t.Fatalf("expected pending change to take precedence: %v", err)
	}
	clock.fireAll()
	if d.Current() != active || d.Tunnel().Pending != nil {
		t.Fatalf("failed to restore previous session: %+v", d.Tunnel())
	}
}

func TestSwitchPublishesOnlyRunningTunnel(t *testing.T) {
	tun, clock := &transitionTunnel{}, &fakeClock{}
	d := daemon.New(tun, clock, nil)
	first := spec("first")
	first.FullTunnel = true
	connect(t, d, daemon.Request{Action: daemon.Connect, Spec: first})
	tun.onStop = func() error { checkDown(t, d); return nil }
	tun.onStart = func(s daemon.Spec) error {
		checkDown(t, d)
		clock.now = clock.now.Add(time.Second)
		return nil
	}
	tun.failFor = "broken"
	c, err := d.Apply(t.Context(), daemon.Request{Action: daemon.Connect, Spec: spec("broken")})
	if c.State != daemon.Failed || !errors.Is(err, daemon.ErrStartFailed) {
		t.Fatalf("expected failed switch, got %+v, %v", c, err)
	}
	if st := d.Tunnel(); st.State != "up" || st.Node != first.NodeName || !st.FullTunnel || !st.Since.Equal(clock.now) || d.Current() != first {
		t.Fatalf("incorrect status after fallback: %+v", st)
	}
	connected := first
	d.OnSettled = func(s *daemon.Spec) { connected = s }
	cleanup := errors.New("DNS cleanup failed")
	tun.onStop = func() error { checkDown(t, d); return cleanup }
	tun.onStart = func(daemon.Spec) error { t.Fatal("started a tunnel after failed cleanup"); return nil }
	c, err = d.Apply(t.Context(), daemon.Request{Action: daemon.Connect, Spec: spec("next")})
	if c.State != daemon.Failed || !errors.Is(err, cleanup) || connected != nil || tun.Running() != "" {
		t.Errorf("cleanup failure: change=%+v err=%v settled=%v", c, err, connected)
	}
	checkDown(t, d)
}

func TestRollbackFailures(t *testing.T) {
	for _, trigger := range []string{"probe", "manual", "expired"} {
		for _, fault := range []string{"cleanup", "fallback", "both starts"} {
			t.Run(trigger+"/"+fault, func(t *testing.T) {
				tun, clock := &transitionTunnel{}, &fakeClock{}
				probe := probeFunc(func(context.Context, string) error { return errors.New("probe unavailable") })
				d := daemon.New(tun, clock, probe)
				first, next := spec("first"), spec("next")
				next.FullTunnel = true
				connect(t, d, daemon.Request{Action: daemon.Connect, Spec: first})
				connected := first
				d.OnSettled = func(s *daemon.Spec) { connected = s }
				// The first stop switches to the candidate. Inject failures
				// starting with the second stop, when rollback begins.
				stops := 0
				tun.onStop = func() error {
					stops++
					if stops == 2 {
						switch fault {
						case "cleanup":
							return errors.New("cleanup failed")
						case "fallback":
							tun.failFor = first.NodeName
						case "both starts":
							tun.onStart = func(daemon.Spec) error { return errors.New("both nodes unavailable") }
						}
					}
					return nil
				}
				req := daemon.Request{Action: daemon.Connect, Spec: next, ConfirmWithin: time.Minute}
				if trigger == "probe" {
					req.Probe = "https://example.test"
				}
				c, err := d.Apply(t.Context(), req)
				if trigger != "probe" && (err != nil || c.State != daemon.Pending) {
					t.Fatalf("expected pending switch: %+v, %v", c, err)
				}
				switch trigger {
				case "manual":
					c, err = d.Revert(c.ID)
				case "expired":
					clock.fireAll()
				case "probe":
					if !errors.Is(err, daemon.ErrProbeFailed) {
						t.Fatalf("lost probe failure: %v", err)
					}
				}
				if trigger != "expired" && (err == nil || c.State != daemon.Failed || strings.Contains(err.Error(), "reverted to")) {
					t.Errorf("incorrect rollback result: %+v, %v", c, err)
				}
				got, ok := d.Change(c.ID)
				if !ok || got.State != daemon.Failed || got.SettledAt == nil || !strings.Contains(got.Reason, "rollback to first failed") || strings.Contains(got.Reason, "reverted") {
					t.Errorf("incorrect rollback history: %+v", got)
				}
				events := d.Events(0)
				if last := events[len(events)-1]; last.Change != c.ID || last.Kind != "change.failed" || strings.Contains(last.Message, "reverted to") {
					t.Errorf("incorrect rollback event: %+v", last)
				}
				st := d.Tunnel()
				if st.Pending != nil || connected != d.Current() || st.Node != tun.Running() {
					t.Errorf("inconsistent tunnel: %+v, running=%q, settled=%v", st, tun.Running(), connected)
				}
				if fault == "fallback" {
					if st.State != "up" || st.Node != next.NodeName || !st.FullTunnel || d.Current() != next {
						t.Errorf("candidate should still be active: %+v", st)
					}
				} else {
					checkDown(t, d)
				}
			})
		}
	}
}

// An explicit trial never authorizes the candidate as a rollback target.
// Expiry must work without a menu process, including after an engine crash.
func TestExplicitTrialRollbackFailureDisconnects(t *testing.T) {
	for _, trigger := range []string{"timeout", "revert", "probe", "lost engine"} {
		t.Run(trigger, func(t *testing.T) {
			tun, clock := &observedTunnel{}, &fakeClock{}
			d := daemon.New(tun, clock, probeFunc(func(context.Context, string) error {
				return errors.New("probe failed")
			}))
			original := spec("saved")
			connect(t, d, daemon.Request{Action: daemon.Connect, Spec: original})
			saved := original
			d.OnSettled = func(s *daemon.Spec) { saved = s }
			tun.failFor = "saved"
			starts := 0
			tun.onStart = func(s daemon.Spec) error {
				if s.NodeName == "trial" {
					starts++
				}
				return nil
			}
			req := daemon.Request{Action: daemon.Connect, Spec: spec("trial"), TryFrom: "saved", ConfirmWithin: time.Minute}
			if trigger == "probe" {
				req.Probe = "https://example.test"
			}
			c, err := d.Apply(t.Context(), req)
			if trigger == "probe" {
				if !errors.Is(err, daemon.ErrProbeFailed) {
					t.Fatalf("expected failed probe, got %v", err)
				}
			} else {
				if err != nil || c.State != daemon.Pending || saved != original {
					t.Fatalf("trial did not start provisionally: %+v, %v", c, err)
				}
				if trigger == "revert" {
					if _, err := d.Revert(c.ID); !errors.Is(err, daemon.ErrStartFailed) {
						t.Fatalf("expected failed rollback, got %v", err)
					}
				} else {
					tun.exited = trigger == "lost engine"
					clock.now = *c.Deadline
					clock.fireAll()
				}
			}
			if got, ok := d.Change(c.ID); !ok || got.State != daemon.Failed || !strings.Contains(got.Reason, "the tunnel is down") {
				t.Fatalf("missing rollback failure: %+v", got)
			}
			tun.failFor = ""
			if err := d.Restart("delayed retry", func() bool { return true }); err != nil {
				t.Fatal(err)
			}
			checkDown(t, d)
			if starts != 1 || saved != nil || d.Tunnel().Pending != nil || d.Recovery() != nil || tun.Running() != "" {
				t.Fatalf("unapproved fallback: starts=%d saved=%v state=%+v", starts, saved, d.Tunnel())
			}
		})
	}
}

func TestConcurrentChangeSnapshots(t *testing.T) {
	d, _, clock := newDaemon(t)
	ready, stop, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		close(ready)
		for {
			select {
			case <-stop:
				return
			default:
			}
			if p := d.Tunnel().Pending; p != nil {
				if p.State != daemon.Pending || p.SettledAt != nil {
					t.Errorf("partly settled pending change: %+v", p)
					return
				}
				d.Change(p.ID)
			}
			for _, c := range d.Changes() {
				if (c.State == daemon.Pending) != (c.SettledAt == nil) {
					t.Errorf("inconsistent change snapshot: %+v", c)
					return
				}
			}
		}
	}()
	<-ready
	defer func() { close(stop); <-done }()
	for i := range 60 {
		c := connect(t, d, daemon.Request{Action: daemon.Connect, Spec: spec("next"), ConfirmWithin: time.Second})
		var err error
		switch i % 3 {
		case 0:
			_, err = d.Confirm(c.ID)
		case 1:
			_, err = d.Revert(c.ID)
		case 2:
			clock.fireAll()
		}
		if err != nil {
			t.Fatal(err)
		}
	}
}

func TestLostPendingTunnelCannotBeConfirmed(t *testing.T) {
	d, tun, clock := newDaemon(t)
	connect(t, d, daemon.Request{Action: daemon.Connect, Spec: spec("first")})
	c := connect(t, d, daemon.Request{Action: daemon.Connect, Spec: spec("next"), ConfirmWithin: time.Second})
	tun.failFor = "next"
	if err := d.Restart("test", func() bool { return true }); !errors.Is(err, daemon.ErrStartFailed) {
		t.Fatalf("expected failed restart, got %v", err)
	}
	checkDown(t, d)
	if _, err := d.Confirm(c.ID); err == nil {
		t.Fatal("confirmed a tunnel that failed to restart")
	}
	clock.fireAll()
	if st := d.Tunnel(); st.State != "up" || st.Node != "first" || st.Pending != nil {
		t.Fatalf("lost automatic rollback after a failed restart: %+v", st)
	}
}

type observedTunnel struct {
	transitionTunnel
	exited bool
}

func (f *observedTunnel) EngineExited() bool { return f.exited }
func (f *observedTunnel) Start(s daemon.Spec) error {
	f.exited = false
	return f.transitionTunnel.Start(s)
}

func TestEngineDeathPrecedesWatcherAndRollback(t *testing.T) {
	tun, clock := &observedTunnel{}, &fakeClock{}
	d := daemon.New(tun, clock, nil)
	first, candidate := spec("saved"), spec("trial")
	candidate.FullTunnel = true
	connect(t, d, daemon.Request{Action: daemon.Connect, Spec: first})
	c := connect(t, d, daemon.Request{Action: daemon.Connect, Spec: candidate, ConfirmWithin: time.Minute})
	tun.exited = true
	checkDown(t, d)
	if s := d.Tunnel(); !s.Recovering || s.Pending == nil || d.Recovery() != candidate {
		t.Fatalf("expected immediate loss before the exit notification: %+v", s)
	}
	if _, err := d.Confirm(c.ID); !errors.Is(err, daemon.ErrStartFailed) {
		t.Fatalf("confirmed a dead engine: %v", err)
	}
	// Neither profile can start until after the trial has expired.
	tun.onStart = func(daemon.Spec) error { return errors.New("offline") }
	if err := d.Restart("engine exited", tun.EngineExited); !errors.Is(err, daemon.ErrStartFailed) {
		t.Fatalf("expected failed restart, got %v", err)
	}
	clock.fireAll()
	if s := d.Tunnel(); s.Pending != nil || !s.Recovering || d.Recovery() != first {
		t.Fatalf("rollback must recover only the original request: %+v", s)
	}
	tun.onStart = nil
	if err := d.Restart("delayed retry", func() bool { return d.Recovery() == candidate }); err != nil || tun.Running() != "" {
		t.Fatalf("stale restart: %v, running %s", err, tun.Running())
	}
	if err := d.Restart("network returned", func() bool { return d.Recovery() == first }); err != nil || d.Current() != first || d.Recovery() != nil {
		t.Fatalf("failed to recover original request: %v, %+v", err, d.Tunnel())
	}
}

func TestFailedReconnectKeepsOriginalRecovery(t *testing.T) {
	for _, attached := range []bool{false, true} {
		tun := &observedTunnel{}
		d := daemon.New(tun, &fakeClock{}, nil)
		saved := spec("saved")
		saved.Node.Protocol = node.Continuity
		saved.Node.Packet.Alternate = "[2001:db8::1]:8443"
		if attached {
			connect(t, d, daemon.Request{Action: daemon.Connect, Spec: saved})
			tun.exited = true
		}
		tun.failFor = saved.NodeName
		if !attached {
			if err := d.Resume(t.Context(), saved); !errors.Is(err, daemon.ErrStartFailed) {
				t.Fatal(err)
			}
		}
		if d.Recovery() != saved {
			t.Fatal("fixture is not recovering")
		}
		changed := *saved
		changed.Node.Packet.Alternate = "[2001:db8::2]:8443"
		var persisted *daemon.Spec
		d.OnSettled = func(s *daemon.Spec) { persisted = s }
		c, err := d.Apply(t.Context(), daemon.Request{Action: daemon.Connect, Spec: &changed, ConfirmWithin: time.Minute})
		if !errors.Is(err, daemon.ErrStartFailed) || c.State != daemon.Failed || d.Current() != nil || d.Recovery() != saved || persisted != saved || d.Tunnel().Pending != nil {
			t.Fatalf("attached=%t: failed switch erased or replaced the committed target, %v, %+v", attached, err, d.Tunnel())
		}
		tun.failFor = ""
		if err := d.Restart("online", func() bool { return d.Recovery() == saved }); err != nil || d.Current() != saved {
			t.Fatal("failed to resume original snapshot", err)
		}
		connect(t, d, daemon.Request{Action: daemon.Disconnect})
		if d.Recovery() != nil || persisted != nil {
			t.Fatal("disconnect did not cancel recovery")
		}
	}
}

func TestFailedNewConnectionDoesNotAuthorizeRecovery(t *testing.T) {
	d, tun, _ := newDaemon(t)
	tun.failFor = "broken"
	_, err := d.Apply(t.Context(), daemon.Request{Action: daemon.Connect, Spec: spec("broken")})
	if !errors.Is(err, daemon.ErrStartFailed) || d.Tunnel().Recovering || d.Recovery() != nil {
		t.Fatalf("unexpected retry after failed connect: %+v, %v", d.Tunnel(), err)
	}
}

func TestSuccessfulTrafficCheckCannotMaskEngineDeath(t *testing.T) {
	tun := &observedTunnel{}
	d := daemon.New(tun, &fakeClock{}, probeFunc(func(context.Context, string) error {
		tun.exited = true
		return nil
	}))
	c, err := d.Apply(t.Context(), daemon.Request{Action: daemon.Connect, Spec: spec("trial"), Probe: "https://example.test"})
	if !errors.Is(err, daemon.ErrProbeFailed) || c.State != daemon.Reverted || d.Recovery() != nil || tun.Running() != "" {
		t.Fatalf("committed a dead session: %+v, %v", c, err)
	}
}

func TestExpiryDoesNotRestartDeadCandidateOnRollbackFailure(t *testing.T) {
	tun, clock := &observedTunnel{}, &fakeClock{}
	d := daemon.New(tun, clock, nil)
	first, candidate := spec("saved"), spec("trial")
	connect(t, d, daemon.Request{Action: daemon.Connect, Spec: first})
	connect(t, d, daemon.Request{Action: daemon.Connect, Spec: candidate, ConfirmWithin: time.Second})
	tun.exited, tun.failFor = true, first.NodeName
	clock.fireAll() // expires before the watcher gets an exit notification
	if s := d.Tunnel(); s.Pending != nil || !s.Recovering || d.Recovery() != first || tun.Running() != "" {
		t.Fatalf("restarted an expired trial: %+v, running %q", s, tun.Running())
	}
}

type sampledTunnel struct {
	fakeTunnel
	sampling, resume chan struct{}
}

func (t *sampledTunnel) EngineExited() bool {
	close(t.sampling)
	<-t.resume
	return false // as system.Tunnel reports after Stop detaches its session
}

func TestExitSampleCannotResurrectDisconnectedStatus(t *testing.T) {
	tun := &sampledTunnel{sampling: make(chan struct{}), resume: make(chan struct{})}
	d := daemon.New(tun, &fakeClock{}, nil)
	connect(t, d, daemon.Request{Action: daemon.Connect, Spec: spec("saved")})
	status := make(chan daemon.TunnelState, 1)
	go func() { status <- d.Tunnel() }()
	<-tun.sampling
	connect(t, d, daemon.Request{Action: daemon.Disconnect})
	close(tun.resume)
	if s := <-status; s.State != "down" || s.Recovering || s.Node != "" {
		t.Fatalf("stale status after disconnect: %+v", s)
	}
}

type trialTunnel struct {
	fakeTunnel
	capture func() error
}

func (t *trialTunnel) VerifyCapture() error { return t.capture() }

func TestTrialChecksRollbackIdentityBeforeSwitch(t *testing.T) {
	d, tun, clock := newDaemon(t)
	active := spec("current")
	active.Node.Protocol = node.Continuity
	connect(t, d, daemon.Request{Action: daemon.Connect, Spec: active})
	invalid := errors.New("certificate expires during the trial")
	d.Preflight = func(n node.Node, validFor time.Duration) error {
		if n.Protocol == node.Continuity {
			if validFor != time.Minute {
				t.Fatalf("source validity window %v", validFor)
			}
			return invalid
		}
		if validFor != 0 {
			t.Fatal("applied a rollback requirement to the candidate")
		}
		return nil
	}
	d.Prepare = func(context.Context, daemon.Spec) (*daemon.Prepared, error) {
		t.Fatal("prepared another VPN before checking rollback")
		return nil, nil
	}
	req := daemon.Request{Action: daemon.Connect, Spec: spec("other"), TryFrom: "current", ConfirmWithin: time.Minute}
	c, err := d.Apply(t.Context(), req)
	if !errors.Is(err, daemon.ErrTrialUnavailable) || !errors.Is(err, invalid) || c.ID != "" ||
		d.Current() != active || tun.Running() != "current" || len(clock.fires) != 0 || len(d.Changes()) != 1 {
		t.Fatalf("trial with no viable rollback: %+v, %v", c, err)
	}
	// A direct switch remains available for leaving the expiring profile.
	d.Prepare = nil
	req.TryFrom, req.ConfirmWithin = "", 0
	if c := connect(t, d, req); c.State != daemon.Committed || tun.Running() != "other" {
		t.Fatal("blocked an ordinary switch")
	}
}

func TestTrialAccountsForProbeTimeBeforeStartingTimer(t *testing.T) {
	tun, clock := new(fakeTunnel), new(fakeClock)
	expires := clock.Now().Add(time.Minute + time.Second)
	d := daemon.New(tun, clock, probeFunc(func(context.Context, string) error {
		clock.now = clock.now.Add(2 * time.Second)
		return nil
	}))
	original := spec("old")
	original.Node.Protocol = node.Continuity
	connect(t, d, daemon.Request{Action: daemon.Connect, Spec: original})
	d.Preflight = func(n node.Node, validFor time.Duration) error {
		if n.Protocol == node.Continuity && !expires.After(clock.Now().Add(validFor)) {
			return errors.New("deadline exceeds validity")
		}
		return nil
	}
	c, err := d.Apply(t.Context(), daemon.Request{Action: daemon.Connect, Spec: spec("new"),
		TryFrom: "old", ConfirmWithin: time.Minute, Probe: "https://example.test"})
	if !errors.Is(err, daemon.ErrTrialUnavailable) || c.State != daemon.Reverted ||
		tun.Running() != "old" || d.Tunnel().Pending != nil || len(clock.fires) != 0 {
		t.Fatalf("should restore immediately before expiry: %+v %v", c, err)
	}
}

func TestTrialRequiresHealthyOriginal(t *testing.T) {
	tun := &trialTunnel{capture: func() error { return errors.New("route changed") }}
	d := daemon.New(tun, &fakeClock{}, probeFunc(func(context.Context, string) error {
		t.Fatal("probe ran despite failed check of the original capture")
		return nil
	}))
	connect(t, d, daemon.Request{Action: daemon.Connect, Spec: spec("old")})
	_, err := d.Apply(t.Context(), daemon.Request{Action: daemon.Connect, Spec: spec("new"),
		TryFrom: "old", ConfirmWithin: time.Minute, Probe: "https://example.test"})
	if !errors.Is(err, daemon.ErrTrialUnavailable) || tun.Running() != "old" || d.Tunnel().Pending != nil {
		t.Fatalf("trial from a damaged connection: %v", err)
	}
}

func TestCaptureDuringTrial(t *testing.T) {
	for _, stage := range []string{"before probe", "after probe", "on confirm", "deadline during verification"} {
		t.Run(stage, func(t *testing.T) {
			clock := &fakeClock{}
			checks, probes := 0, 0
			tun := &trialTunnel{capture: func() error {
				checks++
				if stage == "deadline during verification" && checks == 3 {
					clock.now = clock.now.Add(time.Second)
				}
				if stage == "before probe" || stage == "after probe" && checks == 2 || stage == "on confirm" && checks == 3 {
					return errors.New("routes missing")
				}
				return nil
			}}
			d := daemon.New(tun, clock, probeFunc(func(context.Context, string) error {
				probes++
				return nil
			}))
			connect(t, d, daemon.Request{Action: daemon.Connect, Spec: spec("saved")})
			c, err := d.Apply(t.Context(), daemon.Request{Action: daemon.Connect, Spec: spec("trial"),
				ConfirmWithin: time.Second, Probe: "https://example.test"})
			if stage == "before probe" || stage == "after probe" {
				if !errors.Is(err, daemon.ErrProbeFailed) || c.State != daemon.Reverted ||
					(stage == "before probe" && probes != 0) || (stage == "after probe" && probes != 1) {
					t.Fatal("unsafe traffic check", probes, c.State, err)
				}
			} else {
				if err != nil || c.State != daemon.Pending || probes != 1 {
					t.Fatal("failed to begin trial", err)
				}
				if _, err := d.Confirm(c.ID); err == nil || d.Tunnel().Pending == nil {
					t.Fatal("committed a failed or expired trial")
				}
				clock.fireAll()
			}
			if st := d.Tunnel(); st.Pending != nil || st.Node != "saved" || tun.Running() != "saved" {
				t.Fatal("original connection was lost")
			}
		})
	}
}

func TestProbeHistoryKeepsOnlyOrigin(t *testing.T) {
	const target = "https://user:secret@example.test:8443/secret?token=secret#secret"
	for _, fail := range []bool{false, true} {
		tun := &fakeTunnel{}
		d := daemon.New(tun, &fakeClock{}, probeFunc(func(_ context.Context, got string) error {
			if got != target {
				t.Fatal("target lost")
			}
			if fail {
				return errors.New("could not fetch " + got)
			}
			return nil
		}))
		req := daemon.Request{Action: daemon.Connect, Spec: spec("trial"), Probe: target}
		for _, dry := range []bool{true, false} {
			req.DryRun = dry
			c, err := d.Apply(t.Context(), req)
			if c.Probe != "https://example.test:8443" || (err != nil) != (fail && !dry) || err != nil && strings.Contains(err.Error(), "secret") {
				t.Fatal("incorrectly redacted probe")
			}
			buf, err := json.Marshal([]any{c, d.Events(0), d.Changes(), d.Tunnel()})
			if err != nil || strings.Contains(string(buf), "secret") {
				t.Fatal("retained private URL")
			}
		}
		saved := tun.Running()
		for _, invalid := range []string{"secret", "https://%zz/secret", "file:///secret", "ftp://example.test/secret"} {
			req.Probe = invalid
			if _, err := d.Apply(t.Context(), req); !errors.Is(err, daemon.ErrProbeURL) || strings.Contains(err.Error(), "secret") || tun.Running() != saved {
				t.Fatal("invalid target changed tunnel or exposed URL")
			}
		}
	}
}

func TestTrialInterruptedDuringPreparationDoesNotSwitch(t *testing.T) {
	for _, cause := range []string{"client canceled", "original exited"} {
		t.Run(cause, func(t *testing.T) {
			tun := &observedTunnel{}
			d := daemon.New(tun, &fakeClock{}, nil)
			connect(t, d, daemon.Request{Action: daemon.Connect, Spec: spec("old")})
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			want := context.Canceled
			d.Prepare = func(context.Context, daemon.Spec) (*daemon.Prepared, error) {
				if cause == "client canceled" {
					cancel()
				} else {
					tun.exited = true
					want = daemon.ErrTrialUnavailable
				}
				return nil, nil // a profile using the ordinary start path
			}
			_, err := d.Apply(ctx, daemon.Request{Action: daemon.Connect, Spec: spec("new"),
				TryFrom: "old", ConfirmWithin: time.Minute})
			if !errors.Is(err, want) || tun.Running() != "old" || d.Tunnel().Pending != nil {
				t.Fatalf("interrupted trial changed the tunnel: %v, %+v", err, d.Tunnel())
			}
		})
	}
}

func TestSwitchPreparesBeforeStop(t *testing.T) {
	for _, state := range []string{"unreachable", "canceled", "cleanup failed", "attach failed", "connected", "reverted"} {
		t.Run(state, func(t *testing.T) {
			tun, clock := &transitionTunnel{}, &fakeClock{}
			d := daemon.New(tun, clock, nil)
			from, to := spec("live"), spec("destination")
			connect(t, d, daemon.Request{Action: daemon.Connect, Spec: from})
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			gateway := errors.New("unreachable gateway")
			prepare, stop, attach, cleanup, rollback := 0, 0, 0, 0, 0
			started := d.Tunnel().Since
			clock.now = started.Add(time.Minute)
			tun.onStart = func(s daemon.Spec) error {
				if s.NodeName != from.NodeName || attach != 1 {
					t.Fatal("wrong spec on rollback or second cold start")
				}
				rollback++
				return nil
			}
			tun.onStop = func() error {
				stop++
				if prepare != 1 {
					t.Fatal("stopped before authenticating")
				}
				if state == "cleanup failed" {
					return errors.New("cleanup")
				}
				return nil
			}
			d.Prepare = func(_ context.Context, s daemon.Spec) (*daemon.Prepared, error) {
				if s.NodeName != to.NodeName || d.Current() != from || d.Tunnel().Since != started || tun.Running() != from.NodeName {
					t.Fatal("old tunnel detached during preparation")
				}
				prepare++
				if state == "unreachable" {
					return nil, gateway
				}
				if state == "canceled" {
					cancel()
				}
				return &daemon.Prepared{
					Discard: func() { cleanup++ },
					Start: func() error {
						if cleanup != 0 || d.Current() != nil || tun.Running() != "" || stop != 1 {
							t.Fatal("attachment out of sequence")
						}
						attach++
						if state == "attach failed" {
							return gateway
						}
						return tun.fakeTunnel.Start(s)
					},
				}, nil
			}
			r := daemon.Request{Action: daemon.Connect, Spec: to, DryRun: true}
			if _, err := d.Apply(ctx, r); err != nil || prepare != 0 || stop != 0 {
				t.Fatalf("dry run performed preparation: %v", err)
			}
			r.DryRun = false
			if state == "reverted" {
				r.ConfirmWithin = time.Minute
			}
			_, err := d.Apply(ctx, r)
			if prepare != 1 || (state != "unreachable" && cleanup != 1) {
				t.Fatalf("prepared %d / disposed %d", prepare, cleanup)
			}
			switch state {
			case "unreachable", "canceled":
				want := gateway
				if state == "canceled" {
					want = context.Canceled
				}
				if !errors.Is(err, want) || stop+attach+rollback != 0 || d.Current() != from || tun.Running() != from.NodeName || d.Tunnel().Since != started {
					t.Fatalf("failed preparation disturbed the old tunnel: %v", err)
				}
			case "cleanup failed":
				if err == nil || stop != 1 || attach+rollback != 0 || d.Current() != nil {
					t.Fatal("continued after stop failure")
				}
			case "attach failed":
				if !errors.Is(err, gateway) || !errors.Is(err, daemon.ErrStartFailed) || rollback != 1 || d.Current() != from || tun.Running() != from.NodeName {
					t.Fatal("rollback failed")
				}
			default:
				if err != nil || attach != 1 || rollback != 0 || d.Current() != to || tun.Running() != to.NodeName {
					t.Fatalf("failed to commit: %v", err)
				}
				if state == "reverted" {
					if _, err := d.Apply(ctx, r); !errors.Is(err, daemon.ErrPending) {
						t.Fatal(err)
					}
					clock.fireAll()
					if prepare != 1 || rollback != 1 || cleanup != 1 || d.Current() != from {
						t.Fatal("reused prepared resources during revert")
					}
				}
			}
		})
	}
}
