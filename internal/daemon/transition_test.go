package daemon_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Mergemat/celare/internal/daemon"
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
