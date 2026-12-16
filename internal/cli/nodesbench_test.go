package cli

import (
	"context"
	"testing"
	"time"

	"github.com/Mergemat/celare/internal/api"
	"github.com/Mergemat/celare/internal/daemon"
	"github.com/Mergemat/celare/internal/probe"
)

func TestBenchmarkSummary(t *testing.T) {
	b := benchmark{Samples: []probe.Result{{Error: "timeout"}}}
	b.summarize()
	if b.Success != 0 || b.Median != 0 {
		t.Fatal(b)
	}
	for i, s := range []float64{8, 2, 3, 12} {
		b.Samples = append(b.Samples, probe.Result{OK: true, Mbps: s})
		b.summarize()
		if b.Success != i+1 || b.Median != []float64{8, 5, 3, 5.5}[i] {
			t.Fatal(b)
		}
	}
}

type activeBench struct {
	status  api.Tunnel
	checked string
}

func (f *activeBench) Tunnel(context.Context) (api.Tunnel, error)            { return f.status, nil }
func (f *activeBench) ActiveProbeTunnel(context.Context, daemon.Spec) string { return f.checked }

func TestBenchmarkGuardFollowsTheSession(t *testing.T) {
	state := api.Tunnel{TunnelState: daemon.TunnelState{State: "up", Node: "home", Since: time.Now()}}
	service := &activeBench{status: state, checked: "utun3"}
	reset := func() {
		service.status = state
		service.checked = "utun3"
		service.status.System = &api.SystemInfo{Interface: "en0", Tun: "utun3"}
	}
	reset()
	ctx := t.Context()
	check, err := newBenchmarkGuard(ctx, service, daemon.Spec{NodeName: "home"})
	if err != nil {
		t.Fatal(err)
	}
	if err = check.verify(ctx); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(){
		"other_profile": func() { service.status.Node = "work" },
		"disconnected":  func() { service.status.State = "down" },
		"edited":        func() { service.checked = "" },
		"reconnected":   func() { service.status.Since = state.Since.Add(time.Second) },
		"rebound":       func() { service.status.System.Interface = "en3" },
		"replaced":      func() { service.status.System.Tun = "utun9" },
		"no_system":     func() { service.status.System = nil },
		"pending":       func() { service.status.Pending = &daemon.Change{} },
	} {
		reset()
		change()
		if check.verify(ctx) == nil {
			t.Errorf("accepted %s", name)
		}
	}
	reset()
	cancelled, stop := context.WithCancel(ctx)
	stop()
	if check.verify(cancelled) != context.Canceled {
		t.Fatal("cancelled benchmark continued")
	}
}
