package cli

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Mergemat/celare/internal/api"
	"github.com/Mergemat/celare/internal/daemon"
	"github.com/Mergemat/celare/internal/netconf"
	"github.com/Mergemat/celare/internal/node"
	"github.com/Mergemat/celare/internal/system"
)

func TestCaptureStatus(t *testing.T) {
	for _, tc := range []struct{ issue, want string }{
		{"tun_down", "VPN interface down"},
		{"tun_missing", "VPN interface missing"},
		{"routes_missing", "VPN routes missing"},
		{"dns_changed", "VPN DNS changed"},
	} {
		s := api.Tunnel{TunnelState: daemon.TunnelState{State: "up", Node: "home", FullTunnel: true}, System: &api.SystemInfo{CaptureWarning: tc.issue}}
		b, err := json.Marshal(s.System)
		if err != nil || string(b) != `{"captureWarning":"`+tc.issue+`"}` {
			t.Fatalf("JSON: %s, err %v", b, err)
		}
		var output strings.Builder
		printTunnel(&output, s)
		if got := output.String(); got != "warning · home · "+tc.want+" · traffic may bypass the VPN\n" {
			t.Fatalf("status %q", got)
		}
		s.State, s.Recovering = "down", true
		if captureWarning(s) != "" {
			t.Fatal("capture status overrode recovery")
		}
	}
	s := api.Tunnel{TunnelState: daemon.TunnelState{State: "up", Node: "home"}}
	for _, info := range []*api.SystemInfo{nil, {}, {CaptureWarning: "unknown code"}} {
		s.System = info
		var output strings.Builder
		printTunnel(&output, s)
		if !strings.HasPrefix(output.String(), "up · home · since ") {
			t.Fatal(output.String())
		}
	}
	b, err := json.Marshal(api.SystemInfo{})
	if err != nil || string(b) != "{}" {
		t.Fatalf("unexpected warning field: %s, err %v", b, err)
	}
}

// A confirmed capture fault is diagnostic only. No real network services,
// DNS, route changes, devices or child processes are involved.
func TestCaptureWatcherKeepsRequestedSession(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		var starts, checks atomic.Int32
		var issue atomic.Value
		issue.Store(system.CaptureWarning(""))
		tunnel := &system.Tunnel{
			RestorePath:    filepath.Join(t.TempDir(), "restore.json"),
			Routes:         func() ([]netconf.Route, error) { return []netconf.Route{{Interface: "en0", Gateway: "192.0.2.1"}}, nil },
			Interfaces:     func() ([]string, error) { return []string{"en0"}, nil },
			ChangeRoute:    func(bool, system.RouteSpec) error { return nil },
			SetDNS:         func(bool) error { return nil },
			InspectCapture: func(string) system.CaptureWarning { checks.Add(1); return issue.Load().(system.CaptureWarning) },
			StartPacket: func(system.PacketPlan) (system.PacketEngine, error) {
				starts.Add(1)
				return &fakeEngine{done: make(chan struct{})}, nil
			},
		}
		defer func() { cancel(); synctest.Wait(); tunnel.Stop() }()
		d := daemon.New(tunnel, wallClock{}, noProbe{})
		n, err := node.ParseLink("continuity://laptop@192.0.2.10:8443")
		if err != nil {
			t.Fatal(err)
		}
		saved := &daemon.Spec{NodeName: "home", Node: n, FullTunnel: true}
		if err := d.Resume(ctx, saved); err != nil {
			t.Fatal(err)
		}
		issue.Store(system.CaptureRoutesMissing)
		go watchTunnel(ctx, d, tunnel, nil)
		synctest.Wait()
		check := func(after time.Duration, want system.CaptureWarning) {
			t.Helper()
			time.Sleep(after)
			synctest.Wait()
			_, _, got, _ := tunnel.RuntimeInfo()
			if got != want || d.Current() != saved || d.Recovery() != nil || starts.Load() != 1 || d.Tunnel().State != "up" {
				t.Fatalf("got %q, want %q, starts %d, status %+v", got, want, starts.Load(), d.Tunnel())
			}
		}
		check(5*time.Second, "")
		assertWarnings(t, d)
		check(5*time.Second, system.CaptureRoutesMissing)
		check(time.Minute, system.CaptureRoutesMissing)
		issue.Store(system.CaptureWarning("unknown"))
		check(10*time.Second, system.CaptureRoutesMissing)
		assertWarnings(t, d, "routes_missing")
		issue.Store(system.CaptureWarning(""))
		check(5*time.Second, "")
		issue.Store(system.CaptureDNSChanged)
		check(10*time.Second, system.CaptureDNSChanged)
		issue.Store(system.CaptureWarning(""))
		check(5*time.Second, "")
		assertWarnings(t, d, "routes_missing", "capture_cleared", "dns_changed", "capture_cleared")
		issue.Store(system.CaptureTunnelMissing)
		check(10*time.Second, system.CaptureTunnelMissing)
		if _, err := d.Apply(ctx, daemon.Request{Action: daemon.Disconnect}); err != nil {
			t.Fatal(err)
		}
		last := checks.Load()
		assertWarnings(t, d, "routes_missing", "capture_cleared", "dns_changed", "capture_cleared", "tun_missing")
		time.Sleep(time.Minute)
		synctest.Wait()
		assertWarnings(t, d, "routes_missing", "capture_cleared", "dns_changed", "capture_cleared", "tun_missing")
		if _, tun, warning, _ := tunnel.RuntimeInfo(); tun != "" || warning != "" || checks.Load() != last || starts.Load() != 1 || d.Current() != nil || d.Recovery() != nil {
			t.Fatalf("disconnected tunnel retained state: status %+v, checks %d, starts %d", d.Tunnel(), checks.Load(), starts.Load())
		}
	})
}

func TestUplinkStatus(t *testing.T) {
	for issue, text := range map[string]string{
		"uplink_uncertain":   "Disconnect and reconnect this profile",
		"uplink_rejected":    "Celare will retry",
		"uplink_unavailable": "Check your connection",
	} {
		info := &api.SystemInfo{UplinkWarning: issue}
		b, err := json.Marshal(info)
		if err != nil || string(b) != `{"uplinkWarning":"`+issue+`"}` {
			t.Fatal("unexpected data", string(b), err)
		}
		info.Interface, info.Tun = "private", "sensitive"
		s := api.Tunnel{TunnelState: daemon.TunnelState{State: "up", Node: "home"}, System: info}
		var output strings.Builder
		printTunnel(&output, s)
		line := output.String()
		if !strings.Contains(line, text) || strings.Contains(line, "private") || strings.Contains(line, "sensitive") || strings.Contains(line, "bypass") || strings.Count(line, "warning ·") != 1 {
			t.Fatal(line)
		}
		info.CaptureWarning = "dns_changed"
		output.Reset()
		printTunnel(&output, s)
		if !strings.Contains(output.String(), "VPN DNS changed") || strings.Contains(output.String(), text) {
			t.Fatal(output.String())
		}
		s.Recovering = true
		if uplinkWarning(s) != "" {
			t.Fatal("stale warning during recovery")
		}
	}
}
