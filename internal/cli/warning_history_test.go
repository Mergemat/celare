package cli

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Mergemat/celare/internal/api"
	"github.com/Mergemat/celare/internal/daemon"
)

func assertWarnings(t *testing.T, d *daemon.Daemon, want ...string) {
	t.Helper()
	var got []string
	for _, e := range d.RecentWarnings() {
		got = append(got, e.Code)
	}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
}

func TestRecentWarningHistory(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d := daemon.New(nil, wallClock{}, nil)
		d.NoteWarning("dns_changed")
		for range 4 {
			d.NoteWarning("routes_missing")
			time.Sleep(time.Second)
			d.NoteWarning("capture_cleared")
			time.Sleep(time.Second)
		}
		d.NoteWarning("unknown")
		d.NoteWarning("untrusted profile 192.0.2.1")
		events := d.RecentWarnings()
		if len(events) != 8 || events[0].Code != "routes_missing" || events[7].Code != "capture_cleared" || len(d.Events(0)) != 0 {
			t.Fatal(events)
		}
		events[0].Code = "test"
		if d.RecentWarnings()[0].Code != "routes_missing" {
			t.Fatal("mutable snapshot")
		}
		for range 10 {
			go func() {
				for range 100 {
					d.NoteWarning("tun_down")
					d.RecentWarnings()
				}
			}()
		}
		synctest.Wait()
		time.Sleep(20 * time.Minute)
		if got := d.RecentWarnings(); len(got) != 8 {
			t.Fatal(got)
		}
		time.Sleep(40*time.Minute + time.Second)
		assertWarnings(t, d)
	})
}

func TestWarningHistoryOutput(t *testing.T) {
	stamp := time.Date(2001, 2, 3, 4, 5, 6, 0, time.UTC)
	private := "secret.example/key-123"
	tnl := api.Tunnel{Version: private, LastNode: private, TunnelState: daemon.TunnelState{Node: private, Pending: &daemon.Change{Probe: private}}, System: &api.SystemInfo{Interface: private, Tun: private, CaptureWarning: private, RecentWarnings: []daemon.WarningEvent{
		{Time: stamp, Code: "reconnecting"}, {Time: stamp, Code: "session_restarted"}, {Time: stamp, Code: private},
	}}}
	for _, asJSON := range []bool{false, true} {
		var out strings.Builder
		a := &app{env: Env{Stdout: &out}, json: asJSON}
		if err := a.warningHistory(tnl); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(out.String(), private) || !strings.Contains(out.String(), "reconnecting") {
			t.Fatal("unsafe history")
		}
		if asJSON {
			var env struct{ Data []daemon.WarningEvent }
			if err := json.Unmarshal([]byte(out.String()), &env); err != nil || !slices.Equal(tnl.System.RecentWarnings[:2], env.Data) {
				t.Fatal("history output")
			}
		}
		out.Reset()
		if err := a.warningHistory(api.Tunnel{}); err != nil {
			t.Fatal(err)
		}
		if asJSON {
			var env struct{ Data []daemon.WarningEvent }
			if err := json.Unmarshal([]byte(out.String()), &env); err != nil || env.Data == nil || len(env.Data) > 0 {
				t.Fatal("old daemon", out.String())
			}
		}
	}
}

func TestWarningReportBounds(t *testing.T) {
	stamp := time.Date(2001, 2, 3, 4, 5, 6, 0, time.FixedZone("example", 3*3600))
	rows := []daemon.WarningEvent{{Code: "tun_down"}}
	for i := range 12 {
		rows = append(rows, daemon.WarningEvent{Code: "reconnecting", Time: stamp.Add(time.Duration(i) * time.Second)})
	}
	var out strings.Builder
	a := &app{env: Env{Stdout: &out}, json: true}
	if err := a.warningHistory(api.Tunnel{System: &api.SystemInfo{RecentWarnings: rows}}); err != nil {
		t.Fatal(err)
	}
	var env struct{ Data []daemon.WarningEvent }
	if err := json.Unmarshal([]byte(out.String()), &env); err != nil || len(env.Data) != 8 || env.Data[0].Time != stamp.Add(4*time.Second).UTC() {
		t.Fatal("unbounded warning report or unexpected time zone", out.String())
	}
	if rows[5].Time.Location() == time.UTC {
		t.Fatal("report changed the original diagnostics")
	}
}
