package cli_test

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Mergemat/celare/internal/api"
	"github.com/Mergemat/celare/internal/daemon"
	"github.com/Mergemat/celare/internal/node"
	"github.com/Mergemat/celare/internal/packetstats"
)

func TestContinuityStreamOptionEdges(t *testing.T) {
	h := newHarness(t)
	const profile = "continuity://test-device@192.0.2.10:443?"
	before := h.config()
	for _, opts := range []string{
		"stream=1",
		"udp=1&stream=1&repair=1",
		"udp=1&stream=1&%73tream=1",
		"udp=1&stream=1&stream=0",
		"udp=1&stream=1&h2=1",
		"retry=1",
		"udp=1&retry=1&repair=1",
		"udp=1&retry=1&stream=1",
		"udp=1&retry=1&%72etry=1",
	} {
		code, env := h.runJSON("nodes", "add", profile+opts+"#Lab")
		if code == 0 || env.Error == nil || env.Error.Code != "bad_link" || h.config() != before {
			t.Fatalf("unexpected result for %q: %+v", opts, env)
		}
	}
	if code, env := h.runJSON("nodes", "add", profile+"udp=1&stream=1#Lab"); code != 0 {
		t.Fatal(env.Error)
	}
	code, env := h.runJSON("nodes", "show", "Lab")
	var shown struct{ Node node.Node }
	if code != 0 || json.Unmarshal(env.Data, &shown) != nil || !shown.Node.Packet.UDPStream || bytes.Contains(env.Data, []byte("test-device")) {
		t.Fatalf("missing ordered delivery or exposed identity: %s", env.Data)
	}
}

func TestContinuityStreamChangePreview(t *testing.T) {
	stats := &packetstats.Summary{LastReport: time.Now().Add(-time.Minute), UDP: packetstats.UDP{Attempts: 2, Established: 2, StreamFlows: 2, StreamH2Flows: 1}}
	h := newHarnessWithDaemon(t, "", &api.SystemInfo{Continuity: stats})
	setProfile := func(options string) {
		write(t, filepath.Join(h.dir, "config.toml"), `[[node]]
name = "Lab"
link = "continuity://test-device@192.0.2.10:443`+options+`"`)
	}
	setProfile("?udp=1")
	if code, env := h.runJSON("connect", "Lab"); code != 0 {
		t.Fatal(env.Error)
	}
	// Reports from a previous profile can still include ordered delivery.
	if code, out, _ := h.run("status"); code != 0 || !strings.Contains(out, "Continuity · all profiles · last 10 min") || !strings.Contains(out, "2 stream flows (1 used H2)") {
		t.Fatalf("missing history scope: %s", out)
	}

	for _, tc := range []struct{ opts, from, to string }{
		{"?udp=1&stream=1", "datagram", "stream"},
		{"?udp=1&repair=1", "stream", "repair"},
		{"?udp=1&retry=1", "repair", "retry"},
		{"", "retry", "off"},
		{"?udp=1", "off", "datagram"},
	} {
		setProfile(tc.opts)
		code, env := h.runJSON("apply", "--dry-run")
		var c daemon.Change
		want := daemon.StringDiff{From: tc.from, To: tc.to}
		if code != 0 || json.Unmarshal(env.Data, &c) != nil || c.Diff.ContinuityUDP == nil || *c.Diff.ContinuityUDP != want {
			t.Fatalf("missing %v in planned change: %s", want, env.Data)
		}
		if bytes.Contains(env.Data, []byte("test-device")) || bytes.Contains(env.Data, []byte("192.0.2.10")) {
			t.Fatal("planned change includes private settings")
		}
		code, preview, _ := h.run("apply", "--dry-run")
		if code != 0 || !strings.Contains(preview, "Continuity UDP · "+tc.from+" → "+tc.to) {
			t.Fatalf("unexpected preview: %s", preview)
		}
		if code, env := h.runJSON("apply"); code != 0 {
			t.Fatal(env.Error)
		}
		if code, env := h.runJSON("apply", "--dry-run"); code != 0 || bytes.Contains(env.Data, []byte("continuityUDP")) {
			t.Fatalf("unchanged UDP mode produced a diff: %s", env.Data)
		}
	}
}
