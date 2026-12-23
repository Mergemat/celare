package cli_test

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Mergemat/celare/internal/daemon"
)

func TestTransportCheckLeavesProfileAlone(t *testing.T) {
	h := newHarness(t)
	const source = `[[node]]
name="Mine"
link="continuity://test-device@192.0.2.10:8443?stream=1&udp=1"
`
	write(t, filepath.Join(h.dir, "config.toml"), source)
	for _, args := range [][]string{
		{"Mine", "session", "--check"}, {"Mine", "session"}, {"Mine", "flow"}, {"Mine", "flow", "--check"}, {"Mine", "unknown"}, {"Missing", "session"},
	} {
		code, env := h.runJSON(append([]string{"nodes", "transport"}, args...)...)
		if code == 0 || env.Error == nil || h.config() != source {
			t.Fatalf("unexpected success or edit for %v", args)
		}
		if args[0] == "Mine" && args[1] != "unknown" && env.Error.Code != "transport_check_failed" {
			t.Fatalf("unexpected error %v", env.Error)
		}
		b, _ := json.Marshal(env)
		if bytes.Contains(b, []byte("test-device")) || bytes.Contains(b, []byte("192.0.2.10")) {
			t.Fatal("private pairing included in error")
		}
	}
}
func TestTransportPreview(t *testing.T) {
	h := newHarnessWithDaemon(t, "", nil)
	const source = `[[node]]
name="Mine"
link="continuity://test-device@192.0.2.10:8443?stream=1&udp=1"
`
	path := filepath.Join(h.dir, "config.toml")
	write(t, path, source)
	if code, env := h.runJSON("connect", "Mine"); code != 0 {
		t.Fatal(env.Error)
	}
	write(t, path, strings.Replace(source, "?stream", "?session=1&stream", 1))
	code, env := h.runJSON("nodes", "list")
	var rows []struct{ Transport string }
	if code != 0 || json.Unmarshal(env.Data, &rows) != nil || len(rows) != 1 || rows[0].Transport != "session" {
		t.Fatalf("missing session in nodes list: %s", env.Data)
	}
	code, env = h.runJSON("apply", "--dry-run")
	var c daemon.Change
	if code != 0 || json.Unmarshal(env.Data, &c) != nil || c.Diff.ContinuityTransport == nil || *c.Diff.ContinuityTransport != (daemon.StringDiff{From: "exchange", To: "session"}) {
		t.Fatalf("missing session diff: %s", env.Data)
	}
	if bytes.Contains(env.Data, []byte("test-device")) || bytes.Contains(env.Data, []byte("192.0.2.10")) {
		t.Fatal("private pairing included in preview")
	}
}

func TestFlowPreflightChecksDNSWithoutEditingRules(t *testing.T) {
	h := newHarness(t)
	if code, env := h.runJSON("config", "check", "--flow"); code != 0 || !env.OK {
		t.Fatalf("default settings: %+v", env.Error)
	}
	source := "dns = [\"https://dns.example.com/dns-query\"]\n" + baseConfig
	write(t, filepath.Join(h.dir, "config.toml"), source)
	if code, env := h.runJSON("config", "check", "--flow"); code == 0 || env.Error == nil || env.Error.Code != "routing_required" || h.config() != source {
		t.Fatalf("unexpected preflight result: %+v", env.Error)
	}
	if code, _ := h.runJSON("config", "check"); code != 0 {
		t.Fatal("ordinary profile rejected")
	}
}
