package cli_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Mergemat/celare/internal/config"
	"github.com/Mergemat/celare/internal/daemon"
)

const fullLink = "continuity://private-device@192.0.2.42:8443?stream=1&udp=1#Gateway"

func TestFullTunnelNodeIsLocalAndExplicit(t *testing.T) {
	h := newHarness(t)
	before := h.config()
	for _, args := range [][]string{
		{"--full-tunnel", "trojan://secret@203.0.113.11:443#Other"},
		{"--dry-run", "--full-tunnel", "trojan://secret@203.0.113.11:443#Other"},
		{"--name", "main/Gateway", "--full-tunnel", fullLink},
		{"continuity://test@192.0.2.1:443?full_tunnel=1"},
		{"continuity://test@192.0.2.1:443?fullTunnel=true"},
		{"continuity://test@192.0.2.1:443?full-tunnel=1"},
	} {
		code, env := h.runJSON(append([]string{"nodes", "add"}, args...)...)
		if code == 0 || env.OK || h.config() != before {
			t.Fatalf("invalid add succeeded or wrote config: %v", args)
		}
	}
	type result struct {
		Name       string
		FullTunnel *bool
		Node       json.RawMessage
	}
	for _, args := range [][]string{
		{"nodes", "add", "--full-tunnel", fullLink, "--dry-run"},
		{"nodes", "add", "--full-tunnel", fullLink},
		{"nodes", "show", "Gateway"},
	} {
		code, env := h.runJSON(args...)
		var got result
		if code != 0 || json.Unmarshal(env.Data, &got) != nil || got.Name != "Gateway" || got.FullTunnel == nil || !*got.FullTunnel ||
			bytes.Contains(got.Node, []byte("fullTunnel")) || bytes.Contains(env.Data, []byte("private-device")) {
			t.Fatalf("%v failed or exposed device details: %+v", args, env)
		}
		if slices.Contains(args, "--dry-run") && h.config() != before {
			t.Fatal("dry run changed configuration")
		}
	}
	cfg, err := config.Parse([]byte(h.config()))
	if err != nil || len(cfg.Check()) != 0 || len(cfg.Nodes) != 2 || !cfg.Nodes[1].FullTunnel || cfg.Nodes[1].Link != fullLink ||
		!strings.HasPrefix(h.config(), before) || strings.Count(h.config(), "full_tunnel = true") != 1 {
		t.Fatalf("unexpected edit: %s (%v)", h.config(), err)
	}
	// An attempted subscription import cannot inherit the manual entry's flag,
	// even when it uses exactly the same link and name.
	write(t, filepath.Join(h.dir, "subscriptions", "main.txt"), fullLink+"\ntrojan://pw@192.0.2.2:443#Gateway\n")
	code, env := h.runJSON("nodes", "list")
	var list []result
	if code != 0 || json.Unmarshal(env.Data, &list) != nil || len(list) != 3 || list[0].FullTunnel != nil ||
		list[1].FullTunnel == nil || !*list[1].FullTunnel || list[2].Name != "main/Gateway" || list[2].FullTunnel != nil {
		t.Fatalf("unexpected fullTunnel flags: %s", env.Data)
	}
	if code, stdout, _ := h.run("nodes", "list"); code != 0 || !strings.Contains(stdout, "full tunnel") {
		t.Fatal(stdout)
	}
	if code, env := h.runJSON("nodes", "show", "tokyo"); code != 0 || bytes.Contains(env.Data, []byte("fullTunnel")) {
		t.Fatal(string(env.Data))
	}
	if code, env := h.runJSON("nodes", "remove", "Gateway"); code != 0 || h.config() != before {
		t.Fatalf("remove changed other settings: %v %s", env.Error, h.config())
	}
}

func TestFullTunnelRejectsInvalidConfig(t *testing.T) {
	h := newHarness(t)
	for _, bad := range []string{
		"full_tunnel = true\n" + baseConfig,
		strings.Replace(baseConfig, `name = "tokyo"`, "name = \"tokyo\"\nfull_tunnel = true", 1),
		strings.Replace(baseConfig, `name = "main"`, "name = \"main\"\nfull_tunnel = true", 1),
	} {
		write(t, filepath.Join(h.dir, "config.toml"), bad)
		for _, args := range [][]string{{"config", "check"}, {"nodes", "list"}, {"connect", "tokyo", "--dry-run"}} {
			if code, env := h.runJSON(args...); code == 0 || env.OK {
				t.Fatalf("%v accepted unsupported policy", args)
			}
		}
	}
}

func TestFullTunnelPreviewApplyAndRollback(t *testing.T) {
	h := newHarness(t)
	settings := `default = "direct"
dns = ["https://8.8.8.8/dns-query"]
` + baseConfig
	for i := 1; i <= 10; i++ {
		settings += fmt.Sprintf("\n[[rule]]\nname = \"custom%d\"\naction = \"block\"\ndomains = [\"domain:example%d.test\"]\n", i, i)
	}
	write(t, filepath.Join(h.dir, "config.toml"), settings)
	run := func(args ...string) envelope {
		t.Helper()
		code, env := h.runJSON(args...)
		if code != 0 || !env.OK {
			t.Fatalf("%v: %+v", args, env.Error)
		}
		return env
	}
	run("nodes", "add", "--full-tunnel", fullLink)
	before := h.config()
	run("connect", "tokyo")
	var change daemon.Change
	preview := run("connect", "Gateway", "--dry-run")
	if json.Unmarshal(preview.Data, &change) != nil || change.State != daemon.Planned || change.To == nil || !change.To.FullTunnel ||
		change.Diff.Default == nil || change.Diff.Default.To != "proxy" || change.Diff.Rules == nil || len(change.Diff.Rules.Removed) != 11 ||
		change.Diff.DNS == nil || !slices.Equal(change.Diff.DNS.To, config.DefaultDNS) || h.tun.running != "tokyo" {
		t.Fatalf("unexpected preview: %s", preview.Data)
	}
	run("connect", "Gateway", "--confirm", "30s")
	run("revert", "pending")
	if h.tun.running != "tokyo" || bytes.Contains(run("status").Data, []byte("fullTunnel")) {
		t.Fatal("previous profile did not return")
	}
	run("connect", "Gateway")
	if code, stdout, _ := h.run("status"); code != 0 || !strings.Contains(stdout, "full tunnel") {
		t.Fatal(stdout)
	}
	run("connect", "main/Osaka", "--confirm", "30s")
	run("revert", "pending")
	var restored daemon.TunnelState
	if json.Unmarshal(run("status").Data, &restored) != nil || h.tun.running != "Gateway" || restored.Node != "Gateway" || !restored.FullTunnel {
		t.Fatal("full tunnel did not return")
	}
	if h.config() != before || !strings.HasPrefix(before, settings) {
		t.Fatal("switching modified the saved global rules")
	}
	// Edits to global settings are picked up only when switching back.
	write(t, filepath.Join(h.dir, "config.toml"), strings.ReplaceAll(before, "8.8.8.8", "9.9.9.9"))
	for _, args := range [][]string{{"apply", "--dry-run"}, {"apply"}} {
		var applied daemon.Change
		env := run(args...)
		if json.Unmarshal(env.Data, &applied) != nil || applied.To == nil || !applied.To.FullTunnel || applied.Diff != (daemon.Diff{}) {
			t.Fatalf("global changes leaked into a full tunnel: %s", env.Data)
		}
	}
	var back daemon.Change
	env := run("connect", "tokyo")
	if json.Unmarshal(env.Data, &back) != nil || back.Diff.Rules == nil || len(back.Diff.Rules.Added) != 11 || back.Diff.Default == nil || back.Diff.Default.To != "direct" ||
		back.Diff.DNS == nil || !slices.Equal(back.Diff.DNS.To, []string{"https://9.9.9.9/dns-query"}) {
		t.Fatalf("global routing not restored: %s", env.Data)
	}
}

func TestFullTunnelIgnoresGlobalDNSWarnings(t *testing.T) {
	h := newHarness(t)
	h.runJSON("rules", "add", "direct", "1.1.1.0/24", "--name", "cf")
	h.runJSON("nodes", "add", "--full-tunnel", fullLink)
	for _, args := range [][]string{{"connect", "Gateway", "--dry-run"}, {"connect", "Gateway"}, {"apply", "--dry-run"}, {"apply"}} {
		code, env := h.runJSON(args...)
		if code != 0 || len(env.Warnings) != 0 || strings.Contains(strings.Join(env.Next, " "), "rules add") {
			t.Fatalf("%v: %+v", args, env)
		}
	}
	if code, env := h.runJSON("connect", "tokyo"); code != 0 || len(env.Warnings) == 0 {
		t.Fatal("missing global DNS warning")
	}
}
