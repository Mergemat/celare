package cli_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Mergemat/celare/internal/api"
	"github.com/Mergemat/celare/internal/cli"
	"github.com/Mergemat/celare/internal/config"
	"github.com/Mergemat/celare/internal/daemon"
	"github.com/Mergemat/celare/internal/packetstats"
	"github.com/google/go-cmp/cmp"
	"github.com/xtls/xray-core/common/geodata"
	"google.golang.org/protobuf/proto"
)

type fakeTunnel struct{ running string }

func (f *fakeTunnel) Start(s daemon.Spec) error { f.running = s.NodeName; return nil }
func (f *fakeTunnel) Stop() error               { f.running = ""; return nil }

type realClock struct{}

func (realClock) Now() time.Time { return time.Now() }
func (realClock) AfterFunc(d time.Duration, f func()) func() bool {
	return time.AfterFunc(d, f).Stop
}

type okProbe struct{}

func (okProbe) Probe(context.Context, string) error { return nil }

const baseConfig = `# test config
[[node]]
name = "tokyo"
link = "trojan://s3cret-pw@203.0.113.10:443?security=tls&sni=tokyo.example.test#Tokyo"

[[subscription]]
name = "main"
url = "https://panel.example.test/sub/t0ken"

[[rule]]
name = "lan"
action = "direct"
ips = ["10.0.0.0/8"]
`

type harness struct {
	t    *testing.T
	dir  string
	sock string
	tun  *fakeTunnel
}

// newHarness writes config.toml, a cached subscription, and runs a daemon
// API with a fake tunnel.
func newHarness(t *testing.T) *harness {
	t.Helper()
	return newHarnessWithDaemon(t, "", nil)
}

// newHarnessWithDaemon runs a daemon that reports daemonVersion.
func newHarnessWithDaemon(t *testing.T, daemonVersion string, info *api.SystemInfo) *harness {
	t.Helper()
	dir := t.TempDir()
	write(t, filepath.Join(dir, "config.toml"), baseConfig)
	write(t, filepath.Join(dir, "subscriptions", "main.txt"), "hy2://auth@203.0.113.20:443?security=tls#Osaka\n")
	f, err := os.CreateTemp("/tmp", "celare-cli-*.sock")
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	h := &harness{t: t, dir: dir, sock: f.Name(), tun: &fakeTunnel{}}
	srv := &api.Server{Version: daemonVersion, Daemon: daemon.New(h.tun, realClock{}, okProbe{}), ConfigDir: dir, StatePath: filepath.Join(dir, "state.json")}
	srv.System = func() *api.SystemInfo { return info }
	stop, err := srv.Listen(h.sock, os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stop(); os.Remove(h.sock) })
	return h
}

func write(t *testing.T, path, content string) {
	t.Helper()
	os.MkdirAll(filepath.Dir(path), 0o700)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func (h *harness) run(args ...string) (code int, stdout, stderr string) {
	var out, errOut bytes.Buffer
	code = cli.Run(context.Background(), args, cli.Env{
		Stdout: &out, Stderr: &errOut, ConfigDir: h.dir, Socket: h.sock,
	})
	return code, out.String(), errOut.String()
}

type envelope struct {
	OK       bool            `json:"ok"`
	Data     json.RawMessage `json:"data"`
	Next     []string        `json:"next"`
	Warnings []string        `json:"warnings"`
	Error    *api.Error      `json:"error"`
}

// runJSON runs with --json and checks stdout is exactly one JSON document.
func (h *harness) runJSON(args ...string) (int, envelope) {
	h.t.Helper()
	code, stdout, _ := h.run(append(args, "--json")...)
	var env envelope
	dec := json.NewDecoder(strings.NewReader(stdout))
	if err := dec.Decode(&env); err != nil {
		h.t.Fatalf("%v: stdout is not JSON: %v\n%s", args, err, stdout)
	}
	if dec.More() {
		h.t.Fatalf("%v: stdout has more than one JSON document:\n%s", args, stdout)
	}
	return code, env
}

func (h *harness) config() string {
	b, _ := os.ReadFile(filepath.Join(h.dir, "config.toml"))
	return string(b)
}

func TestContinuityStatus(t *testing.T) {
	stats := &packetstats.Summary{
		Incomplete: true,
		LastReport: time.Now(),
		TCP: packetstats.TCP{
			Flows: 3, LastH2: 1, LastH3: 2, Retries: 4, SamePathRetries: 3, FrameTimeouts: 2, MaxUploadQueueMs: 31,
			SpeedChecks: 2, SpeedWins: 1, FrameHedges: 3, HedgeWins: 2,
		},
		UDP: packetstats.UDP{Attempts: 4, Established: 3, StreamFlows: 2, StreamH2Flows: 1, RepairFlows: 1, ParityReceived: 8, RepairBytesReceived: 9012, Recovered: 7, UnpairedFragments: 5},
	}
	h := newHarnessWithDaemon(t, "", &api.SystemInfo{Continuity: stats})
	code, env := h.runJSON("status")
	var status api.Tunnel
	if code != 0 || !env.OK || json.Unmarshal(env.Data, &status) != nil || status.System == nil {
		t.Fatalf("status failed: %+v", env)
	}
	if diff := cmp.Diff(stats, status.System.Continuity); diff != "" {
		t.Error(diff)
	}
	code, out, _ := h.run("status")
	for _, want := range []string{
		"down ·", "partial sample", "1 H2 / 2 H3", "4 retries (3 same path)", "2 frame timeouts", "max upload budget wait 31 ms",
		"parallel reads · 3 attempted · 2 took over", "download speed checks · 2 attempted · 1 chose a faster transport",
		"A speed check can also count as a parallel read.",
		"3/4 established", "2 stream flows (1 used H2)", "8 parity frames", "9012 repair bytes", "7 recovered", "5 unpaired fragments",
	} {
		if code != 0 || !strings.Contains(out, want) {
			t.Errorf("missing %q in %q", want, out)
		}
	}
}

func TestStatusWithoutDownloadChecks(t *testing.T) {
	stats := &packetstats.Summary{TCP: packetstats.TCP{Flows: 2, Retries: 1, SlowSwitches: 1}}
	h := newHarnessWithDaemon(t, "", &api.SystemInfo{Continuity: stats})
	for _, flags := range [][]string{{"status"}, {"status", "--history"}, {"status", "--json"}} {
		code, out, _ := h.run(flags...)
		for _, field := range []string{"speed check", "parallel read", "speedChecks", "speedWins", "frameHedges", "hedgeWins"} {
			if code != 0 || strings.Contains(out, field) {
				t.Errorf("unexpected download comparison on %v: %q", flags, out)
			}
		}
	}
}

func TestContinuityReadAndSpeedCountersAreIndependent(t *testing.T) {
	for _, tc := range []struct {
		tcp    packetstats.TCP
		want   string
		absent string
	}{
		{packetstats.TCP{Flows: 1, SpeedChecks: 2}, "download speed checks · 2 attempted", "parallel read"},
		{packetstats.TCP{Flows: 1, FrameHedges: 1, HedgeWins: 1}, "parallel reads · 1 attempted · 1 took over", "speed check"},
		{packetstats.TCP{Flows: 1, FrameHedges: 1}, "parallel reads · 1 attempted", "speed check"},
	} {
		h := newHarnessWithDaemon(t, "", &api.SystemInfo{Continuity: &packetstats.Summary{TCP: tc.tcp}})
		code, out, _ := h.run("status")
		if code != 0 || !strings.Contains(out, tc.want) || strings.Contains(out, tc.absent) ||
			strings.Contains(out, "0 took over") || strings.Contains(out, "0 chose") {
			t.Errorf("unexpected parallel read or comparison output: %q", out)
		}
		code, out, _ = h.run("status", "--json")
		if code != 0 || strings.Contains(out, `"hedgeWins":0`) || strings.Contains(out, `"speedWins":0`) {
			t.Errorf("unexpected zero values in JSON: %q", out)
		}
	}
}

func TestProbeHelpDescribesSystemRoutes(t *testing.T) {
	h := newHarness(t)
	code, out, _ := h.run("connect", "--help")
	if code != 0 || !strings.Contains(out, "system routing rules") || !strings.Contains(out, "may go direct") {
		t.Fatalf("missing system routing caveat in --probe help: %q", out)
	}
}

func TestContinuityUDPIngressStatus(t *testing.T) {
	stats := &packetstats.Summary{UDP: packetstats.UDP{
		Attempts: 2, Established: 2, LocalDrops: 3, IngressDropped: 7, IngressPending: 4, MaxQueueWaitMs: 240, MaxSendWaitMs: 130, SlowSends: 2, MaxQUICSmoothedRTTMs: 320,
	}}
	h := newHarnessWithDaemon(t, "", &api.SystemInfo{Continuity: stats})
	code, env := h.runJSON("status")
	var status api.Tunnel
	if code != 0 || json.Unmarshal(env.Data, &status) != nil || status.System == nil || !cmp.Equal(stats, status.System.Continuity) {
		t.Fatal("missing UDP ingress and send counters in status JSON")
	}
	code, out, _ := h.run("status")
	for _, want := range []string{"3 local drops", "7 receive buffer drops", "4 unread at shutdown", "2 sends ≥100 ms", "max queue wait 240 ms", "max transport send 130 ms · max smoothed QUIC RTT 320 ms"} {
		if code != 0 || !strings.Contains(out, want) {
			t.Errorf("missing %q in %q", want, out)
		}
	}
}

func TestContinuityUDPSendThreshold(t *testing.T) {
	for _, tc := range []struct {
		udp  packetstats.UDP
		show bool
	}{
		{packetstats.UDP{}, false},
		{packetstats.UDP{MaxQueueWaitMs: 99, MaxSendWaitMs: 99, MaxQUICSmoothedRTTMs: 499}, false},
		{packetstats.UDP{MaxQUICSmoothedRTTMs: 500}, true},
		{packetstats.UDP{MaxQueueWaitMs: 100}, true},
		{packetstats.UDP{MaxSendWaitMs: 100, SlowSends: 1}, true},
		{packetstats.UDP{IngressPending: 1}, true},
		{packetstats.UDP{IngressDropped: 1}, true},
	} {
		tc.udp.Attempts = 1
		stats := &packetstats.Summary{UDP: tc.udp}
		h := newHarnessWithDaemon(t, "", &api.SystemInfo{Continuity: stats})
		if code, out, _ := h.run("status"); code != 0 || strings.Contains(out, "max queue wait") != tc.show || strings.Contains(out, "max transport send") != tc.show ||
			strings.Contains(out, "smoothed QUIC RTT") != (tc.show && tc.udp.MaxQUICSmoothedRTTMs > 0) {
			t.Errorf("unexpected UDP send status %q", out)
		}
	}
}

func TestContinuityRetryStatus(t *testing.T) {
	stats := &packetstats.Summary{UDP: packetstats.UDP{
		Attempts: 3, Established: 3, RetryFlows: 2, RetrySent: 4, RetryRequested: 6, RetryReceived: 5, RetryExtraBytes: 900,
	}}
	h := newHarnessWithDaemon(t, "", &api.SystemInfo{Continuity: stats})
	code, env := h.runJSON("status")
	var status api.Tunnel
	if code != 0 || json.Unmarshal(env.Data, &status) != nil || status.System == nil || !cmp.Equal(stats, status.System.Continuity) {
		t.Fatal("missing retry counters in status JSON")
	}
	code, out, _ := h.run("status")
	for _, want := range []string{"all profiles · last 10 min", "2 flows with retry", "4 repeats sent", "6 replies requested", "5 repeats received", "900 extra outbound bytes"} {
		if code != 0 || !strings.Contains(out, want) {
			t.Errorf("missing %q in %q", want, out)
		}
	}
}

func TestContinuityStatusOmitsZeroStreamH2Flows(t *testing.T) {
	stats := &packetstats.Summary{UDP: packetstats.UDP{Attempts: 2, Established: 2, StreamFlows: 2}}
	h := newHarnessWithDaemon(t, "", &api.SystemInfo{Continuity: stats})
	if code, out, _ := h.run("status"); code != 0 || !strings.Contains(out, "2 stream flows") || strings.Contains(out, "used H2") {
		t.Fatalf("unexpected UDP stream status %q", out)
	}
}

func TestContinuityStatusOmitsZeroStreamFlows(t *testing.T) {
	stats := &packetstats.Summary{UDP: packetstats.UDP{Attempts: 1, Established: 1}}
	h := newHarnessWithDaemon(t, "", &api.SystemInfo{Continuity: stats})
	if code, out, _ := h.run("status"); code != 0 || !strings.Contains(out, "1/1 established") || strings.Contains(out, "stream flows") || strings.Contains(out, "flows with retry") {
		t.Fatalf("unexpected UDP status %q", out)
	}
}

func TestContinuityStatusOmitsZeroUploadWait(t *testing.T) {
	stats := &packetstats.Summary{TCP: packetstats.TCP{Flows: 1, MaxCreditQueueMs: 50}}
	h := newHarnessWithDaemon(t, "", &api.SystemInfo{Continuity: stats})
	if code, out, _ := h.run("status"); code != 0 || strings.Contains(out, "upload budget wait") {
		t.Fatalf("unexpected upload wait in %q", out)
	}
}

func TestOlderDaemonWarnsAndLeadsWithServiceInstall(t *testing.T) {
	h := newHarnessWithDaemon(t, "0.0.1", nil)
	_, env := h.runJSON("status")
	if len(env.Warnings) != 1 || !strings.Contains(env.Warnings[0], "0.0.1") {
		t.Errorf("warnings = %q, want one naming the daemon's 0.0.1", env.Warnings)
	}
	if len(env.Next) == 0 || env.Next[0] != "celare service install" {
		t.Errorf("next = %q, want it to lead with celare service install", env.Next)
	}
	_, env = h.runJSON("service", "status")
	if len(env.Warnings) != 0 {
		t.Errorf("service status warnings = %q, want none: it is the fix", env.Warnings)
	}
}

func TestTrialRequiresNamedActiveProfile(t *testing.T) {
	h := newHarness(t)
	args := []string{"connect", "--try-from=tokyo", "main/Osaka"}
	if code, result := h.runJSON(args...); code != 4 || result.Error == nil || result.Error.Code != "trial_unavailable" || h.tun.running != "" {
		t.Fatalf("trial from a disconnected state: code %d, running %q", code, h.tun.running)
	}
	if code, _ := h.runJSON("connect", "tokyo"); code != 0 {
		t.Fatal("opening current profile")
	}
	for _, bad := range [][]string{
		{"--try-from=tokyo"},
		{"--try-from=", "main/Osaka"},
		{"--try-from=other", "main/Osaka"},
		{"--try-from=tokyo", "tokyo"},
		{"--try-from=tokyo", "--confirm=0s", "main/Osaka"},
	} {
		if code, _ := h.runJSON(append([]string{"connect"}, bad...)...); code == 0 || h.tun.running != "tokyo" {
			t.Fatalf("invalid trial %q: code %d, running %q", bad, code, h.tun.running)
		}
	}
	code, out := h.runJSON("connect", "--try-from=tokyo", "--dry-run", "main/Osaka")
	if code != 0 || len(out.Next) != 1 || !strings.Contains(out.Next[0], "--try-from=") || h.tun.running != "tokyo" {
		t.Fatalf("dry run: %d, next %v, running %q", code, out.Next, h.tun.running)
	}
	code, out = h.runJSON(args...)
	var c daemon.Change
	if code != 0 || json.Unmarshal(out.Data, &c) != nil || c.State != daemon.Pending || c.Action != daemon.Connect ||
		c.From == nil || c.From.Node != "tokyo" || c.To == nil || c.To.Node != "main/Osaka" ||
		c.Deadline == nil || c.Deadline.Sub(c.CreatedAt) < time.Minute || c.Deadline.Sub(c.CreatedAt) >= 61*time.Second {
		t.Fatalf("timed trial: %d, %+v", code, c)
	}
	if code, _ := h.runJSON("revert", c.ID); code != 0 || h.tun.running != "tokyo" {
		t.Fatal("trial lost its original profile")
	}
}

// Exercise the app's exact option order, including the end-of-options
// marker. The fake daemon probes locally and must keep the previous
// profile as the rollback target even if a second request arrives.
func TestMenuTrialRequest(t *testing.T) {
	h := newHarness(t)
	if code, _ := h.runJSON("connect", "tokyo"); code != 0 {
		t.Fatal("starting the original profile")
	}
	args := []string{"connect", "--probe", "https://www.gstatic.com/generate_204", "--try-from=tokyo", "--confirm", "60s", "--json", "--", "main/Osaka"}
	code, raw, _ := h.run(args...)
	var out envelope
	var c daemon.Change
	if code != 0 || json.Unmarshal([]byte(raw), &out) != nil || !out.OK ||
		json.Unmarshal(out.Data, &c) != nil || c.State != daemon.Pending || c.Deadline == nil ||
		c.From == nil || c.From.Node != "tokyo" || h.tun.running != "main/Osaka" {
		t.Fatalf("trial: code=%d, state=%+v", code, c)
	}
	if code, _, _ := h.run(args...); code != 4 {
		t.Fatalf("duplicate trial: exit %d", code)
	}
	if code, _ := h.runJSON("confirm", c.ID); code != 0 || h.tun.running != "main/Osaka" {
		t.Fatal("could not keep the original trial")
	}
}

func TestServiceUpdateDefersPendingChange(t *testing.T) {
	h := newHarnessWithDaemon(t, "0.0.1", nil)
	if code, _ := h.runJSON("connect", "tokyo"); code != 0 {
		t.Fatal("opening committed profile")
	}
	code, trial := h.runJSON("connect", "main/Osaka", "--confirm", "1m")
	var c daemon.Change
	if code != 0 || json.Unmarshal(trial.Data, &c) != nil || c.State != daemon.Pending {
		t.Fatal("expected provisional switch")
	}
	_, status := h.runJSON("status")
	for _, e := range []envelope{trial, status} {
		if !slices.Equal(e.Next, []string{"celare confirm " + c.ID, "celare revert " + c.ID}) || len(e.Warnings) == 0 {
			t.Errorf("while pending: next %q warnings %q", e.Next, e.Warnings)
		}
	}
	if _, out, _ := h.run("nodes", "list"); strings.Contains(out, "celare service install") {
		t.Error("unrelated command recommended a restart while pending")
	}
	if code, _ := h.runJSON("revert", c.ID); code != 0 || h.tun.running != "tokyo" {
		t.Fatal("previous profile was not restored")
	}
	if _, settled := h.runJSON("status"); !slices.Contains(settled.Next, "celare service install") {
		t.Error("no upgrade advice after rollback")
	}
}

func TestNodesListIncludesSubscriptionNodes(t *testing.T) {
	h := newHarness(t)
	code, env := h.runJSON("nodes", "list")
	var nodes []struct{ Name, Protocol, Source string }
	json.Unmarshal(env.Data, &nodes)
	got := []string{}
	for _, n := range nodes {
		got = append(got, n.Name+" "+n.Protocol+" "+n.Source)
	}
	want := []string{"tokyo trojan config", "main/Osaka hysteria2 subscription:main"}
	if code != 0 || !env.OK {
		t.Fatalf("exit %d, envelope %+v", code, env)
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("nodes mismatch (-want +got):\n%s", diff)
	}
}

func TestNodesShowRedactsUnlessReveal(t *testing.T) {
	h := newHarness(t)
	_, env := h.runJSON("nodes", "show", "tokyo")
	if strings.Contains(string(env.Data), "s3cret-pw") || !strings.Contains(string(env.Data), "<redacted>") {
		t.Errorf("show leaked or did not mark the password: %s", env.Data)
	}
	_, env = h.runJSON("nodes", "show", "tokyo", "--reveal")
	if !strings.Contains(string(env.Data), "s3cret-pw") {
		t.Errorf("--reveal did not show the password: %s", env.Data)
	}
}

func TestNodesAddNamesFromTheLinkAndDryRunWritesNothing(t *testing.T) {
	h := newHarness(t)
	link := "vless://22222222-3333-4444-9555-666666666666@203.0.113.30:443?security=reality&pbk=k&sni=yahoo.com#Kyoto%20Fast"
	before := h.config()
	code, env := h.runJSON("nodes", "add", link, "--dry-run")
	if code != 0 || h.config() != before {
		t.Fatalf("dry run exit %d changed config.toml", code)
	}
	if !strings.Contains(string(env.Data), "Kyoto Fast") {
		t.Errorf("dry run does not show what would be added: %s", env.Data)
	}
	if code, _ := h.runJSON("nodes", "add", link); code != 0 {
		t.Fatalf("add exit %d", code)
	}
	if !strings.Contains(h.config(), "name = \"Kyoto Fast\"") || !strings.HasPrefix(h.config(), "# test config") {
		t.Errorf("config.toml after add:\n%s", h.config())
	}
}

func TestConnectWithConfirmTellsTheAgentHowToConfirm(t *testing.T) {
	h := newHarness(t)
	code, env := h.runJSON("connect", "main/Osaka", "--confirm", "30s")
	var c daemon.Change
	json.Unmarshal(env.Data, &c)
	if code != 0 || c.State != daemon.Pending || h.tun.running != "main/Osaka" {
		t.Fatalf("exit %d, change %+v, running %q", code, c, h.tun.running)
	}
	if len(env.Next) == 0 || !strings.HasPrefix(env.Next[0], "celare confirm "+c.ID) {
		t.Errorf("next = %v, want it to start with celare confirm %s", env.Next, c.ID)
	}
	if code, env := h.runJSON("confirm", c.ID); code != 0 || !env.OK {
		t.Errorf("confirm exit %d: %+v", code, env.Error)
	}
}

func TestExitCodes(t *testing.T) {
	h := newHarness(t)
	code, env := h.runJSON("connect", "nowhere")
	if code != 1 || env.OK || env.Error == nil || env.Error.Code != "node_not_found" {
		t.Errorf("unknown node: exit %d, error %+v; want 1 node_not_found", code, env.Error)
	}

	h.runJSON("connect", "tokyo", "--confirm", "30s")
	if code, env := h.runJSON("connect", "main/Osaka"); code != 4 || env.Error.Code != "change_pending" {
		t.Errorf("while pending: exit %d, error %+v; want 4 change_pending", code, env.Error)
	}

	if code, _, _ := h.run("connect", "--no-such-flag"); code != 2 {
		t.Errorf("unknown flag: exit %d, want 2", code)
	}

	os.Remove(h.sock)
	if code, env := h.runJSON("status"); code != 3 || env.Error.Code != "daemon_unreachable" {
		t.Errorf("no daemon: exit %d, error %+v; want 3 daemon_unreachable", code, env.Error)
	}
}

func TestRulesAddClassifiesMatches(t *testing.T) {
	h := newHarness(t)
	code, _ := h.runJSON("rules", "add", "proxy", "domain:openai.com", "203.0.113.0/24", "geoip:telegram", "--name", "ai", "--first")
	if code != 0 {
		t.Fatalf("exit %d", code)
	}
	want := "[[rule]]\nname = \"ai\"\naction = \"proxy\"\ndomains = [\"domain:openai.com\"]\nips = [\"203.0.113.0/24\", \"geoip:telegram\"]\n\n[[rule]]\nname = \"lan\""
	if !strings.Contains(h.config(), want) {
		t.Errorf("config.toml after rules add:\n%s", h.config())
	}
}

func TestRulesAddTakesIPv6CIDRsAndSlashedRegexps(t *testing.T) {
	h := newHarness(t)
	code, env := h.runJSON("rules", "add", "direct", "2606:4700:a0::/48", "regexp:^cdn/x$", "--dry-run")
	var got struct {
		Rule struct {
			Domains []string `json:"domains"`
			IPs     []string `json:"ips"`
		} `json:"rule"`
	}
	json.Unmarshal(env.Data, &got)
	if code != 0 || !cmp.Equal(got.Rule.IPs, []string{"2606:4700:a0::/48"}) || !cmp.Equal(got.Rule.Domains, []string{"regexp:^cdn/x$"}) {
		t.Errorf("exit %d, data %s, error %+v", code, env.Data, env.Error)
	}
}

func TestRulesExplainNamesTheMatchingRule(t *testing.T) {
	h := newHarness(t)
	_, env := h.runJSON("rules", "explain", "10.1.2.3")
	var got struct {
		Action string `json:"action"`
		Rule   *struct {
			Position int    `json:"position"`
			Name     string `json:"name"`
		} `json:"rule"`
	}
	json.Unmarshal(env.Data, &got)
	if got.Action != "direct" || got.Rule == nil || got.Rule.Position != 1 || got.Rule.Name != "lan" {
		t.Errorf("explain = %s, want direct by rule 1 (lan)", env.Data)
	}
	_, env = h.runJSON("rules", "explain", "203.0.113.99")
	json.Unmarshal(env.Data, &got)
	if got.Action != "proxy" || got.Rule != nil {
		t.Errorf("explain = %s, want proxy by the default", env.Data)
	}
}

// geo-update keeps geoip.dat in the config dir, not next to the binary.
func TestRulesExplainReadsGeoListsFromTheConfigDir(t *testing.T) {
	h := newHarness(t)
	list, _ := proto.Marshal(&geodata.GeoIPList{Entry: []*geodata.GeoIP{{
		Code: "TEST", Cidr: []*geodata.CIDR{{Ip: net.ParseIP("198.51.100.0").To4(), Prefix: 24}},
	}}})
	os.MkdirAll(filepath.Join(h.dir, "geo"), 0o755)
	os.WriteFile(filepath.Join(h.dir, "geo", "geoip.dat"), list, 0o644)
	h.runJSON("rules", "add", "direct", "geoip:test", "--name", "geo")

	_, env := h.runJSON("rules", "explain", "198.51.100.7")
	var got struct {
		Action string `json:"action"`
		Rule   *struct {
			Name string `json:"name"`
		} `json:"rule"`
	}
	json.Unmarshal(env.Data, &got)
	if !env.OK || got.Action != "direct" || got.Rule == nil || got.Rule.Name != "geo" {
		t.Errorf("explain = %s, error %+v; want direct by rule geo", env.Data, env.Error)
	}
}

// A rule that pulls the DNS server off the proxy makes every lookup depend
// on that server being reachable without it.
func TestRulesThatCaptureTheDNSServerWarn(t *testing.T) {
	h := newHarness(t)
	fix := "celare rules add proxy 1.1.1.1 --name dns --first"
	warnsWithFix := func(what string, env envelope) {
		t.Helper()
		named := slices.ContainsFunc(env.Warnings, func(w string) bool { return strings.Contains(w, "1.1.1.1") })
		if !named || len(env.Next) == 0 || env.Next[0] != fix {
			t.Errorf("%s: warnings %q, next %q; want a warning naming 1.1.1.1 and next led by %q", what, env.Warnings, env.Next, fix)
		}
	}

	_, env := h.runJSON("rules", "add", "direct", "1.1.1.0/24", "--name", "cf")
	warnsWithFix("rules add", env)
	h.runJSON("connect", "tokyo")
	_, env = h.runJSON("apply", "--dry-run")
	warnsWithFix("apply --dry-run", env)
	_, env = h.runJSON("config", "check")
	warnsWithFix("config check", env)

	if _, env := h.runJSON(strings.Fields(fix)[1:]...); len(env.Warnings) != 0 {
		t.Errorf("after the suggested rule: warnings %q, want none", env.Warnings)
	}
}

// A DNS server on the LAN is only reachable directly.
func TestLANDNSServerGoingDirectIsFine(t *testing.T) {
	h := newHarness(t)
	write(t, filepath.Join(h.dir, "config.toml"), "dns = [\"192.168.1.1\"]\n"+baseConfig)
	if _, env := h.runJSON("rules", "add", "direct", "192.168.0.0/16"); len(env.Warnings) != 0 {
		t.Errorf("warnings %q, want none", env.Warnings)
	}
}

func TestHumanOutputByDefault(t *testing.T) {
	h := newHarness(t)
	code, stdout, _ := h.run("status")
	if code != 0 || strings.HasPrefix(strings.TrimSpace(stdout), "{") || !strings.Contains(stdout, "down") {
		t.Errorf("status printed %q (exit %d), want a human line saying down", stdout, code)
	}
}

func TestConfigInitThenCheck(t *testing.T) {
	dir := t.TempDir()
	h := &harness{t: t, dir: dir, sock: "/nonexistent.sock"}
	if code, env := h.runJSON("config", "init"); code != 0 {
		t.Fatalf("init exit %d: %+v", code, env.Error)
	}
	if code, env := h.runJSON("config", "init"); code != 1 || env.Error.Code != "config_exists" {
		t.Errorf("second init: exit %d, error %+v; want config_exists", code, env.Error)
	}
	if code, env := h.runJSON("config", "check"); code != 0 || !env.OK {
		t.Errorf("check of a fresh config: exit %d, %+v", code, env.Error)
	}
}

func TestContinuityInitIsExplicitAndPreservesExistingRules(t *testing.T) {
	for _, mode := range []string{"default", "continuity"} {
		t.Run(mode, func(t *testing.T) {
			h := &harness{t: t, dir: t.TempDir(), sock: "/nonexistent.sock"}
			args := []string{"config", "init"}
			if mode == "continuity" {
				args = append(args, "--continuity")
			}
			if code, env := h.runJSON(args...); code != 0 {
				t.Fatalf("init: %+v", env.Error)
			}
			path := filepath.Join(h.dir, "config.toml")
			original, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			cfg, err := config.Parse(original)
			if err != nil || cfg.Default != config.Proxy || !slices.Equal(cfg.DNS, config.DefaultDNS) {
				t.Fatalf("wrong initial settings for %s: %+v, %v", mode, cfg, err)
			}
			if mode == "default" && (len(cfg.Rules) != 1 || cfg.Rules[0].Name != "local" || cfg.Rules[0].Action != config.Direct) {
				t.Fatal("ordinary init must keep the local direct rule")
			}
			if mode == "continuity" && len(cfg.Rules) != 0 {
				t.Fatal("Continuity does not support split rules")
			}
			if code, env := h.runJSON("config", "init", "--continuity"); code != 1 || env.Error.Code != "config_exists" {
				t.Fatalf("second init: %+v", env.Error)
			}
			if saved, err := os.ReadFile(path); err != nil || !bytes.Equal(saved, original) {
				t.Fatal("second init changed the config")
			}
			if mode == "continuity" {
				if code, env := h.runJSON("nodes", "add", "continuity://laptop@192.0.2.10:443?udp=1&stream=1#Lab"); code != 0 {
					t.Fatalf("add: %+v", env.Error)
				}
			}
			if code, env := h.runJSON("config", "check"); code != 0 || !env.OK {
				t.Fatalf("check: %+v", env.Error)
			}
		})
	}
}

// One rule can name domains and IPs together; Xray must accept it and
// explain must name that rule whichever of the two decides.
func TestRuleWithDomainsAndIPs(t *testing.T) {
	h := newHarness(t)
	if code, env := h.runJSON("rules", "add", "direct", "full:localhost", "198.51.100.0/24", "--name", "mixed", "--first"); code != 0 {
		t.Fatalf("rules add exit %d: %+v", code, env.Error)
	}
	for _, target := range []string{"localhost", "198.51.100.7"} {
		_, env := h.runJSON("rules", "explain", target)
		var got struct {
			Action string `json:"action"`
			Rule   *struct {
				Position int    `json:"position"`
				Name     string `json:"name"`
			} `json:"rule"`
		}
		json.Unmarshal(env.Data, &got)
		if !env.OK || got.Action != "direct" || got.Rule == nil || got.Rule.Position != 1 || got.Rule.Name != "mixed" {
			t.Errorf("explain %s = %s, error %+v; want direct by rule 1 (mixed)", target, env.Data, env.Error)
		}
	}
}

type explained struct {
	Action string `json:"action"`
	Rule   *struct {
		Position int    `json:"position"`
		Name     string `json:"name"`
	} `json:"rule"`
	DNS *struct {
		Position int    `json:"position"`
		DNS      string `json:"dns"`
		Action   string `json:"action"`
	} `json:"dns"`
}

func (h *harness) explain(args ...string) explained {
	h.t.Helper()
	_, env := h.runJSON(append([]string{"rules", "explain"}, args...)...)
	if !env.OK {
		h.t.Fatalf("explain %v: %+v", args, env.Error)
	}
	var got explained
	json.Unmarshal(env.Data, &got)
	return got
}

// --port and --network narrow a rule, so a rule needs no match at all.
func TestRulesAddPortAndNetwork(t *testing.T) {
	h := newHarness(t)
	if code, env := h.runJSON("rules", "add", "block", "--network", "udp", "--port", "443", "--name", "no-quic", "--first"); code != 0 {
		t.Fatalf("rules add exit %d: %+v", code, env.Error)
	}
	if !strings.Contains(h.config(), "[[rule]]\nname = \"no-quic\"\naction = \"block\"\nnetwork = \"udp\"\nport = \"443\"\n") {
		t.Errorf("config.toml after rules add:\n%s", h.config())
	}
	if got := h.explain("203.0.113.9", "--network", "udp"); got.Action != "block" || got.Rule == nil || got.Rule.Name != "no-quic" {
		t.Errorf("udp 443: %+v, want block by no-quic", got)
	}
	if got := h.explain("203.0.113.9"); got.Action != "proxy" || got.Rule != nil {
		t.Errorf("tcp 443: %+v, want proxy by the default", got)
	}
	for _, args := range [][]string{
		{"direct"},
		{"direct", "--port", "70000"},
		{"direct", "--network", "icmp"},
		{"direct", "udp:443"},
	} {
		if code, _ := h.runJSON(append([]string{"rules", "add"}, args...)...); code != 2 {
			t.Errorf("rules add %v: exit %d, want 2", args, code)
		}
	}
}

// A rule's dns server resolves the rule's domains and is asked the way the
// rule routes, so it is no cause for the DNS warning.
func TestRuleDNSServer(t *testing.T) {
	h := newHarness(t)
	code, env := h.runJSON("rules", "add", "direct", "domain:example.cn", "223.5.5.0/24", "--dns", "223.5.5.5", "--name", "cn")
	if code != 0 || len(env.Warnings) != 0 {
		t.Fatalf("rules add exit %d, warnings %q, error %+v", code, env.Warnings, env.Error)
	}
	got := h.explain("www.example.cn")
	if got.DNS == nil || got.DNS.Position != 2 || got.DNS.DNS != "223.5.5.5" || got.DNS.Action != "direct" {
		t.Errorf("explain www.example.cn: dns %+v, want rule 2's 223.5.5.5, direct", got.DNS)
	}
	if got := h.explain("www.example.com"); got.DNS != nil {
		t.Errorf("explain www.example.com: dns %+v, want the dns list", got.DNS)
	}
	if code, _ := h.runJSON("rules", "add", "direct", "geoip:cn", "--dns", "223.5.5.5"); code != 2 {
		t.Errorf("--dns on a rule without domains: exit %d, want 2", code)
	}
}

// Plain DNS goes out on UDP port 53, which a port rule can catch.
func TestPortRuleThatCatchesTheDNSServerWarns(t *testing.T) {
	h := newHarness(t)
	write(t, filepath.Join(h.dir, "config.toml"), "dns = [\"8.8.8.8\"]\n"+baseConfig)
	_, env := h.runJSON("rules", "add", "block", "--network", "udp", "--port", "53")
	if !slices.ContainsFunc(env.Warnings, func(w string) bool { return strings.Contains(w, "blocks your DNS server 8.8.8.8") }) {
		t.Errorf("warnings %q, want one saying the rule blocks 8.8.8.8", env.Warnings)
	}
}

func TestPlannedConnectionPreservesSafetyChecks(t *testing.T) {
	h := newHarness(t)
	const name = "--json"
	code, env := h.runJSON("nodes", "add", "trojan://demo@192.0.2.4:443?security=tls&sni=demo.test#"+name)
	if code != 0 {
		t.Fatalf("add: %v", env)
	}
	code, raw, _ := h.run("connect", "--json", "--dry-run", "--confirm", "30s", "--", name)
	if code != 0 || json.Unmarshal([]byte(raw), &env) != nil || len(env.Next) != 1 || env.Next[0] != "celare connect --confirm 30s -- --json" {
		t.Fatalf("bad plan: %s", raw)
	}
	code, raw, _ = h.run("connect", "--json", "--dry-run", "--probe", "https://example.test/private?token=secret", "--", name)
	env = envelope{}
	if code != 0 || json.Unmarshal([]byte(raw), &env) != nil || len(env.Next) != 0 || strings.Contains(raw, "secret") || strings.Contains(raw, "private") {
		t.Fatal("the plan exposed or dropped a safeguard")
	}
}

func TestComparisonRequiresTheOriginalProfile(t *testing.T) {
	h := newHarnessWithDaemon(t, "test", &api.SystemInfo{Tun: "utun7", Interface: "lo0"})
	reject := func(first string) {
		t.Helper()
		code, env := h.runJSON("nodes", "bench", first, "main/Osaka", "--require-active-first", "--reuse-engine", "--url", "https://example.invalid/", "--bytes", "500")
		if code == 0 || env.Error == nil || env.Error.Code != "active_profile_changed" {
			t.Fatalf("unsafe comparison: %d %+v", code, env)
		}
	}
	reject("tokyo")
	if code, env := h.runJSON("connect", "tokyo"); code != 0 {
		t.Fatalf("connect: %+v", env.Error)
	}
	reject("main/Osaka")
	write(t, filepath.Join(h.dir, "config.toml"), strings.Replace(baseConfig, "203.0.113.10", "203.0.113.11", 1))
	reject("tokyo")
	if h.tun.running != "tokyo" {
		t.Fatal("active tunnel changed")
	}
}
