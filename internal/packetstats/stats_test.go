package packetstats

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"
	"time"
)

const tcpLine = `{"ok":true,"retries":3,"samePathRetries":2,"lastPath":"h3","stalls":2,"frameTimeouts":1,"replayTimeouts":2,"slowSwitches":1,"maxFrameReadMs":230,"maxLocalWriteMs":3,"maxCreditQueueMs":5,"durationMs":500,"secret":"private"}`
const udpLine = `{"udp":true,"established":true,"stalls":1,"resumes":2,"udpRepair":true,"parityReceived":3,"repairBytesReceived":3600,"sent":3,"received":20,"recovered":1,"localDrops":2,"unpairedFragments":3,"setupMs":44,"durationMs":900,"address":"192.0.2.1"}`

func TestRecentReports(t *testing.T) {
	var h History
	now := time.Now()
	for _, bad := range []string{"private", "{}", `{"ok":true}`, `{"udp":true,"durationMs":1}`,
		`{"durationMs":1,"ok":true,"stalls":-1}`, `{"udp":true,"established":true,"durationMs":0,"sent":"private"}`} {
		h.record([]byte(bad), now)
	}
	if h.Snapshot() != nil {
		t.Fatal("accepted malformed report")
	}
	h.record([]byte(tcpLine), now.Add(-time.Second))
	h.record([]byte(`{"ok":false,"durationMs":50,"maxLocalWriteMs":20,"lastPath":"h2","retries":1}`), now)
	h.record([]byte(`{"ok":true,"durationMs":10,"lastPath":"private"}`), now)
	h.record([]byte(udpLine), now)
	h.record([]byte(`{"udp":true,"established":false,"durationMs":1200,"setupMs":800}`), now)
	s := h.snapshot(now)
	if s == nil || s.Incomplete || !s.FirstReport.Equal(now.Add(-time.Second)) || !s.LastReport.Equal(now) {
		t.Fatalf("wrong time window: %+v", s)
	}
	if s.TCP != (TCP{
		Flows: 3, Failed: 1, LastH2: 1, LastH3: 1, Retries: 4, SamePathRetries: 2,
		Stalls: 2, FrameTimeouts: 1, ReplayTimeouts: 2, SlowSwitches: 1, MaxFrameReadMs: 230,
		MaxLocalWriteMs: 20, MaxCreditQueueMs: 5, MaxDurationMs: 500,
	}) ||
		s.UDP != (UDP{
			Attempts: 2, Established: 1, Stalls: 1, Resumes: 2, RepairFlows: 1, Sent: 3, Received: 20,
			Recovered: 1, ParityReceived: 3, RepairBytesReceived: 3600, LocalDrops: 2,
			UnpairedFragments: 3, MaxSetupMs: 800, MaxDurationMs: 1200,
		}) {
		t.Fatalf("wrong counts: %+v", s)
	}
	b, err := json.Marshal(s)
	if err != nil || bytes.Contains(b, []byte("lastPath")) || bytes.Contains(b, []byte("private")) || bytes.Contains(b, []byte("192.0.2.1")) {
		t.Fatal("unexpected summary fields", err)
	}
	if h.snapshot(now.Add(window)) != nil {
		t.Fatal("expired reports still visible")
	}
	for range len(h.recent) + 1 {
		h.record([]byte(udpLine), now)
	}
	if s := h.snapshot(now); !s.Incomplete || s.UDP.Attempts != uint64(len(h.recent)) || s.TCP.Flows != 0 {
		t.Fatal("history not bounded")
	}
}

func TestUDPStreamReports(t *testing.T) {
	var h History
	now := time.Now()
	for _, line := range []string{
		udpLine,
		`{"udp":true,"established":true,"durationMs":5,"udpStream":false,"udpStreamH2":true}`,
		`{"udp":true,"established":true,"durationMs":10,"udpStream":true}`,
		`{"udp":true,"established":true,"durationMs":12,"udpStream":true,"udpStreamH2":true,"resumes":2}`,
		`{"ok":true,"durationMs":3,"udpStream":true,"udpStreamH2":true}`,
		`{"udp":true,"established":true,"durationMs":15,"udpStream":"private"}`,
		`{"udp":true,"established":true,"durationMs":20,"udpStream":true,"udpStreamH2":"private"}`,
	} {
		h.record([]byte(line), now)
	}
	s := h.snapshot(now)
	if s == nil || s.UDP.StreamFlows != 2 || s.UDP.StreamH2Flows != 1 || s.UDP.RepairFlows != 1 || s.UDP.Attempts != 4 || s.TCP.Flows != 1 {
		t.Fatalf("unexpected stream counts: %+v", s)
	}
	b, err := json.Marshal(s)
	if err != nil || !bytes.Contains(b, []byte(`"streamFlows":2`)) || !bytes.Contains(b, []byte(`"streamH2Flows":1`)) ||
		bytes.Contains(b, []byte("udpStream")) || bytes.Contains(b, []byte("private")) {
		t.Fatal("unexpected stream summary fields", err)
	}
}

func TestSpeedChecks(t *testing.T) {
	var h History
	now := time.Now()
	for _, raw := range []string{
		`{"ok":true,"durationMs":2,"speedChecks":1,"speedWins":0}`,
		`{"ok":false,"durationMs":3,"speedChecks":1,"speedWins":1,"host":"private"}`,
		`{"ok":true,"durationMs":3,"speedChecks":2,"speedWins":0}`,
		`{"ok":true,"durationMs":4,"speedChecks":2,"speedWins":1,"frameHedges":1,"hedgeWins":1}`,
		`{"ok":true,"durationMs":4,"speedChecks":2,"speedWins":2}`,
		`{"ok":true,"durationMs":4,"speedChecks":3,"speedWins":1}`,
		`{"ok":true,"durationMs":4,"slowSwitches":1,"hedgeWins":1}`,
		`{"ok":true,"durationMs":4,"speedWins":1}`,
		`{"ok":true,"durationMs":4,"speedChecks":1,"speedWins":4}`,
		`{"ok":true,"durationMs":4,"speedChecks":18446744073709551615,"speedWins":1}`,
		`{"udp":true,"established":true,"durationMs":3,"speedChecks":1,"speedWins":1}`,
		`{"ok":true,"durationMs":4,"speedChecks":"private"}`,
	} {
		h.record([]byte(raw), now)
	}
	s := h.snapshot(now)
	if s == nil || s.TCP.Flows != 10 || s.TCP.SpeedChecks != 6 || s.TCP.SpeedWins != 2 ||
		s.TCP.FrameHedges != 1 || s.TCP.HedgeWins != 1 || s.UDP.Attempts != 1 {
		t.Fatalf("unexpected comparison counts: %+v", s)
	}
	b, err := json.Marshal(s)
	if err != nil || !bytes.Contains(b, []byte(`"speedChecks":6`)) || !bytes.Contains(b, []byte(`"speedWins":2`)) ||
		bytes.Contains(b, []byte("private")) || bytes.Contains(b, []byte("host")) {
		t.Fatal("unexpected speed summary fields", err)
	}
	if h.snapshot(now.Add(window+time.Second)) != nil {
		t.Fatal("comparison outlived the local window")
	}
}

func TestFrameHedges(t *testing.T) {
	var h History
	now := time.Now()
	for _, raw := range []string{
		`{"ok":true,"durationMs":3,"frameHedges":1}`,
		`{"ok":true,"durationMs":3,"frameHedges":2,"hedgeWins":0,"speedChecks":1}`,
		`{"ok":false,"durationMs":4,"frameHedges":7,"hedgeWins":6,"address":"private"}`,
		`{"ok":true,"durationMs":4,"frameHedges":3,"hedgeWins":3,"speedChecks":2,"speedWins":1}`,
		`{"ok":true,"durationMs":4,"frameHedges":1,"hedgeWins":2,"speedChecks":1}`,
		`{"ok":true,"durationMs":4,"frameHedges":4,"hedgeWins":1}`,
		`{"ok":true,"durationMs":4,"frameHedges":18446744073709551615,"hedgeWins":18446744073709551615}`,
		`{"udp":true,"established":true,"durationMs":4,"frameHedges":1,"hedgeWins":1}`,
		`{"ok":true,"durationMs":4,"frameHedges":"private"}`,
		`{"ok":true,"durationMs":4,"hedgeWins":-1}`,
	} {
		h.record([]byte(raw), now)
	}
	s := h.snapshot(now)
	if s == nil || s.TCP != (TCP{
		Flows: 7, Failed: 1, MaxDurationMs: 4, SpeedChecks: 4, SpeedWins: 1, FrameHedges: 13, HedgeWins: 9,
	}) || s.UDP.Attempts != 1 {
		t.Fatalf("unexpected parallel read summary: %+v", s)
	}
	b, err := json.Marshal(s)
	if err != nil || !bytes.Contains(b, []byte(`"frameHedges":13`)) || !bytes.Contains(b, []byte(`"hedgeWins":9`)) ||
		bytes.Contains(b, []byte("private")) || bytes.Contains(b, []byte("address")) {
		t.Fatal("unexpected parallel read fields", err)
	}
	if h.snapshot(now.Add(window)) != nil {
		t.Fatal("parallel reads outlived the local window")
	}
}

func TestFrameHedgeLimit(t *testing.T) {
	var h History
	now := time.Now()
	for _, n := range []uint64{maxFrameHedges, maxFrameHedges + 1} {
		h.record(fmt.Appendf(nil, `{"ok":true,"durationMs":1,"frameHedges":%d,"hedgeWins":%d}`, n, n-1), now)
	}
	if s := h.snapshot(now); s == nil || s.TCP.Flows != 2 || s.TCP.FrameHedges != maxFrameHedges || s.TCP.HedgeWins != maxFrameHedges-1 {
		t.Fatalf("unexpected parallel read limit: %+v", s)
	}
}

func TestUDPRetryReports(t *testing.T) {
	var h History
	now := time.Now()
	h.record([]byte(udpLine), now)
	b, err := json.Marshal(h.snapshot(now).UDP)
	if err != nil || bytes.Contains(b, []byte("retry")) {
		t.Fatal("legacy reports must omit retry counters", err)
	}
	for _, line := range []string{
		`{"udp":true,"established":true,"durationMs":3,"udpRetry":true,"retrySent":1,"retryRequested":4,"retryReceived":2,"retryExtraBytes":500,"token":"private"}`,
		`{"udp":true,"established":true,"durationMs":8,"udpRetry":true,"retrySent":2,"retryRequested":3,"retryReceived":3,"retryExtraBytes":600}`,
		`{"udp":true,"established":true,"durationMs":4,"udpRetry":false,"retrySent":100}`,
		`{"ok":true,"durationMs":1,"udpRetry":true,"retryRequested":100}`,
		`{"udp":true,"established":true,"durationMs":9,"udpRetry":"private"}`,
		`{"udp":true,"established":true,"durationMs":3,"udpRetry":true,"retryReceived":"private"}`,
		`{"udp":true,"established":true,"durationMs":2,"udpRetry":true,"retryExtraBytes":-1}`,
	} {
		h.record([]byte(line), now)
	}
	s := h.snapshot(now)
	if s.UDP.Attempts != 4 || s.TCP.Flows != 1 || s.UDP.RepairFlows != 1 || s.UDP.Recovered != 1 {
		t.Fatalf("unexpected flow counts: %+v", s)
	}
	b, err = json.Marshal(s)
	if err != nil || bytes.Contains(b, []byte("udpRetry")) || bytes.Contains(b, []byte("private")) {
		t.Fatal("unexpected retry summary fields", err)
	}
	for _, field := range []string{`"retryFlows":2`, `"retrySent":3`, `"retryRequested":7`, `"retryReceived":5`, `"retryExtraBytes":1100`} {
		if !bytes.Contains(b, []byte(field)) {
			t.Errorf("missing %s", field)
		}
	}
	if h.snapshot(now.Add(window)) != nil {
		t.Fatal("expired retry reports still visible")
	}
}

func TestUDPIngressAndSendWait(t *testing.T) {
	var h History
	now := time.Now()
	h.record([]byte(udpLine), now)
	h.record([]byte(`{"ok":true,"durationMs":1,"udpIngressDropped":90,"udpIngressPending":90,"maxUDPQueueWaitMs":999,"maxUDPSendWaitMs":900,"maxQUICSmoothedRTTMs":999,"udpSlowSends":90}`), now)
	b, err := json.Marshal(h.snapshot(now))
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"ingressDropped", "ingressPending", "maxQueueWaitMs", "maxSendWaitMs", "maxQUICSmoothedRTTMs", "slowSends"} {
		if bytes.Contains(b, []byte(key)) {
			t.Errorf("legacy UDP and TCP reports should omit %s", key)
		}
	}
	for _, line := range []string{
		`{"udp":true,"established":true,"durationMs":810,"udpIngressDropped":3,"udpIngressPending":2,"maxUDPQueueWaitMs":90,"maxUDPSendWaitMs":301,"maxQUICSmoothedRTTMs":543,"udpSlowSends":1,"localDrops":6,"token":"private"}`,
		`{"udp":true,"established":true,"durationMs":512,"udpIngressDropped":1,"udpIngressPending":3,"maxUDPQueueWaitMs":202,"maxUDPSendWaitMs":110,"maxQUICSmoothedRTTMs":333,"udpSlowSends":2}`,
		`{"udp":true,"established":true,"durationMs":1,"udpIngressDropped":-1}`,
		`{"udp":true,"established":true,"durationMs":1,"udpIngressPending":"private"}`,
		`{"udp":true,"established":true,"durationMs":1,"maxUDPQueueWaitMs":-1}`,
		`{"udp":true,"established":true,"durationMs":1,"maxUDPSendWaitMs":-1}`,
		`{"udp":true,"established":true,"durationMs":1,"udpSlowSends":0.5}`,
		`{"udp":true,"established":true,"durationMs":1,"maxQUICSmoothedRTTMs":-1}`,
		`{"udp":true,"established":true,"durationMs":1,"maxQUICSmoothedRTTMs":"private"}`,
	} {
		h.record([]byte(line), now)
	}
	s := h.snapshot(now)
	if s.TCP.Flows != 1 || s.UDP.Attempts != 3 || s.UDP.LocalDrops != 8 || s.UDP.IngressDropped != 4 ||
		s.UDP.IngressPending != 5 || s.UDP.MaxQueueWaitMs != 202 || s.UDP.MaxSendWaitMs != 301 ||
		s.UDP.MaxQUICSmoothedRTTMs != 543 || s.UDP.SlowSends != 3 {
		t.Fatalf("incorrect UDP counts or send wait: %+v", s)
	}
	b, err = json.Marshal(s.UDP)
	if err != nil || bytes.Contains(b, []byte("private")) || bytes.Contains(b, []byte("udpIngress")) {
		t.Fatal("unexpected UDP summary fields", err)
	}
	for _, field := range []string{`"ingressDropped":4`, `"ingressPending":5`, `"maxQueueWaitMs":202`, `"maxSendWaitMs":301`, `"maxQUICSmoothedRTTMs":543`, `"slowSends":3`} {
		if !bytes.Contains(b, []byte(field)) {
			t.Errorf("missing %s", field)
		}
	}
}

func TestQUICSmoothedRTTExpiresAcrossMixedUDPTransports(t *testing.T) {
	var h History
	now := time.Now()
	// An association can use both HTTP/3 and HTTP/2 and still report a sample.
	h.record([]byte(`{"udp":true,"established":true,"udpStream":true,"udpStreamH2":true,"durationMs":5000,"maxQUICSmoothedRTTMs":650}`), now)
	h.record([]byte(`{"udp":true,"established":true,"udpStream":true,"udpStreamH2":true,"durationMs":100,"maxQUICSmoothedRTTMs":0}`), now.Add(time.Second))
	if got := h.snapshot(now.Add(time.Second)).UDP.MaxQUICSmoothedRTTMs; got != 650 {
		t.Fatalf("mixed transport RTT = %d, want 650", got)
	}
	s := h.snapshot(now.Add(window))
	b, err := json.Marshal(s.UDP)
	if err != nil || s.UDP.StreamH2Flows != 1 || bytes.Contains(b, []byte("maxQUICSmoothedRTTMs")) {
		t.Fatal("HTTP/2-only history should omit the expired RTT", err)
	}
}

func TestUploadQueueWait(t *testing.T) {
	var h History
	now := time.Now()
	h.record([]byte(tcpLine), now)
	b, err := json.Marshal(h.snapshot(now))
	if err != nil || bytes.Contains(b, []byte("maxUploadQueueMs")) {
		t.Fatal("missing upload metric should be omitted", err)
	}
	for _, line := range []string{
		`{"ok":true,"durationMs":50,"maxUploadQueueMs":31,"uploadBudget":"private"}`,
		`{"ok":true,"durationMs":40,"maxUploadQueueMs":17}`,
		`{"udp":true,"established":true,"durationMs":500,"maxUploadQueueMs":400}`,
		`{"ok":true,"durationMs":30,"maxUploadQueueMs":-1}`,
		`{"ok":true,"durationMs":30,"maxUploadQueueMs":"private"}`,
	} {
		h.record([]byte(line), now)
	}
	s := h.snapshot(now)
	if s.TCP.Flows != 3 || s.TCP.MaxUploadQueueMs != 31 || s.TCP.MaxCreditQueueMs != 5 {
		t.Fatalf("unexpected upload or credit waits: %+v", s.TCP)
	}
	b, err = json.Marshal(s)
	if err != nil || !bytes.Contains(b, []byte(`"maxUploadQueueMs":31`)) || bytes.Contains(b, []byte("private")) || bytes.Contains(b, []byte("uploadBudget")) {
		t.Fatal("unexpected upload summary fields", err)
	}
}

func TestReportIsolation(t *testing.T) {
	var h History
	var wg sync.WaitGroup
	now := time.Now()
	for range 32 {
		wg.Go(func() {
			h.record([]byte(`{"ok":true,"durationMs":10,"retries":2,"lastPath":"h3"}`), now)
			h.record([]byte(`{"ok":false,"durationMs":99,"lastPath":"h2","stalls":"private"}`), now)
			h.record([]byte(`{"ok":false,"durationMs":1}`), now)
			h.record([]byte(`{"udp":true,"established":true,"durationMs":3}`), now)
			h.snapshot(now)
		})
	}
	wg.Wait()
	s := h.snapshot(now)
	wantTCP := TCP{Flows: 64, Failed: 32, LastH3: 32, Retries: 64, MaxDurationMs: 10}
	wantUDP := UDP{Attempts: 32, Established: 32, MaxDurationMs: 3}
	if s == nil || s.TCP != wantTCP || s.UDP != wantUDP {
		t.Fatalf("sparse or malformed reports affected other flows: %+v", s)
	}
}

func TestBoundedWriter(t *testing.T) {
	// No consumer. A saturated queue must discard rather than wait.
	h := History{lines: make(chan []byte, 1)}
	w := h.Writer()
	io.WriteString(w, "private\n"+strings.Repeat("x", maxLine+1))
	io.WriteString(w, tcpLine+"\n"+udpLine[:10])
	io.WriteString(w, udpLine[10:]+"\n"+tcpLine+"\n")
	if len(h.lines) != 1 || string(<-h.lines) != udpLine || !h.Snapshot().Incomplete {
		t.Fatal("oversized or saturated input broke line framing")
	}
	io.WriteString(w, tcpLine[:10])
	io.WriteString(h.Writer(), udpLine+"\n")
	if len(h.lines) != 1 || string(<-h.lines) != udpLine {
		t.Fatal("partial record survived reconnect")
	}
}

func TestBusyHistory(t *testing.T) {
	h := New(t.Context())
	// Status reads can hold the history lock. Even then the subprocess
	// must be able to drain its stderr without waiting for the decoder.
	h.mu.Lock()
	done := make(chan struct{})
	go func() {
		w := h.Writer()
		for range 1024 {
			io.WriteString(w, tcpLine+"\n")
		}
		close(done)
	}()
	select {
	case <-done:
		h.mu.Unlock()
	case <-time.After(3 * time.Second):
		h.mu.Unlock()
		t.Fatal("status blocked stderr")
	}
	if s := h.Snapshot(); s == nil || !s.Incomplete {
		t.Fatal("overrun not reported")
	}
}
