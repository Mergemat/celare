package packetstats

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"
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
