package packetstats

import (
	"testing"
	"time"
)

var benchReports = [][]byte{
	[]byte(`{"ok":true,"durationMs":823,"h3Opened":true,"h2Opened":true,"streaming":true,"requests":11,"retries":3,"samePathRetries":1,"stalls":1,"frameTimeouts":1,"replayTimeouts":0,"slowSwitches":1,"maxFrameReadMs":420,"maxLocalWriteMs":2,"maxCreditQueueMs":3,"maxUploadQueueMs":2,"lastPath":"h3","lastFamily":"ipv4"}` + "\n"),
	[]byte(`{"udp":true,"established":true,"durationMs":5012,"setupMs":82,"stalls":1,"resumes":1,"sent":311,"received":418,"localDrops":1,"udpRetry":true,"retrySent":4,"retryRequested":8,"retryReceived":6,"retryExtraBytes":3720,"unpairedFragments":2}` + "\n"),
	[]byte(`{"ok":false,"durationMs":810,"requests":2,"retries":1,"lastPath":"h2"}` + "\n"),
	[]byte(`{"udp":true,"established":true,"durationMs":343,"setupMs":90,"udpRepair":true,"parityReceived":15,"repairBytesReceived":9600,"sent":12,"received":90,"recovered":3}` + "\n"),
}

// Include line framing and decoding. Drain the queue synchronously so a
// full channel cannot make the benchmark faster by discarding reports.
func BenchmarkCompletion(b *testing.B) {
	h := &History{lines: make(chan []byte, 1)}
	w := h.Writer()
	i := 0
	b.ReportAllocs()
	for b.Loop() {
		w.Write(benchReports[i%len(benchReports)])
		line := <-h.lines
		h.record(line, time.Now())
		clear(line)
		i++
	}
	if h.Snapshot() == nil {
		b.Fatal("missing report")
	}
}

func BenchmarkSnapshot(b *testing.B) {
	for _, state := range []string{"empty", "full", "expired"} {
		b.Run(state, func(b *testing.B) {
			var h History
			now := time.Now()
			if state != "empty" {
				for i := range h.recent {
					h.record(benchReports[i%len(benchReports)], now)
				}
				if s := h.snapshot(now); s == nil || s.UDP.Attempts != 128 || s.TCP.Flows != 128 {
					b.Fatal("expected 256 reports")
				}
			}
			if state == "expired" {
				now = now.Add(window)
			}
			b.ReportAllocs()
			for b.Loop() {
				h.snapshot(now)
			}
		})
	}
}
