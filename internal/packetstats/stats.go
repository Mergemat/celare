// Package packetstats summarizes finished Continuity flows for local status.
package packetstats

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"math"
	"sync"
	"sync/atomic"
	"time"
)

// Summary contains only timestamps and aggregate counters. No untrusted
// strings or additional JSON fields from the child can reach the API.
type Summary struct {
	FirstReport time.Time `json:"firstReport,omitzero"`
	LastReport  time.Time `json:"lastReport,omitzero"`
	Incomplete  bool      `json:"incomplete,omitempty"`
	TCP         TCP       `json:"tcp"`
	UDP         UDP       `json:"udp"`
}

type TCP struct {
	Flows            uint64 `json:"flows"`
	Failed           uint64 `json:"failed"`
	Retries          uint64 `json:"retries"`
	SamePathRetries  uint64 `json:"samePathRetries"`
	LastH2           uint64 `json:"lastH2"`
	LastH3           uint64 `json:"lastH3"`
	Stalls           uint64 `json:"stalls"`
	FrameTimeouts    uint64 `json:"frameTimeouts"`
	ReplayTimeouts   uint64 `json:"replayTimeouts"`
	SlowSwitches     uint64 `json:"slowSwitches"`
	SpeedChecks      uint64 `json:"speedChecks,omitempty"`
	SpeedWins        uint64 `json:"speedWins,omitempty"`
	FrameHedges      uint64 `json:"frameHedges,omitempty"`
	HedgeWins        uint64 `json:"hedgeWins,omitempty"`
	MaxFrameReadMs   uint64 `json:"maxFrameReadMs"`
	MaxLocalWriteMs  uint64 `json:"maxLocalWriteMs"`
	MaxCreditQueueMs uint64 `json:"maxCreditQueueMs"`
	MaxUploadQueueMs uint64 `json:"maxUploadQueueMs,omitempty"`
	MaxDurationMs    uint64 `json:"maxDurationMs"`
}

type UDP struct {
	Attempts            uint64 `json:"attempts"`
	Established         uint64 `json:"established"`
	Stalls              uint64 `json:"stalls"`
	Resumes             uint64 `json:"resumes"`
	RepairFlows         uint64 `json:"repairFlows"`
	StreamFlows         uint64 `json:"streamFlows"`
	StreamH2Flows       uint64 `json:"streamH2Flows"`
	RetryFlows          uint64 `json:"retryFlows,omitempty"`
	RetrySent           uint64 `json:"retrySent,omitempty"`
	RetryRequested      uint64 `json:"retryRequested,omitempty"`
	RetryReceived       uint64 `json:"retryReceived,omitempty"`
	RetryExtraBytes     uint64 `json:"retryExtraBytes,omitempty"`
	ParityReceived      uint64 `json:"parityReceived"`
	RepairBytesReceived uint64 `json:"repairBytesReceived"`
	Sent                uint64 `json:"sent"`
	Received            uint64 `json:"received"`
	LocalDrops          uint64 `json:"localDrops"`
	IngressDropped      uint64 `json:"ingressDropped,omitempty"`
	IngressPending      uint64 `json:"ingressPending,omitempty"`
	MaxQueueWaitMs      uint64 `json:"maxQueueWaitMs,omitempty"`
	MaxSendWaitMs       uint64 `json:"maxSendWaitMs,omitempty"`
	SlowSends           uint64 `json:"slowSends,omitempty"`
	Recovered           uint64 `json:"recovered"`
	UnpairedFragments   uint64 `json:"unpairedFragments"`
	MaxSetupMs          uint64 `json:"maxSetupMs"`
	MaxDurationMs       uint64 `json:"maxDurationMs"`

	// Passive samples from pooled HTTP/3 connections. Zero means unavailable.
	MaxQUICSmoothedRTTMs uint64 `json:"maxQUICSmoothedRTTMs,omitempty"`
}

// The core emits one object per finished flow. Require its discriminator
// and duration so unrelated JSON on stderr does not become a report.
// Match the core's field names exactly to avoid case folding on every key.
type report struct {
	OK                  *bool   `json:"ok"`
	Established         *bool   `json:"established"`
	UDP                 bool    `json:"udp"`
	UDPRepair           bool    `json:"udpRepair"`
	UDPRetry            bool    `json:"udpRetry"`
	UDPStream           bool    `json:"udpStream"`
	UDPStreamH2         bool    `json:"udpStreamH2"`
	DurationMs          *uint64 `json:"durationMs"`
	Retries             uint64  `json:"retries"`
	SamePathRetries     uint64  `json:"samePathRetries"`
	Stalls              uint64  `json:"stalls"`
	FrameTimeouts       uint64  `json:"frameTimeouts"`
	ReplayTimeouts      uint64  `json:"replayTimeouts"`
	SlowSwitches        uint64  `json:"slowSwitches"`
	SpeedChecks         uint64  `json:"speedChecks"`
	SpeedWins           uint64  `json:"speedWins"`
	FrameHedges         uint64  `json:"frameHedges"`
	HedgeWins           uint64  `json:"hedgeWins"`
	MaxFrameReadMs      uint64  `json:"maxFrameReadMs"`
	MaxLocalWriteMs     uint64  `json:"maxLocalWriteMs"`
	MaxCreditQueueMs    uint64  `json:"maxCreditQueueMs"`
	MaxUploadQueueMs    uint64  `json:"maxUploadQueueMs"`
	SetupMs             uint64  `json:"setupMs"`
	Resumes             uint64  `json:"resumes"`
	Sent                uint64  `json:"sent"`
	Received            uint64  `json:"received"`
	LocalDrops          uint64  `json:"localDrops"`
	UDPIngressDropped   uint64  `json:"udpIngressDropped"`
	UDPIngressPending   uint64  `json:"udpIngressPending"`
	MaxUDPQueueWaitMs   uint64  `json:"maxUDPQueueWaitMs"`
	MaxUDPSendWaitMs    uint64  `json:"maxUDPSendWaitMs"`
	UDPSlowSends        uint64  `json:"udpSlowSends"`
	Recovered           uint64  `json:"recovered"`
	UnpairedFragments   uint64  `json:"unpairedFragments"`
	ParityReceived      uint64  `json:"parityReceived"`
	RepairBytesReceived uint64  `json:"repairBytesReceived"`
	RetrySent           uint64  `json:"retrySent"`
	RetryRequested      uint64  `json:"retryRequested"`
	RetryReceived       uint64  `json:"retryReceived"`
	RetryExtraBytes     uint64  `json:"retryExtraBytes"`

	MaxQUICSmoothedRTTMs uint64 `json:"maxQUICSmoothedRTTMs"`
}

const (
	window  = 10 * time.Minute
	maxLine = 4096

	// Exchange requires a positive byte cursor, then 224 KiB between
	// recovery reads. One extra speed comparison can also request data.
	// Even 256 reports at this limit fit in the aggregate counters.
	maxFrameHedges = 2 + (math.MaxUint64-1)/(224<<10)
)

type entry struct {
	at             time.Time
	lastH2, lastH3 bool
	report
}

// History is owned by the service and survives individual core exits.
type History struct {
	lines   chan []byte
	skipped atomic.Int64
	mu      sync.Mutex
	recent  [256]entry
	next    int
}

func New(ctx context.Context) *History {
	h := &History{lines: make(chan []byte, 64)}
	go func() {
		prune := time.NewTicker(time.Minute)
		defer prune.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-prune.C:
				h.mu.Lock()
				cutoff := now.Add(-window)
				for i := range h.recent {
					if !h.recent[i].at.After(cutoff) {
						h.recent[i] = entry{}
					}
				}
				h.mu.Unlock()
			case line := <-h.lines:
				h.record(line, time.Now())
				clear(line)
			}
		}
	}()
	return h
}

type decodedReport struct {
	report
	LastPath json.RawMessage `json:"lastPath"`
}

var reportBuffers = sync.Pool{New: func() any { return new(decodedReport) }}

func (h *History) record(line []byte, now time.Time) {
	r := reportBuffers.Get().(*decodedReport)
	defer func() {
		// Never pool child input, optional fields or references into
		// the history. Failed unmarshals can also fill part of r.
		clear(r.LastPath)
		*r = decodedReport{}
		reportBuffers.Put(r)
	}()
	if json.Unmarshal(line, r) != nil || r.DurationMs == nil ||
		(r.UDP && (r.Established == nil || r.OK != nil)) ||
		(!r.UDP && (r.OK == nil || r.Established != nil)) {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	slot := &h.recent[h.next]
	if slot.at.After(now.Add(-window)) {
		h.skipped.Store(now.UnixNano())
	}
	slot.at, slot.report = now, r.report
	// Keep only the two known transport flags, never a child-supplied string.
	slot.lastH2 = string(r.LastPath) == `"h2"`
	slot.lastH3 = string(r.LastPath) == `"h3"`
	h.next = (h.next + 1) % len(h.recent)
}

func (h *History) Snapshot() *Summary {
	return h.snapshot(time.Now())
}

func (h *History) snapshot(now time.Time) *Summary {
	cutoff := now.Add(-window)
	h.mu.Lock()
	defer h.mu.Unlock()
	var s *Summary
	if h.skipped.Load() > cutoff.UnixNano() {
		s = &Summary{Incomplete: true}
	}
	// Ranging by value copies the entire history on each status read.
	for i := range h.recent {
		r := &h.recent[i]
		if !r.at.After(cutoff) {
			continue
		}
		if s == nil {
			s = &Summary{}
		}
		if s.FirstReport.IsZero() || r.at.Before(s.FirstReport) {
			s.FirstReport = r.at
		}
		if r.at.After(s.LastReport) {
			s.LastReport = r.at
		}
		if r.UDP {
			u := &s.UDP
			u.Attempts++
			if *r.Established {
				u.Established++
			}
			if r.UDPRepair {
				u.RepairFlows++
			}
			if r.UDPRetry {
				u.RetryFlows++
				u.RetrySent += r.RetrySent
				u.RetryRequested += r.RetryRequested
				u.RetryReceived += r.RetryReceived
				u.RetryExtraBytes += r.RetryExtraBytes
			}
			if r.UDPStream {
				u.StreamFlows++
				if r.UDPStreamH2 {
					u.StreamH2Flows++
				}
			}
			u.Stalls += r.Stalls
			u.Resumes += r.Resumes
			u.Sent += r.Sent
			u.Received += r.Received
			u.LocalDrops += r.LocalDrops
			// Receive buffer overflows and unread packets at shutdown
			// are distinct from the core's existing local drop counter.
			u.IngressDropped += r.UDPIngressDropped
			u.IngressPending += r.UDPIngressPending
			// Datagram age at dequeue and time in transport send are
			// independent maxima, possibly from different packets.
			u.MaxQueueWaitMs = max(u.MaxQueueWaitMs, r.MaxUDPQueueWaitMs)
			u.MaxSendWaitMs = max(u.MaxSendWaitMs, r.MaxUDPSendWaitMs)
			u.MaxQUICSmoothedRTTMs = max(u.MaxQUICSmoothedRTTMs, r.MaxQUICSmoothedRTTMs)
			u.SlowSends += r.UDPSlowSends
			u.ParityReceived += r.ParityReceived
			u.RepairBytesReceived += r.RepairBytesReceived
			u.Recovered += r.Recovered
			u.UnpairedFragments += r.UnpairedFragments
			u.MaxSetupMs = max(u.MaxSetupMs, r.SetupMs)
			u.MaxDurationMs = max(u.MaxDurationMs, *r.DurationMs)
		} else {
			t := &s.TCP
			t.Flows++
			if !*r.OK {
				t.Failed++
			}
			if r.lastH2 {
				t.LastH2++
			}
			if r.lastH3 {
				t.LastH3++
			}
			t.Retries += r.Retries
			t.SamePathRetries += r.SamePathRetries
			t.Stalls += r.Stalls
			t.FrameTimeouts += r.FrameTimeouts
			t.ReplayTimeouts += r.ReplayTimeouts
			t.SlowSwitches += r.SlowSwitches
			// A short receipt can time out and be retried once. Only
			// one speed check can request data and take over the read.
			if r.SpeedChecks >= 1 && r.SpeedChecks <= 2 && r.SpeedWins <= 1 {
				t.SpeedChecks += r.SpeedChecks
				t.SpeedWins += r.SpeedWins
			}
			// Count independently for older reports. A flow can have
			// many wins but lose at most one recovery and one speed read.
			if r.FrameHedges <= maxFrameHedges && r.HedgeWins <= r.FrameHedges && r.FrameHedges-r.HedgeWins <= 2 {
				t.FrameHedges += r.FrameHedges
				t.HedgeWins += r.HedgeWins
			}
			t.MaxFrameReadMs = max(t.MaxFrameReadMs, r.MaxFrameReadMs)
			t.MaxLocalWriteMs = max(t.MaxLocalWriteMs, r.MaxLocalWriteMs)
			t.MaxCreditQueueMs = max(t.MaxCreditQueueMs, r.MaxCreditQueueMs)
			t.MaxUploadQueueMs = max(t.MaxUploadQueueMs, r.MaxUploadQueueMs)
			t.MaxDurationMs = max(t.MaxDurationMs, *r.DurationMs)
		}
	}
	return s
}

// Writer returns an independent line buffer per process. The stderr copier
// never waits on a status read, JSON parsing, or space in the decoder queue.
func (h *History) Writer() io.Writer {
	return &writer{h: h}
}

type writer struct {
	h       *History
	line    []byte
	discard bool
}

func (w *writer) Write(p []byte) (int, error) {
	n := len(p)
	for len(p) > 0 {
		part, rest, end := bytes.Cut(p, []byte{'\n'})
		p = rest
		if !w.discard && len(w.line)+len(part) > maxLine {
			w.discard = true
			w.h.skipped.Store(time.Now().UnixNano())
		}
		if !w.discard {
			w.line = append(w.line, part...)
		}
		if !end {
			break
		}
		if !w.discard && len(w.line) > 0 && w.line[0] == '{' {
			select {
			case w.h.lines <- w.line:
				w.line = nil
			default:
				w.h.skipped.Store(time.Now().UnixNano())
			}
		}
		clear(w.line)
		w.line = w.line[:0]
		w.discard = false
	}
	return n, nil
}
