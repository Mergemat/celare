package daemon

import (
	"slices"
	"time"
)

// WarningLimit is also the maximum number of rows in a diagnostic report.
const WarningLimit = 8
const warningLifetime = time.Hour

// WarningEvent records one observation of the local tunnel state. Keep it
// separate from Events, whose free-form messages can contain node details.
type WarningEvent struct {
	Time time.Time `json:"time"`
	Code string    `json:"code"`
}

func (e WarningEvent) Valid() bool {
	if e.Time.IsZero() || e.Time.Nanosecond() != 0 {
		return false
	}
	switch e.Code {
	case "tun_missing", "tun_down", "routes_missing", "dns_changed", "capture_cleared",
		"reconnecting", "session_restarted", "retries_ended", "uplink_missing", "uplink_returned":
		return true
	}
	return false
}

// NoteWarning records transitions identified by the existing watcher.
func (d *Daemon) NoteWarning(code string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	e := WarningEvent{d.clock.Now().UTC().Truncate(time.Second), code}
	if !e.Valid() {
		return
	}
	d.expireWarnings(e.Time)
	if len(d.recent) == WarningLimit {
		copy(d.recent, d.recent[1:])
		d.recent = d.recent[:WarningLimit-1]
	}
	d.recent = append(d.recent, e)
}

func (d *Daemon) RecentWarnings() []WarningEvent {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.expireWarnings(d.clock.Now().UTC().Truncate(time.Second))
	return slices.Clone(d.recent)
}

// Called under d.mu. Drop future observations if the clock moves back.
func (d *Daemon) expireWarnings(now time.Time) {
	since := now.Add(-warningLifetime)
	d.recent = slices.DeleteFunc(d.recent, func(e WarningEvent) bool {
		return e.Time.Before(since) || e.Time.After(now)
	})
}
