package cli

import (
	"errors"
	"os"
	"testing"

	"github.com/Mergemat/celare/internal/api"
	"github.com/Mergemat/celare/internal/daemon"
)

func TestServiceRestartDefersOnlyPendingChanges(t *testing.T) {
	// An unreachable service produces a zero tunnel in quickTunnel.
	for _, state := range []string{"", "down", "up"} {
		var status api.Tunnel
		status.State = state
		if err := checkServiceRestart(status); err != nil {
			t.Fatalf("blocked repair for %q: %v", state, err)
		}
		status.Pending = &daemon.Change{ID: "trial"}
		var failure *api.Error
		if !errors.As(checkServiceRestart(status), &failure) || failure.Code != "change_pending" {
			t.Fatalf("discarded a pending change while %q", state)
		}
	}
}

// /dev/null is a character device but not a terminal; taking it for one
// sends escalation to sudo, which then fails for want of a terminal.
func TestDevNullIsNotATerminal(t *testing.T) {
	f, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	stdin := os.Stdin
	os.Stdin = f
	defer func() { os.Stdin = stdin }()
	if stdinIsTerminal() {
		t.Error("stdinIsTerminal() = true for /dev/null")
	}
}
