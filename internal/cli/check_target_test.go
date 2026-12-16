package cli

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Mergemat/celare/internal/daemon"
)

func TestRejectedCustomProbeDoesNotTriggerAnotherTarget(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/private", 302)
	}))
	defer server.Close()
	for _, u := range []string{server.URL, "invalid:///private"} {
		err := systemProbe{}.Probe(t.Context(), u)
		if !errors.Is(err, daemon.ErrProbeTarget) || strings.Contains(err.Error(), "private") {
			t.Fatal("bad custom check diagnosis")
		}
	}
}
