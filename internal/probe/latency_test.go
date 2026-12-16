package probe

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestCheckResponse(t *testing.T) {
	for _, status := range []int{200, 204, 401, 500} {
		r := &http.Response{StatusCode: status}
		if (checkResponse(DefaultURL, r) == nil) != (status == 204) || checkResponse("https://example.test", r) != nil {
			t.Fatalf("incorrect reachability interpretation for HTTP %d", status)
		}
	}
}

func TestLatencyNeverFollowsRedirectsOrDisclosesURL(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		http.Redirect(w, r, "/private-page", 302)
	}))
	defer srv.Close()
	s := &Session{dial: (&net.Dialer{}).DialContext}
	for _, u := range []string{srv.URL + "/private-a?private-b", "http://%zz/private"} {
		r := s.Test(t.Context(), u, time.Second)
		if r.OK || r.Error == "" || r.TimedOut || strings.Contains(r.Error, "private") {
			t.Fatal(r)
		}
	}
	if calls.Load() != 1 {
		t.Fatalf("got %d requests", calls.Load())
	}
	s.dial = func(context.Context, string, string) (net.Conn, error) { return nil, context.DeadlineExceeded }
	r := s.Test(t.Context(), srv.URL+"/private-a?private-b", time.Second)
	if r.OK || !r.TimedOut || r.Error == "" || strings.Contains(r.Error, "private") {
		t.Fatal(r)
	}
}

func TestMalformedRedirectIsPrivate(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if user, pass, ok := r.BasicAuth(); !ok || user != "example" || pass != "private" {
			t.Error("basic auth lost")
		}
		w.Header().Set("Location", "/alias%zz?token=private")
		w.WriteHeader(302)
	}))
	defer server.Close()
	s := &Session{dial: (&net.Dialer{}).DialContext}
	u := strings.Replace(server.URL, "http://", "http://example:private@", 1)
	for _, r := range []Result{s.Test(t.Context(), u, time.Second), s.Download(t.Context(), u, time.Second, 3)} {
		if r.OK || r.Status != 302 || r.Error == "" || strings.Contains(r.Error, "private") {
			t.Fatal("malformed redirect leak")
		}
	}
	if err := System(t.Context(), u); err == nil || strings.Contains(err.Error(), "private") {
		t.Fatal("private redirect or URL appeared in system probe")
	}
	if calls.Load() != 3 {
		t.Fatal("followed malformed redirect")
	}
}
