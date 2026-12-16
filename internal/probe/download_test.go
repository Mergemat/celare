package probe

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"time"

	"github.com/Mergemat/celare/internal/node"
)

func TestDownload(t *testing.T) {
	for _, tc := range []struct {
		code     int
		encoding string
		body     io.Reader
		bytes    int64
		ok       bool
	}{
		{200, "", strings.NewReader("123"), 3, true},
		{200, "", strings.NewReader("12"), 2, false},
		{200, "", strings.NewReader("12345"), 4, false},
		{200, "gzip", strings.NewReader("123"), 0, false},
		{302, "", strings.NewReader("123"), 0, false},
		{500, "", strings.NewReader("123"), 0, false},
	} {
		resp := &http.Response{
			StatusCode: tc.code,
			Header:     http.Header{"Content-Encoding": []string{tc.encoding}},
			Body:       io.NopCloser(tc.body),
		}
		res := readDownload(resp, 3, time.Now().Add(-time.Second))
		if res.OK != tc.ok || res.TimedOut || res.Bytes != tc.bytes || (res.Error == "") != tc.ok || (res.Mbps > 0) != tc.ok {
			t.Errorf("unexpected result %+v", res)
		}
	}
}

func TestDownloadReadFailure(t *testing.T) {
	for _, tc := range []struct {
		data    string
		err     error
		timeout bool
		want    string
	}{
		{"", context.DeadlineExceeded, true, "download timed out after 0 of 3 bytes"},
		{"12", fmt.Errorf("private: %w", context.DeadlineExceeded), true, "download timed out after 2 of 3 bytes"},
		{"12", fmt.Errorf("private: %w", context.Canceled), false, "download cancelled after 2 of 3 bytes"},
		{"12", io.ErrUnexpectedEOF, false, "the server closed the connection after 2 of 3 bytes"},
		{"12", errors.New("private body error"), false, "download interrupted after 2 of 3 bytes"},
		// An exact count still requires a clean end of the response.
		{"123", context.DeadlineExceeded, true, "download timed out"},
	} {
		body := io.MultiReader(strings.NewReader(tc.data), iotest.ErrReader(tc.err))
		resp := &http.Response{StatusCode: 200, Body: io.NopCloser(body)}
		res := readDownload(resp, 3, time.Now().Add(-time.Second))
		if res.OK || res.Mbps != 0 || res.Status != 200 || res.Bytes != int64(len(tc.data)) || res.LatencyMs < 1000 ||
			res.TimedOut != tc.timeout || res.Error != tc.want {
			t.Errorf("%q, %v: got %+v", tc.data, tc.err, res)
		}
	}
}

// Reusing an engine must never turn this into an origin keep-alive test.
func TestSessionDownloads(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !r.Close || r.Header.Get("Accept-Encoding") != "identity" {
			t.Error("expected a fresh uncompressed request")
		}
		time.Sleep(3 * time.Millisecond)
		if calls.Add(1) == 1 {
			http.Redirect(w, r, "/retry", http.StatusFound)
			return
		}
		io.WriteString(w, "abc")
	}))
	defer server.Close()
	proxy, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	s := &Session{proxy: proxy}
	get := func(n int64) Result { return s.Download(t.Context(), "http://origin.invalid/download", time.Second, n) }
	for _, size := range []int64{0, -1, (1 << 30) + 1} {
		if r := get(size); r.OK || r.Error == "" {
			t.Fatal(r)
		}
	}
	if r := get(3); r.OK || r.Status != 302 || r.HeadersMs == 0 {
		t.Fatal(r)
	}
	for range 2 {
		if r := get(3); !r.OK || r.Bytes != 3 || r.HeadersMs == 0 || r.HeadersMs > r.LatencyMs {
			t.Fatal(r)
		}
	}
	if calls.Load() != 3 {
		t.Fatal(calls.Load())
	}
}

func TestSessionClose(t *testing.T) {
	n, err := node.ParseLink("trojan://example@127.0.0.1:443?security=tls&sni=node.example.test#Local")
	if err != nil {
		t.Fatal(err)
	}
	s, err := Open(n, "")
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", s.proxy.Host)
	if err == nil {
		l.Close()
		s.Close()
		t.Fatal("engine did not claim the listener")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	l, err = net.Listen("tcp", s.proxy.Host)
	if err != nil {
		t.Fatal(err)
	}
	l.Close()
}
