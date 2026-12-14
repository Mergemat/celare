package probe

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

type stalled struct{}

func (stalled) Read([]byte) (int, error) { return 0, context.DeadlineExceeded }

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
		{200, "", io.MultiReader(strings.NewReader("12"), stalled{}), 2, false},
	} {
		resp := &http.Response{
			StatusCode: tc.code,
			Header:     http.Header{"Content-Encoding": []string{tc.encoding}},
			Body:       io.NopCloser(tc.body),
		}
		res := readDownload(resp, 3, time.Now().Add(-time.Second), time.Second)
		if res.OK != tc.ok || res.Bytes != tc.bytes || (res.Error == "") != tc.ok || (res.Mbps > 0) != tc.ok {
			t.Errorf("unexpected result %+v", res)
		}
	}
}
