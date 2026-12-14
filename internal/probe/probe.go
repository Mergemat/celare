// Package probe checks whether a node carries traffic by running a
// private Xray instance with a SOCKS inbound and fetching a URL through
// it. Bound to the physical interface, it tests the exact path celare's
// tunnel uses, regardless of any other VPN or celare's own routes.
package probe

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Mergemat/celare/internal/config"
	"github.com/Mergemat/celare/internal/engine"
	"github.com/Mergemat/celare/internal/node"
	"github.com/Mergemat/celare/internal/xrayconf"
)

// DefaultURL answers 204 quickly from everywhere it is reachable.
const DefaultURL = "https://www.gstatic.com/generate_204"

type Result struct {
	OK        bool    `json:"ok"`
	LatencyMs int64   `json:"latencyMs,omitempty"`
	Status    int     `json:"status,omitempty"`
	Error     string  `json:"error,omitempty"`
	Bytes     int64   `json:"bytes,omitempty"`
	Mbps      float64 `json:"mbps,omitempty"`
}

// Node fetches target through n, leaving by iface ("" means the system's
// normal path).
func Node(ctx context.Context, n node.Node, target string, timeout time.Duration, iface string) Result {
	return measure(ctx, n, target, timeout, iface, 0)
}

// Download requires an exact, uncompressed response and times the entire transfer.
func Download(ctx context.Context, n node.Node, target string, timeout time.Duration, iface string, size int64) Result {
	if size <= 0 || size > 1<<30 {
		return Result{Error: "expected size must be 1 byte to 1 GiB"}
	}
	return measure(ctx, n, target, timeout, iface, size)
}

func measure(ctx context.Context, n node.Node, target string, timeout time.Duration, iface string, size int64) Result {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return Result{Error: err.Error()}
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	cfg, err := xrayconf.Config(xrayconf.Plan{
		Node: n, Default: config.Proxy, SOCKSPort: port, BindInterface: iface, LogLevel: "none",
	})
	if err != nil {
		return Result{Error: err.Error()}
	}
	eng, err := engine.Start(cfg)
	if err != nil {
		return Result{Error: err.Error()}
	}
	defer eng.Close()
	proxyURL, _ := url.Parse(fmt.Sprintf("socks5://127.0.0.1:%d", port))
	client := &http.Client{Timeout: timeout, Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL), DisableKeepAlives: true}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return Result{Error: err.Error()}
	}
	if size > 0 {
		req.Header.Set("Accept-Encoding", "identity")
		client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	}
	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		if size > 0 {
			// url.Error includes the whole URL, which can contain a signed query.
			var urlErr *url.Error
			if errors.As(err, &urlErr) {
				err = urlErr.Err
			}
			return Result{LatencyMs: time.Since(start).Milliseconds(), Error: Explain(err, timeout)}
		}
		return Result{Error: Explain(err, timeout)}
	}
	defer resp.Body.Close()
	if size > 0 {
		return readDownload(resp, size, start, timeout)
	}
	return Result{OK: true, Status: resp.StatusCode, LatencyMs: time.Since(start).Milliseconds()}
}

func readDownload(resp *http.Response, size int64, start time.Time, timeout time.Duration) Result {
	result := Result{Status: resp.StatusCode, LatencyMs: time.Since(start).Milliseconds()}
	if resp.StatusCode != http.StatusOK {
		result.Error = fmt.Sprintf("unexpected HTTP status %d", resp.StatusCode)
		return result
	}
	if enc := resp.Header.Get("Content-Encoding"); enc != "" && !strings.EqualFold(enc, "identity") {
		result.Error = "unexpected response encoding"
		return result
	}
	count, err := io.Copy(io.Discard, io.LimitReader(resp.Body, size+1))
	elapsed := max(time.Nanosecond, time.Since(start))
	result.LatencyMs = elapsed.Milliseconds()
	result.Bytes = count
	if err != nil {
		result.Error = Explain(err, timeout)
		return result
	}
	if count != size {
		result.Error = fmt.Sprintf("expected %d bytes, read %d", size, count)
		return result
	}
	result.OK = true
	result.Mbps = float64(count) * 8 / elapsed.Seconds() / 1e6
	return result
}

// Explain turns network errors into what happened, in words.
func Explain(err error, timeout time.Duration) string {
	var netErr net.Error
	switch {
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &netErr) && netErr.Timeout():
		return fmt.Sprintf("no response within %s", timeout.Round(time.Second))
	case strings.Contains(err.Error(), "EOF"), strings.Contains(err.Error(), "connection reset"):
		return "the server closed the connection"
	case strings.Contains(err.Error(), "connection refused"):
		return "connection refused"
	default:
		return err.Error()
	}
}
