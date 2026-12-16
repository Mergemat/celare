// Package probe measures HTTP traffic through a private engine bound to an uplink.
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
	TimedOut  bool    `json:"timedOut,omitempty"`
	Reason    string  `json:"reason,omitempty"`
	LatencyMs int64   `json:"latencyMs,omitempty"`
	HeadersMs int64   `json:"headersMs,omitempty"`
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

func validateSize(size int64) error {
	if size <= 0 || size > 1<<30 {
		return errors.New("expected size must be 1 byte to 1 GiB")
	}
	return nil
}

// Download requires an exact, uncompressed response and times the entire transfer.
func Download(ctx context.Context, n node.Node, target string, timeout time.Duration, iface string, size int64) Result {
	if err := validateSize(size); err != nil {
		return Result{Error: err.Error()}
	}
	return measure(ctx, n, target, timeout, iface, size)
}

func measure(ctx context.Context, n node.Node, target string, timeout time.Duration, iface string, size int64) Result {
	session, err := Open(n, iface)
	if err != nil {
		return Result{Error: err.Error()}
	}
	defer session.Close()
	return session.fetch(ctx, target, timeout, size)
}

// Session keeps one private engine, bound to the original upstream, across
// downloads. Each request uses a new SOCKS stream and origin connection.
type Session struct {
	engine io.Closer
	dial   func(context.Context, string, string) (net.Conn, error)
	proxy  *url.URL
}

// OpenPacket keeps the packet engine available across benchmark rounds.
func OpenPacket(p interface {
	io.Closer
	DialContext(context.Context, string, string) (net.Conn, error)
}) *Session {
	return &Session{engine: p, dial: p.DialContext}
}

func (s *Session) Test(ctx context.Context, target string, timeout time.Duration) Result {
	return s.fetch(ctx, target, timeout, 0)
}

// Open starts a private SOCKS listener. The caller must close the session.
func Open(n node.Node, iface string) (*Session, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	cfg, err := xrayconf.Config(xrayconf.Plan{
		Node: n, Default: config.Proxy, SOCKSPort: port, BindInterface: iface, LogLevel: "none",
	})
	if err != nil {
		return nil, err
	}
	eng, err := engine.Start(cfg)
	if err != nil {
		return nil, err
	}

	proxyURL, _ := url.Parse(fmt.Sprintf("socks5://127.0.0.1:%d", port))
	return &Session{engine: eng, proxy: proxyURL}, nil
}

func (s *Session) Close() error { return s.engine.Close() }

// Download includes SOCKS, origin TLS, headers and complete body transfer.
func (s *Session) Download(ctx context.Context, target string, timeout time.Duration, size int64) Result {
	if err := validateSize(size); err != nil {
		return Result{Error: err.Error()}
	}
	return s.fetch(ctx, target, timeout, size)
}

func (s *Session) fetch(ctx context.Context, target string, timeout time.Duration, size int64) Result {
	tr := &http.Transport{DisableKeepAlives: true}
	if s.dial != nil {
		tr.DialContext = s.dial
	} else {
		tr.Proxy = http.ProxyURL(s.proxy)
	}
	if timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	req, err := checkRequest(ctx, target)
	if err != nil {
		return Result{Error: err.Error()}
	}
	if size > 0 {
		req.Header.Set("Accept-Encoding", "identity")
	}
	start := time.Now()
	// RoundTrip does not parse or follow Location. Even a malformed
	// redirect must not copy its target into a diagnostic.
	resp, err := tr.RoundTrip(req)
	if err != nil {
		// url.Error can include a signed query or private path.
		var u *url.Error
		if errors.As(err, &u) {
			err = u.Err
		}
		result := Result{TimedOut: timedOut(err), Error: Explain(err, timeout)}
		if size > 0 {
			result.LatencyMs = time.Since(start).Milliseconds()
		}
		return result
	}
	defer resp.Body.Close()
	if size > 0 {
		headers := time.Since(start).Milliseconds()
		result := readDownload(resp, size, start)
		result.HeadersMs = headers
		return result
	}
	if err := checkResponse(target, resp); err != nil {
		return Result{Status: resp.StatusCode, Error: err.Error()}
	}
	return Result{OK: true, Status: resp.StatusCode, LatencyMs: time.Since(start).Milliseconds()}
}

func readDownload(resp *http.Response, size int64, start time.Time) Result {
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
		// Headers arrived. Keep progress even on a timeout, and never
		// expose arbitrary response data from a body reader's error.
		switch {
		case errors.Is(err, context.Canceled):
			result.Error = "download cancelled"
		case timedOut(err):
			result.TimedOut = true
			result.Error = "download timed out"
		case errors.Is(err, io.ErrUnexpectedEOF):
			result.Error = "the server closed the connection"
		default:
			result.Error = "download interrupted"
		}
		if count < size {
			result.Error += fmt.Sprintf(" after %d of %d bytes", count, size)
		}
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

// Keep userinfo off the request URI. Preserve HTTP Basic authentication
// for explicit checks of private endpoints.
func checkRequest(ctx context.Context, target string) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil || req.URL.Hostname() == "" || (req.URL.Scheme != "http" && req.URL.Scheme != "https") {
		return nil, errors.New("invalid traffic check URL")
	}
	if u := req.URL.User; u != nil {
		password, _ := u.Password()
		req.SetBasicAuth(u.Username(), password)
		req.URL.User = nil
	}
	return req, nil
}

// ResponseError means the destination replied but failed the check.
type ResponseError string

func (e ResponseError) Error() string { return string(e) }

// The built-in endpoint has a known status. A user-supplied URL tests
// reachability and may intentionally require authorization.
func checkResponse(target string, resp *http.Response) error {
	if resp.StatusCode >= 300 && resp.StatusCode < 400 && resp.Header.Get("Location") != "" {
		return ResponseError("the traffic check was redirected. Use the final URL")
	}
	if target == DefaultURL && resp.StatusCode != http.StatusNoContent {
		return ResponseError(fmt.Sprintf("the traffic check expected HTTP 204 but got %d", resp.StatusCode))
	}
	return nil
}

func timedOut(err error) bool {
	var netErr net.Error
	return errors.Is(err, context.DeadlineExceeded) || errors.As(err, &netErr) && netErr.Timeout()
}

// Explain turns network errors into what happened, in words.
func Explain(err error, timeout time.Duration) string {
	switch {
	case timedOut(err):
		return fmt.Sprintf("no response within %s", timeout.Round(time.Second))
	case strings.Contains(err.Error(), "EOF"), strings.Contains(err.Error(), "connection reset"):
		return "the server closed the connection"
	case strings.Contains(err.Error(), "connection refused"):
		return "connection refused"
	default:
		return err.Error()
	}
}
