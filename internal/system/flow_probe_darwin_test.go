package system

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"
)

// The resolver may contact only the paired HTTPS transport. A redirect,
// even to a syntactically valid DNS server, must not get a second request.
func TestFlowProbeResolver(t *testing.T) {
	const mime = "application/dns-message"
	for _, redirect := range []bool{false, true} {
		t.Run(map[bool]string{true: "redirect", false: "reply"}[redirect], func(t *testing.T) {
			query := []byte{1, 2, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, 'x', 0, 0, 1, 0, 1}
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "POST" || r.URL.Path != "/dns-query" || r.Header.Get("Content-Type") != mime {
					t.Error("unexpected request")
					w.WriteHeader(400)
					return
				}
				b, err := io.ReadAll(r.Body)
				if err != nil || string(b) != string(query) {
					t.Error("incorrect query")
					w.WriteHeader(400)
					return
				}
				if redirect {
					http.Redirect(w, r, "/unexpected", http.StatusTemporaryRedirect)
					return
				}
				w.Header().Set("Content-Type", mime)
				b[2] |= 0x80
				w.Write(b)
			}))
			defer server.Close()
			f := &flowProbe{ctx: t.Context(), doh: server.Client().Transport.(*http.Transport), resolver: netip.MustParseAddrPort(server.Listener.Addr().String())}
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			a, b := net.Pipe()
			defer a.Close()
			go f.resolve(ctx, b)
			frame := append(binary.BigEndian.AppendUint16(nil, uint16(len(query))), query...)
			if _, err := a.Write(frame); err != nil {
				t.Fatal(err)
			}
			got, err := io.ReadAll(a)
			if err != nil {
				t.Fatal(err)
			}
			frame[4] |= 0x80
			if redirect && len(got) != 0 || !redirect && string(got) != string(frame) {
				t.Fatal("bad response framing or redirect")
			}
		})
	}
}
