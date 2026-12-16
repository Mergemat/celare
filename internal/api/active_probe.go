package api

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"time"

	"github.com/Mergemat/celare/internal/daemon"
)

// Compare the CLI's loaded profile with the daemon's running snapshot.
// The owner-only socket controls access. This value only checks equality.
// A new salt for every request avoids exposing a stable profile identifier.
type probeCheck struct{ Salt, Sum []byte }

func probeSum(salt []byte, spec *daemon.Spec) []byte {
	h := hmac.New(sha256.New, salt)
	if err := json.NewEncoder(h).Encode(spec); err != nil {
		return nil
	}
	return h.Sum(nil)
}

// ActiveProbeTunnel returns the TUN to exclude from the uplink selection.
// An older service, missing session or mismatch must skip the automatic test.
func (c *Client) ActiveProbeTunnel(ctx context.Context, spec daemon.Spec) string {
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	salt := make([]byte, 32)
	rand.Read(salt)
	req := probeCheck{salt, probeSum(salt, &spec)}
	var tun string
	if err := c.call(ctx, http.MethodPost, "/v1/tunnel/active-probe", req, &tun); err != nil {
		return ""
	}
	return tun
}

func (s *Server) activeProbe(w http.ResponseWriter, r *http.Request) {
	var check probeCheck
	var tun string
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256)).Decode(&check); err == nil &&
		len(check.Salt) == 32 && len(check.Sum) == sha256.Size && s.System != nil {
		if spec := s.Daemon.ProbeCandidate(); spec != nil && hmac.Equal(check.Sum, probeSum(check.Salt, spec)) {
			if info := s.System(); info != nil && info.Interface != "" && info.CaptureWarning == "" && info.UplinkWarning == "" && s.Daemon.Current() == spec {
				tun = info.Tun
			}
		}
	}
	reply(w, tun)
}
