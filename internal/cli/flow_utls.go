package cli

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"net"
	"time"

	"github.com/Mergemat/continuity/flowcore"
	utls "github.com/refraction-networking/utls"
)

// flowChromeTLSDialer wraps a raw TCP connection in a Chrome TLS 1.3 uTLS
// handshake (JA3/JA4 Chrome fingerprint + real cover SNI + authenticated
// Flow Stealth SessionID) while preserving exact gateway pin verification
// and RFC 5705 ExportKeyingMaterial for Flow/3 UDP mux.
func flowChromeTLSDialer(ctx context.Context, raw net.Conn, cfg *tls.Config, gatewayPin [32]byte, coverSNI, gatewayIP string) (net.Conn, func(string, []byte, int) ([]byte, error), error) {
	certs := make([]utls.Certificate, len(cfg.Certificates))
	for i, c := range cfg.Certificates {
		certs[i] = utls.Certificate{
			Certificate: c.Certificate,
			PrivateKey:  c.PrivateKey,
			Leaf:        c.Leaf,
		}
	}
	ucfg := &utls.Config{
		ServerName:             coverSNI,
		InsecureSkipVerify:     true,
		MinVersion:             utls.VersionTLS13,
		NextProtos:             []string{"h2"},
		Certificates:           certs,
		SessionTicketsDisabled: true,
	}
	spec, err := utls.UTLSIdToSpec(utls.HelloChrome_Auto)
	if err != nil {
		return nil, nil, err
	}
	for _, ext := range spec.Extensions {
		switch e := ext.(type) {
		case *utls.ALPNExtension:
			e.AlpnProtocols = []string{"h2"}
		case *utls.RenegotiationInfoExtension:
			// Preserve the Chrome 0xff01 extension on the wire while keeping
			// RenegotiateNever in config so RFC 5705 ExportKeyingMaterial works.
			e.Renegotiation = utls.RenegotiateNever
		case *utls.SignatureAlgorithmsExtension:
			hasEd := false
			for _, alg := range e.SupportedSignatureAlgorithms {
				if alg == utls.Ed25519 {
					hasEd = true
					break
				}
			}
			if !hasEd {
				e.SupportedSignatureAlgorithms = append(e.SupportedSignatureAlgorithms, utls.Ed25519)
			}
		case *utls.SignatureAlgorithmsCertExtension:
			hasEd := false
			for _, alg := range e.SupportedSignatureAlgorithms {
				if alg == utls.Ed25519 {
					hasEd = true
					break
				}
			}
			if !hasEd {
				e.SupportedSignatureAlgorithms = append(e.SupportedSignatureAlgorithms, utls.Ed25519)
			}
		}
	}
	uconn := utls.UClient(raw, ucfg, utls.HelloCustom)
	if err := uconn.ApplyPreset(&spec); err != nil {
		return nil, nil, err
	}
	if err := uconn.BuildHandshakeState(); err != nil {
		return nil, nil, err
	}
	sid := flowcore.StealthSessionID(gatewayPin, uconn.HandshakeState.Hello.Random, time.Now())
	uconn.HandshakeState.Hello.SessionId = sid[:]
	if err := uconn.MarshalClientHello(); err != nil {
		return nil, nil, err
	}
	if err := uconn.HandshakeContext(ctx); err != nil {
		return nil, nil, err
	}
	ust := uconn.Conn.ConnectionState()
	if !ust.HandshakeComplete || ust.Version != utls.VersionTLS13 || ust.NegotiatedProtocol != "h2" || len(ust.PeerCertificates) != 1 {
		uconn.Close()
		return nil, nil, errors.New("unexpected Flow TLS negotiation")
	}
	leaf := ust.PeerCertificates[0]
	now := time.Now()
	if sha256.Sum256(leaf.Raw) != gatewayPin || now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) || leaf.VerifyHostname(gatewayIP) != nil {
		uconn.Close()
		return nil, nil, errors.New("gateway certificate verification failed")
	}
	stdState := tls.ConnectionState{
		Version:            ust.Version,
		HandshakeComplete:  ust.HandshakeComplete,
		CipherSuite:        ust.CipherSuite,
		CurveID:            tls.CurveID(ust.CurveID),
		NegotiatedProtocol: ust.NegotiatedProtocol,
		ServerName:         ust.ServerName,
		PeerCertificates:   ust.PeerCertificates,
	}
	return &utlsHTTPConn{UConn: uconn, state: stdState}, ust.ExportKeyingMaterial, nil
}

// utlsHTTPConn adapts *utls.UConn so Go's net/http HTTP/2 transport can inspect
// ConnectionState() as a standard library tls.ConnectionState.
type utlsHTTPConn struct {
	*utls.UConn
	state tls.ConnectionState
}

func (c *utlsHTTPConn) ConnectionState() tls.ConnectionState { return c.state }
