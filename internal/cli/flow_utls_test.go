package cli

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"math/big"
	"net"
	"testing"
	"time"
)

func TestFlowChromeUTLSHandshakeAndEKM(t *testing.T) {
	makeCert := func(ip net.IP) tls.Certificate {
		t.Helper()
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(1),
			IPAddresses:  []net.IP{ip},
			NotBefore:    time.Now().Add(-time.Minute),
			NotAfter:     time.Now().Add(time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
		if err != nil {
			t.Fatal(err)
		}
		leaf, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv, Leaf: leaf}
	}

	gwCert := makeCert(net.IPv4(127, 0, 0, 1))
	devCert := makeCert(net.IPv4(127, 0, 0, 1))
	gwPin := sha256.Sum256(gwCert.Certificate[0])

	devPool := x509.NewCertPool()
	devPool.AddCert(devCert.Leaf)

	srvCfg := &tls.Config{
		MinVersion:             tls.VersionTLS13,
		NextProtos:             []string{"h2"},
		Certificates:           []tls.Certificate{gwCert},
		ClientAuth:             tls.RequireAndVerifyClientCert,
		ClientCAs:              devPool,
		SessionTicketsDisabled: true,
		CurvePreferences:       []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024},
	}

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	srvStateCh := make(chan tls.ConnectionState, 1)
	srvErrCh := make(chan error, 1)
	go func() {
		c2, err := ln.Accept()
		if err != nil {
			srvErrCh <- err
			return
		}
		defer c2.Close()
		sc := tls.Server(c2, srvCfg)
		if err := sc.Handshake(); err != nil {
			srvErrCh <- err
			return
		}
		srvStateCh <- sc.ConnectionState()
		srvErrCh <- nil
	}()

	c1, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	conn, ekm, err := flowChromeTLSDialer(ctx, c1, &tls.Config{Certificates: []tls.Certificate{devCert}}, gwPin, "www.apple.com", "127.0.0.1")
	if err != nil {
		t.Fatalf("flowChromeTLSDialer failed: %v (server err: %v)", err, <-srvErrCh)
	}
	defer conn.Close()
	if err := <-srvErrCh; err != nil {
		t.Fatalf("server handshake failed: %v", err)
	}
	srvState := <-srvStateCh
	if srvState.ServerName != "www.apple.com" || srvState.NegotiatedProtocol != "h2" {
		t.Fatalf("unexpected server state: sni=%q alpn=%q", srvState.ServerName, srvState.NegotiatedProtocol)
	}
	cliState := conn.(interface{ ConnectionState() tls.ConnectionState }).ConnectionState()
	if cliState.CurveID != tls.X25519MLKEM768 && cliState.CurveID != tls.SecP256r1MLKEM768 {
		t.Fatalf("expected hybrid post-quantum CurveID, got %v", cliState.CurveID)
	}
	token := []byte("0123456789abcdef")
	cliKeys, err := ekm("EXPORTER-Continuity-Flow-Mux-v3", token, 128)
	if err != nil {
		t.Fatalf("client EKM failed: %v", err)
	}
	srvKeys, err := srvState.ExportKeyingMaterial("EXPORTER-Continuity-Flow-Mux-v3", token, 128)
	if err != nil {
		t.Fatalf("server EKM failed: %v", err)
	}
	if !bytes.Equal(cliKeys, srvKeys) {
		t.Fatal("client and server EKM keys do not match")
	}
}
