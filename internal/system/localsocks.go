package system

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"strconv"
	"time"

	"github.com/Mergemat/celare/internal/node"
)

// CheckLocalSOCKS runs both before routing changes and after applying them.
// Verify the exact self-signed local leaf, its lifetime and IP SAN, then
// require a successful SOCKS greeting before trusting the listener.
func CheckLocalSOCKS(n node.Node) error {
	pin, err := n.LocalPin()
	if err != nil {
		return err
	}
	cfg := &tls.Config{
		NextProtos:         n.Security.ALPN,
		MinVersion:         tls.VersionTLS13,
		InsecureSkipVerify: true, // custom trust root below, no public CA fallback
		VerifyConnection: func(state tls.ConnectionState) error {
			if len(n.Security.ALPN) > 0 && state.NegotiatedProtocol != node.LocalQueueALPN {
				return errors.New("local service did not negotiate queued connect")
			}
			if len(state.PeerCertificates) != 1 || sha256.Sum256(state.PeerCertificates[0].Raw) != pin {
				return errors.New("local SOCKS certificate mismatch")
			}
			leaf := state.PeerCertificates[0]
			roots := x509.NewCertPool()
			roots.AddCert(leaf)
			_, err := leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: n.Address})
			return err
		},
	}
	deadline := time.Now().Add(4 * time.Second)
	c, err := tls.DialWithDialer(&net.Dialer{Deadline: deadline}, "tcp", net.JoinHostPort(n.Address, strconv.Itoa(n.Port)), cfg)
	if err != nil {
		return err
	}
	defer c.Close()
	c.SetDeadline(deadline)
	if _, err = c.Write([]byte{5, 1, 0}); err != nil {
		return err
	}
	var b [2]byte
	if _, err = io.ReadFull(c, b[:]); err != nil {
		return err
	}
	if b != [2]byte{5, 0} {
		return errors.New("local service rejected SOCKS5")
	}
	return nil
}
