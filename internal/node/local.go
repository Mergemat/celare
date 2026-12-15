package node

import (
	"encoding/hex"
	"errors"
	"net/netip"
	"net/url"
	"strings"
)

const LocalSOCKS = "localsocks"

func localSOCKS(u *url.URL, port int) (Node, error) {
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil || u.User != nil || u.Path != "" || len(q) != 1 || len(q["pcs"]) != 1 {
		return Node{}, errors.New("local SOCKS links accept only a pcs certificate pin")
	}
	n := Node{Protocol: LocalSOCKS, Name: u.Fragment, Address: u.Hostname(), Port: port,
		Security: Security{Type: "tls", PinnedPeerCertSHA256: []string{strings.ToLower(q.Get("pcs"))}}}
	if _, err := n.LocalPin(); err != nil {
		return Node{}, err
	}
	return n, nil
}

// LocalPin also validates nodes supplied directly to the renderer.
func (n Node) LocalPin() ([32]byte, error) {
	var pin [32]byte
	ip, err := netip.ParseAddr(n.Address)
	if n.Protocol != LocalSOCKS || err != nil || !ip.IsLoopback() || ip.Zone() != "" || ip.Is4In6() || n.Port < 1 || n.Port > 65535 {
		return pin, errors.New("local SOCKS requires a loopback IP and port")
	}
	pins := n.Security.PinnedPeerCertSHA256
	if n.Security.Type != "tls" || n.Security.AllowInsecure || len(pins) != 1 || len(pins[0]) != 64 {
		return pin, errors.New("local SOCKS requires TLS and one SHA-256 pin")
	}
	if _, err := hex.Decode(pin[:], []byte(pins[0])); err != nil {
		return pin, errors.New("invalid local SOCKS certificate pin")
	}
	return pin, nil
}
