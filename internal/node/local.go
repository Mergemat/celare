package node

import (
	"encoding/hex"
	"errors"
	"net/netip"
	"net/url"
	"strings"
)

const LocalQueueALPN = "socks-queue/1"
const LocalSOCKS = "localsocks"

func localSOCKS(u *url.URL, port int) (Node, error) {
	q, err := url.ParseQuery(u.RawQuery)
	queued := len(q) == 2 && len(q["queue"]) == 1 && q.Get("queue") == "1"
	if err != nil || u.User != nil || u.Path != "" || (!queued && len(q) != 1) || len(q["pcs"]) != 1 {
		return Node{}, errors.New("local SOCKS links require a pcs certificate pin and optionally queue=1")
	}
	n := Node{Protocol: LocalSOCKS, Name: u.Fragment, Address: u.Hostname(), Port: port,
		Security: Security{Type: "tls", PinnedPeerCertSHA256: []string{strings.ToLower(q.Get("pcs"))}}}
	if queued {
		n.Security.ALPN = []string{LocalQueueALPN}
	}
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
	if a := n.Security.ALPN; len(a) != 0 && (len(a) != 1 || a[0] != LocalQueueALPN) {
		return pin, errors.New("invalid local SOCKS protocol")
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
