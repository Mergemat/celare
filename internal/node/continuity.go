package node

import (
	"errors"
	"net/netip"
	"net/url"
	"regexp"
)

const Continuity = "continuity"

// A manual link names an existing device identity. It cannot supply a
// filesystem path, a private key or a command for the service to run.
type PacketOptions struct {
	Flow       bool   `json:"flow,omitempty"`
	Session    bool   `json:"session,omitempty"`
	Extended   bool   `json:"extended,omitempty"`
	Alternate  string `json:"alternate,omitempty"`
	CoverSNI   string `json:"coverSNI,omitempty"`
	UDP        bool   `json:"udp,omitempty"`
	UDPRepair  bool   `json:"udpRepair,omitempty"`
	UDPStream  bool   `json:"udpStream,omitempty"`
	UDPRetry   bool   `json:"udpRetry,omitempty"`
	QueueStart bool   `json:"queueStart,omitempty"`
}

var (
	deviceName = regexp.MustCompile("^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$")
	coverHost  = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$`)
)

func continuityLink(u *url.URL, port int) (Node, error) {
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil || u.User == nil || u.Path != "" {
		return Node{}, errors.New("expected continuity://device@IP:port")
	}
	if _, ok := u.User.Password(); ok {
		return Node{}, errors.New("continuity links may not contain passwords")
	}
	for key, values := range q {
		if len(values) != 1 || values[0] == "" {
			return Node{}, errors.New("invalid continuity option")
		}
		switch key {
		case "alt", "cover":
		case "udp", "repair", "stream", "retry", "queue", "ports", "session", "flow":
			if values[0] != "1" {
				return Node{}, errors.New("continuity switches require 1")
			}
		default:
			return Node{}, errors.New("unknown continuity option")
		}
	}
	n := Node{Name: u.Fragment, Address: u.Hostname(), Port: port, Protocol: Continuity, Username: u.User.Username(),
		Packet: PacketOptions{
			Flow:      q.Get("flow") == "1",
			Session:   q.Get("session") == "1",
			Alternate: q.Get("alt"), CoverSNI: q.Get("cover"), UDP: q.Get("udp") == "1",
			UDPRepair: q.Get("repair") == "1", UDPStream: q.Get("stream") == "1",
			UDPRetry:   q.Get("retry") == "1",
			QueueStart: q.Get("queue") == "1", Extended: q.Get("ports") == "1",
		}}
	if err := n.ValidateContinuity(); err != nil {
		return Node{}, err
	}
	return n, nil
}
func (n Node) ValidateContinuity() error {
	valid := func(ip netip.Addr) bool {
		return ip.IsValid() && !ip.Is4In6() && ip.Zone() == "" && !ip.IsUnspecified() && !ip.IsMulticast()
	}
	ip, err := netip.ParseAddr(n.Address)
	if n.Protocol != Continuity || !deviceName.MatchString(n.Username) || err != nil || !valid(ip) || n.Port < 1 || n.Port > 65535 {
		return errors.New("continuity requires a local device name and a literal gateway IP and port")
	}
	if n.Packet.Flow && (n.Packet.Session || n.Packet.UDPRepair || n.Packet.UDPStream || n.Packet.UDPRetry || n.Packet.QueueStart) {
		return errors.New("Flow selects its own delivery mode")
	}
	if n.Packet.Session && (n.Packet.UDPRepair || n.Packet.UDPRetry || n.Packet.QueueStart) {
		return errors.New("continuity session cannot use retry, repair or queued starts")
	}
	if n.Packet.UDPRepair && !n.Packet.UDP {
		return errors.New("continuity repair requires udp=1")
	}
	if n.Packet.UDPStream && !n.Packet.UDP {
		return errors.New("continuity stream requires udp=1")
	}
	if n.Packet.UDPRetry && !n.Packet.UDP {
		return errors.New("continuity retry requires udp=1")
	}
	if n.Packet.UDPRetry && (n.Packet.UDPRepair || n.Packet.UDPStream) {
		return errors.New("continuity retry cannot be combined with repair or stream")
	}
	if n.Packet.UDPRepair && n.Packet.UDPStream {
		return errors.New("continuity repair and stream cannot be combined")
	}
	if n.Packet.CoverSNI != "" {
		if !n.Packet.Flow || len(n.Packet.CoverSNI) > 253 || !coverHost.MatchString(n.Packet.CoverSNI) {
			return errors.New("continuity cover requires flow=1 and a valid domain name")
		}
		if _, err := netip.ParseAddr(n.Packet.CoverSNI); err == nil {
			return errors.New("continuity cover must be a domain name, not an IP")
		}
	}
	if n.Packet.Alternate != "" {
		a, err := netip.ParseAddrPort(n.Packet.Alternate)
		if err != nil || a.Port() == 0 || (n.Packet.Flow && int(a.Port()) != n.Port) || !valid(a.Addr()) || a.Addr().Is4() == ip.Is4() {
			return errors.New("alternate gateway must use the other IP family")
		}
	}
	return nil
}
