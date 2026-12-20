package system

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"slices"
	"time"
	"unsafe"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

// CaptureWarning describes local configuration only. It does not establish
// reachability, DNS behavior or which more-specific routes an app may use.
type CaptureWarning string

const (
	CaptureTunnelMissing CaptureWarning = "tun_missing"
	CaptureTunnelDown    CaptureWarning = "tun_down"
	CaptureRoutesMissing CaptureWarning = "routes_missing"
	CaptureDNSChanged    CaptureWarning = "dns_changed"
	captureUnknown       CaptureWarning = "unknown"
)

// InspectCapture reads the TUN, routing table and our DNS entry. Do not resolve names, probe
// servers or retain addresses from the routing table.
func InspectCapture(tun string) CaptureWarning {
	ifaces, err := net.Interfaces()
	if err != nil {
		return captureUnknown
	}
	warning := inspectCapture(tun, ifaces, func() ([]route.Message, error) {
		b, err := route.FetchRIB(unix.AF_UNSPEC, route.RIBTypeRoute, 0)
		if err != nil {
			return nil, err
		}
		return parseCaptureRIB(b)
	})
	if warning != "" && warning != captureUnknown {
		return warning
	}
	if dns := inspectDNS(); dns != "" {
		return dns
	}
	return warning
}

// parseCaptureRIB reads only NET_RT_DUMP snapshots. On Darwin the
// classic x/net parser reads the word at offset 28 as errno. That is
// rtm_use, a counter that changes on healthy routes. Use Darwin's header
// layout for errno and keep x/net's compact address and mask decoding.
func parseCaptureRIB(b []byte) ([]route.Message, error) {
	const errnoOffset = unsafe.Offsetof(unix.RtMsghdr{}.Errno)
	var messages []route.Message
	for len(b) > 0 {
		if len(b) < unix.SizeofRtMsghdr {
			return nil, errors.New("incomplete route header")
		}
		size := int(binary.NativeEndian.Uint16(b))
		if size < unix.SizeofRtMsghdr || size > len(b) || b[3] != unix.RTM_GET {
			return nil, errors.New("invalid route dump record")
		}
		row, err := route.ParseRIB(route.RIBTypeRoute, b[:size])
		if err != nil {
			return nil, err
		}
		if len(row) != 1 {
			return nil, errors.New("missing route dump record")
		}
		m, ok := row[0].(*route.RouteMessage)
		if !ok {
			return nil, errors.New("unexpected route dump record")
		}
		m.Err = nil
		if code := binary.NativeEndian.Uint32(b[errnoOffset:]); code != 0 {
			m.Err = unix.Errno(code)
		}
		messages = append(messages, m)
		b = b[size:]
	}
	return messages, nil
}

func inspectCapture(tun string, ifaces []net.Interface, rib func() ([]route.Message, error)) CaptureWarning {
	if tun == "" || len(ifaces) == 0 {
		return captureUnknown
	}
	i := slices.IndexFunc(ifaces, func(ifi net.Interface) bool { return ifi.Name == tun })
	if i < 0 {
		return CaptureTunnelMissing
	}
	if ifaces[i].Index <= 0 {
		return captureUnknown
	}
	if ifaces[i].Flags&net.FlagUp == 0 {
		return CaptureTunnelDown
	}
	msgs, err := rib()
	if err != nil || len(msgs) == 0 {
		return captureUnknown
	}
	missing := tunnelRoutes(tun)
	valid, uncertain := false, false
	for _, msg := range msgs {
		r, ok := msg.(*route.RouteMessage)
		if !ok || r == nil {
			continue
		}
		// Darwin dumps can include per-route errors for unrelated hosts.
		// An ambiguous entry must never hide all four valid routes or be
		// the sole reason to conclude that a tunnel route is missing.
		eligible := r.Index == ifaces[i].Index && r.Flags&unix.RTF_UP != 0 &&
			r.Flags&(unix.RTF_IFSCOPE|unix.RTF_HOST|unix.RTF_REJECT|unix.RTF_BLACKHOLE) == 0
		if r.Err != nil || len(r.Addrs) <= unix.RTAX_NETMASK || r.Addrs[unix.RTAX_DST] == nil {
			uncertain = uncertain || eligible
			continue
		}
		valid = true
		if !eligible {
			continue
		}
		// Both halves have to be present in both families, even on an
		// IPv4-only uplink. A default, host or scoped route cannot replace one.
		var ip netip.Addr
		switch dst := r.Addrs[unix.RTAX_DST].(type) {
		case *route.Inet4Addr:
			mask, ok := r.Addrs[unix.RTAX_NETMASK].(*route.Inet4Addr)
			if !ok {
				uncertain = true
				continue
			}
			if mask.IP != [4]byte{0x80} {
				continue
			}
			ip = netip.AddrFrom4(dst.IP)
		case *route.Inet6Addr:
			mask, ok := r.Addrs[unix.RTAX_NETMASK].(*route.Inet6Addr)
			if !ok {
				uncertain = true
				continue
			}
			if mask.IP != [16]byte{0x80} {
				continue
			}
			ip = netip.AddrFrom16(dst.IP)
		default:
			continue
		}
		missing = slices.DeleteFunc(missing, func(s RouteSpec) bool { return s.Prefix.Addr() == ip })
		if len(missing) == 0 {
			return ""
		}
	}
	if !valid || uncertain {
		return captureUnknown
	}
	return CaptureRoutesMissing
}

// VerifyCapture takes a fresh local reading for an explicit trial or probe.
// It does not wait for the watcher's next five-second poll.
func (t *Tunnel) VerifyCapture() error {
	if t.InspectCapture == nil {
		return nil
	}
	t.mu.Lock()
	s := t.session
	t.mu.Unlock()
	if s == nil {
		return errors.New("VPN session missing")
	}
	warning := t.InspectCapture(s.Tun)
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.session != s {
		return errors.New("VPN session changed during verification")
	}
	return captureError(s, warning)
}

// No other goroutine can publish this session while Start owns it. Give
// the route table a short chance to settle on the failure path only.
func (t *Tunnel) verifyStarted(s *session) error {
	var err error
	for _, delay := range [...]time.Duration{0, 25 * time.Millisecond, 75 * time.Millisecond} {
		if delay > 0 {
			select {
			case <-s.engine.Done():
				return errors.New("VPN engine stopped")
			case <-time.After(delay):
			}
		}
		var warning CaptureWarning
		if t.InspectCapture != nil {
			warning = t.InspectCapture(s.Tun)
		}
		if err = captureError(s, warning); err == nil {
			return nil
		}
	}
	return err
}

func captureError(s *session, warning CaptureWarning) error {
	select {
	case <-s.engine.Done():
		return errors.New("VPN engine stopped")
	default:
	}
	switch warning {
	case "":
		return nil
	case CaptureRoutesMissing:
		return errors.New("VPN routes missing")
	case CaptureTunnelMissing, CaptureTunnelDown:
		return errors.New("VPN interface unavailable")
	case CaptureDNSChanged:
		return errors.New("VPN DNS changed")
	default:
		return errors.New("could not verify VPN network settings")
	}
}

// PollCapture is advisory. It never changes the desired tunnel or triggers
// recovery. A warning requires two matching readings for the same session.
// A clean reading can clear only a warning confirmed in this session.
func (t *Tunnel) PollCapture() (CaptureWarning, bool) {
	if t.InspectCapture == nil {
		return "", false
	}
	t.mu.Lock()
	s := t.session
	t.mu.Unlock()
	if s == nil {
		return "", false
	}
	result := t.InspectCapture(s.Tun)
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.session != s {
		return "", false
	}
	select {
	case <-s.engine.Done():
		return "", false
	default:
	}
	before := s.captureWarning
	if result == "" || (result != captureUnknown && result == s.lastCapture) {
		s.captureWarning = result
	}
	s.lastCapture = result
	return s.captureWarning, before != s.captureWarning
}

// RuntimeInfo returns one snapshot. Neither the last reading nor a warning
// survives a restart or goes into the on-disk session journal.
func (t *Tunnel) RuntimeInfo() (iface, tun string, warning CaptureWarning, uplink UplinkWarning) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if s := t.session; s != nil {
		select {
		case <-s.engine.Done():
			return s.Interface, s.Tun, "", ""
		default:
			return s.Interface, s.Tun, s.captureWarning, s.uplinkWarning()
		}
	}
	return "", "", "", ""
}
