// Package system brings a tunnel up on macOS: Xray's TUN inbound, the
// routes that send traffic into it, and DNS pointed at it. Everything it
// changes is written to a restore file first, so a crashed session can
// be undone on the next start.
package system

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Mergemat/celare/internal/config"
	"github.com/Mergemat/celare/internal/daemon"
	"github.com/Mergemat/celare/internal/netconf"
	"github.com/Mergemat/celare/internal/node"
	"github.com/Mergemat/celare/internal/xrayconf"
)

// Engine owns one running tunnel.
type Engine interface {
	io.Closer
	// Done is closed once the engine has exited, closed or not.
	Done() <-chan struct{}
}

// Tunnel implements daemon.Tunnel.
type Tunnel struct {
	StartPacket func(PacketPlan) (PacketEngine, error)
	// StartEngine starts Xray with a JSON config.
	StartEngine func(configJSON []byte) (Engine, error)
	// Lookup resolves the server's domain before DNS moves into the tunnel.
	Lookup func(host string) ([]net.IP, error)
	// XrayLog, if set, is where the tunnel's Xray logs at info level,
	// truncated at each start.
	XrayLog string
	// CanReach opens a TCP connection to host:port bound to iface, the way
	// Xray will reach the server once the tunnel is up.
	CanReach    func(host string, port int, iface string) error
	RestorePath string
	// Native system operations, replaceable in tests.
	Routes         func() ([]netconf.Route, error)
	UplinkSource   func(netconf.Route) netip.Addr
	Interfaces     func() ([]string, error)
	ChangeRoute    func(add bool, route RouteSpec) error
	SetDNS         func(enabled bool) error
	InspectCapture func(tun string) CaptureWarning
	// UplinkHints only wakes the watcher. It still reads the route table.
	UplinkHints <-chan struct{}
	// Logf, if set, gets a line per start and stop saying where the time
	// went.
	Logf func(format string, args ...any)
	// OnEngineExit, if set, is called when the running tunnel's engine
	// exits on its own, leaving routes and DNS pointing at a dead utun.
	OnEngineExit func()

	// mu guards session: status reads it while the daemon changes it.
	mu      sync.Mutex
	session *session
}

// session is what Stop needs to undo Start; it is also the restore file.
type session struct {
	Tun       string `json:"tun"`
	Interface string `json:"interface"`
	Address   string `json:"address"`
	// ScopedRoutes are the uplink defaults celare added and removes.
	ScopedRoutes []RouteSpec `json:"scopedRoutes,omitempty"`
	// ScopedRoute is where 0.2.6 and earlier recorded their one scoped
	// default; only read when recovering their crashed sessions.
	ScopedRoute *RouteSpec `json:"scopedRoute,omitempty"`
	// An interrupted installation can leave just a prefix of the route
	// list. Omitted in successful sessions and older recovery files.
	AppliedRoutes    *int `json:"appliedRoutes,omitempty"`
	dnsInstalled     bool
	rebind           uplinkController
	direct           directController
	retryAfter       time.Time
	scopeRetryAfter  time.Time
	uncertain        bool
	rejectedSince    time.Time
	missingSince     time.Time
	missingConfirmed bool
	refreshPending   bool
	source           netip.Addr // Unique local uplink address, memory only.
	engine           Engine
	// The selected route is only needed by the running session's watcher.
	uplink                      netconf.Route
	otherFamily                 string // A/AAAA sibling, in memory only
	lastCapture, captureWarning CaptureWarning
}

// Exec runs a command for real.
func Exec(name string, args ...string) (string, error) {
	out, err := exec.Command(name, args...).CombinedOutput()
	return string(out), err
}

func (t *Tunnel) routes() ([]netconf.Route, error) {
	if t.Routes != nil {
		return t.Routes()
	}
	return DefaultRoutes()
}

// Physical reports the physical default route and its network service.
func (t *Tunnel) Physical() (route netconf.Route, service string, err error) {
	routes, err := t.routes()
	if err != nil {
		return netconf.Route{}, "", err
	}
	return t.physical(routes)
}

func (t *Tunnel) physical(routes []netconf.Route) (route netconf.Route, service string, err error) {
	route, ok := netconf.PhysicalDefault(routes)
	if !ok {
		return netconf.Route{}, "", errors.New("no physical network: there is no default route through real hardware; connect Wi-Fi or Ethernet first")
	}
	order, err := Exec("networksetup", "-listnetworkserviceorder")
	if err != nil {
		return netconf.Route{}, "", fmt.Errorf("list network services: %w", err)
	}
	service, ok = netconf.ServiceForDevice(netconf.ParseServiceOrder(order), route.Interface)
	if !ok {
		return netconf.Route{}, "", fmt.Errorf("no enabled network service uses %s", route.Interface)
	}
	return route, service, nil
}

// Upstream excludes celare's own tunnel and matches the server's address
// family, since another VPN may carry IPv4 without carrying IPv6.
func (t *Tunnel) Upstream(ours, address string) (netconf.Route, error) {
	routes, err := t.routes()
	if err != nil {
		return netconf.Route{}, err
	}
	return upstream(routes, ours, address)
}

// ResolveUpstream pins the server before choosing the route for its IP family.
func (t *Tunnel) ResolveUpstream(n node.Node, ours string) (node.Node, netconf.Route, error) {
	n, other, err := t.pinAddress(n)
	if err != nil {
		return n, netconf.Route{}, err
	}
	routes, err := t.routes()
	if err != nil {
		return n, netconf.Route{}, err
	}
	return chooseUplink(n, other, routes, ours)
}

func chooseUplink(n node.Node, other string, routes []netconf.Route, ours string) (node.Node, netconf.Route, error) {
	if n.Protocol == node.Continuity {
		if err := n.ValidateContinuity(); err != nil {
			return n, netconf.Route{}, err
		}
	}
	dual := n.Protocol == node.Continuity && n.Packet.Alternate != ""
	swap := func() {
		alt := netip.MustParseAddrPort(n.Packet.Alternate)
		primary := netip.AddrPortFrom(netip.MustParseAddr(n.Address), uint16(n.Port))
		n.Packet.Alternate = primary.String()
		n.Address, n.Port = alt.Addr().String(), int(alt.Port())
	}
	if dual && n.Packet.Prefer != "" && (n.Packet.Prefer == "ipv6") != netip.MustParseAddr(n.Address).Is6() {
		swap()
	}
	up, err := upstream(routes, ours, n.Address)
	if err != nil && dual {
		swap()
		up, err = upstream(routes, ours, n.Address)
	} else if err != nil && other != "" && n.Protocol != node.Continuity {
		n.Address = other
		up, err = upstream(routes, ours, other)
	}
	return n, up, err
}

var (
	ErrNoDefaultRoute = errors.New("no default route outside Celare. Reconnect Wi-Fi or Ethernet first")
	ErrNoIPv4Route    = errors.New("this server needs IPv4, but only an IPv6 route is available outside Celare")
	ErrNoIPv6Route    = errors.New("this server needs IPv6, but only an IPv4 route is available outside Celare")
)

func upstream(routes []netconf.Route, ours, address string) (netconf.Route, error) {
	ip := net.ParseIP(address)
	if ip == nil {
		return netconf.Route{}, fmt.Errorf("server address %q is not resolved", address)
	}
	v6 := ip.To4() == nil
	if up, ok := netconf.Upstream(routes, ours, v6); ok {
		return up, nil
	}
	if _, ok := netconf.Upstream(routes, ours, !v6); !ok {
		return netconf.Route{}, ErrNoDefaultRoute
	}
	if v6 {
		return netconf.Route{}, ErrNoIPv6Route
	}
	return netconf.Route{}, ErrNoIPv4Route
}

func (t *Tunnel) ServerAddress() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.session == nil {
		return ""
	}
	return t.session.Address
}

// Interface is the upstream interface the running tunnel is bound to.
func (t *Tunnel) Interface() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.session == nil {
		return ""
	}
	return t.session.Interface
}

// EngineExited reports whether the running tunnel's engine has exited.
func (t *Tunnel) EngineExited() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.session == nil {
		return false
	}
	select {
	case <-t.session.engine.Done():
		return true
	default:
		return false
	}
}

// watchEngine reports the session's engine exiting while the session
// runs. Stop ends the session before closing the engine.
func (t *Tunnel) watchEngine(s *session) {
	<-s.engine.Done()
	t.mu.Lock()
	running := t.session == s
	t.mu.Unlock()
	if running {
		t.logf("the engine of %s exited on its own", s.Tun)
		if t.OnEngineExit != nil {
			t.OnEngineExit()
		}
	}
}

// TunName is the utun interface of the running tunnel.
func (t *Tunnel) TunName() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.session == nil {
		return ""
	}
	return t.session.Tun
}

func (t *Tunnel) Start(s daemon.Spec) error {
	return t.start(s, t.StartPacket)
}

func (t *Tunnel) start(s daemon.Spec, launch func(PacketPlan) (PacketEngine, error)) error {
	t.mu.Lock()
	running := t.session != nil
	t.mu.Unlock()
	if running {
		return errors.New("tunnel already running")
	}
	// Never overwrite recovery data if a previous rollback could not finish.
	if err := t.Recover(); err != nil {
		return fmt.Errorf("finish previous VPN cleanup: %w", err)
	}
	clock := newStopwatch()
	routes, err := t.routes()
	if err != nil {
		return err
	}
	clock.lap("network")
	n, other, err := t.pinAddress(s.Node)
	if err != nil {
		return err
	}
	primary := n.Address
	n, up, err := chooseUplink(n, other, routes, "")
	if err != nil {
		return err
	}
	if other != "" && n.Address != primary {
		other = primary
	}
	clock.lap("resolve")
	if err := t.reach(n, up.Interface); err != nil {
		return fmt.Errorf("can't reach the server %s:%d over %s: %v", n.Address, n.Port, up.Interface, err)
	}
	clock.lap("reach")
	ifaces, err := t.interfaceNames()
	if err != nil {
		return fmt.Errorf("list interfaces: %w", err)
	}
	sess := &session{
		Tun:          netconf.FreeTunName(ifaces),
		Interface:    up.Interface,
		Address:      n.Address,
		uplink:       up,
		otherFamily:  other,
		ScopedRoutes: MissingScopedDefaults(routes, up.Interface),
	}
	clock.lap("checks")

	var core PacketEngine
	if n.Protocol == node.Continuity {
		if launch == nil {
			return errors.New("continuity-core is unavailable")
		}
		plan, err := packetPlan(s, n, sess)
		if err != nil {
			return err
		}
		core, err = launch(plan)
		if err != nil {
			return err
		}
		sess.engine = core
		if !plan.hasDirect {
			sess.rebind = controllerFor(core)
		} else if r, ok := core.(*routedPacket); ok && r.direct != nil && plan.moveDirect {
			sess.rebind, sess.direct = controllerFor(core), r.direct
		}
		if sess.rebind != nil && t.UplinkSource != nil {
			sess.source = t.UplinkSource(up)
		}
	} else {
		dns := s.DNS
		if len(dns) == 0 {
			dns = config.DefaultDNS
		}
		cfg, err := xrayconf.Config(xrayconf.Plan{
			Node:          n,
			Default:       s.Default,
			Rules:         s.Rules,
			DNS:           dns,
			TUN:           &xrayconf.TUN{Name: sess.Tun, MTU: 1500},
			BindInterface: up.Interface,
			LogLevel:      logLevel(t.XrayLog),
			LogFile:       t.XrayLog,
		})
		if err != nil {
			return err
		}
		if t.XrayLog != "" {
			os.WriteFile(t.XrayLog, nil, 0o644)
		}
		if sess.engine, err = t.StartEngine(cfg); err != nil {
			return err
		}
	}
	if err := t.writeRestore(sess); err != nil {
		sess.engine.Close()
		return fmt.Errorf("write restore file: %w", err)
	}
	clock.lap("engine")

	abort := func(reason error) error {
		if err := t.undo(sess); err != nil {
			return fmt.Errorf("%w; VPN cleanup incomplete: %w", reason, err)
		}
		return fmt.Errorf("%w; changes undone", reason)
	}
	// Establish the bound upstream before installing the tunnel routes.
	// DNS changes last so queries cannot enter an unrouted tunnel.
	if err := t.setRoutes(true, sess); err != nil {
		// Narrow crash recovery before attempting to remove the owned prefix.
		return abort(errors.Join(err, t.writeRestore(sess)))
	}
	clock.lap("routes")
	if err := t.setDNS(true); err != nil {
		return abort(err)
	}
	sess.dnsInstalled = true
	clock.lap("dns")
	// With the tunnel's routes in place, the server must still be
	// reachable on the selected uplink.
	if core != nil {
		err = core.Check()
	} else {
		err = t.reach(n, up.Interface)
	}
	if err != nil {
		return abort(fmt.Errorf("the server %s:%d stopped answering over %s once traffic was routed into the tunnel: %w", n.Address, n.Port, up.Interface, err))
	}
	clock.lap("recheck")
	if err := t.verifyStarted(sess); err != nil {
		return abort(fmt.Errorf("%w: %v", daemon.ErrCaptureUnavailable, err))
	}
	clock.lap("capture")
	t.logf("started %s via %s: %s", sess.Tun, up.Interface, clock)
	t.mu.Lock()
	t.session = sess
	t.mu.Unlock()
	go t.watchEngine(sess)
	return nil
}

// reach checks the server the way Xray dials it, where that can be
// checked (TCP).
func (t *Tunnel) reach(n node.Node, iface string) error {
	if n.Protocol == node.Continuity {
		return nil
	} // checked over mTLS by the core itself
	if n.Protocol == node.LocalSOCKS {
		return CheckLocalSOCKS(n)
	}
	if !UsesTCP(n) || t.CanReach == nil {
		return nil
	}
	return t.CanReach(n.Address, n.Port, iface)
}

func (t *Tunnel) interfaceNames() ([]string, error) {
	if t.Interfaces != nil {
		return t.Interfaces()
	}
	return InterfaceNames()
}

func (t *Tunnel) setDNS(enabled bool) error {
	if t.SetDNS != nil {
		return t.SetDNS(enabled)
	}
	return SetTunnelDNS(enabled)
}

func (t *Tunnel) changeRoute(add bool, spec RouteSpec) error {
	change := t.ChangeRoute
	if change == nil {
		change = ChangeRoute
	}
	if err := change(add, spec); err != nil {
		return fmt.Errorf("route %s via %s: %w", spec.Prefix, spec.Interface, err)
	}
	return nil
}

// MissingScopedDefaults are the defaults scoped to iface that the system
// lacks. Once the tunnel's routes cover the unscoped defaults, a socket
// bound to iface, as all of Xray's outbounds are, only finds a scoped one;
// direct traffic needs it in every family iface has a gateway for,
// whatever the server's family.
func MissingScopedDefaults(routes []netconf.Route, iface string) []RouteSpec {
	var out []RouteSpec
	for _, ipv6 := range []bool{false, true} {
		if netconf.HasScopedDefault(routes, iface, ipv6) {
			continue
		}
		i := slices.IndexFunc(routes, func(r netconf.Route) bool { return r.Interface == iface && r.IPv6 == ipv6 })
		if i < 0 {
			continue
		}
		spec := RouteSpec{Index: routes[i].Index, Prefix: netip.MustParsePrefix("0.0.0.0/0"), Interface: iface, Scoped: true}
		if ipv6 {
			spec.Prefix = netip.MustParsePrefix("::/0")
		}
		if _, err := netip.ParseAddr(routes[i].Gateway); err == nil {
			spec.Gateway = routes[i].Gateway
		}
		out = append(out, spec)
	}
	return out
}

func (t *Tunnel) setRoutes(add bool, s *session) error {
	// Add upstream defaults first. Remove them last so a partial rollback
	// cannot strand the remaining tunnel routes.
	specs := append(slices.Clone(s.ScopedRoutes), tunnelRoutes(s.Tun)...)
	if add {
		for i, spec := range specs {
			if err := t.changeRoute(true, spec); err != nil {
				// An accepted write with a lost acknowledgement may have taken
				// effect. A rejected write, such as EEXIST, never belongs to us.
				if errors.Is(err, errRouteUnconfirmed) {
					i++
				}
				s.AppliedRoutes = &i
				return err
			}
		}
		return nil
	}
	if n := s.AppliedRoutes; n != nil {
		if *n < 0 || *n > len(specs) {
			return errors.New("invalid route count in VPN recovery file")
		}
		specs = specs[:*n]
	}
	var errs []error
	for _, spec := range slices.Backward(specs) {
		if err := t.changeRoute(false, spec); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (t *Tunnel) logf(format string, args ...any) {
	if t.Logf != nil {
		t.Logf(format, args...)
	}
}

// stopwatch names the stages of a start and how long each took.
type stopwatch struct {
	last   time.Time
	stages []string
}

func newStopwatch() *stopwatch { return &stopwatch{last: time.Now()} }

func (w *stopwatch) lap(stage string) {
	now := time.Now()
	w.stages = append(w.stages, fmt.Sprintf("%s %s", stage, now.Sub(w.last).Round(time.Millisecond)))
	w.last = now
}

func (w *stopwatch) String() string { return strings.Join(w.stages, ", ") }

func (t *Tunnel) Stop() error {
	t.mu.Lock()
	sess := t.session
	t.session = nil
	t.mu.Unlock()
	if sess == nil {
		return nil
	}
	return t.undo(sess)
}

// Recover undoes a session left behind by a crash.
func (t *Tunnel) Recover() error {
	b, err := os.ReadFile(t.RestorePath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var sess session
	if err := json.Unmarshal(b, &sess); err != nil {
		return fmt.Errorf("restore file %s is corrupt: %w", t.RestorePath, err)
	}
	if sess.ScopedRoute != nil {
		sess.ScopedRoutes = append(sess.ScopedRoutes, *sess.ScopedRoute)
	}
	return t.undo(&sess)
}

// undo restores DNS before removing routes or closing the engine, so DNS
// never points at an interface that has already disappeared. Keep the restore
// file after any failure so recovery can retry.
func (t *Tunnel) undo(s *session) error {
	clock := newStopwatch()
	var dnsErr error
	if s.dnsInstalled || s.engine == nil && s.AppliedRoutes == nil {
		dnsErr = t.setDNS(false)
	}
	clock.lap("dns")
	routeErr := t.setRoutes(false, s)
	clock.lap("routes")
	var engineErr error
	if s.engine != nil {
		engineErr = s.engine.Close()
	}
	clock.lap("engine")
	t.logf("stopped %s: %s", s.Tun, clock)
	if err := errors.Join(dnsErr, routeErr, engineErr); err != nil {
		return err
	}
	if err := os.Remove(t.RestorePath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func (t *Tunnel) writeRestore(s *session) error {
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(t.RestorePath), ".restore-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, werr := f.Write(b)
	if err := errors.Join(werr, f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), t.RestorePath)
}

// pinAddress replaces the server's domain with its IP. Once DNS points
// into the tunnel, Xray resolving its own server would need the tunnel to
// be up already. The domain is kept wherever the server sees it: the TLS
// server name and HTTP host headers.
// Keep one IP of each family from the same lookup. A literal, including
// a pinned Continuity gateway, never gets a synthesized alternate.
func (t *Tunnel) pinAddress(n node.Node) (node.Node, string, error) {
	if n.Protocol == node.Continuity {
		return n, "", n.ValidateContinuity()
	}
	host := n.Address
	if net.ParseIP(host) != nil {
		return n, "", nil
	}
	lookup := t.Lookup
	if lookup == nil {
		lookup = net.LookupIP
	}
	ips, err := lookup(host)
	if err != nil {
		return n, "", fmt.Errorf("resolve server %s: %w", host, err)
	}
	var v4, v6 string
	for _, candidate := range ips {
		if candidate.To4() != nil {
			if v4 == "" {
				v4 = candidate.String()
			}
		} else if candidate.To16() != nil && v6 == "" {
			v6 = candidate.String()
		}
	}
	if v4 == "" && v6 == "" {
		return n, "", fmt.Errorf("resolve server %s: no IP addresses", host)
	}
	// Preserve IPv4 preference on dual-stack networks.
	if v4 != "" {
		n.Address = v4
	} else {
		n.Address, v6 = v6, ""
	}
	if n.Security.SNI == "" && (n.Security.Type == "tls" || n.Protocol == "hysteria2") {
		n.Security.SNI = host
	}
	switch n.Transport.Type {
	case "ws", "httpupgrade", "xhttp":
		if n.Transport.Host == "" {
			n.Transport.Host = host
		}
	case "grpc":
		if n.Transport.Authority == "" {
			n.Transport.Authority = host
		}
	}
	return n, v6, nil
}

func logLevel(file string) string {
	if file == "" {
		return ""
	}
	return "info"
}

// UsesTCP reports whether Xray reaches the server over TCP, which is what
// CanReach can check. Hysteria2, WireGuard and mKCP run over UDP.
func UsesTCP(n node.Node) bool {
	switch {
	case n.Protocol == node.Continuity:
		return n.Packet.Flow
	case n.Protocol == "hysteria2", n.Protocol == "wireguard", n.Transport.Type == "kcp":
		return false
	case (n.Transport.Type == "xhttp" || n.Protocol == "masque") && n.Security.Type == "tls" && len(n.Security.ALPN) == 1 && n.Security.ALPN[0] == "h3":
		return false
	}
	return true
}
