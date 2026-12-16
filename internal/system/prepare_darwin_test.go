package system

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Mergemat/celare/internal/config"
	"github.com/Mergemat/celare/internal/daemon"
	"github.com/Mergemat/celare/internal/netconf"
	"github.com/Mergemat/celare/internal/node"
)

func sharedCandidate(t *testing.T) daemon.Spec {
	t.Helper()
	n, err := node.ParseLink("continuity://test@192.0.2.7:8443?udp=1&alt=[2001:db8::7]:8443")
	if err != nil {
		t.Fatal(err)
	}
	return daemon.Spec{Node: n, Default: config.Proxy, Rules: []config.Rule{{Action: config.Block, Port: "443", Network: "udp"}}}
}

func TestPrepareSharedSwitch(t *testing.T) {
	for _, state := range []string{"ok", "unreachable", "canceled", "changed gateway", "changed interface", "changed pairing", "core exited", "router exited", "failed route", "failed check", "lost capture"} {
		t.Run(state, func(t *testing.T) {
			s := sharedCandidate(t)
			tun := simulatedTunnel(t)
			up := netconf.Route{Interface: "en0", Gateway: "192.0.2.1", Scoped: true}
			tun.Routes = func() ([]netconf.Route, error) { return []netconf.Route{up}, nil }
			tun.Interfaces = func() ([]string, error) { return []string{"lo0", "en0", tun.TunName()}, nil }
			routes, dns, mutations := 0, false, 0
			replacing := false
			active := map[string]bool{}
			tun.ChangeRoute = func(add bool, r RouteSpec) error {
				mutations++
				if add {
					if replacing && state == "failed route" && routes > 0 {
						return errors.New("route missing")
					}
					active[r.Prefix.String()] = true
				} else {
					delete(active, r.Prefix.String())
				}
				routes = len(active)
				return nil
			}
			tun.InspectCapture = func(string) CaptureWarning {
				if !dns || routes != 4 || tun.TunName() != "" {
					t.Fatal("wrong publication order")
				}
				if replacing && state == "lost capture" {
					return CaptureRoutesMissing
				}
				return ""
			}
			tun.SetDNS = func(enable bool) error { mutations++; dns = enable; return nil }
			old := &routedStub{done: make(chan struct{})}
			tun.StartPacket = func(PacketPlan) (PacketEngine, error) { return old, nil }
			if err := tun.Start(s); err != nil {
				t.Fatal(err)
			}
			live, changed, count := tun.TunName(), mutations, routes
			replacing = true
			defer tun.Stop()
			tun.StartPacket = func(PacketPlan) (PacketEngine, error) { t.Fatal("started a second core"); return nil, nil }
			var routerCalls, rechecks int
			core := &routedStub{done: make(chan struct{})}
			router := &routedStub{done: make(chan struct{})}
			var control *os.File
			ready, err := tun.prepare(s, func(plan PacketPlan) (*preparedRouted, error) {
				if tun.TunName() != live || !dns || routes != count || plan.Tun == live || plan.Interface != "en0" || len(plan.routing) == 0 {
					t.Fatal("working tunnel disturbed during authentication")
				}
				if state == "unreachable" {
					return nil, errors.New("gateway unreachable")
				}
				var e error
				control, e = os.Open(os.DevNull)
				if e != nil {
					t.Fatal(e)
				}
				p := &preparedRouted{core: core, control: control, router: func(cfg []byte, fd *os.File, _ int) (Engine, error) {
					routerCalls++
					if tun.TunName() != "" || dns || routes != 0 || fd != control || !bytes.Contains(cfg, []byte(live)) || !bytes.Contains(cfg, []byte("block")) {
						t.Fatal("attached to stale TUN, stale routes or wrong policy")
					}
					if state == "router exited" {
						router.Close()
					}
					return router, nil
				}, recheck: func() error {
					rechecks++
					if state == "changed pairing" && rechecks == 2 {
						return errors.New("renewed")
					}
					if state == "core exited" {
						core.Close()
					}
					return nil
				}}
				if state == "failed check" {
					p.core = failingCore{done: core.done}
				}
				if state == "changed gateway" {
					up.Gateway = "192.0.2.11"
				}
				return p, nil
			})
			if changed != mutations || !dns || routes != count || tun.TunName() != live || routerCalls != 0 || tun.EngineExited() {
				t.Fatal("preparation changed live traffic")
			}
			switch state {
			case "changed gateway", "core exited", "unreachable":
				if err == nil || ready != nil {
					t.Fatal("detached despite a failed precondition")
				}
				if state == "unreachable" {
					return
				}
			default:
				if err != nil || ready == nil {
					t.Fatalf("no prepared switch: %v", err)
				}
				if state != "canceled" {
					if err := tun.Stop(); err != nil {
						t.Fatal(err)
					}
					if state == "changed interface" {
						up.Interface = "en1"
					}
					err = ready.Start()
				}
				ready.Discard()
				ready.Discard()
				switch state {
				case "ok":
					if err != nil || routerCalls != 1 || rechecks != 2 || !dns || routes != count || tun.EngineExited() {
						t.Fatalf("failed to reuse prepared core: %v", err)
					}
					if err := tun.Stop(); err != nil {
						t.Fatal(err)
					}
				case "canceled":
					if !dns || routes != count || routerCalls != 0 || tun.EngineExited() {
						t.Fatal("cancel detached original tunnel")
					}
				default:
					if err == nil || dns || routes != 0 || tun.TunName() != "" {
						t.Fatalf("failed activation left state behind: %v", err)
					}
				}
			}
			if _, err := control.Stat(); !errors.Is(err, os.ErrClosed) {
				t.Fatal("control descriptor leaked")
			}
			select {
			case <-core.Done():
			default:
				t.Fatal("orphaned core")
			}
			if routerCalls > 0 {
				select {
				case <-router.Done():
				default:
					t.Fatal("orphaned router")
				}
			}
		})
	}
}

func TestPrepareOnlySharedTraffic(t *testing.T) {
	s := sharedCandidate(t)
	tun := simulatedTunnel(t)
	launch := func(PacketPlan) (*preparedRouted, error) { t.Fatal("unexpected launch"); return nil, nil }
	bad := s
	bad.DNS = []string{"https://invalid.example/dns-query"}
	if p, err := tun.prepare(bad, launch); err == nil || p != nil {
		t.Fatal("invalid DNS accepted")
	}
	s.Rules = nil
	for _, spec := range []daemon.Spec{s, {FullTunnel: true, Node: s.Node}, {Node: node.Node{Protocol: "trojan"}}} {
		if p, err := tun.prepare(spec, launch); p != nil || err != nil {
			t.Fatal(err)
		}
	}
}

func TestPreparedPairTracksRenewals(t *testing.T) {
	now := time.Now()
	cfg, dir, n := savedIdentity(t, now)
	owner := uint32(os.Geteuid())
	pair, err := checkedPair(cfg, n, owner, now)
	if err != nil {
		t.Fatal(err)
	}
	for _, role := range []string{"gateway", "device"} {
		if err := os.WriteFile(filepath.Join(dir, role+".pem"), testCertificate(t, now), 0600); err != nil {
			t.Fatal(err)
		}
		next, err := checkedPair(cfg, n, owner, now)
		if err != nil || next == pair || (role == "device") != (next.device != pair.device) || (role == "gateway") != (next.gateway != pair.gateway) {
			t.Fatalf("missed %s renewal: %v", role, err)
		}
		pair = next
	}
}

func TestPreparedStartupCancellation(t *testing.T) {
	t.Run("prepare", func(t *testing.T) { checkStartupCancellation(t, false) })
	t.Run("probe", func(t *testing.T) { checkStartupCancellation(t, true) })
}

func checkStartupCancellation(t *testing.T, isolated bool) {
	dir := t.TempDir()
	binary := filepath.Join(dir, "slow-core")
	// Block on the control pipe to model a silent gateway, without any
	// subprocess inheriting the readiness pipe.
	script := "#!/bin/sh\nread -r config || exit 1\n: > \"${0%/*}/started\"\nread -r command\n"
	if err := os.WriteFile(binary, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	n := sharedCandidate(t).Node
	plan := PacketPlan{Node: n, Interface: "en0", Tun: "utun0", routing: []byte("policy")}
	done := make(chan error, 1)
	go func() {
		if isolated {
			plan.routing = nil
			probe, err := openPacketProbeContext(ctx, plan, dir, binary, nil)
			if probe != nil {
				probe.Close()
			}
			done <- err
			return
		}
		p, err := prepareRoutedPacket(ctx, plan, binary, dir, nil, nil, func([]byte, *os.File, int) (Engine, error) {
			return nil, errors.New("router started before authentication")
		})
		if p != nil {
			p.discard()
		}
		done <- err
	}()
	deadline := time.Now().Add(3 * time.Second)
	for {
		if _, err := os.Stat(filepath.Join(dir, "started")); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("missing test core")
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("startup: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("core still pending after cancellation")
	}
}
