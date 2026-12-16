package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/Mergemat/celare/internal/library"
	"github.com/Mergemat/celare/internal/netconf"
	"github.com/Mergemat/celare/internal/node"
	"github.com/Mergemat/celare/internal/system"
	"github.com/spf13/cobra"
)

type check struct {
	Name   string `json:"name"`
	Status string `json:"status"` // ok, warn, fail
	Detail string `json:"detail"`
	Fix    string `json:"fix,omitempty"`
}

func (a *app) doctorCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "doctor",
		Short: "Check everything celare depends on and say how to fix what's wrong",
		Args:  exactArgs(0, "no arguments"),
		RunE: func(cmd *cobra.Command, _ []string) error {
			var checks []check
			add := func(name, status, detail, fix string) {
				checks = append(checks, check{Name: name, Status: status, Detail: detail, Fix: fix})
			}

			cfg, err := a.loadConfig()
			tunnel, tunnelErr := a.client().Tunnel(cmd.Context())
			e := library.Entry{Node: node.Node{Address: "1.1.1.1", Port: 443}}
			if tunnelErr == nil && err == nil {
				selected := tunnel.Node
				if selected == "" {
					selected = tunnel.LastNode
				}
				if selected != "" {
					if resolved, resolveErr := a.library().ResolveEntry(cfg, selected); resolveErr == nil {
						e = resolved
					}
				}
			}
			switch {
			case err != nil:
				detail := err.Error()
				var e *apiError
				if errors.As(err, &e) {
					detail = e.Message
				}
				add("config", "fail", detail, "run `celare config init` or fix config.toml")
			case len(cfg.Check()) > 0:
				add("config", "fail", fmt.Sprintf("%d problems", len(cfg.Check())), "run `celare config check`")
			default:
				add("config", "ok", a.configPath(), "")
				for _, s := range cfg.Subscriptions {
					info, ok := a.library().SubscriptionInfo(s.Name)
					switch {
					case !ok:
						add("subscription "+s.Name, "warn", "never fetched", "run `celare subs update "+s.Name+"`")
					case time.Since(info.UpdatedAt) > 7*24*time.Hour:
						add("subscription "+s.Name, "warn", "last fetched "+info.UpdatedAt.Local().Format("2006-01-02"), "run `celare subs update "+s.Name+"`")
					default:
						add("subscription "+s.Name, "ok", fmt.Sprintf("%d nodes", info.Nodes), "")
					}
				}
				if !e.FullTunnel && usesGeo(cfg) && !geoFilesPresent(a.env.ConfigDir) {
					add("geo lists", "fail", "rules use geosite:/geoip: but the lists are missing", "run `celare rules geo-update`")
				}
			}

			svc := a.serviceStatus(cmd.Context())
			switch {
			case !svc.Installed:
				add("daemon", "fail", "not installed", "run `celare service install`")
			case tunnelErr != nil:
				add("daemon", "fail", "installed but not answering on "+a.env.Socket, "see "+svc.Log+", then `celare service install` to restart it")
			case tunnel.Version != Version:
				add("daemon", "warn", fmt.Sprintf("daemon is %s, this CLI is %s", tunnel.Version, Version), "run `celare service install` to update it")
			default:
				add("daemon", "ok", fmt.Sprintf("%s, running (pid %d)", tunnel.Version, svc.PID), "")
			}
			if warning := captureWarning(tunnel); tunnelErr == nil && warning != "" {
				add("tunnel", "fail", warning+". Traffic may bypass the VPN.", "disconnect and reconnect when it is safe")
			} else if tunnelErr == nil && tunnel.State == "up" {
				ip, latency, err := exitIP(cmd.Context())
				if err != nil {
					add("tunnel", "fail", fmt.Sprintf("up on %s but traffic doesn't get through: %v", tunnel.Node, err), "run `celare nodes test` and connect to a node that works")
				} else {
					add("tunnel", "ok", fmt.Sprintf("%s carries traffic: exit IP %s, %d ms", tunnel.Node, ip, latency.Milliseconds()), "")
				}
				if !tunnel.FullTunnel && tunnel.System != nil && tunnel.System.Interface != "" {
					if routes, err := system.DefaultRoutes(); err == nil {
						iface := tunnel.System.Interface
						for _, missing := range system.MissingScopedDefaults(routes, iface) {
							family := "IPv4"
							if missing.Prefix.Addr().Is6() {
								family = "IPv6"
							}
							// Restarting the daemon brings the tunnel back up with every route.
							add("direct routes", "fail", fmt.Sprintf("no %s default scoped to %s, so direct %s traffic can't leave", family, iface, family), "run `celare service install`")
						}
					}
				}
			}

			t := &system.Tunnel{}
			ours := ""
			if tunnelErr == nil && tunnel.System != nil {
				ours = tunnel.System.Tun
			}
			n, up, err := t.ResolveUpstream(e.Node, ours)
			if err != nil {
				add("network", "fail", err.Error(), "connect Wi-Fi or Ethernet")
			} else {
				add("network", "ok", fmt.Sprintf("celare's traffic leaves by %s", up.Interface), "")
				if n.Protocol == node.Continuity {
					e.Node = n
					core, err := a.openProbeContext(cmd.Context(), cfg, e, up.Interface)
					if err != nil {
						add("upstream", "fail", err.Error(), "verify the packet core, gateway policy and device certificates")
					} else {
						core.Close()
						add("upstream", "ok", "Continuity verified gateway access for this device", "")
					}
				} else if n.Protocol == node.LocalSOCKS {
					if err := system.CheckLocalSOCKS(n); err != nil {
						add("upstream", "fail", err.Error(), "start the local SOCKS service and verify its certificate pin")
					}
				} else if system.UsesTCP(n) {
					if err := system.DialBound(n.Address, n.Port, up.Interface); err != nil {
						add("upstream", "fail", fmt.Sprintf("server %s:%d can't be reached over %s: %v", n.Address, n.Port, up.Interface, err), "check your network or the VPN that owns "+up.Interface)
					}
				}
			}
			if _, service, err := t.Physical(); err == nil && tunnelErr == nil && tunnel.State == "down" {
				if out, err := system.Exec("networksetup", "-getdnsservers", service); err == nil &&
					(strings.Contains(out, netconf.TunnelDNS) || strings.Contains(out, netconf.LegacyTunnelDNS)) {
					add("dns", "fail", service+" still points DNS at celare's tunnel, which is down", "run `networksetup -setdnsservers \""+service+"\" Empty`")
				}
			}
			if out, err := system.Exec("scutil", "--nc", "list"); err == nil {
				for _, n := range netconf.ConnectedVPNs(out) {
					add("other VPNs", "ok", n+" is connected", "")
				}
			}
			// Mullvad's service runs even when its app is quit; it only gets in
			// the way when it blocks traffic while disconnected.
			if out, err := system.Exec("mullvad", "lockdown-mode", "get"); err == nil && strings.Contains(out, ": on") {
				add("mullvad", "fail", "Lockdown mode is on, so Mullvad blocks all traffic outside its own tunnel", "run `mullvad lockdown-mode set off`")
			}

			failed := 0
			for _, c := range checks {
				if c.Status == "fail" {
					failed++
				}
			}
			var next []string
			for _, c := range checks {
				if c.Fix != "" && strings.HasPrefix(c.Fix, "run `") {
					next = append(next, strings.TrimSuffix(strings.TrimPrefix(c.Fix, "run `"), "`"))
				}
			}
			print := func(w io.Writer) {
				for _, c := range checks {
					mark := map[string]string{"ok": "✓", "warn": "!", "fail": "✗"}[c.Status]
					fmt.Fprintf(w, "%s %-18s %s\n", mark, c.Name, c.Detail)
					if c.Fix != "" {
						fmt.Fprintf(w, "  fix: %s\n", c.Fix)
					}
				}
			}
			if failed > 0 {
				if !a.json {
					print(a.env.Stdout)
				}
				return &apiError{Code: "doctor_failed", Message: fmt.Sprintf("%d of %d checks failed", failed, len(checks)), Hint: "apply the fixes listed with each check"}
			}
			return a.ok(checks, print, next...)
		},
	}
}

// exitIP fetches the public IP the internet sees, which through a working
// tunnel is the node's.
func exitIP(ctx context.Context) (string, time.Duration, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.ipify.org", nil)
	start := time.Now()
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", 0, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 64))
	return strings.TrimSpace(string(b)), time.Since(start), err
}
