package cli

import (
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/Mergemat/celare/internal/api"
	"github.com/Mergemat/celare/internal/daemon"
	"github.com/Mergemat/celare/internal/system"
	"github.com/spf13/cobra"
)

func (a *app) statusCmd() *cobra.Command {
	var history bool
	cmd := &cobra.Command{
		Use:   "status",
		Short: "Show the tunnel, any pending change, and warnings",
		Args:  exactArgs(0, "no arguments"),
		RunE: func(cmd *cobra.Command, _ []string) error {
			t, err := a.client().Tunnel(cmd.Context())
			if history {
				if err != nil {
					return failure("daemon_unreachable", "warning history unavailable", "")
				}
				return a.warningHistory(t)
			}
			if err != nil {
				return err
			}
			if t.Pending != nil {
				// A trial may have started since the version check.
				a.fixes = nil
			}
			var next []string
			switch {
			case t.Recovering && t.Pending != nil:
				next = []string{"celare revert " + t.Pending.ID}
			case t.Pending != nil:
				next = pendingNext(*t.Pending)
			case t.Recovering:
				next = []string{"celare status", "celare disconnect"}
			case t.State == "down":
				next = []string{"celare connect <node>", "celare nodes list"}
			}
			return a.ok(t, func(w io.Writer) { printTunnel(w, t) }, next...)
		},
	}
	cmd.Flags().BoolVar(&history, "history", false, "show the last eight local warnings and recoveries across profiles in the past hour")
	return cmd
}

func (a *app) warningHistory(t api.Tunnel) error {
	out := []daemon.WarningEvent{}
	if t.System != nil {
		history := t.System.RecentWarnings
		for _, e := range history[max(0, len(history)-daemon.WarningLimit):] {
			if e.Valid() {
				e.Time = e.Time.UTC()
				out = append(out, e)
			}
		}
	}
	return a.ok(out, func(w io.Writer) {
		fmt.Fprintln(w, "Recent issues · all profiles · last hour · up to 8 changes")
		if len(out) == 0 {
			fmt.Fprintln(w, "No recent changes reported. Older services may omit history.")
		}
		for _, e := range out {
			fmt.Fprintf(w, "%s · %s\n", e.Time.Local().Format(time.TimeOnly), strings.ReplaceAll(e.Code, "_", " "))
		}
	})
}

func captureWarning(t api.Tunnel) string {
	if t.State != "up" || t.Recovering || t.System == nil {
		return ""
	}
	switch system.CaptureWarning(t.System.CaptureWarning) {
	case system.CaptureTunnelMissing:
		return "VPN interface missing"
	case system.CaptureTunnelDown:
		return "VPN interface down"
	case system.CaptureRoutesMissing:
		return "VPN routes missing"
	case system.CaptureDNSChanged:
		return "VPN DNS changed"
	}
	return ""
}

func uplinkWarning(t api.Tunnel) string {
	if t.State != "up" || t.Recovering || t.System == nil {
		return ""
	}
	switch system.UplinkWarning(t.System.UplinkWarning) {
	case system.UplinkUncertain:
		return "Network change unconfirmed · Disconnect and reconnect this profile."
	case system.UplinkRejected:
		return "Network change failed · Check your network. Celare will retry."
	case system.UplinkUnavailable:
		return "Waiting for a network route · Check your connection."
	}
	return ""
}

func printTunnel(w io.Writer, t api.Tunnel) {
	since := t.Since.Local().Format("15:04")
	if warning := captureWarning(t); warning != "" {
		fmt.Fprintf(w, "warning · %s · %s · traffic may bypass the VPN\n", t.Node, warning)
	} else if warning := uplinkWarning(t); warning != "" {
		fmt.Fprintf(w, "warning · %s · %s\n", t.Node, warning)
	} else if t.State == "up" {
		line := fmt.Sprintf("up · %s · since %s", t.Node, since)
		if t.FullTunnel {
			line += " · full tunnel · global rules inactive"
		}
		if t.System != nil && t.System.Interface != "" {
			line += fmt.Sprintf(" · %s → %s", t.System.Interface, t.System.Tun)
		}
		fmt.Fprintln(w, line)
	} else if t.Recovering {
		fmt.Fprintln(w, "down · reconnecting · traffic may use the ordinary network")
	} else {
		fmt.Fprintf(w, "down · since %s\n", since)
	}
	if t.System != nil && t.System.Continuity != nil {
		s := t.System.Continuity
		fmt.Fprint(w, "Continuity · all profiles · last 10 min")
		if !s.LastReport.IsZero() {
			fmt.Fprintf(w, " · last report %s", s.LastReport.Local().Format(time.TimeOnly))
		}
		if s.Incomplete {
			fmt.Fprint(w, " · partial sample")
		}
		fmt.Fprintln(w)
		if tcp := s.TCP; tcp.Flows > 0 {
			fmt.Fprintf(w, "  TCP · %d flows · %d failed · last path %d H2 / %d H3 · %d retries (%d same path)\n",
				tcp.Flows, tcp.Failed, tcp.LastH2, tcp.LastH3, tcp.Retries, tcp.SamePathRetries)
			fmt.Fprintf(w, "      · %d stalls · %d frame timeouts · %d replay timeouts · max frame read %d ms",
				tcp.Stalls, tcp.FrameTimeouts, tcp.ReplayTimeouts, tcp.MaxFrameReadMs)
			if tcp.MaxUploadQueueMs > 0 {
				fmt.Fprintf(w, " · max upload budget wait %d ms", tcp.MaxUploadQueueMs)
			}
			fmt.Fprintln(w)
			if tcp.FrameHedges > 0 {
				fmt.Fprintf(w, "      · parallel reads · %d attempted", tcp.FrameHedges)
				if tcp.HedgeWins > 0 {
					fmt.Fprintf(w, " · %d took over", tcp.HedgeWins)
				}
				fmt.Fprintln(w)
			}
			if tcp.SpeedChecks > 0 {
				fmt.Fprintf(w, "      · download speed checks · %d attempted", tcp.SpeedChecks)
				if tcp.SpeedWins > 0 {
					fmt.Fprintf(w, " · %d chose a faster transport", tcp.SpeedWins)
				}
				fmt.Fprintln(w)
				if tcp.FrameHedges > 0 {
					fmt.Fprintln(w, "      · A speed check can also count as a parallel read.")
				}
			}
		}
		if udp := s.UDP; udp.Attempts > 0 {
			fmt.Fprintf(w, "  UDP · %d/%d established · %d stalls · %d resumes · %d sent · %d received · %d local drops",
				udp.Established, udp.Attempts, udp.Stalls, udp.Resumes, udp.Sent, udp.Received, udp.LocalDrops)
			if udp.StreamFlows > 0 {
				fmt.Fprintf(w, " · %d stream flows", udp.StreamFlows)
				if udp.StreamH2Flows > 0 {
					fmt.Fprintf(w, " (%d used H2)", udp.StreamH2Flows)
				}
			}
			fmt.Fprintln(w)
			fmt.Fprintf(w, "      · %d flows with repair · %d parity frames · %d repair bytes · %d recovered · %d unpaired fragments\n",
				udp.RepairFlows, udp.ParityReceived, udp.RepairBytesReceived, udp.Recovered, udp.UnpairedFragments)
			if udp.IngressDropped > 0 || udp.IngressPending > 0 || udp.SlowSends > 0 ||
				udp.MaxQueueWaitMs >= 100 || udp.MaxSendWaitMs >= 100 || udp.MaxQUICSmoothedRTTMs >= 500 {
				fmt.Fprintf(w, "      · %d receive buffer drops · %d unread at shutdown · %d sends ≥100 ms · max queue wait %d ms · max transport send %d ms",
					udp.IngressDropped, udp.IngressPending, udp.SlowSends, udp.MaxQueueWaitMs, udp.MaxSendWaitMs)
				if udp.MaxQUICSmoothedRTTMs > 0 {
					fmt.Fprintf(w, " · max smoothed QUIC RTT %d ms", udp.MaxQUICSmoothedRTTMs)
				}
				fmt.Fprintln(w)
			}
			if udp.RetryFlows > 0 {
				fmt.Fprintf(w, "      · %d flows with retry · %d repeats sent · %d replies requested · %d repeats received · %d extra outbound bytes\n",
					udp.RetryFlows, udp.RetrySent, udp.RetryRequested, udp.RetryReceived, udp.RetryExtraBytes)
			}
		}
	}
	if p := t.Pending; p != nil {
		fmt.Fprintf(w, "pending %s: %s; reverts to %s at %s unless confirmed\n",
			p.ID, p.Action, endpointName(p.From), p.Deadline.Local().Format("15:04:05"))
	}
}

func endpointName(e *daemon.Endpoint) string {
	if e == nil {
		return "down"
	}
	if e.FullTunnel {
		return e.Node + " (full tunnel)"
	}
	return e.Node
}

type changeFlags struct {
	tryFrom string
	confirm string
	probe   string
	dryRun  bool
}

func (f *changeFlags) register(cmd *cobra.Command, probe bool) {
	cmd.Flags().StringVar(&f.confirm, "confirm", "", "revert unless `celare confirm <id>` runs within this duration (e.g. 30s)")
	if probe {
		cmd.Flags().StringVar(&f.probe, "probe", "", "check this URL after the change using system routing rules (may go direct) and revert on failure")
	}
	cmd.Flags().BoolVar(&f.dryRun, "dry-run", false, "show the planned change without making it")
}

func (a *app) change(cmd *cobra.Command, action daemon.Action, nodeName string, f changeFlags) error {
	wireAction := action
	if f.tryFrom != "" {
		wireAction = api.Try
	}
	c, err := a.client().CreateChange(cmd.Context(), api.ChangeRequest{
		Action: wireAction, Node: nodeName, From: f.tryFrom, Confirm: f.confirm, Probe: f.probe, DryRun: f.dryRun,
	})
	if err != nil {
		return err
	}
	if c.To != nil && !c.To.FullTunnel {
		if cfg, err := a.loadConfig(); err == nil {
			a.warnDNS(cfg)
		}
	}
	var next []string
	switch c.State {
	case daemon.Pending:
		// Keep the warnings, but only offer to settle this trial. A
		// service restart would discard the in-memory rollback target.
		a.fixes = nil
		next = pendingNext(c)
	case daemon.Planned:
		run := "celare " + string(action)
		if f.tryFrom != "" {
			run += " --try-from=" + quoteArg(f.tryFrom)
		}
		if f.confirm != "" {
			run += " --confirm " + quoteArg(f.confirm)
		}
		if nodeName != "" {
			run += " -- " + quoteArg(nodeName)
		}
		// A probe URL can contain credentials. Never print them, or
		// suggest running the same change without its safety check.
		if f.probe == "" {
			next = []string{run}
		}
	}
	return a.ok(c, func(w io.Writer) { printChange(w, c) }, next...)
}

func pendingNext(c daemon.Change) []string {
	return []string{"celare confirm " + c.ID, "celare revert " + c.ID}
}

func printChange(w io.Writer, c daemon.Change) {
	switch c.State {
	case daemon.Planned:
		fmt.Fprintf(w, "plan: %s, %s → %s\n", c.Action, endpointName(c.From), endpointName(c.To))
	case daemon.Pending:
		fmt.Fprintf(w, "%s pending: %s → %s; reverts at %s unless confirmed\n",
			c.ID, endpointName(c.From), endpointName(c.To), c.Deadline.Local().Format("15:04:05"))
	default:
		fmt.Fprintf(w, "%s %s: %s → %s\n", c.ID, c.State, endpointName(c.From), endpointName(c.To))
	}
	if c.Reason != "" {
		fmt.Fprintln(w, "  "+c.Reason)
	}
	if c.To != nil && c.To.FullTunnel {
		fmt.Fprintln(w, "  Global rules stay saved but inactive on this profile. DNS uses https://1.1.1.1/dns-query through the tunnel.")
	}
	printDiff(w, c.Diff)
}

func printDiff(w io.Writer, d daemon.Diff) {
	if d.ContinuityPrimaryChanged {
		fmt.Fprintln(w, "  Continuity primary gateway changed")
	}
	if d.ContinuityAlternateChanged {
		fmt.Fprintln(w, "  Continuity alternate gateway changed")
	}
	if mode := d.ContinuityTransport; mode != nil {
		fmt.Fprintf(w, "  Continuity transport · %s → %s\n", mode.From, mode.To)
	}
	if udp := d.ContinuityUDP; udp != nil {
		fmt.Fprintf(w, "  Continuity UDP · %s → %s\n", udp.From, udp.To)
	}
	if d.Default != nil {
		fmt.Fprintf(w, "  default: %s → %s\n", d.Default.From, d.Default.To)
	}
	if d.DNS != nil {
		fmt.Fprintf(w, "  dns: %v → %v\n", d.DNS.From, d.DNS.To)
	}
	if r := d.Rules; r != nil {
		for _, rule := range r.Added {
			fmt.Fprintf(w, "  + rule %s\n", ruleSummary(rule))
		}
		for _, rule := range r.Removed {
			fmt.Fprintf(w, "  - rule %s\n", ruleSummary(rule))
		}
		if r.Reordered {
			fmt.Fprintln(w, "  rules reordered")
		}
	}
}

func (a *app) connectCmd() *cobra.Command {
	var f changeFlags
	cmd := &cobra.Command{
		Use:   "connect [node]",
		Short: "Bring the tunnel up through a node (default: the last one)",
		Long: `Bring the tunnel up through a node, or switch to another node while up.
Without a node, reconnects the last one. Reads config.toml as it is now.

Try a profile for one minute while Home is connected.
  celare connect --try-from=Home --probe https://www.gstatic.com/generate_204 -- main/Tokyo
The target must use your global rules. Run 'celare confirm <id>' to keep it
or 'celare revert <id>' to return early. If the old profile cannot restart,
the trial ends disconnected.

Use --confirm 30s to choose a different rollback time.`,
		Args: maxArgs(1, "one node name"),
		RunE: func(cmd *cobra.Command, args []string) error {
			name := ""
			if len(args) == 1 {
				name = args[0]
			}
			if cmd.Flags().Changed("try-from") {
				if f.tryFrom == "" || name == "" {
					return failure("usage", "a trial needs both profile names", "celare connect --try-from=current -- target")
				}
				if !cmd.Flags().Changed("confirm") {
					f.confirm = "60s"
				}
			}
			return a.change(cmd, daemon.Connect, name, f)
		},
	}
	f.register(cmd, true)
	cmd.Flags().StringVar(&f.tryFrom, "try-from", "", "try another profile using global rules only if this profile is active (defaults to a 60s rollback)")
	return cmd
}

func (a *app) disconnectCmd() *cobra.Command {
	var f changeFlags
	cmd := &cobra.Command{
		Use:   "disconnect",
		Short: "Take the tunnel down",
		Args:  exactArgs(0, "no arguments"),
		RunE: func(cmd *cobra.Command, _ []string) error {
			return a.change(cmd, daemon.Disconnect, "", f)
		},
	}
	f.register(cmd, false)
	return cmd
}

func (a *app) applyCmd() *cobra.Command {
	var f changeFlags
	cmd := &cobra.Command{
		Use:   "apply",
		Short: "Push config.toml (rules, DNS) to the running tunnel",
		Long: `Push config.toml's rules, default and DNS to the running tunnel. Editing
config.toml, or running nodes/subs/rules commands, never affects traffic
until apply. Use --dry-run to see the diff first.`,
		Args: exactArgs(0, "no arguments"),
		RunE: func(cmd *cobra.Command, _ []string) error {
			return a.change(cmd, daemon.Apply, "", f)
		},
	}
	f.register(cmd, true)
	return cmd
}

func (a *app) confirmCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "confirm [id]",
		Short: "Keep the pending change",
		Long:  "Keep the pending change. Pass the id the change printed so you never confirm someone else's change.",
		Args:  maxArgs(1, "one change id"),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := a.client().Confirm(cmd.Context(), firstArg(args))
			if err != nil {
				return err
			}
			return a.ok(c, func(w io.Writer) { printChange(w, c) })
		},
	}
}

func (a *app) revertCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "revert [id]",
		Short: "Undo the pending change now",
		Args:  maxArgs(1, "one change id"),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := a.client().Revert(cmd.Context(), firstArg(args))
			if err != nil {
				return err
			}
			return a.ok(c, func(w io.Writer) { printChange(w, c) })
		},
	}
}

func (a *app) changesCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "changes",
		Short: "List recent changes and how each ended",
		Args:  exactArgs(0, "no arguments"),
		RunE: func(cmd *cobra.Command, _ []string) error {
			cs, err := a.client().Changes(cmd.Context())
			if err != nil {
				return err
			}
			if cs == nil {
				cs = []daemon.Change{}
			}
			return a.ok(cs, func(w io.Writer) {
				if len(cs) == 0 {
					fmt.Fprintln(w, "no changes yet")
				}
				tw := table(w)
				fmt.Fprintln(tw, "ID\tSTATE\tACTION\tFROM → TO\tAT\tREASON")
				for _, c := range cs {
					fmt.Fprintf(tw, "%s\t%s\t%s\t%s → %s\t%s\t%s\n", c.ID, c.State, c.Action,
						endpointName(c.From), endpointName(c.To), c.CreatedAt.Local().Format(time.TimeOnly), c.Reason)
				}
				tw.Flush()
			})
		},
	}
}

func firstArg(args []string) string {
	if len(args) == 0 {
		return ""
	}
	return args[0]
}

// quoteArg quotes a shell argument when it needs it.
func quoteArg(s string) string {
	if s == "" || strings.ContainsAny(s, "\r\n\t~# '\"$`\\()[]{}*?!&|;<>") {
		return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
	}
	return s
}
