package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/Mergemat/celare/internal/config"
	"github.com/Mergemat/celare/internal/library"
	"github.com/Mergemat/celare/internal/probe"
	"github.com/Mergemat/celare/internal/system"
	"github.com/Mergemat/continuity/flowsetup"
	"github.com/spf13/cobra"
)

// The isolated packet core acknowledges readiness only after checking
// gateway identity, transport and grants. Flow also needs a real HTTPS test.
func (a *app) verifyTransport(ctx context.Context, cfg config.Config, entry config.NodeEntry) error {
	n, err := entry.Parse()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	ours := ""
	if t, err := a.client().Tunnel(ctx); err == nil && t.System != nil {
		ours = t.System.Tun
	}
	resolved, up, err := (&system.Tunnel{}).ResolveUpstream(n, ours)
	if err != nil {
		return err
	}
	e := library.Entry{Name: entry.Name, Node: resolved, Source: "config", FullTunnel: entry.FullTunnel}
	p, err := a.openProbeContext(ctx, cfg, e, up.Interface)
	if err != nil {
		return err
	}
	if n.Packet.Flow {
		result := p.Test(ctx, probe.DefaultURL, 15*time.Second)
		if !result.OK {
			p.Close()
			return errors.New("Flow HTTPS test failed")
		}
	}
	return p.Close()
}

func (a *app) nodesTransportCmd() *cobra.Command {
	var check bool
	cmd := &cobra.Command{
		Use:   "transport <node> flow|session|exchange",
		Short: "Verify and save a Continuity transport without switching the active VPN",
		Long: `Flow verifies an upgraded gateway over HTTPS before saving the profile.
Session shares one padded TLS connection for TCP, UDP and tunnel DNS.
It can resume brief interruptions. Exchange may use several paths and supports
live network changes. The saved choice takes effect on the next connection.
Use --check to verify without saving.`,
		Args: exactArgs(2, "a Continuity node name and transport"),
		RunE: func(cmd *cobra.Command, args []string) error {
			if args[1] != "flow" && args[1] != "session" && args[1] != "exchange" {
				return usageError{errors.New("choose flow, session or exchange")}
			}
			mode := args[1]
			cfg, err := a.loadConfig()
			if err != nil {
				return err
			}
			for _, e := range cfg.Nodes {
				if e.Name != args[0] {
					continue
				}
				next, err := e.WithTransport(mode)
				if err != nil {
					return failure("incompatible_profile", err.Error(), "")
				}
				if err = a.verifyTransport(cmd.Context(), cfg, next); err != nil {
					return failure("transport_check_failed", "Could not verify the selected transport. The saved profile is unchanged.", "Check that the gateway and packet core support it.")
				}
				if err = cmd.Context().Err(); err != nil {
					return err
				}
				changed := !check && next != e
				if changed {
					// Earlier services cannot load a profile with session=1. A
					// check and a switch back to Exchange must still work.
					if mode != "exchange" {
						if t, err := a.client().Tunnel(cmd.Context()); err == nil && t.Version != Version {
							return failure("service_outdated", "Update the Celare service before changing transport. The profile is unchanged.", "Run celare service install")
						}
					}
					if err = config.SaveTransport(a.configPath(), cfg, e.Name, mode); err != nil {
						return failure("profile_changed", err.Error(), "")
					}
				}
				return a.ok(map[string]any{"name": e.Name, "transport": args[1], "verified": true, "changed": changed}, func(w io.Writer) {
					verb := "Verified"
					if changed {
						verb = "Verified and saved"
					}
					fmt.Fprintf(w, "%s %s for %q. Active VPN unchanged.\n", verb, args[1], e.Name)
				})
			}
			return failure("node_not_found", "Choose a manual Continuity profile.", "Run celare nodes list")
		},
	}
	cmd.Flags().BoolVar(&check, "check", false, "verify without saving")
	return cmd
}

func (a *app) continuityCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "continuity",
		Short: "Pair and update Continuity Flow gateways over SSH",
	}
	setupCmd := &cobra.Command{
		Use:                "setup [flags] HOST",
		Short:              "Pair a Flow gateway with Celare or upgrade an existing gateway over SSH",
		DisableFlagParsing: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := flowsetup.Run(cmd.Context(), args); err != nil {
				fmt.Fprintln(a.env.Stderr, err)
				if errors.Is(err, flowsetup.ErrPortTaken) {
					return exitCode(23)
				}
				return exitCode(exitError)
			}
			return exitCode(exitOK)
		},
	}
	cmd.AddCommand(setupCmd)
	return cmd
}
