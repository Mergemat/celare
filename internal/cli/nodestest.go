package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sort"
	"sync"
	"time"

	"github.com/Mergemat/celare/internal/config"
	"github.com/Mergemat/celare/internal/daemon"
	"github.com/Mergemat/celare/internal/library"
	"github.com/Mergemat/celare/internal/node"
	"github.com/Mergemat/celare/internal/probe"
	"github.com/Mergemat/celare/internal/system"
	"github.com/spf13/cobra"
)

type testResult struct {
	Node      string `json:"node"`
	Interface string `json:"interface,omitempty"`
	probe.Result
}

// Only route selection can establish that a local IP family is missing.
// Never infer a cause from a timeout or a server-provided error string.
func routeFailure(err error) probe.Result {
	result := probe.Result{Error: err.Error()}
	switch {
	case errors.Is(err, system.ErrNoIPv4Route):
		result.Reason = "no_ipv4_route"
	case errors.Is(err, system.ErrNoIPv6Route):
		result.Reason = "no_ipv6_route"
	case errors.Is(err, system.ErrNoDefaultRoute):
		result.Reason = "no_default_route"
	}
	return result
}

func (a *app) nodesTestCmd() *cobra.Command {
	var target string
	var activeOnly bool
	var timeout time.Duration
	cmd := &cobra.Command{
		Use:   "test [node...]",
		Short: "Measure each node by fetching a URL through it (all nodes by default)",
		Long: `Start a private engine per node and time one request through it,
leaving by the same path celare's tunnel uses: the system's current route
out for the server's IP family. Only --active-only requires the daemon.
It skips the test if the saved profile is no longer the active one.`,
		Args: func(cmd *cobra.Command, args []string) error {
			if activeOnly {
				return exactArgs(1, "one node with --active-only")(cmd, args)
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			skipped := func() error {
				return a.ok(map[string]any{"results": []testResult{}}, func(w io.Writer) {
					fmt.Fprintln(w, "Skipped. No matching active VPN session.")
				})
			}
			es, cfg, err := a.entries()
			if err == nil && len(args) > 0 {
				es, err = pick(es, args)
			}
			if err != nil {
				if activeOnly {
					return skipped()
				}
				return err
			}
			// Test the path the tunnel will use: the upstream, skipping
			// celare's own tunnel if it is up.
			ours := ""
			if activeOnly {
				// Check the same immutable entry we are about to use, before
				// any DNS lookup, engine startup or authentication.
				ours = a.client().ActiveProbeTunnel(cmd.Context(), daemon.SpecFor(cfg, es[0]))
				if ours == "" {
					return skipped()
				}
			} else if t, err := a.client().Tunnel(cmd.Context()); err == nil && t.System != nil {
				ours = t.System.Tun
			}
			results := make([]testResult, len(es))
			var wg sync.WaitGroup
			sem := make(chan struct{}, 6)
			for i, e := range es {
				wg.Add(1)
				go func() {
					defer wg.Done()
					sem <- struct{}{}
					defer func() { <-sem }()
					n, up, err := (&system.Tunnel{}).ResolveUpstream(e.Node, ours)
					if err != nil {
						results[i] = testResult{Node: e.Name, Result: routeFailure(err)}
						return
					}
					e.Node = n
					session, err := a.openProbeContext(cmd.Context(), cfg, e, up.Interface)
					if err != nil {
						results[i] = testResult{Node: e.Name, Interface: up.Interface, Result: probe.Result{Error: err.Error()}}
						return
					}
					defer session.Close()
					results[i] = testResult{Node: e.Name, Interface: up.Interface, Result: session.Test(cmd.Context(), target, timeout)}
				}()
			}
			wg.Wait()
			sort.SliceStable(results, func(i, j int) bool {
				if results[i].OK != results[j].OK {
					return results[i].OK
				}
				return results[i].LatencyMs < results[j].LatencyMs
			})
			var next []string
			if len(results) > 0 && results[0].OK {
				next = []string{"celare connect --confirm 30s -- " + quoteArg(results[0].Node)}
			}
			data := map[string]any{"results": results}
			return a.ok(data, func(w io.Writer) {
				tw := table(w)
				fmt.Fprintln(tw, "NODE\tINTERFACE\tRESULT")
				for _, r := range results {
					res := fmt.Sprintf("%d ms", r.LatencyMs)
					if !r.OK {
						res = "failed: " + r.Error
					}
					fmt.Fprintf(tw, "%s\t%s\t%s\n", r.Node, r.Interface, res)
				}
				tw.Flush()
			}, next...)
		},
	}
	cmd.Flags().BoolVar(&activeOnly, "active-only", false, "test one named node only if its full profile matches the healthy active session")
	cmd.Flags().StringVar(&target, "url", probe.DefaultURL, "URL to fetch through each node")
	cmd.Flags().DurationVar(&timeout, "timeout", 10*time.Second, "limit each HTTP request, including connection setup")
	return cmd
}

func pick(es []library.Entry, names []string) ([]library.Entry, error) {
	byName := map[string]library.Entry{}
	for _, e := range es {
		byName[e.Name] = e
	}
	var out []library.Entry
	for _, n := range names {
		e, ok := byName[n]
		if !ok {
			return nil, failure("node_not_found", fmt.Sprintf("no node named %q", n), "run `celare nodes list` for the names")
		}
		out = append(out, e)
	}
	return out, nil
}

func (a *app) openProbeContext(ctx context.Context, cfg config.Config, e library.Entry, iface string) (*probe.Session, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if e.Node.Protocol != node.Continuity {
		return probe.Open(e.Node, iface)
	}
	p, err := system.OpenPacketProbeContext(ctx, daemon.SpecFor(cfg, e), iface, a.env.ConfigDir)
	if err != nil {
		return nil, err
	}
	return probe.OpenPacket(p), nil
}
