package cli

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/url"
	"os/signal"
	"slices"
	"sync"
	"syscall"
	"time"

	"github.com/Mergemat/celare/internal/api"
	"github.com/Mergemat/celare/internal/daemon"
	"github.com/Mergemat/celare/internal/probe"
	"github.com/Mergemat/celare/internal/system"
	"github.com/spf13/cobra"
)

type benchmark struct {
	Node    string         `json:"node"`
	Samples []probe.Result `json:"samples"`
	Success int            `json:"success"`
	Median  float64        `json:"medianMbps"`
}

func (b *benchmark) summarize() {
	var speeds []float64
	for _, r := range b.Samples {
		if r.OK {
			speeds = append(speeds, r.Mbps)
		}
	}
	slices.Sort(speeds)
	b.Median = 0
	b.Success = len(speeds)
	if n := len(speeds); n > 0 {
		b.Median = (speeds[n/2] + speeds[(n-1)/2]) / 2
	}
}

func (a *app) nodesBenchCmd() *cobra.Command {
	var target string
	var size int64
	var repeat int
	var timeout time.Duration
	var reuse, requireActive bool
	cmd := &cobra.Command{
		Use:   "bench <node> [node...] --url <https-url> --bytes <expected-size>",
		Short: "Compare complete downloads over fresh connections without switching the tunnel",
		Long:  "Fetch a fixed-size HTTPS file through each named node, one at a time. Each round rotates the starting node. The median includes successful downloads only. Timing includes the fresh HTTPS connection and complete response body. It excludes engine startup.",
		Args:  minArgs(1, "at least one node"),
		RunE: func(cmd *cobra.Command, args []string) error {
			u, err := url.Parse(target)
			if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
				return usageError{fmt.Errorf("--url must be an HTTPS URL without credentials")}
			}
			if repeat < 1 || repeat > 100 || size < 1 || size > 1<<30 || timeout <= 0 {
				return usageError{fmt.Errorf("use 1–100 rounds, 1–1073741824 bytes and a positive timeout")}
			}
			entries, cfg, err := a.entries()
			if err != nil {
				return err
			}
			es, err := pick(entries, args)
			if err != nil {
				return err
			}
			// Cancel in-flight reads before releasing any reused packet engines.
			ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGINT, syscall.SIGTERM)
			defer stop()
			ours := ""
			var check *benchmarkGuard
			if requireActive {
				var err error
				check, err = newBenchmarkGuard(ctx, a.client(), daemon.SpecFor(cfg, es[0]))
				if err != nil {
					return err
				}
				ours = check.tun
			} else if t, err := a.client().Tunnel(ctx); err == nil && t.System != nil {
				ours = t.System.Tun
			}
			if reuse && len(es) > 16 {
				return usageError{fmt.Errorf("--reuse-engine supports at most 16 nodes")}
			}
			sessions := make([]*probe.Session, len(es))
			defer func() {
				// Each probe owns an independent engine. Wait for all of them
				// without stacking their shutdown timeouts if several hang.
				var closing sync.WaitGroup
				for _, session := range sessions {
					if session != nil {
						closing.Go(func() { _ = session.Close() })
					}
				}
				closing.Wait()
			}()
			// Use the command context for upstream name resolution too. An
			// interrupted test must not start another engine after a slow lookup.
			upstream := &system.Tunnel{Lookup: func(host string) ([]net.IP, error) {
				return net.DefaultResolver.LookupIP(ctx, "ip", host)
			}}
			results := make([]benchmark, len(es))
			for round := 0; round < repeat; round++ {
				for j := range es {
					if err := ctx.Err(); err != nil {
						return err
					}
					if check != nil {
						if err := check.verify(ctx); err != nil {
							return err
						}
					}
					i := (round + j) % len(es)
					b := &results[i]
					b.Node = es[i].Name
					var r probe.Result
					if sessions[i] == nil {
						e := es[i]
						n, up, err := upstream.ResolveUpstream(e.Node, ours)
						if err == nil {
							e.Node = n
							sessions[i], err = a.openProbeContext(ctx, cfg, e, up.Interface)
						}
						if err != nil {
							r = routeFailure(err)
						}
					}
					if sessions[i] != nil {
						r = sessions[i].Download(ctx, target, timeout, size)
						if !reuse {
							sessions[i].Close()
							sessions[i] = nil
						}
					}
					b.Samples = append(b.Samples, r)
				}
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			if check != nil {
				if err := check.verify(ctx); err != nil {
					return err
				}
			}
			for i := range results {
				results[i].summarize()
			}
			return a.ok(map[string]any{"results": results, "reuseEngine": reuse}, func(w io.Writer) {
				tw := table(w)
				fmt.Fprintln(tw, "NODE\tCOMPLETE\tMEDIAN")
				for _, b := range results {
					speed := "—"
					if b.Success > 0 {
						speed = fmt.Sprintf("%.2f Mbit/s", b.Median)
					}
					fmt.Fprintf(tw, "%s\t%d/%d\t%s\n", b.Node, b.Success, len(b.Samples), speed)
				}
				tw.Flush()
			})
		},
	}
	cmd.Flags().BoolVar(&requireActive, "require-active-first", false, "require the first profile to match the active VPN and stop if the session or network interface changes")
	cmd.Flags().BoolVar(&reuse, "reuse-engine", false, "keep one engine per node across rounds, opening a new HTTPS connection each time")
	cmd.Flags().StringVar(&target, "url", "", "HTTPS file to download")
	cmd.Flags().Int64Var(&size, "bytes", 0, "expected response size in bytes")
	cmd.Flags().IntVar(&repeat, "repeat", 3, "rounds per node")
	cmd.Flags().DurationVar(&timeout, "timeout", 10*time.Second, "timeout per download")
	return cmd
}

type benchmarkService interface {
	Tunnel(context.Context) (api.Tunnel, error)
	ActiveProbeTunnel(context.Context, daemon.Spec) string
}

// The menu labels the first result as the current VPN. Matching a node name
// alone is insufficient after an edit or a subscription refresh. Compare the
// exact loaded spec before any DNS query or authentication. The service also
// reports in-place handoffs that keep the node name and start time intact.
type benchmarkGuard struct {
	api        benchmarkService
	spec       daemon.Spec
	since      time.Time
	tun, iface string
}

func newBenchmarkGuard(ctx context.Context, c benchmarkService, spec daemon.Spec) (*benchmarkGuard, error) {
	run, err := c.Tunnel(ctx)
	if err != nil || run.System == nil || run.System.Tun == "" || run.System.Interface == "" || run.Since.IsZero() || run.Node != spec.NodeName || run.State != "up" || run.Pending != nil {
		return nil, benchChanged(ctx)
	}
	return &benchmarkGuard{c, spec, run.Since, run.System.Tun, run.System.Interface}, nil
}

func (g *benchmarkGuard) verify(ctx context.Context) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if g.api.ActiveProbeTunnel(ctx, g.spec) != g.tun {
		return benchChanged(ctx)
	}
	run, err := g.api.Tunnel(ctx)
	if err != nil || run.System == nil || run.System.Tun != g.tun || run.System.Interface != g.iface || !run.Since.Equal(g.since) || run.Node != g.spec.NodeName || run.State != "up" || run.Pending != nil {
		return benchChanged(ctx)
	}
	return nil
}

func benchChanged(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return failure("active_profile_changed", "Couldn’t verify the current VPN.", "Check the active profile and network, then try again.")
}
