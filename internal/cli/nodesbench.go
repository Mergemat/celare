package cli

import (
	"fmt"
	"io"
	"net/url"
	"slices"
	"time"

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
	var reuse bool
	cmd := &cobra.Command{
		Use:   "bench <node> [node...] --url <https-url> --bytes <expected-size>",
		Short: "Compare complete downloads over fresh connections without switching the tunnel",
		Long:  "Fetch a fixed-size HTTPS file through each named node, one at a time. Each round rotates the starting node. The median includes successful downloads only. Time includes setup through receipt of the response body.",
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
			ctx := cmd.Context()
			ours := ""
			if t, err := a.client().Tunnel(ctx); err == nil && t.System != nil {
				ours = t.System.Tun
			}
			if reuse && len(es) > 16 {
				return usageError{fmt.Errorf("--reuse-engine supports at most 16 nodes")}
			}
			sessions := make([]*probe.Session, len(es))
			defer func() {
				for _, session := range sessions {
					if session != nil {
						session.Close()
					}
				}
			}()
			results := make([]benchmark, len(es))
			for round := 0; round < repeat; round++ {
				for j := range es {
					if err := ctx.Err(); err != nil {
						return err
					}
					i := (round + j) % len(es)
					b := &results[i]
					b.Node = es[i].Name
					var r probe.Result
					if sessions[i] == nil {
						e := es[i]
						n, up, err := (&system.Tunnel{}).ResolveUpstream(e.Node, ours)
						if err == nil {
							e.Node = n
							sessions[i], err = a.openProbe(cfg, e, up.Interface)
						}
						if err != nil {
							r.Error = err.Error()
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
	cmd.Flags().BoolVar(&reuse, "reuse-engine", false, "keep one engine per node across rounds, opening a new HTTPS connection each time")
	cmd.Flags().StringVar(&target, "url", "", "HTTPS file to download")
	cmd.Flags().Int64Var(&size, "bytes", 0, "expected response size in bytes")
	cmd.Flags().IntVar(&repeat, "repeat", 3, "rounds per node")
	cmd.Flags().DurationVar(&timeout, "timeout", 10*time.Second, "timeout per download")
	return cmd
}
