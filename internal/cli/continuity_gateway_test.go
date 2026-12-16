package cli

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Mergemat/celare/internal/daemon"
	"github.com/Mergemat/celare/internal/node"
)

type gatewayPreviewTunnel struct{}

func (gatewayPreviewTunnel) Start(daemon.Spec) error { return nil }
func (gatewayPreviewTunnel) Stop() error             { return nil }

func TestContinuityGatewayChangePreview(t *testing.T) {
	const (
		v4   = "192.0.2.10:38443"
		v6   = "[2001:db8::1]:38443"
		dual = v4 + "?alt=" + v6
	)
	for _, tc := range []struct {
		name, from, to     string
		primary, alternate bool
	}{
		{"add", v4, dual, false, true},
		{"remove", dual, v4, false, true},
		{"alternate IP", dual, v4 + "?alt=[2001:db8::2]:38443", false, true},
		{"alternate port", dual, v4 + "?alt=[2001:db8::1]:38444", false, true},
		{"primary IP", dual, "192.0.2.11:38443?alt=" + v6, true, false},
		{"primary port", v6, "[2001:db8::1]:38444", true, false},
		{"swap", dual, v6 + "?alt=" + v4, true, true},
		{"equal alternate", dual, v4 + "?alt=%5B2001%3A0DB8%3A%3A1%5D%3A38443", false, false},
		{"equal primary", v6, "[2001:0DB8::1]:38443", false, false},
		{"duplicate", dual, dual, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := daemon.New(gatewayPreviewTunnel{}, wallClock{}, nil)
			apply := func(action daemon.Action, gateway string, dry bool) daemon.Change {
				t.Helper()
				n, err := node.ParseLink("continuity://private-device@" + gateway)
				if err != nil {
					t.Fatal(err)
				}
				spec := daemon.Spec{NodeName: "Lab", Node: n}
				c, err := d.Apply(t.Context(), daemon.Request{Action: action, Spec: &spec, DryRun: dry})
				if err != nil {
					t.Fatal(err)
				}
				return c
			}
			apply(daemon.Connect, tc.from, false)
			for _, dry := range []bool{true, false} {
				change := apply(daemon.Apply, tc.to, dry)
				b, err := json.Marshal(change)
				if err != nil {
					t.Fatal(err)
				}
				var out strings.Builder
				printChange(&out, change)
				for _, private := range []string{"private-device", "192.0.2.", "2001:", ":3844"} {
					if strings.Contains(string(b), private) || strings.Contains(out.String(), private) {
						t.Fatal("gateway details exposed in change")
					}
				}
				for _, item := range []struct {
					key, label string
					changed    bool
				}{
					{"continuityPrimaryChanged", "Continuity primary gateway changed", tc.primary},
					{"continuityAlternateChanged", "Continuity alternate gateway changed", tc.alternate},
				} {
					count := strings.Count(out.String(), item.label)
					if count > 1 || (count == 1) != item.changed || strings.Contains(string(b), `"`+item.key+`":true`) != item.changed {
						t.Errorf("incorrect marker for %s, dry run %t", item.key, dry)
					}
				}
			}
			if apply(daemon.Apply, tc.to, true).Diff != (daemon.Diff{}) {
				t.Fatal("repeated edit showed a second change")
			}
		})
	}
}
