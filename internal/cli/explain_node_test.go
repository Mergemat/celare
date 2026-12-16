package cli_test

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestExplainContinuityProfile(t *testing.T) {
	h := newHarness(t)
	write(t, filepath.Join(h.dir, "config.toml"), `
[[node]]
name="Home"
link="continuity://fixture@192.0.2.1:8443?udp=1&ports=1"
[[node]]
name="Full"
link="continuity://other@192.0.2.1:8443?udp=1&ports=1"
full_tunnel=true
[[rule]]
name="prevent"
action="block"
domains=["full:protected.invalid"]
[[rule]]
name="subnet"
action="direct"
ips=["203.0.113.0/24"]
`)
	args := []string{"203.0.113.9", "--domain", "protected.invalid", "--node", "Home"}
	if d := h.explain(args...); d.Action != "block" || d.Rule == nil || d.Rule.Name != "prevent" {
		t.Fatalf("ordered decision = %+v", d)
	}
	if d := h.explain(args[:3]...); d.Action != "direct" || d.Rule == nil || d.Rule.Name != "subnet" {
		t.Fatalf("standard decision changed: %+v", d)
	}
	if code, out, err := h.run(append([]string{"rules", "explain"}, args...)...); code != 0 || !strings.Contains(out, "checked 203.0.113.9 and protected.invalid") {
		t.Fatalf("profile details = %s, code %d (%s)", out, code, err)
	}
	for _, tc := range []struct{ name, host, want string }{
		{"Full", "203.0.113.9", "rules_disabled"},
		{"Unknown", "203.0.113.9", "node_not_found"},
		{"Home", "protected.invalid", "explain_failed"},
	} {
		code, env := h.runJSON("rules", "explain", tc.host, "--node", tc.name)
		if code == 0 || env.Error == nil || env.Error.Code != tc.want {
			t.Errorf("profile %q host %v = %+v, want %s", tc.name, tc.host, env.Error, tc.want)
		}
	}
}
