package cli

import (
	"bytes"
	"encoding/json"
	"io"
	"testing"
)

func TestActiveProbeArguments(t *testing.T) {
	var out bytes.Buffer
	a := &app{env: Env{Stdout: &out, Stderr: io.Discard, ConfigDir: t.TempDir()}, json: true}
	for _, tc := range []struct {
		args    []string
		wantErr bool
	}{
		{[]string{"--active-only"}, true},
		{[]string{"--active-only", "--", "one", "two"}, true},
		{[]string{"--active-only", "--", "--url=example"}, false},
		{[]string{"--active-only", "--", "--"}, false},
	} {
		cmd := a.nodesTestCmd()
		cmd.SetOut(io.Discard)
		cmd.SetErr(io.Discard)
		cmd.SetArgs(tc.args)
		out.Reset()
		if err := cmd.ExecuteContext(t.Context()); (err != nil) != tc.wantErr {
			t.Fatalf("arguments %q: %v", tc.args, err)
		}
		var response struct {
			Data struct{ Results []testResult }
		}
		if !tc.wantErr && (json.Unmarshal(out.Bytes(), &response) != nil || response.Data.Results == nil || len(response.Data.Results) != 0) {
			t.Fatalf("expected skipped probe, got %q", out.String())
		}
	}
	// Explicit tests still accept any number of selected nodes.
	for _, names := range [][]string{nil, {"one", "two"}} {
		cmd := a.nodesTestCmd()
		if err := cmd.ValidateArgs(names); err != nil {
			t.Fatal(err)
		}
	}
}
