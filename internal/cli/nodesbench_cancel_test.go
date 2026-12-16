package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// A real signal must reach just the benchmark child. Hold the second
// tunnel query so no host routes, DNS, real daemon or engine are used.
func TestBenchmarkSIGTERM(t *testing.T) {
	const envKey = "CELARE_TEST_BENCH_TERM"
	if mode := os.Getenv(envKey); mode != "" {
		args := []string{"nodes", "bench", "--json", "--url", "https://127.0.0.1/fixture", "--bytes", "16", "--repeat", "3"}
		if mode == "reuse" || mode == "compare" {
			args = append(args, "--reuse-engine")
		}
		if mode == "compare" {
			args = append(args, "--require-active-first")
		}
		os.Exit(Run(context.Background(), append(args, "--", "A"), Env{ConfigDir: ".", Socket: "bench.sock", Stdout: os.Stdout, Stderr: os.Stderr}))
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"fresh", "reuse", "compare"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			t.Chdir(dir)
			cfg := fmt.Sprintf("default = \"proxy\"\n[[node]]\nname = \"A\"\nlink = \"localsocks://127.0.0.1:1?pcs=%s#A\"\n", strings.Repeat("ab", 32))
			if err := os.WriteFile("config.toml", []byte(cfg), 0600); err != nil {
				t.Fatal(err)
			}
			sock, err := net.Listen("unix", "bench.sock")
			if err != nil {
				t.Fatal(err)
			}
			var requests atomic.Int32
			waiting, closed := make(chan struct{}), make(chan struct{})
			server := http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "GET" || r.URL.Path != "/v1/tunnel" {
					t.Error("unexpected request", r.Method, r.URL.Path)
					w.WriteHeader(400)
					return
				}
				switch requests.Add(1) {
				case 1:
					io.WriteString(w, "{}") // stale-daemon warning before the command
				case 2:
					close(waiting)
					<-r.Context().Done()
					close(closed)
				default:
					t.Error("continued after cancellation")
					w.WriteHeader(500)
				}
			})}
			go server.Serve(sock)
			defer server.Close()
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, exe, "-test.run=^TestBenchmarkSIGTERM$")
			cmd.Env = []string{envKey + "=" + mode, "HOME=" + dir, "TMPDIR=" + dir, "GOMAXPROCS=2"}
			var out, diag bytes.Buffer
			cmd.Stdout, cmd.Stderr = &out, &diag
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { done <- cmd.Wait() }()
			select {
			case <-waiting:
			case e := <-done:
				t.Fatalf("exited before querying tunnel (%v) %s %s", e, out.String(), diag.String())
			}
			if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
				t.Fatal(err)
			}
			if err := <-done; err == nil || cmd.ProcessState.ExitCode() != 1 {
				t.Fatalf("unexpected exit %v %s %s", err, out.String(), diag.String())
			}
			var response struct {
				OK    bool
				Error struct{ Message string }
			}
			if json.Unmarshal(out.Bytes(), &response) != nil || response.OK || response.Error.Message != "context canceled" || diag.Len() != 0 {
				t.Fatalf("unexpected response %q %q", out.String(), diag.String())
			}
			select {
			case <-closed:
			case <-ctx.Done():
				t.Fatal("request did not close")
			}
			if requests.Load() != 2 {
				t.Errorf("unexpected request count %d", requests.Load())
			}
		})
	}
}
