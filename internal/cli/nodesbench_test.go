package cli

import (
	"testing"

	"github.com/Mergemat/celare/internal/probe"
)

func TestBenchmarkSummary(t *testing.T) {
	b := benchmark{Samples: []probe.Result{{Error: "timeout"}}}
	b.summarize()
	if b.Success != 0 || b.Median != 0 {
		t.Fatal(b)
	}
	for i, s := range []float64{8, 2, 3, 12} {
		b.Samples = append(b.Samples, probe.Result{OK: true, Mbps: s})
		b.summarize()
		if b.Success != i+1 || b.Median != []float64{8, 5, 3, 5.5}[i] {
			t.Fatal(b)
		}
	}
}
