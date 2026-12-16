package xrayconf

import (
	"slices"
	"testing"
)

func TestRootDotAliases(t *testing.T) {
	input := []string{"geosite:cn", "regexp:example$", "keyword:example", "plain.test", "full:127.0.0.1", "domain:2001:db8::2", "ext:list.dat:uk", "domain:example.invalid", "full:app.test.", "full:.", "domain:edge..test"}
	before := slices.Clone(input)
	got := matchRootDot(input)
	want := append(slices.Clone(before), "domain:example.invalid.", "full:app.test")
	if !slices.Equal(want, got) || !slices.Equal(input, before) {
		t.Fatalf("matcher list %v, input %v", got, input)
	}
}
