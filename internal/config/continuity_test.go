package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSaveTransport(t *testing.T) {
	const src = `# Preserve the profile and personal rules
default = "proxy"
dns = ["https://1.1.1.1/dns-query"]
[[node]]
name = "Personal"
link = "continuity://example@192.0.2.1:8443?alt=%5B2001%3Adb8%3A%3A1%5D%3A8443&ports=1&stream=1&udp=1#Mine" # keep
full_tunnel = true

[[node]]
name = "Other"
link = "continuity://another@192.0.2.2:9443?udp=1"

[[rule]]
action = "block"
domains = ["example.test"]
`
	dst := filepath.Join(t.TempDir(), "config.toml")
	read := func() string {
		b, err := os.ReadFile(dst)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	cfg := func(s string) Config {
		c, err := Parse([]byte(s))
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	put := func(s string) {
		if err := os.WriteFile(dst, []byte(s), 0600); err != nil {
			t.Fatal(err)
		}
	}
	put(src)
	if err := SaveTransport(dst, cfg(src), "Personal", "session"); err != nil {
		t.Fatal(err)
	}
	want := strings.Replace(src, "&stream=1", "&session=1&stream=1", 1)
	if read() != want {
		t.Fatal("changed unrelated settings or lost comments")
	}
	if err := SaveTransport(dst, cfg(want), "Personal", "exchange"); err != nil {
		t.Fatal(err)
	}
	if read() != src {
		t.Fatal("did not restore the original delivery options")
	}
	if err := SaveTransport(dst, cfg(src), "Personal", "flow"); err != nil {
		t.Fatal(err)
	}
	flow := strings.Replace(strings.Replace(src, "&stream=1", "", 1), "&ports=1", "&flow=1&ports=1", 1)
	if read() != flow {
		t.Fatal("migration should change only the delivery options")
	}
	concurrent := strings.Replace(src, "192.0.2.1", "192.0.2.8", 1)
	put(concurrent)
	if err := SaveTransport(dst, cfg(src), "Personal", "session"); err == nil || read() != concurrent {
		t.Fatal("overwrote a concurrent edit")
	}
}

func TestFlowCannotChangeTransport(t *testing.T) {
	e := NodeEntry{Name: "Flow", Link: "continuity://device@192.0.2.1:8444?flow=1&udp=1"}
	for _, mode := range []string{"session", "exchange"} {
		if got, err := e.WithTransport(mode); err == nil || got != e {
			t.Fatal("rewrote a Flow profile")
		}
	}
}
