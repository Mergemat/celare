package api

import (
	"bytes"
	"encoding/json"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Mergemat/celare/internal/daemon"
)

func TestSaveReplacesSymlinkWithPrivateState(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "unrelated")
	path := filepath.Join(dir, "state.json")
	if err := os.WriteFile(target, []byte("untouched"), 0644); err != nil {
		t.Fatal(err)
	}
	for _, alias := range []string{path, path + ".tmp"} {
		if err := os.Symlink(target, alias); err != nil {
			t.Fatal(err)
		}
	}
	s := Server{StatePath: path}
	s.save(&daemon.Spec{NodeName: "test"})
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 {
		t.Fatalf("expected a new private regular file: %v, %v", st, err)
	}
	old, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close()
	s.save(nil)
	// A reader that already opened the file sees the complete prior
	// connection while a fresh reader sees the committed disconnect.
	check := func(b []byte, err error, connected bool) {
		t.Helper()
		var state savedState
		if err != nil || json.Unmarshal(b, &state) != nil || state != (savedState{Connected: connected, Node: "test"}) {
			t.Fatalf("state for connected=%v: %q, %v", connected, b, err)
		}
	}
	b, err := io.ReadAll(old)
	check(b, err, true)
	b, err = os.ReadFile(path)
	check(b, err, false)
	if b, err := os.ReadFile(target); err != nil || string(b) != "untouched" {
		t.Fatal("followed the destination symlink")
	}
	if got, err := os.Readlink(path + ".tmp"); err != nil || got != target {
		t.Fatal("overwrote an existing temporary name")
	}
}

func TestFailedStateReplacementCleansUpAndWarnsPrivately(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	// A directory forces rename to fail after a successful write and sync.
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	writer := log.Writer()
	log.SetOutput(&out)
	defer log.SetOutput(writer)
	s := Server{StatePath: path}
	s.save(&daemon.Spec{NodeName: "private-profile"})
	if !strings.Contains(out.String(), "could not save tunnel state") || strings.Contains(out.String(), dir) || strings.Contains(out.String(), s.lastNode) {
		t.Fatalf("missing or unsafe warning: %s", out.String())
	}
	if s.lastNode != "private-profile" {
		t.Fatal("failed save changed in-memory selection")
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 || !entries[0].IsDir() || entries[0].Name() != "state.json" {
		t.Fatalf("lost destination or leaked temporary file: %v, %v", entries, err)
	}
}
