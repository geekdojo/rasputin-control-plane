//go:build linux

package runnernet

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TC-1218-17: real inotify in a temp directory. A rename onto the target, an
// in-place write and close, and deleting the target signal; writing another
// name does not.
func TestTC1218_17_WatchFile(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "cluster-nodes")
	if err := os.WriteFile(target, []byte("a\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	ch, err := WatchFile(target)(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// Each step's one bound: far past the milliseconds inotify takes.
	const bound = 10 * time.Second
	expect := func(what string) {
		t.Helper()
		select {
		case _, ok := <-ch:
			if !ok {
				t.Fatalf("%s: the channel closed", what)
			}
		case <-time.After(bound):
			t.Fatalf("%s did not signal", what)
		}
	}
	tmp := filepath.Join(dir, ".cluster-nodes.tmp")
	if err := os.WriteFile(tmp, []byte("b\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, target); err != nil {
		t.Fatal(err)
	}
	expect("a rename onto the target")
	if err := os.WriteFile(target, []byte("c\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	expect("an in-place write")
	if err := os.Remove(target); err != nil {
		t.Fatal(err)
	}
	expect("deleting the target")

	if err := os.WriteFile(filepath.Join(dir, "other"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	select {
	case <-ch:
		t.Fatalf("writing another name signalled")
	case <-time.After(300 * time.Millisecond):
		// The negative case can only be shown over a window; the next write
		// to the target proves the watch is still live.
	}
	if err := os.WriteFile(target, []byte("d\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	expect("a write after the other name")

	cancel()
	select {
	case _, ok := <-ch:
		for ok {
			_, ok = <-ch
		}
	case <-time.After(bound):
		t.Fatalf("the channel did not close when ctx ended")
	}

	if _, err := WatchFile(filepath.Join(dir, "absent", "x"))(context.Background()); err == nil {
		t.Errorf("a watch on a missing directory succeeded")
	}
}

func TestWatchFileDirectoryRemovedEnds(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "d")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	ch, err := WatchFile(filepath.Join(dir, "f"))(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(dir); err != nil {
		t.Fatal(err)
	}
	deadline := time.After(10 * time.Second)
	for {
		select {
		case _, ok := <-ch:
			if !ok {
				return
			}
		case <-deadline:
			t.Fatalf("the channel did not close when the directory went")
		}
	}
}
