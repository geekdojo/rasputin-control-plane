package main

import "testing"

// TC-1008-05 (adapter half): the one disk-free adapter the root passes to
// both update backends and the stager reads a real filesystem's free space,
// and refuses a path that does not exist rather than answering zero.
func TestDiskFree(t *testing.T) {
	n, err := diskFree(t.TempDir())
	if err != nil || n == 0 {
		t.Fatalf("diskFree(tempdir) = (%d, %v), want some free space", n, err)
	}
	if _, err := diskFree("/no/such/dir/for/diskfree"); err == nil {
		t.Fatal("diskFree of a missing dir answered without an error")
	}
}
