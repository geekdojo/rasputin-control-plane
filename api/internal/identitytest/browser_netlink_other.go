//go:build !linux

package identitytest

import "os/exec"

// The netlink filter (browser_netlink_linux.go) is Linux's: the pinned
// browser is Chrome for Testing's linux64 build, which runs nowhere else, so
// on another system the browser starts as it is.

func launchBehindFilter(*exec.Cmd, string) {}

func checkBehindFilter(int) error { return nil }
