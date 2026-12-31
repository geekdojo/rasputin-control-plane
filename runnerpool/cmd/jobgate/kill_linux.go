//go:build linux

package main

import "syscall"

// killAll sends SIGKILL to every process the hook may signal: in the runner
// container, the runner and the job with it, so the container exits (137)
// before any step runs.
func killAll() error { return syscall.Kill(-1, syscall.SIGKILL) }
