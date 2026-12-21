//go:build !linux

package identitytest

import "syscall"

// newUTSAttr is the process group alone: a UTS namespace is Linux's, and the
// stacks that ask for one run only under the runner's systemd.
func newUTSAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Setpgid: true}
}
