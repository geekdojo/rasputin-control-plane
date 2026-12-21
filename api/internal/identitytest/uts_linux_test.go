package identitytest

import "syscall"

// newUTSAttr starts a process in its own process group and its own UTS
// namespace, so a hostname it sets is its own (consoleStackOpts.clusterHost).
func newUTSAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Setpgid: true, Cloneflags: syscall.CLONE_NEWUTS}
}
