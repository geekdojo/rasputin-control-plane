package secretstoretest

import (
	"fmt"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"testing"
)

// The fake store TestReload_SendsSIGHUP launches is this test binary,
// re-executed with hupHelperEnv set. A /bin/sh trap cannot be the fake: bash
// 3.2 (macOS /bin/sh) can take a SIGHUP as its last command ends and exit
// without running the trap (F-1205-16, under geekdojo/geekdojo-brain#1205).
// signal.Notify has no command boundary to miss.
const (
	hupHelperEnv      = "SECRETSTORETEST_HUP_HELPER"
	hupHelperReadyEnv = "SECRETSTORETEST_HUP_READY"
	hupHelperGotEnv   = "SECRETSTORETEST_HUP_GOT"
)

func TestMain(m *testing.M) {
	if os.Getenv(hupHelperEnv) == "1" {
		os.Exit(hupHelper())
	}
	os.Exit(m.Run())
}

// hupHelper subscribes to SIGHUP before it writes its PID to the ready pipe,
// so a signal the test sends after reading the PID is always caught. On the
// signal it writes "hup" to the got file and exits 0.
func hupHelper() int {
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	if err := os.WriteFile(os.Getenv(hupHelperReadyEnv), []byte(strconv.Itoa(os.Getpid())), 0o600); err != nil {
		fmt.Fprintln(os.Stderr, "hup helper: write ready:", err)
		return 1
	}
	<-hup
	if err := os.WriteFile(os.Getenv(hupHelperGotEnv), []byte("hup"), 0o600); err != nil {
		fmt.Fprintln(os.Stderr, "hup helper: write got:", err)
		return 1
	}
	return 0
}
