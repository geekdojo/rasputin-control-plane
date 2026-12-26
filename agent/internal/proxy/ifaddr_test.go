package proxy

import (
	"runtime"
	"testing"
)

// TC-1293-19: InterfaceIPv4 reads an interface's IPv4 address from the
// kernel: 127.0.0.1 on loopback, and "" for a name no interface has.
func TestInterfaceIPv4_TC1293_19(t *testing.T) {
	loopback := "lo"
	switch runtime.GOOS {
	case "linux":
	case "darwin", "freebsd", "netbsd", "openbsd":
		loopback = "lo0"
	default:
		t.Skipf("no known loopback interface name on %s", runtime.GOOS)
	}
	if got := InterfaceIPv4(loopback)(); got != "127.0.0.1" {
		t.Errorf("InterfaceIPv4(%q)() = %q, want 127.0.0.1", loopback, got)
	}
	if got := InterfaceIPv4("c1293none0")(); got != "" {
		t.Errorf("InterfaceIPv4 of a missing interface = %q, want \"\"", got)
	}
}
