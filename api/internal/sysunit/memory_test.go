package sysunit

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
)

// TC-1052-15 (sysunit half): ShowMemory makes one systemctl show call naming
// the units in order and reads a number, "[not set]" and "infinity" (both
// absent); a value that is not a count, a wrong block count, no unit and a
// failed call are errors.
func TestShowMemory_TC_1052_15(t *testing.T) {
	var calls []string
	out := "MemoryCurrent=612368384\nMemoryMax=872415232\n\nMemoryCurrent=[not set]\nMemoryMax=infinity\n"
	run := func(_ context.Context, name string, args ...string) ([]byte, error) {
		calls = append(calls, name+" "+strings.Join(args, " "))
		return []byte(out), nil
	}
	m, err := ShowMemory(t.Context(), run, "keycloak.service", "keycloak-db.service")
	if err != nil {
		t.Fatal(err)
	}
	want := []Memory{{Current: 612368384, Max: 872415232, HasCurrent: true, HasMax: true}, {}}
	if !reflect.DeepEqual(m, want) {
		t.Fatalf("memory = %+v, want %+v", m, want)
	}
	if len(calls) != 1 || calls[0] != "systemctl show --property=MemoryCurrent,MemoryMax keycloak.service keycloak-db.service" {
		t.Fatalf("calls = %q", calls)
	}
	out = "MemoryCurrent=[not set]\nMemoryMax=[not set]\n"
	if m, err := ShowMemory(t.Context(), run, "a.service"); err != nil || m[0].HasCurrent || m[0].HasMax {
		t.Errorf("[not set] max = %+v, %v; want both absent", m, err)
	}
	if _, err := ShowMemory(t.Context(), run, "a.service", "b.service"); err == nil {
		t.Error("one block for two units: no error")
	}
	out = "MemoryCurrent=lots\nMemoryMax=infinity\n"
	if _, err := ShowMemory(t.Context(), run, "a.service"); err == nil {
		t.Error("a value that is not a count: no error")
	}
	out = "MemoryCurrent=1\nMemoryMax=-5\n"
	if _, err := ShowMemory(t.Context(), run, "a.service"); err == nil {
		t.Error("a negative max: no error")
	}
	if _, err := ShowMemory(t.Context(), run); err == nil {
		t.Error("no unit named: no error")
	}
	fail := func(context.Context, string, ...string) ([]byte, error) { return nil, errors.New("no bus") }
	if _, err := ShowMemory(t.Context(), fail, "a.service"); err == nil || !strings.Contains(err.Error(), "no bus") {
		t.Errorf("err = %v, want the run error wrapped", err)
	}
}
