package sysunit

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
)

// TC-1008-30: ShowExits runs exactly one systemctl show for both units and
// returns their records in the order named; every malformed answer is an
// error, never a zero Exit.
func TestShowExits(t *testing.T) {
	var calls []string
	out := "NRestarts=1\nResult=success\n\nNRestarts=0\nResult=oom-kill\n"
	run := func(_ context.Context, name string, args ...string) ([]byte, error) {
		calls = append(calls, name+" "+strings.Join(args, " "))
		return []byte(out), nil
	}
	got, err := ShowExits(t.Context(), run, "db.service", "kc.service")
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"systemctl show --property=NRestarts,Result db.service kc.service"}; !reflect.DeepEqual(calls, want) {
		t.Fatalf("calls = %q, want %q", calls, want)
	}
	if want := []Exit{{NRestarts: 1, Result: "success"}, {NRestarts: 0, Result: "oom-kill"}}; !reflect.DeepEqual(got, want) {
		t.Fatalf("exits = %+v, want %+v", got, want)
	}

	boom := errors.New("exit status 1")
	for name, tc := range map[string]struct {
		out string
		err error
	}{
		"no NRestarts":       {out: "Result=success\n\nNRestarts=0\nResult=success\n"},
		"no Result":          {out: "NRestarts=0\n\nNRestarts=0\nResult=success\n"},
		"NRestarts not int":  {out: "NRestarts=lots\nResult=success\n\nNRestarts=0\nResult=success\n"},
		"NRestarts negative": {out: "NRestarts=-1\nResult=success\n\nNRestarts=0\nResult=success\n"},
		"empty Result":       {out: "NRestarts=0\nResult=\n\nNRestarts=0\nResult=success\n"},
		"one block":          {out: "NRestarts=0\nResult=success\n"},
		"three blocks":       {out: "NRestarts=0\nResult=success\n\nNRestarts=0\nResult=success\n\nNRestarts=0\nResult=success\n"},
		"runner error":       {err: boom},
	} {
		t.Run(name, func(t *testing.T) {
			run := func(context.Context, string, ...string) ([]byte, error) { return []byte(tc.out), tc.err }
			got, err := ShowExits(t.Context(), run, "db.service", "kc.service")
			if err == nil || got != nil {
				t.Fatalf("ShowExits = (%+v, %v), want no exits and an error", got, err)
			}
			if tc.err != nil && !errors.Is(err, boom) {
				t.Fatalf("err = %v, want the runner's", err)
			}
		})
	}
	if _, err := ShowExits(t.Context(), run); err == nil {
		t.Fatal("ShowExits with no unit answered")
	}
}

// TC-1008-30: IsActive reads systemctl is-active's printed state, whatever
// its exit status, and an unknown state is an error.
func TestIsActive(t *testing.T) {
	exit3 := errors.New("exit status 3")
	for out, want := range map[string]bool{
		"active\n": true, "activating\n": true, "reloading\n": true,
		"inactive\n": false, "failed\n": false, "deactivating\n": false,
	} {
		var calls []string
		run := func(_ context.Context, name string, args ...string) ([]byte, error) {
			calls = append(calls, name+" "+strings.Join(args, " "))
			return []byte(out), exit3
		}
		got, err := IsActive(t.Context(), run, "kc.service")
		if err != nil || got != want {
			t.Errorf("%q: IsActive = (%v, %v), want (%v, nil)", out, got, err, want)
		}
		if len(calls) != 1 || calls[0] != "systemctl is-active kc.service" {
			t.Errorf("%q: calls = %q", out, calls)
		}
	}
	for _, tc := range []struct {
		out string
		err error
	}{{out: "unknown\n"}, {out: "", err: exit3}} {
		run := func(context.Context, string, ...string) ([]byte, error) { return []byte(tc.out), tc.err }
		if got, err := IsActive(t.Context(), run, "kc.service"); err == nil || got {
			t.Errorf("%q/%v: IsActive = (%v, %v), want an error", tc.out, tc.err, got, err)
		}
	}
}
