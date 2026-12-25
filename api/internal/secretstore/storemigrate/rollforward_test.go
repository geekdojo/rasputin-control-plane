package storemigrate

import (
	"context"
	"errors"
	"log/slog"
	"strconv"
	"strings"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/osoutcome"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
)

// geekdojo/geekdojo-brain#1189: the roll-forward's shared trigger rule, the
// Transit-key guard under the Hold, and the swap's wait for the fresh
// store's provisioning.

// step runs the workflow's named step once, as the runner does.
func (f *fx) step(name string) error {
	f.t.Helper()
	for _, st := range f.m.Workflow().Steps {
		if st.Name == name {
			_, err := st.Do(&jobs.StepCtx{Ctx: context.Background(), JobID: jobID, Log: func(string, string) {}})
			return err
		}
	}
	f.t.Fatalf("no step %q", name)
	return nil
}

// TC-1189-30: rollForwardWanted is true for absent and stale only, and the
// trigger's wanted and the migrator's validate give the same answer for
// every outcome, author and boot: failed and another boot never migrate.
func TestRollForwardWanted_TriggerAndValidateAgree(t *testing.T) {
	for author, want := range map[string]bool{
		osoutcome.AuthorAbsent: true, osoutcome.AuthorStale: true, osoutcome.AuthorPresent: false, osoutcome.AuthorUnknown: false,
	} {
		if got := rollForwardWanted(osoutcome.Record{Author: author}); got != want {
			t.Errorf("rollForwardWanted(author=%s) = %t, want %t", author, got, want)
		}
	}
	for _, outcome := range []string{"applied", "unchanged", "failed"} {
		for _, author := range []string{osoutcome.AuthorAbsent, osoutcome.AuthorStale, osoutcome.AuthorPresent, osoutcome.AuthorUnknown} {
			for _, boot := range []string{thisBoot, otherBoot} {
				name := outcome + "/" + author + "/" + boot[:8]
				t.Run(name, func(t *testing.T) {
					want := outcome != "failed" && boot == thisBoot &&
						(author == osoutcome.AuthorAbsent || author == osoutcome.AuthorStale)
					tr, ready, runner := newTrigger(t, &fakeSettings{kv: map[string]string{}}, thisBoot, provisionRec(outcome, author, boot))
					tr.Arm(context.Background())
					ready.ready()
					triggered := len(runner.list()) == 1 && runner.list()[0] == Kind

					f := newFx(t)
					f.records.prov = *provisionRec(outcome, author, boot)
					validated := f.step("validate") == nil

					if triggered != want || validated != want {
						t.Errorf("trigger submits the migration %t, validate passes %t; want both %t", triggered, validated, want)
					}
				})
			}
		}
	}
}

// TC-1189-31 (F-1189-12): the key count is taken in the read step after the
// Hold is on and before the inventory read; a count of 0 proceeds to the
// commit.
func TestRead_KeyCountUnderTheHold(t *testing.T) {
	f := newFx(t)
	onAtCount := false
	f.keys.onCount = func() { onAtCount, _ = f.hold.Held() }
	if err := f.run(context.Background()); err != nil {
		t.Fatalf("a store with no app keys did not migrate: %v", err)
	}
	if !onAtCount {
		t.Error("TransitKeyCount ran before Hold.On returned")
	}
	c := f.calls
	if i, j := c.indexOf("transit_key_count"), c.indexOf("inventory"); i < 0 || j < i {
		t.Errorf("the key count is not before the inventory read: %v", c.list())
	}
	if !f.present(NameCommit) {
		t.Error("no commit after a count of 0")
	}
}

// TC-1189-31 (F-1189-12, F-1189-23): a count above 0 refuses with
// errKeysPresent and an unreadable count with errKeysUncounted, each logged
// as migrate_refused with its own fields; either way nothing is armed,
// swapped or written, the Hold is off and the gate released.
func TestRead_KeyGuardRefuses(t *testing.T) {
	for _, tc := range []struct {
		name     string
		n        int
		err      error
		sentence string
		attr     string
	}{
		{"two keys", 2, nil, "The secret store upgrade did not start: the secrets store holds 2 app Transit keys, which a roll-forward would destroy. Nothing was changed.", "transit_keys"},
		{"one key", 1, nil, "The secret store upgrade did not start: the secrets store holds 1 app Transit key, which a roll-forward would destroy. Nothing was changed.", "transit_keys"},
		{"uncounted", 0, errBoom, "The secret store upgrade did not start: its app Transit keys could not be counted. Nothing was changed.", "err"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFx(t)
			f.keys.n, f.keys.err = tc.n, tc.err
			err := f.run(context.Background())
			if err == nil || err.Error() != tc.sentence {
				t.Fatalf("err = %v, want %q", err, tc.sentence)
			}
			if tc.err != nil && !errors.Is(err, errKeysUncounted) {
				t.Errorf("err is not errKeysUncounted: %v", err)
			}
			for _, c := range []string{"inventory", "quiesce", "rebase", "write_file " + NameRequest, "stop", "start"} {
				if f.calls.has(c) {
					t.Errorf("the refusal went on to %s: %v", c, f.calls.list())
				}
			}
			if f.repo.writes != 0 || len(f.repo.handed) != 0 || f.present(NameRequest) {
				t.Error("an entry was read or written, or a request armed")
			}
			f.assertLetGo()
			recs := f.rec.Matching(slog.LevelError, "secret store migration refused")
			if len(recs) != 1 {
				t.Fatalf("want one migrate_refused record:\n%s", f.rec.Text())
			}
			for k, want := range map[string]string{"event": "secretstore.migrate_refused", "component": "secretstore", "job_id": jobID} {
				if got, _ := logkittest.Attr(recs[0], k); got != want {
					t.Errorf("%s = %q, want %q", k, got, want)
				}
			}
			got, ok := logkittest.Attr(recs[0], tc.attr)
			switch {
			case tc.attr == "transit_keys" && got != strconv.Itoa(tc.n):
				t.Errorf("transit_keys = %q, want %d", got, tc.n)
			case tc.attr == "err" && (!ok || got != errBoom.Error()):
				t.Errorf("err = %q, %t; want %q", got, ok, errBoom)
			}
			if _, named := logkittest.Attr(recs[0], "transit_keys"); tc.err != nil && named {
				t.Error("an uncounted refusal names a count")
			}
			if !strings.Contains(f.rec.Text(), "step=read") {
				t.Errorf("migrate_aborted does not name the read step:\n%s", f.rec.Text())
			}
		})
	}
}

// TC-1189-31: a key row added after validate and before read is counted, and
// the job refuses.
func TestRead_KeyAddedAfterValidateIsCounted(t *testing.T) {
	f := newFx(t)
	if err := f.step("validate"); err != nil {
		t.Fatal(err)
	}
	f.keys.n = 1
	err := f.step("read")
	if err == nil || err.Error() != errKeysPresent(1).Error() {
		t.Fatalf("read = %v, want %q", err, errKeysPresent(1))
	}
	f.m.Workflow().OnTerminal(context.Background(), jobID, false, err.Error())
	f.assertLetGo()
}

// TC-1189-35 (F-1189-13, F-1189-20): the swap waits for the provisioning after
// the store is ready, then reads the record, all before the write-back.
func TestSwap_WaitsForProvisioning(t *testing.T) {
	f := newFx(t)
	if err := f.run(context.Background()); err != nil {
		t.Fatal(err)
	}
	c := f.calls.list()
	ready := indexAfter(c, "wait_ready", -1)
	wait := indexAfter(c, "wait_provisioned", ready)
	rec := indexAfter(c, "provision_record", wait)
	write := indexAfter(c, "write apps/"+appA+"/db-pass", -1)
	if ready < 0 || wait < 0 || rec < 0 || write < rec {
		t.Fatalf("want wait_ready, wait_provisioned, provision_record, then the write-back: %v", c)
	}
}

// TC-1189-35 (F-1189-14, F-1189-20): any record but this boot's applied or
// unchanged with the author present, an unreadable record, or a failed wait
// fails the swap with errNotProvisioned, never errSwapFailed, logged as
// migrate_not_provisioned with the record's fields or the error; no entry is
// written back, and the old tree is put back.
func TestSwap_NotProvisionedPutsBack(t *testing.T) {
	present := func(outcome, author, boot string) osoutcome.Record {
		return osoutcome.Record{Outcome: outcome, BootID: boot, RunID: runBefore, Reason: "r.", Author: author}
	}
	for _, tc := range []struct {
		name  string
		set   func(*fx)
		attrs map[string]string
	}{
		{"failed", func(f *fx) { f.provAfter = present("failed", osoutcome.AuthorPresent, thisBoot) },
			map[string]string{"outcome": "failed", "author": "present", "boot_id": thisBoot}},
		{"author stale", func(f *fx) { f.provAfter = present("applied", osoutcome.AuthorStale, thisBoot) },
			map[string]string{"outcome": "applied", "author": "stale", "boot_id": thisBoot}},
		{"author absent", func(f *fx) { f.provAfter = present("applied", osoutcome.AuthorAbsent, thisBoot) },
			map[string]string{"author": "absent"}},
		{"author unknown", func(f *fx) { f.provAfter = present("unchanged", osoutcome.AuthorUnknown, thisBoot) },
			map[string]string{"outcome": "unchanged", "author": "-"}},
		{"another boot", func(f *fx) { f.provAfter = present("applied", osoutcome.AuthorPresent, otherBoot) },
			map[string]string{"boot_id": otherBoot}},
		{"unreadable record", func(f *fx) { f.provErrAfter = errBoom }, map[string]string{"err": errBoom.Error()}},
		{"wait fails", func(f *fx) { f.waitErr = errBoom }, map[string]string{"err": errBoom.Error()}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFx(t)
			tc.set(f)
			err := f.run(context.Background())
			if !errors.Is(err, errNotProvisioned) || errors.Is(err, errSwapFailed) {
				t.Fatalf("err = %v, want errNotProvisioned", err)
			}
			if err.Error() != "The secret store upgrade did not complete: the store restarted on its new layout, but its provisioning did not finish. Its existing data is kept and put back." {
				t.Errorf("sentence = %q", err)
			}
			if f.repo.writes != 0 || f.present(NameCommit) {
				t.Fatalf("%d entries written back, commit %t; want none", f.repo.writes, f.present(NameCommit))
			}
			if f.records.migrate.Outcome != outcomeRestored || f.present(NameAside) {
				t.Fatalf("record %q, aside %t; want the old tree put back", f.records.migrate.Outcome, f.present(NameAside))
			}
			for ref, want := range oldTree() {
				if got, _ := f.repo.value(ref); string(got) != string(want) {
					t.Errorf("%s = %q after the put-back", ref, got)
				}
			}
			f.assertLetGo()
			recs := f.rec.Matching(slog.LevelError, "provisioning did not finish")
			if len(recs) != 1 {
				t.Fatalf("want one migrate_not_provisioned record:\n%s", f.rec.Text())
			}
			want := map[string]string{"event": "secretstore.migrate_not_provisioned", "component": "secretstore", "job_id": jobID}
			for k, v := range tc.attrs {
				want[k] = v
			}
			for k, v := range want {
				if got, _ := logkittest.Attr(recs[0], k); got != v {
					t.Errorf("%s = %q, want %q", k, got, v)
				}
			}
		})
	}
}

// TC-1189-32: New refuses a nil TransitKeys and a nil WaitProvisioned, each
// on an otherwise complete Deps.
func TestNew_RefusesNilKeysAndWait(t *testing.T) {
	f := newFx(t)
	for name, clear := range map[string]func(*Deps){
		"TransitKeys":     func(d *Deps) { d.TransitKeys = nil },
		"WaitProvisioned": func(d *Deps) { d.WaitProvisioned = nil },
	} {
		d := f.m.d
		if _, err := New(d); err != nil {
			t.Fatalf("the complete Deps is refused: %v", err)
		}
		clear(&d)
		if m, err := New(d); err == nil || m != nil {
			t.Errorf("New with a nil %s = %v, %v; want a refusal", name, m, err)
		}
	}
}
