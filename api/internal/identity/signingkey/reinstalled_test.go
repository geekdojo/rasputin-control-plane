package signingkey

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
)

// The restore jobs the fake ledger answers: R0 is the one a record already
// names, R1 the newer restore a fallback recorded.
const (
	restoreR0 = "rb-r0"
	restoreR1 = "rb-r1"
)

// rsaGenerated is the baseline's generated RS256 key provider, which a
// restored realm holds again.
func rsaGenerated() *fcomp {
	return &fcomp{id: "k-rsa", name: "rsa-generated", providerID: "rsa-generated",
		cfg: map[string][]string{"priority": {"100"}, "algorithm": {"RS256"}}}
}

// ourRecord is a record naming the rig's own key K1.
func (r *rig) ourRecord(restore string) record {
	return record{Kid: r.ours.Kid, CertSHA256: r.ours.CertSHA256, Restore: restore}
}

// restoredRig is the realm put back from its pre-update copy: rsa-generated
// and no rasputin-signing, at migration level 0, beside rec, the record the
// trial left in rasputin.db. The ledger's newest restore is R1, and the
// component m0001's POST creates is c2.
func restoredRig(t *testing.T, rec func(r *rig) record) *rig {
	t.Helper()
	r := newRig(t)
	r.kc.comps = append(otherProviders(), rsaGenerated())
	r.kc.attrs = map[string]json.RawMessage{}
	r.kc.ids = []string{"c2"}
	r.settings.m[RecordKey] = rec(r).encode()
	r.restores.set(restoreR1, nil)
	return r
}

// run runs the wrapped migrations as job jobID.
func (r *rig) run(ctx context.Context, jobID string) ([]int, error) {
	return RunWrapped(ctx, r.k, r.kc, r.lock, r.log, jobID)
}

// mustRun runs the wrapped migrations and wants all three applied.
func (r *rig) mustRun(t *testing.T, jobID string) {
	t.Helper()
	ids, err := r.run(t.Context(), jobID)
	if err != nil || !slices.Equal(ids, []int{1, 2, 3}) {
		t.Fatalf("RunJob = %v, %v; want [1 2 3]", ids, err)
	}
}

// level is the realm's recorded migration level, "" when none.
func (r *rig) level(t *testing.T) string {
	t.Helper()
	r.kc.mu.Lock()
	defer r.kc.mu.Unlock()
	raw, ok := r.kc.attrs["rasputin.migrations"]
	if !ok {
		return ""
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		t.Fatal(err)
	}
	return s
}

// minted is the kid and certificate hash of the rasputin-signing component.
func (r *rig) minted(t *testing.T) (string, string) {
	t.Helper()
	c := r.kc.comp(ComponentName)
	if c == nil {
		t.Fatal("no rasputin-signing component")
	}
	blk, _ := pem.Decode([]byte(c.first("certificate")))
	if blk == nil {
		t.Fatal("the component's certificate is not PEM")
	}
	return c.first("kid"), CertHash(blk.Bytes)
}

// posts counts the component POSTs the fake answered.
func (r *rig) posts() int {
	n := 0
	for _, c := range r.kc.writes() {
		if c.method == http.MethodPost && c.path == base+"/components" {
			n++
		}
	}
	return n
}

func (r *rig) rerecorded() []slog.Record {
	var out []slog.Record
	for _, rec := range r.rec.Records() {
		if ev, _ := logkittest.Attr(rec, "event"); ev == "identity.signing_key.rerecorded" {
			out = append(out, rec)
		}
	}
	return out
}

// wantChanged wants the exact alert and the newest identity.signing_key.changed
// ERROR naming expected and active.
func wantChanged(t *testing.T, r *rig, expected, active string) {
	t.Helper()
	wantAlert(t, r)
	recs := r.rec.Matching(slog.LevelError, "not the one Rasputin recorded")
	if len(recs) == 0 {
		t.Fatalf("no identity.signing_key.changed ERROR:\n%s", r.rec.Text())
	}
	last := recs[len(recs)-1]
	if got, _ := logkittest.Attr(last, "expected_kid"); got != expected {
		t.Errorf("expected_kid %q, want %q", got, expected)
	}
	if active != "" {
		if got, _ := logkittest.Attr(last, "active_kid"); got != active {
			t.Errorf("active_kid %q, want %q", got, active)
		}
	}
}

// TC-1033-46: after a restore, the key the wrapped m0001 mints is recorded
// in place of the stale one, with one WARN, and the next Check passes.
func TestReinstalled_TC1033_46_RerecordsAfterRestore(t *testing.T) {
	for name, restore := range map[string]string{"legacy record": "", "record naming R0": restoreR0} {
		t.Run(name, func(t *testing.T) {
			r := restoredRig(t, func(r *rig) record { return r.ourRecord(restore) })
			r.mustRun(t, "J")
			if r.settings.sets != 1 {
				t.Fatalf("%d Sets, want 1", r.settings.sets)
			}
			kid, hash := r.minted(t)
			if kid == r.ours.Kid || r.kc.comp(ComponentName).id != "c2" {
				t.Fatalf("m0001 did not mint a new key as c2: kid %s id %s", kid, r.kc.comp(ComponentName).id)
			}
			want := record{Kid: kid, CertSHA256: hash, Reimport: []string{}, Restore: restoreR1}.encode()
			if got := r.settings.m[RecordKey]; got != want {
				t.Errorf("record %s, want %s", got, want)
			}
			warns := r.rerecorded()
			if len(warns) != 1 || warns[0].Level != slog.LevelWarn {
				t.Fatalf("rerecorded lines:\n%s", r.rec.Text())
			}
			for f, v := range map[string]string{"component": "identity", "job_id": "J", "old_kid": r.ours.Kid, "new_kid": kid, "restore_job": restoreR1} {
				if got, _ := logkittest.Attr(warns[0], f); got != v {
					t.Errorf("%s = %q, want %q", f, got, v)
				}
			}
			// The runner records m0001 after the re-record.
			at := map[string]int{}
			for i, rec := range r.rec.Records() {
				ev, _ := logkittest.Attr(rec, "event")
				if id, _ := logkittest.Attr(rec, "migration_id"); ev == "identity.migrate.applied" && id == "1" {
					at["applied"] = i
				}
				if ev == "identity.signing_key.rerecorded" {
					at["rerecorded"] = i
				}
			}
			if a, ok := at["applied"]; !ok || a < at["rerecorded"] || r.level(t) != "3" {
				t.Errorf("m0001 recorded at %v, level %q:\n%s", at, r.level(t), r.rec.Text())
			}
			sets := r.settings.sets
			r.check(t)
			if r.alerted() || r.settings.sets != sets {
				t.Errorf("the next Check: alerts %v, %d Sets", r.k.Alerts(t.Context(), testNow), r.settings.sets-sets)
			}
		})
	}
}

// TC-1033-47: a rotation's pending device survives the re-record, holds the
// alert, and clears it once deleted.
func TestReinstalled_TC1033_47_KeepsPendingDevices(t *testing.T) {
	r := restoredRig(t, func(r *rig) record {
		rec := r.ourRecord(restoreR0)
		rec.Reimport = []string{"dev-a"}
		return rec
	})
	r.kc.clients = []fclient{{ClientID: "dev-a", Name: "A", Protocol: "saml"}}
	r.mustRun(t, "J")
	if rec := r.record(t); !slices.Equal(rec.Reimport, []string{"dev-a"}) || rec.Restore != restoreR1 {
		t.Fatalf("record %+v, want reimport [dev-a] and restore R1", rec)
	}
	r.check(t)
	if !r.alerted() {
		t.Fatal("no alert while dev-a still waits")
	}
	r.kc.clients = nil
	r.check(t)
	if r.alerted() {
		t.Error("the alert holds after dev-a was deleted")
	}
}

// fakeApply is an apply that does what m0001 does against the fake: it
// POSTs a minted rasputin-signing as component c2, with edit applied, and
// deletes rsa-generated. It reports what posted returns for that component.
func fakeApply(t *testing.T, r *rig, edit func(c *fcomp), posted func(c *fcomp, m Material) []Posted) func(context.Context) ([]Posted, error) {
	return func(ctx context.Context) ([]Posted, error) {
		m := mint(t)
		c := signingComp("c2", ComponentName, ProviderID, m)
		edit(c)
		r.kc.mu.Lock()
		r.kc.comps = append(slices.DeleteFunc(r.kc.comps, func(c *fcomp) bool { return c.name == "rsa-generated" }), c)
		r.kc.mu.Unlock()
		return posted(c, m), nil
	}
}

func postedAs(c *fcomp, m Material) []Posted {
	return []Posted{{ID: c.id, Kid: c.first("kid"), CertSHA256: m.CertSHA256}}
}

// TC-1033-48: Reinstalled writes nothing when any one condition fails, and
// the next Check raises the exact alert.
func TestReinstalled_TC1033_48_ConditionFails(t *testing.T) {
	keep := func(*fcomp) {}
	rows := []struct {
		name  string
		setup func(t *testing.T, r *rig)
		// apply, when set, is called in place of the wrapped m0001.
		apply func(t *testing.T, r *rig) func(context.Context) ([]Posted, error)
	}{
		{name: "R is empty", setup: func(t *testing.T, r *rig) { r.restores.set("", nil) }},
		{name: "R equals the record's restore", setup: func(t *testing.T, r *rig) { r.settings.m[RecordKey] = r.ourRecord(restoreR1).encode() }},
		{name: "the record carries the mismatch mark", setup: func(t *testing.T, r *rig) {
			rec := r.ourRecord(restoreR0)
			rec.Mismatch = true
			r.settings.m[RecordKey] = rec.encode()
		}},
		{name: "apply reports two created ids", apply: func(t *testing.T, r *rig) func(context.Context) ([]Posted, error) {
			return fakeApply(t, r, keep, func(c *fcomp, m Material) []Posted {
				return append(postedAs(c, m), Posted{ID: "c3", Kid: c.first("kid"), CertSHA256: m.CertSHA256})
			})
		}},
		{name: "two enabled RS256 keys", setup: func(t *testing.T, r *rig) {
			r.kc.comps = append(r.kc.comps, signingComp("k-two", "other-rs256", ProviderID, mint(t)))
		}},
		{name: "a fallback-* component exists", setup: func(t *testing.T, r *rig) {
			r.kc.comps = append(r.kc.comps, &fcomp{id: "k-fb", name: "fallback-HS256", providerID: "hmac-generated",
				cfg: map[string][]string{"algorithm": {"HS256"}}})
		}},
		{name: "the component's name is not rasputin-signing", apply: func(t *testing.T, r *rig) func(context.Context) ([]Posted, error) {
			return fakeApply(t, r, func(c *fcomp) { c.name = "rasputin-signing-x" }, postedAs)
		}},
		{name: "the providerId is not rsa", apply: func(t *testing.T, r *rig) func(context.Context) ([]Posted, error) {
			return fakeApply(t, r, func(c *fcomp) { c.providerID = "rsa-imported" }, postedAs)
		}},
		{name: "the kid lacks the rasputin- prefix", apply: func(t *testing.T, r *rig) func(context.Context) ([]Posted, error) {
			return fakeApply(t, r, func(c *fcomp) { c.cfg["kid"] = []string{"plain-kid"} }, postedAs)
		}},
		{name: "the record is malformed", setup: func(t *testing.T, r *rig) { r.settings.m[RecordKey] = "{" }},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			r := restoredRig(t, func(r *rig) record { return r.ourRecord(restoreR0) })
			if row.setup != nil {
				row.setup(t, r)
			}
			if row.apply != nil {
				if err := r.k.Reinstalled(t.Context(), "J", row.apply(t, r)); err != nil {
					t.Fatal(err)
				}
			} else {
				r.mustRun(t, "J")
			}
			if r.settings.sets != 0 || len(r.rerecorded()) != 0 {
				t.Fatalf("Reinstalled made %d Sets:\n%s", r.settings.sets, r.rec.Text())
			}
			r.check(t)
			wantAlert(t, r)
		})
	}

	t.Run("an absent record", func(t *testing.T) {
		r := restoredRig(t, func(r *rig) record { return record{} })
		r.settings.m[RecordKey] = ""
		r.mustRun(t, "J")
		if r.settings.sets != 0 {
			t.Fatalf("Reinstalled made %d Sets", r.settings.sets)
		}
		r.check(t)
		kid, hash := r.minted(t)
		if rec := r.record(t); rec.Kid != kid || rec.CertSHA256 != hash || r.alerted() {
			t.Errorf("Check's absent path: record %+v, alerted %v", rec, r.alerted())
		}
	})
	t.Run("a record that matches the realm", func(t *testing.T) {
		r := newRig(t)
		r.settings.m[RecordKey] = r.ourRecord(restoreR0).encode()
		r.restores.set(restoreR1, nil)
		apply := func(context.Context) ([]Posted, error) {
			return []Posted{{ID: "k-ours", Kid: r.ours.Kid, CertSHA256: r.ours.CertSHA256}}, nil
		}
		if err := r.k.Reinstalled(t.Context(), "J", apply); err != nil || r.settings.sets != 0 {
			t.Errorf("Reinstalled = %v with %d Sets, want no Set", err, r.settings.sets)
		}
	})
}

// TC-1033-49: a rasputin-signing that exists before m0001 runs is never
// adopted: m0001 makes no POST, and the alert names it.
func TestReinstalled_TC1033_49_PreexistingKeyNotAdopted(t *testing.T) {
	for name, attrs := range map[string]map[string]json.RawMessage{
		"planted before the retry":                  {},
		"restored with rasputin.migrations reset 0": {"rasputin.migrations": json.RawMessage(`"0"`)},
	} {
		t.Run(name, func(t *testing.T) {
			r := restoredRig(t, func(r *rig) record { return r.ourRecord(restoreR0) })
			kx := mint(t)
			r.kc.comps = append(r.kc.comps, signingComp("k-x", ComponentName, ProviderID, kx))
			r.kc.attrs = attrs
			r.mustRun(t, "J")
			if r.posts() != 0 || r.settings.sets != 0 {
				t.Fatalf("%d POSTs, %d Sets; want none", r.posts(), r.settings.sets)
			}
			r.check(t)
			wantChanged(t, r, r.ours.Kid, kx.Kid)
		})
	}
}

// TC-1033-50: Reinstalled's own failures leave the record, log one ERROR,
// and let the migrations finish; m0001's own failure is returned unchanged;
// Reinstalled runs under the runner's hold of the realm lock.
func TestReinstalled_TC1033_50_FailsClosed(t *testing.T) {
	down := errors.New("down")
	rows := []struct {
		read        string
		break_, fix func(r *rig)
	}{
		{"record", func(r *rig) { r.settings.getErr = down }, func(r *rig) { r.settings.getErr = nil }},
		{"restore", func(r *rig) { r.restores.set(restoreR1, down) }, func(r *rig) { r.restores.set(restoreR1, nil) }},
		{"realm", func(r *rig) { r.kc.fail["GET "+base+"/keys"] = down }, func(r *rig) { delete(r.kc.fail, "GET "+base+"/keys") }},
		{"write", func(r *rig) { r.settings.setErr = down }, func(r *rig) { r.settings.setErr = nil }},
	}
	for _, row := range rows {
		t.Run(row.read, func(t *testing.T) {
			r := restoredRig(t, func(r *rig) record { return r.ourRecord(restoreR0) })
			before := r.settings.m[RecordKey]
			row.break_(r)
			r.mustRun(t, "J")
			row.fix(r)
			if r.settings.m[RecordKey] != before || r.level(t) != "3" {
				t.Fatalf("record %s, level %q", r.settings.m[RecordKey], r.level(t))
			}
			errs := r.rec.Matching(slog.LevelError, "could not be checked against its record")
			if len(errs) != 1 {
				t.Fatalf("ERRORs:\n%s", r.rec.Text())
			}
			for f, v := range map[string]string{"component": "identity", "event": "identity.signing_key.rerecord_failed",
				"job_id": "J", "read": row.read, "err": "down"} {
				if got, _ := logkittest.Attr(errs[0], f); !strings.Contains(got, v) {
					t.Errorf("%s = %q, want %q", f, got, v)
				}
			}
			r.check(t)
			wantAlert(t, r)
			posts := r.posts()
			if ids, err := r.run(t.Context(), "J2"); err != nil || len(ids) != 0 || r.posts() != posts {
				t.Errorf("the second run: %v, %v, %d POSTs", ids, err, r.posts()-posts)
			}
			r.check(t)
			wantAlert(t, r)
		})
	}

	t.Run("m0001 fails after its POST", func(t *testing.T) {
		r := restoredRig(t, func(r *rig) record { return r.ourRecord(restoreR0) })
		r.kc.fail["DELETE "+base+"/components/k-rsa"] = down
		gets := r.settings.gets
		ids, err := r.run(t.Context(), "J")
		if err == nil || err.Error() != "A sign-in realm migration failed; the realm stays at the last migration that succeeded." || len(ids) != 0 {
			t.Fatalf("RunJob = %v, %v; want errApply", ids, err)
		}
		if r.settings.gets != gets || r.restores.calls != 0 || r.settings.sets != 0 || r.level(t) != "" {
			t.Errorf("%d record reads, %d restore reads, %d Sets, level %q; want none", r.settings.gets-gets, r.restores.calls, r.settings.sets, r.level(t))
		}
	})

	t.Run("the realm lock is held", func(t *testing.T) {
		r := restoredRig(t, func(r *rig) record { return r.ourRecord(restoreR0) })
		tried, got := false, false
		r.kc.hook = func(f *fakeKC, method, path string) {
			if method == http.MethodGet && path == base+"/keys" && !tried {
				tried = true
				if got = r.lock.TryLock(); got {
					r.lock.Unlock()
				}
			}
		}
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		if _, err := r.run(ctx, "J"); err != nil {
			t.Fatal(err)
		}
		if !tried || got {
			t.Errorf("TryLock during Reinstalled's realm read: tried %v, acquired %v", tried, got)
		}
	})
}

// TC-1033-51: every Check on a record that reads keeps the newest restore
// and the mismatch mark up to date, and never changes kid, hash or devices
// on a mismatch.
func TestCheck_TC1033_51_RestoreAndMark(t *testing.T) {
	differ := func(t *testing.T, r *rig) { r.kc.comp(ComponentName).cfg["kid"] = []string{"rasputin-other"} }
	same := func(*testing.T, *rig) {}
	for _, c := range []struct {
		name      string
		restore   string
		marked    bool
		realm     func(*testing.T, *rig)
		alert     bool
		sets      int
		wantRest  string
		wantMark  bool
		legacyRec bool
	}{
		{name: "passing, unmarked, R0", restore: restoreR0, realm: same, sets: 1, wantRest: restoreR1},
		{name: "passing, unmarked, R1", restore: restoreR1, realm: same, sets: 0, wantRest: restoreR1},
		{name: "passing, marked, R1", restore: restoreR1, marked: true, realm: same, sets: 1, wantRest: restoreR1},
		{name: "mismatch, unmarked, R0", restore: restoreR0, realm: differ, alert: true, sets: 1, wantRest: restoreR1, wantMark: true},
		{name: "mismatch, marked, R1", restore: restoreR1, marked: true, realm: differ, alert: true, sets: 0, wantRest: restoreR1, wantMark: true},
		{name: "legacy record, mismatch", realm: differ, alert: true, sets: 1, wantRest: restoreR1, wantMark: true, legacyRec: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			rec := r.ourRecord(c.restore)
			rec.Mismatch = c.marked
			if c.legacyRec {
				rec = record{Kid: r.ours.Kid, CertSHA256: r.ours.CertSHA256}
			}
			r.settings.m[RecordKey] = rec.encode()
			r.restores.set(restoreR1, nil)
			c.realm(t, r)
			r.check(t)
			if r.alerted() != c.alert || r.settings.sets != c.sets {
				t.Fatalf("alerted %v with %d Sets, want %v with %d", r.alerted(), r.settings.sets, c.alert, c.sets)
			}
			got := r.record(t)
			if got.Kid != r.ours.Kid || got.CertSHA256 != r.ours.CertSHA256 || len(got.Reimport) != 0 ||
				got.Restore != c.wantRest || got.Mismatch != c.wantMark {
				t.Errorf("record %+v, want restore %s mark %v and kid, hash, devices unchanged", got, c.wantRest, c.wantMark)
			}
		})
	}
	t.Run("absent record, adoptable realm", func(t *testing.T) {
		r := newRig(t)
		r.settings.m[RecordKey] = ""
		r.restores.set(restoreR1, nil)
		r.check(t)
		if got := r.record(t); got.Kid != r.ours.Kid || got.Restore != restoreR1 || got.Mismatch {
			t.Errorf("adopted record %+v", got)
		}
	})
	// The restore ledger cannot be read: Check still compares (F-1033-45).
	locked := errors.New("ledger locked")
	failingCheck := func(t *testing.T, r *rig) {
		t.Helper()
		sets := r.settings.sets
		r.restores.set("", locked)
		if err := r.k.Check(t.Context(), "j"); !errors.Is(err, locked) {
			t.Fatalf("Check = %v, want the ledger's error", err)
		}
		if r.settings.sets != sets {
			t.Errorf("%d Sets, want none", r.settings.sets-sets)
		}
	}
	t.Run("LatestRestore fails, realm matches the record", func(t *testing.T) {
		for _, raised := range []bool{false, true} {
			r := newRig(t)
			r.settings.m[RecordKey] = r.ourRecord(restoreR0).encode()
			r.restores.set(restoreR1, nil)
			if raised {
				// The alert stands from a mismatch, then the key is put back.
				ours := r.kc.comp(ComponentName)
				kid := ours.cfg["kid"]
				differ(t, r)
				r.check(t)
				ours.cfg["kid"] = kid
			}
			failingCheck(t, r)
			if r.alerted() != raised {
				t.Errorf("raised before %v: alerted %v, want the alert as it was", raised, r.alerted())
			}
		}
	})
	t.Run("LatestRestore fails, realm differs from the record", func(t *testing.T) {
		for name, edit := range map[string]func(*testing.T, *rig){
			"a swapped key": differ,
			"a deleted key": func(t *testing.T, r *rig) {
				r.kc.comps = slices.DeleteFunc(r.kc.comps, func(c *fcomp) bool { return c.name == ComponentName })
			},
		} {
			t.Run(name, func(t *testing.T) {
				r := newRig(t)
				r.settings.m[RecordKey] = r.ourRecord(restoreR0).encode()
				edit(t, r)
				failingCheck(t, r)
				wantChanged(t, r, r.ours.Kid, "")
				if got := r.record(t); got.Restore != restoreR0 || got.Mismatch {
					t.Errorf("record %+v, want it as it was", got)
				}
			})
		}
	})
	t.Run("LatestRestore fails, absent record, adoptable realm", func(t *testing.T) {
		r := newRig(t)
		r.settings.m[RecordKey] = ""
		failingCheck(t, r)
		if r.settings.m[RecordKey] != "" || r.alerted() {
			t.Errorf("record %q, alerted %v; want nothing adopted and no alert", r.settings.m[RecordKey], r.alerted())
		}
	})
}

// TC-1033-52: every writer keeps the fields it does not own.
func TestWriters_TC1033_52_KeepFields(t *testing.T) {
	marked := func(t *testing.T) *rig {
		r := newRig(t)
		r.kc.clients = []fclient{{ClientID: "dev-a", Name: "A", Protocol: "saml"}}
		r.settings.m[RecordKey] = record{Kid: "rasputin-old", CertSHA256: "old-hash", Reimport: []string{"dev-a"}, Restore: restoreR1, Mismatch: true}.encode()
		r.restores.set(restoreR1, nil)
		return r
	}
	t.Run("AcknowledgeJob", func(t *testing.T) {
		r := marked(t)
		if err := r.k.AcknowledgeJob(t.Context(), "ja", "dev-a"); err != nil {
			t.Fatal(err)
		}
		if len(r.settings.vals) == 0 {
			t.Fatal("no Set")
		}
		first, _ := parseRecord(r.settings.vals[0])
		want := record{Kid: "rasputin-old", CertSHA256: "old-hash", Reimport: []string{}, Restore: restoreR1, Mismatch: true}
		if first.encode() != want.encode() {
			t.Errorf("the acknowledgement's Set %+v, want %+v", first, want)
		}
		if got := r.record(t); !got.Mismatch || !r.alerted() {
			t.Errorf("after its Check: record %+v, alerted %v; want the mark kept", got, r.alerted())
		}
	})
	t.Run("RotateJob", func(t *testing.T) {
		r := marked(t)
		r.restores.set("rb-r2", nil)
		tok := r.token(t)
		// A restore that lands after the POST is not the one recorded.
		r.kc.hook = func(f *fakeKC, method, path string) {
			if method == http.MethodPost {
				r.restores.set("rb-r3", nil)
			}
		}
		res, err := r.k.RotateJob(t.Context(), "jr", tok)
		if err != nil {
			t.Fatal(err)
		}
		got := r.record(t)
		if got.Kid != res.Kid || got.Restore != "rb-r2" || got.Mismatch || !slices.Equal(got.Reimport, []string{"dev-a"}) {
			t.Errorf("rotated record %+v, want kid %s, restore rb-r2, mark clear", got, res.Kid)
		}
	})
	t.Run("RotateJob with LatestRestore failing", func(t *testing.T) {
		r := marked(t)
		tok := r.token(t)
		r.restores.set("", errors.New("ledger locked"))
		if _, err := r.k.RotateJob(t.Context(), "jr", tok); !errors.Is(err, errRead) {
			t.Fatalf("RotateJob = %v, want errRead", err)
		}
		if len(r.kc.writes()) != 0 || r.settings.sets != 0 {
			t.Errorf("writes %v, %d Sets; want none", r.kc.writes(), r.settings.sets)
		}
	})
	t.Run("Check's shrink of reimport", func(t *testing.T) {
		r := newRig(t)
		r.kc.clients = []fclient{{ClientID: "dev-a", Protocol: "saml"}}
		rec := r.ourRecord(restoreR1)
		rec.Reimport = []string{"dev-a", "dev-b"}
		r.settings.m[RecordKey] = rec.encode()
		r.restores.set(restoreR1, nil)
		r.check(t)
		if got := r.record(t); !slices.Equal(got.Reimport, []string{"dev-a"}) || got.Restore != restoreR1 || got.Mismatch {
			t.Errorf("record %+v", got)
		}
	})
}

// TC-1033-53: after a re-record, a reset and a deletion with no new restore
// still alert.
func TestReinstalled_TC1033_53_ResetAndDeleteAlert(t *testing.T) {
	r := restoredRig(t, func(r *rig) record { return r.ourRecord(restoreR0) })
	r.mustRun(t, "J")
	k2, _ := r.minted(t)
	r.kc.attrs = map[string]json.RawMessage{}
	r.kc.comps = slices.DeleteFunc(r.kc.comps, func(c *fcomp) bool { return c.name == ComponentName })
	r.kc.ids = []string{"c3"}
	sets := r.settings.sets
	r.mustRun(t, "J2")
	if r.settings.sets != sets || r.posts() != 2 {
		t.Fatalf("%d Sets, %d POSTs; want no Set and m0001's second mint", r.settings.sets-sets, r.posts())
	}
	r.check(t)
	wantChanged(t, r, k2, "")
}

// TC-1033-58: the record's format.
func TestRecord_TC1033_58_Format(t *testing.T) {
	legacy := `{"kid":"rasputin-a","certSha256":"h","reimport":[]}`
	r, st := parseRecord(legacy)
	if st != recordOK || r.Restore != "" || r.Mismatch {
		t.Errorf("legacy parses as %+v %s", r, st)
	}
	if got := r.encode(); got != legacy {
		t.Errorf("an empty restore and a clear mark encode as %s, want %s", got, legacy)
	}
	full := record{Kid: "rasputin-a", CertSHA256: "h", Reimport: []string{"d"}, Restore: restoreR1, Mismatch: true}
	back, st := parseRecord(full.encode())
	if st != recordOK || back.encode() != full.encode() || !back.Mismatch || back.Restore != restoreR1 {
		t.Errorf("round trip %+v %s from %s", back, st, full.encode())
	}
	if _, st := parseRecord(`{"kid":"rasputin-a","certSha256":"h","reimport":[],"other":1}`); st != recordMalformed {
		t.Errorf("an unknown field reads %s, want malformed", st)
	}
}

// TC-1033-64: a component swapped during the retry's migrate step is not
// adopted, under a new id or (F-1033-39) under m0001's own id.
func TestReinstalled_TC1033_64_SwapNotAdopted(t *testing.T) {
	onKeys := func(r *rig, fn func(f *fakeKC)) {
		done := false
		r.kc.hook = func(f *fakeKC, method, path string) {
			if method == http.MethodGet && path == base+"/keys" && !done && r.posts0() > 0 {
				done = true
				fn(f)
			}
		}
	}
	for _, c := range []struct {
		name  string
		setup func(t *testing.T, r *rig)
		// noPost is case (a): m0001 sees the planted key and makes no POST.
		noPost bool
	}{
		{name: "(a) a component created during m0001's list", noPost: true, setup: func(t *testing.T, r *rig) {
			done := false
			r.kc.hook = func(f *fakeKC, method, path string) {
				if method == http.MethodGet && path == compsPath && !done {
					done = true
					f.comps = append(f.comps, signingComp("k-p", ComponentName, ProviderID, mint(t)))
				}
			}
		}},
		{name: "(b) c2 replaced by a new id", setup: func(t *testing.T, r *rig) {
			kp := mint(t)
			onKeys(r, func(f *fakeKC) {
				f.comps = slices.DeleteFunc(f.comps, func(c *fcomp) bool { return c.id == "c2" })
				f.comps = append(f.comps, signingComp("cp", ComponentName, ProviderID, kp))
			})
		}},
		{name: "(b′) c2's own key moved to a new id", setup: func(t *testing.T, r *rig) {
			// The kid and hash still match the POST, so only the id rule refuses it.
			onKeys(r, func(f *fakeKC) {
				for _, c := range f.comps {
					if c.id == "c2" {
						c.id = "cp"
					}
				}
			})
		}},
		{name: "(c) the POST answers with no Location", setup: func(t *testing.T, r *rig) { r.kc.noLocation = true }},
		{name: "(d) c2 keeps its id but carries another key", setup: func(t *testing.T, r *rig) {
			kp := mint(t)
			onKeys(r, func(f *fakeKC) {
				for _, c := range f.comps {
					if c.id == "c2" {
						*c = *signingComp("c2", ComponentName, ProviderID, kp)
					}
				}
			})
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := restoredRig(t, func(r *rig) record { return r.ourRecord(restoreR0) })
			c.setup(t, r)
			r.mustRun(t, "J")
			if r.settings.sets != 0 || len(r.rerecorded()) != 0 {
				t.Fatalf("Reinstalled made %d Sets:\n%s", r.settings.sets, r.rec.Text())
			}
			if c.noPost && r.posts() != 0 {
				t.Fatalf("m0001 made %d POSTs beside the planted key, want none", r.posts())
			}
			r.kc.hook = nil
			r.check(t)
			wantChanged(t, r, r.ours.Kid, "")
		})
	}
}

// posts0 is posts for a hook, which runs under kc.mu.
func (r *rig) posts0() int {
	n := 0
	for _, c := range r.kc.calls {
		if c.method == http.MethodPost && c.path == base+"/components" {
			n++
		}
	}
	return n
}

// TC-1033-65: a key changed on the trial marks the record, so the restore
// that erases it and the retry's new key still alert; a passing Check in
// between clears the mark, and the retry then re-records.
func TestReinstalled_TC1033_65_MarkedRecordRefused(t *testing.T) {
	restore := func(r *rig) {
		r.kc.comps = append(otherProviders(), rsaGenerated())
		r.kc.attrs = map[string]json.RawMessage{}
		r.kc.ids = []string{"c2"}
		r.restores.set(restoreR1, nil)
	}
	for _, control := range []bool{false, true} {
		name := "changed on the trial"
		if control {
			name = "control: put back before the restore"
		}
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			r.settings.m[RecordKey] = r.ourRecord(restoreR0).encode()
			r.restores.set(restoreR0, nil)
			ours := r.kc.comp(ComponentName)
			saved := *ours
			*ours = *signingComp("k-ours", ComponentName, ProviderID, mint(t))
			r.check(t)
			wantAlert(t, r)
			if got := r.record(t); !got.Mismatch || got.Kid != r.ours.Kid || got.CertSHA256 != r.ours.CertSHA256 || len(got.Reimport) != 0 {
				t.Fatalf("after the mismatch: record %+v", got)
			}
			if control {
				*ours = saved
				r.check(t)
				if got := r.record(t); got.Mismatch || r.alerted() {
					t.Fatalf("after a passing Check: record %+v, alerted %v", got, r.alerted())
				}
			}
			restore(r)
			sets := r.settings.sets
			r.mustRun(t, "J")
			if control {
				kid, _ := r.minted(t)
				if r.settings.sets != sets+1 || r.record(t).Kid != kid || len(r.rerecorded()) != 1 {
					t.Fatalf("the control did not re-record: %+v", r.record(t))
				}
				return
			}
			if r.settings.sets != sets || len(r.rerecorded()) != 0 {
				t.Fatalf("a marked record was re-recorded:\n%s", r.rec.Text())
			}
			r.check(t)
			wantChanged(t, r, r.ours.Kid, "")
		})
	}
}
