package signingkey

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"testing"

	idclient "github.com/geekdojo/rasputin-control-plane/api/internal/identity/client"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
	"github.com/geekdojo/rasputin-control-plane/proto"
)

func TestNew_RefusesIncompleteDeps(t *testing.T) {
	r := newRig(t)
	full := r.k.d
	for name, edit := range map[string]func(*Deps){
		"Admin": func(d *Deps) { d.Admin = nil }, "Settings": func(d *Deps) { d.Settings = nil },
		"Restores": func(d *Deps) { d.Restores = nil }, // TC-1033-57
		"Lock":     func(d *Deps) { d.Lock = nil }, "Rand": func(d *Deps) { d.Rand = nil },
		"Now": func(d *Deps) { d.Now = nil }, "Log": func(d *Deps) { d.Log = nil }, "Realm": func(d *Deps) { d.Realm = "" },
	} {
		d := full
		edit(&d)
		if _, err := New(d); err == nil {
			t.Errorf("New accepted a missing %s", name)
		}
	}
}

// wantAlert checks the one raised alert's fields.
func wantAlert(t *testing.T, r *rig) {
	t.Helper()
	a := r.k.Alerts(t.Context(), testNow)
	const text = "The sign-in signing key changed. Network devices that use Rasputin sign-in will refuse it until their settings are updated."
	if len(a) != 1 || a[0].ID != "identity:signing-key-changed" || a[0].Severity != proto.AlertCrit || a[0].Source != proto.AlertSourceSecurity ||
		a[0].RelatedKind != "accounts" || a[0].Title != text || a[0].Detail != text {
		t.Fatalf("alerts %+v, want the signing-key alert", a)
	}
}

// TC-1033-12: a matching realm passes with no write and no alert.
func TestCheck_TC1033_12_Matching(t *testing.T) {
	r := newRig(t)
	r.kc.clients = []fclient{{ClientID: "rasputin-mesh", Protocol: "openid-connect", Secret: "sekrit"}}
	r.check(t)
	if r.alerted() || r.settings.sets != 0 || len(r.kc.writes()) != 0 {
		t.Errorf("alerts %v, %d sets, writes %v; want none", r.k.Alerts(t.Context(), testNow), r.settings.sets, r.kc.writes())
	}
	// A client's secret is never decoded: the clients are read for three
	// fields only, so nothing the Keeper holds or logs carries it.
	if strings.Contains(r.rec.Text(), "sekrit") {
		t.Error("a client secret reached the log")
	}
}

// TC-1033-13: each kind of change raises the exact alert, logs one ERROR
// with its fields, and leaves the record's kid, hash and devices as they were.
func TestCheck_TC1033_13_EachChangeAlerts(t *testing.T) {
	for _, c := range []struct {
		name string
		edit func(t *testing.T, r *rig)
	}{
		{"the active kid differs", func(t *testing.T, r *rig) { r.kc.comp(ComponentName).cfg["kid"] = []string{"rasputin-other"} }},
		{"the certificate differs", func(t *testing.T, r *rig) {
			r.kc.comp(ComponentName).cfg["certificate"] = []string{mint(t).CertPEM}
		}},
		{"no active RS256 key", func(t *testing.T, r *rig) {
			r.kc.comps = slices.DeleteFunc(r.kc.comps, func(c *fcomp) bool { return c.name == ComponentName })
		}},
		{"the only enabled key is passive", func(t *testing.T, r *rig) { r.kc.comp(ComponentName).cfg["active"] = []string{"false"} }},
		{"a fallback-RS256 exists", func(t *testing.T, r *rig) {
			r.kc.comps = append(r.kc.comps, &fcomp{id: "k-fb", name: "fallback-RS256", providerID: "rsa-generated",
				cfg: map[string][]string{"algorithm": {"HS256"}}})
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			before := r.settings.m[RecordKey]
			c.edit(t, r)
			r.check(t)
			wantAlert(t, r)
			recs := r.rec.Matching(slog.LevelError, "not the one Rasputin recorded")
			if len(recs) != 1 {
				t.Fatalf("records:\n%s", r.rec.Text())
			}
			for _, f := range []string{"event", "job_id", "expected_kid", "active_kid", "enabled_rs256", "cert_matches", "fallback_providers"} {
				if _, ok := logkittest.Attr(recs[0], f); !ok {
					t.Errorf("the ERROR has no %s", f)
				}
			}
			if ev, _ := logkittest.Attr(recs[0], "event"); ev != "identity.signing_key.changed" {
				t.Errorf("event %q", ev)
			}
			// F-1033-33, F-1033-37: on a mismatch only the newest restore and
			// the mismatch mark may change; kid, hash and devices stay.
			was, _ := parseRecord(before)
			now := r.record(t)
			if now.Kid != was.Kid || now.CertSHA256 != was.CertSHA256 || !slices.Equal(now.Reimport, was.Reimport) {
				t.Errorf("the record changed from %s to %s", before, r.settings.m[RecordKey])
			}
		})
	}
}

// TC-1033-14: a second enabled RS256 key at equal priority alerts whichever
// of the two is active, and the log counts 2.
func TestCheck_TC1033_14_TwoEnabledKeysAlert(t *testing.T) {
	for _, secondFirst := range []bool{false, true} {
		r := newRig(t)
		second := signingComp("k-second", "rasputin-signing-2", ProviderID, mint(t))
		if secondFirst {
			r.kc.comps = append([]*fcomp{second}, r.kc.comps...)
		} else {
			r.kc.comps = append(r.kc.comps, second)
		}
		r.check(t)
		wantAlert(t, r)
		recs := r.rec.Matching(slog.LevelError, "not the one Rasputin recorded")
		if n, _ := logkittest.Attr(recs[0], "enabled_rs256"); n != "2" {
			t.Errorf("enabled_rs256 = %s, want 2", n)
		}
		// Passive too.
		second.cfg["active"] = []string{"false"}
		r2 := r.keeper(t)
		if err := r2.Check(t.Context(), "j"); err != nil || len(r2.Alerts(t.Context(), testNow)) != 1 {
			t.Errorf("a passive second key: %v, alerts %v", err, r2.Alerts(t.Context(), testNow))
		}
	}
}

// TC-1033-15: each read failure returns an error and leaves the alert as it
// was, raised or not.
func TestCheck_TC1033_15_ReadFailures(t *testing.T) {
	down := &idclient.Error{Op: "admin", Kind: idclient.ErrUnreachable}
	for _, c := range []struct {
		name   string
		break_ func(r *rig)
	}{
		{"settings", func(r *rig) { r.settings.getErr = errors.New("db locked") }},
		{"keys", func(r *rig) { r.kc.fail["GET "+base+"/keys"] = down }},
		{"components", func(r *rig) { r.kc.fail["GET "+compsPath] = down }},
		{"clients", func(r *rig) { r.kc.fail["GET "+base+"/clients"] = down }},
	} {
		for _, raised := range []bool{false, true} {
			r := newRig(t)
			if raised {
				r.k.raise()
			}
			c.break_(r)
			if err := r.k.Check(t.Context(), "j"); err == nil {
				t.Errorf("%s: Check passed", c.name)
			}
			if r.alerted() != raised {
				t.Errorf("%s: alert %v after the failure, want %v", c.name, r.alerted(), raised)
			}
			if r.settings.sets != 0 {
				t.Errorf("%s: wrote the record", c.name)
			}
		}
	}
}

// TC-1033-16: an absent record with our single key records it; any other
// absent-record realm alerts and records nothing; a malformed record alerts
// and is not overwritten.
func TestCheck_TC1033_16_AbsentAndMalformedRecord(t *testing.T) {
	r := newRig(t)
	delete(r.settings.m, RecordKey)
	r.check(t)
	if r.alerted() || r.record(t).Kid != r.ours.Kid || r.record(t).CertSHA256 != r.ours.CertSHA256 {
		t.Errorf("absent record: alerts %v, record %q", r.k.Alerts(t.Context(), testNow), r.settings.m[RecordKey])
	}
	if n := len(r.rec.Matching(slog.LevelInfo, "was recorded")); n != 1 {
		t.Errorf("%d recorded INFOs:\n%s", n, r.rec.Text())
	}

	for _, c := range []struct {
		name string
		edit func(t *testing.T, r *rig)
	}{
		{"rsa-generated active", func(t *testing.T, r *rig) {
			c := r.kc.comp(ComponentName)
			c.name, c.providerID = "rsa-generated", "rsa-generated"
		}},
		{"a kid not ours", func(t *testing.T, r *rig) { r.kc.comp(ComponentName).cfg["kid"] = []string{"someone-else"} }},
		{"a second enabled key", func(t *testing.T, r *rig) {
			r.kc.comps = append(r.kc.comps, signingComp("k2", "other", ProviderID, mint(t)))
		}},
		{"a fallback", func(t *testing.T, r *rig) {
			r.kc.comps = append(r.kc.comps, &fcomp{id: "k-fb", name: "fallback-HS512", providerID: "hmac-generated", cfg: map[string][]string{}})
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			delete(r.settings.m, RecordKey)
			c.edit(t, r)
			r.check(t)
			wantAlert(t, r)
			if r.settings.sets != 0 {
				t.Errorf("recorded %q", r.settings.m[RecordKey])
			}
		})
	}

	r = newRig(t)
	r.settings.m[RecordKey] = `{"kid":`
	r.check(t)
	wantAlert(t, r)
	if r.settings.m[RecordKey] != `{"kid":` || r.settings.sets != 0 {
		t.Error("the malformed record was overwritten")
	}
}

// TC-1033-17: the devices to update hold the alert; the record shrinks as
// they go; the alert clears, with one INFO, when none remains.
func TestCheck_TC1033_17_ReimportHoldsAndClears(t *testing.T) {
	r := newRig(t)
	r.kc.clients = []fclient{{ClientID: "dev-a", Protocol: "saml"}, {ClientID: "dev-b", Protocol: "saml"}, {ClientID: "app", Protocol: "openid-connect"}}
	r.settings.m[RecordKey] = record{Kid: r.ours.Kid, CertSHA256: r.ours.CertSHA256, Reimport: []string{"dev-a", "dev-b"}}.encode()
	r.check(t)
	wantAlert(t, r)
	if r.settings.sets != 0 {
		t.Error("the record was rewritten with both devices present")
	}
	r.kc.clients = slices.DeleteFunc(r.kc.clients, func(c fclient) bool { return c.ClientID == "dev-b" })
	r.check(t)
	wantAlert(t, r)
	if got := r.record(t).Reimport; !slices.Equal(got, []string{"dev-a"}) {
		t.Errorf("reimport %v, want [dev-a]", got)
	}
	r.kc.clients = slices.DeleteFunc(r.kc.clients, func(c fclient) bool { return c.ClientID == "dev-a" })
	r.check(t)
	if r.alerted() {
		t.Error("the alert holds with no device left")
	}
	if got := r.record(t).Reimport; len(got) != 0 {
		t.Errorf("reimport %v, want []", got)
	}
	if n := len(r.rec.Matching(slog.LevelInfo, "recorded one again")); n != 1 {
		t.Errorf("%d restored INFOs:\n%s", n, r.rec.Text())
	}
}

// TC-1033-18: Confirm's sentences and token.
func TestConfirm_TC1033_18(t *testing.T) {
	r := newRig(t)
	r.kc.clients = []fclient{{ClientID: "dev-b", Name: "Switch", Protocol: "saml"}, {ClientID: "dev-a", Name: "", Protocol: "saml"}}
	for _, tok := range []string{"", "stale"} {
		c, err := r.k.Confirm(t.Context(), tok)
		if err != nil || c == nil {
			t.Fatalf("Confirm(%q) = %v, %v", tok, c, err)
		}
		want := "Rotating the sign-in signing key replaces it for good. Apps follow the new key on their own, but each network device that uses Rasputin sign-in refuses sign-ins until its certificate is imported again: 2 devices (dev-a, Switch)."
		if c.Sentence != want || c.Token == "" {
			t.Errorf("Confirm(%q) = %+v", tok, c)
		}
	}
	cur := r.token(t)
	if c, err := r.k.Confirm(t.Context(), cur); c != nil || err != nil {
		t.Errorf("the current token: %v, %v; want nil", c, err)
	}
	r.kc.clients = r.kc.clients[:1]
	c, _ := r.k.Confirm(t.Context(), cur)
	if c == nil || c.Token == cur || !strings.HasSuffix(c.Sentence, ": 1 device (Switch).") {
		t.Errorf("one device fewer: %+v", c)
	}
	r.kc.clients = nil
	c, _ = r.k.Confirm(t.Context(), "")
	if c == nil || c.Sentence != "Rotating the sign-in signing key replaces it for good. Apps follow the new key on their own. No network device uses Rasputin sign-in now." {
		t.Errorf("no devices: %+v", c)
	}
	noDevices := c.Token
	r.kc.comp(ComponentName).cfg["kid"] = []string{"rasputin-changed"}
	if r.token(t) == noDevices {
		t.Error("the token ignores the active kid")
	}
	r.kc.comp(ComponentName).cfg["kid"] = []string{r.ours.Kid}
	r.settings.m[RecordKey] = record{Kid: "rasputin-recorded-other", CertSHA256: "x"}.encode()
	if r.token(t) == noDevices {
		t.Error("the token ignores the record's kid")
	}
	delete(r.settings.m, RecordKey)
	if c, err := r.k.Confirm(t.Context(), ""); err != nil || c == nil || c.Token == "" {
		t.Errorf("an absent record: %v, %v", c, err)
	}
	r.kc.fail["GET "+base+"/keys"] = &idclient.Error{Op: "admin", Kind: idclient.ErrUnreachable}
	if c, err := r.k.Confirm(t.Context(), ""); err == nil || c != nil {
		t.Errorf("a failed read: %v, %v; want an error", c, err)
	}
}

// TC-1033-19: a missing or stale token refuses with nothing written.
func TestRotate_TC1033_19_StaleToken(t *testing.T) {
	r := newRig(t)
	r.kc.clients = []fclient{{ClientID: "dev-a", Protocol: "saml"}}
	tok := r.token(t)
	r.kc.clients = nil // the devices changed since
	for _, tk := range []string{"", tok} {
		gen := r.k.Generation()
		_, err := r.k.RotateJob(t.Context(), "job-r", tk)
		if err == nil || err.Error() != "The signing key or its network devices changed since this was confirmed, so nothing was rotated. Confirm it again." {
			t.Errorf("token %q: %v", tk, err)
		}
		if len(r.kc.writes()) != 0 || r.settings.sets != 0 || r.alerted() || r.k.Generation() != gen {
			t.Errorf("token %q: writes %v, %d sets, alert %v, generation %d", tk, r.kc.writes(), r.settings.sets, r.alerted(), r.k.Generation())
		}
	}
}

// enabledRS256 counts the fake's enabled RS256 keys.
func enabledRS256(r *rig) int {
	n := 0
	for _, k := range r.kc.keys().Keys {
		if k.Algorithm == "RS256" && k.Status != "DISABLED" {
			n++
		}
	}
	return n
}

// TC-1033-20: a confirmed rotation, end to end on the fake.
func TestRotate_TC1033_20_Success(t *testing.T) {
	r := newRig(t)
	r.kc.clients = []fclient{{ClientID: "dev-a", Name: "Switch", Protocol: "saml"}}
	tok := r.token(t)
	// Every Admin call RotateJob makes is made holding the realm lock: the
	// fake counts each call made while the lock is free.
	r.kc.lock = r.lock
	res, err := r.k.RotateJob(t.Context(), "job-r", tok)
	if err != nil {
		t.Fatal(err)
	}
	if r.kc.unlocked != 0 {
		t.Errorf("%d calls outside the realm lock", r.kc.unlocked)
	}
	if r.lock.TryLock() {
		r.lock.Unlock()
	} else {
		t.Error("RotateJob returned holding the realm lock")
	}
	w := r.kc.writes()
	if len(w) != 2 || w[0].method != http.MethodPost || w[1].method != http.MethodPut || w[1].path != base+"/components/k-ours" {
		t.Fatalf("writes %+v, want one POST then one PUT of the old key", w)
	}
	// The POST's key is destroyed once the call returns (TC-1033-04).
	if body, ok := w[0].in.(componentBody); !ok || body.m.Key.Len() != 0 {
		t.Errorf("the POST body's key was not destroyed: %T", w[0].in)
	}
	// The PUT is the old component as read, enabled and active off.
	put, _ := json.Marshal(w[1].in)
	var rep struct {
		ID, Name, ProviderID, ParentID string
		Config                         map[string][]string
	}
	_ = json.Unmarshal(put, &rep)
	first := func(k string) string {
		if v := rep.Config[k]; len(v) == 1 {
			return v[0]
		}
		return ""
	}
	_, hasKid := rep.Config["kid"]
	if rep.ID != "k-ours" || rep.Name != ComponentName || rep.ParentID != "realm-uuid-1" ||
		first("enabled") != "false" || first("active") != "false" || hasKid ||
		first("privateKey") != maskedSecret || first("certificate") != r.ours.CertPEM {
		t.Errorf("PUT body %s", put)
	}
	// Keycloak reads back no kid and a masked key; the PUT leaves both as
	// they were, so the old key is disabled, not re-derived or re-minted.
	if old := r.kc.comp(ComponentName); old == nil || old.first("kid") != r.ours.Kid ||
		old.first("certificate") != r.ours.CertPEM || old.first("privateKey") != string(r.ours.Key.Reveal()) {
		t.Errorf("the old key provider after the PUT: %+v", old)
	}
	var fresh *fcomp
	for _, c := range r.kc.comps {
		if c.id == "new-1" {
			fresh = c
		}
	}
	if fresh == nil || !strings.HasPrefix(fresh.first("kid"), "rasputin-") || fresh.first("kid") == r.ours.Kid {
		t.Fatalf("no new rasputin- key: %+v", fresh)
	}
	rec := r.record(t)
	if rec.Kid != fresh.first("kid") || !slices.Equal(rec.Reimport, []string{"dev-a"}) || rec.CertSHA256 == r.ours.CertSHA256 {
		t.Errorf("record %+v", rec)
	}
	wantAlert(t, r)
	recs := r.rec.Matching(slog.LevelInfo, "was rotated")
	if len(recs) != 1 {
		t.Fatalf("records:\n%s", r.rec.Text())
	}
	for _, f := range []string{"old_kids", "new_kid", "devices", "job_id"} {
		if _, ok := logkittest.Attr(recs[0], f); !ok {
			t.Errorf("rotated INFO lacks %s", f)
		}
	}
	if r.k.Generation() != 1 {
		t.Errorf("generation %d, want 1", r.k.Generation())
	}
	if b, _ := json.Marshal(res); string(b) != `{"kid":"`+rec.Kid+`","reimport":[{"clientId":"dev-a","name":"Switch"}]}` {
		t.Errorf("result %s", b)
	}
	if n := enabledRS256(r); n != 1 {
		t.Errorf("%d enabled RS256 keys after, want 1", n)
	}
	// The next check: the key is the recorded one, the device holds the
	// alert.
	r.check(t)
	wantAlert(t, r)
}

// TC-1033-21: a failure after the POST fails closed, and a re-run completes.
func TestRotate_TC1033_21_PartialFailure(t *testing.T) {
	r := newRig(t)
	tok := r.token(t)
	before := r.settings.m[RecordKey]
	r.kc.fail["PUT "+base+"/components/k-ours"] = &idclient.Error{Op: "admin", Status: 500, Kind: idclient.ErrUnreachable}
	_, err := r.k.RotateJob(t.Context(), "job-r", tok)
	if err == nil || err.Error() != "A new signing key was made but the old one could not be turned off; run the rotation again." {
		t.Fatalf("RotateJob = %v", err)
	}
	wantAlert(t, r)
	if r.settings.m[RecordKey] != before || r.k.Generation() != 1 {
		t.Errorf("record changed %v, generation %d", r.settings.m[RecordKey] != before, r.k.Generation())
	}
	fails := r.rec.Matching(slog.LevelError, "rotation failed")
	if len(fails) != 1 {
		t.Fatalf("records:\n%s", r.rec.Text())
	}
	if ev, _ := logkittest.Attr(fails[0], "event"); ev != "identity.signing_key.rotate_failed" {
		t.Errorf("event %q", ev)
	}
	if _, ok := logkittest.Attr(fails[0], "status"); !ok {
		t.Errorf("the ERROR carries no Admin detail:\n%s", r.rec.Text())
	}
	// Two enabled keys now: a following Check keeps it raised, and so does
	// a fresh Keeper's first Check (an api restart).
	r.check(t)
	wantAlert(t, r)
	r.k = r.keeper(t)
	r.check(t)
	wantAlert(t, r)

	// A re-run with a fresh token disables every other enabled key.
	delete(r.kc.fail, "PUT "+base+"/components/k-ours")
	if _, err := r.k.RotateJob(t.Context(), "job-r2", r.token(t)); err != nil {
		t.Fatalf("the re-run: %v", err)
	}
	if n := enabledRS256(r); n != 1 {
		t.Errorf("%d enabled RS256 keys after the re-run", n)
	}
	r.check(t)
	if r.alerted() {
		t.Error("the alert holds after a completed re-run with no device")
	}

	// The record write failing after the PUT.
	r = newRig(t)
	tok = r.token(t)
	r.settings.setErr = errors.New("disk full")
	_, err = r.k.RotateJob(t.Context(), "job-r", tok)
	if err == nil || !strings.Contains(err.Error(), "its record could not be stored") {
		t.Fatalf("RotateJob = %v", err)
	}
	wantAlert(t, r)
	if r.k.Generation() != 1 {
		t.Errorf("generation %d, want 1", r.k.Generation())
	}
	r.settings.setErr = nil
	r.check(t) // the active kid is the new one; the record names the old
	wantAlert(t, r)
}

// RotateJob's reads and its create, failing, write nothing and raise
// nothing.
func TestRotate_FailuresBeforeTheCreate(t *testing.T) {
	for _, key := range []string{"GET " + base, "POST " + base + "/components"} {
		r := newRig(t)
		tok := r.token(t)
		r.kc.fail[key] = &idclient.Error{Op: "admin", Kind: idclient.ErrUnreachable}
		if _, err := r.k.RotateJob(t.Context(), "j", tok); err == nil {
			t.Errorf("%s: passed", key)
		}
		for _, w := range r.kc.writes() {
			if w.method != http.MethodPost {
				t.Errorf("%s: wrote %s %s", key, w.method, w.path)
			}
		}
		if r.alerted() || r.k.Generation() != 0 || r.settings.sets != 0 {
			t.Errorf("%s: alert %v, generation %d", key, r.alerted(), r.k.Generation())
		}
	}
	r := newRig(t)
	tok := r.token(t)
	r.settings.getErr = errors.New("locked")
	if _, err := r.k.RotateJob(t.Context(), "j", tok); err == nil || len(r.kc.writes()) != 0 {
		t.Errorf("an unreadable record: %v, writes %v", err, r.kc.writes())
	}
}
