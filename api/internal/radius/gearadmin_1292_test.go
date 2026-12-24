package radius

import (
	"maps"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
)

// levelRetired is the retired gear administrator grant as a stored Level
// (geekdojo/geekdojo-brain#1292): test data an older release wrote.
const levelRetired = Level(authz.RetiredNetworkGrant)

// TC-1292-12: at the decider a stored gear-admin is ignored: with gear-read
// it is a read-level accept, alone or with join it is the one refusal at a
// gear login, and join still opens the inner tunnel.
func TestDecidePassword_TC1292_12_RetiredIgnored(t *testing.T) {
	ctx := testCtx(t)
	const aloneID, joinID = "66666666-6666-4666-8666-666666666666", "77777777-7777-4777-8777-777777777777"
	r := newDrig(t)
	r.state.st.PasswordWiFi = true
	v := verifierFor(t, rightPassword)
	r.accounts.add(fakeAccount{id: aloneID, name: "alone", enabled: true, grants: []Level{levelRetired}, verifier: v})
	r.accounts.add(fakeAccount{id: joinID, name: "joiner", enabled: true, grants: []Level{LevelJoin, levelRetired}, verifier: v})

	d := r.pap("admin", rightPassword) // {gear-admin, gear-read}
	if d.Outcome != OutcomeAccept {
		t.Fatalf("gear-read and gear-admin: %+v, want an accept", d)
	}
	if st, _ := attrValue(d.Attrs, "Service-Type"); st != "NAS-Prompt-User" {
		t.Errorf("Service-Type = %q, want NAS-Prompt-User", st)
	}
	class, _ := attrValue(d.Attrs, "Class")
	if lvl, _, _, ok := parseClass(class); !ok || lvl != LevelGearRead {
		t.Errorf("Class %q level %q, want gear-read", class, lvl)
	}
	wrong := r.pap("alice", wrongPassword)
	for name, who := range map[string]string{"gear-admin alone": "alone", "join and gear-admin": "joiner"} {
		d := r.pap(who, rightPassword)
		if !reflect.DeepEqual(d.Answer, wrong.Answer) || d.Reason != reasonGrantMissing {
			t.Errorf("%s: %+v reason %q, want the wrong-password reject with no_grant", name, d.Answer, d.Reason)
		}
	}
	inner := pap("ap-1", "joiner", rightPassword)
	inner.Inner = true
	if d := r.dec.DecidePassword(ctx, self, inner); d.Outcome != OutcomeAccept {
		t.Errorf("join and gear-admin, inner: %+v, want an accept at join", d)
	}
}

// TC-1292-13: the network password and the Class parse ignore gear-admin.
func TestRetiredGrant_TC1292_13_Readers(t *testing.T) {
	if got := passwordGrantRefusal([]Level{levelRetired}, false); got != sentenceNoGrantForPassword {
		t.Errorf("gear-admin alone: %q", got)
	}
	if got := passwordGrantRefusal([]Level{LevelGearRead, levelRetired}, false); got != "" {
		t.Errorf("gear-read and gear-admin: %q", got)
	}
	if _, _, _, ok := parseClass(classTag(levelRetired, aliceID, "")); ok {
		t.Error("a Class with level gear-admin was read")
	}
	if lvl, _, _, ok := parseClass(classTag(LevelGearRead, aliceID, "")); !ok || lvl != LevelGearRead {
		t.Error("a gear-read Class was refused")
	}
}

// rawProfiles are the radius_devices profile columns, by id.
func rawProfiles(t *testing.T, s *Store) map[string]string {
	t.Helper()
	rows, err := s.db.QueryContext(testCtx(t), `SELECT id, profile FROM radius_devices`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	out := map[string]string{}
	for rows.Next() {
		var id, p string
		if err := rows.Scan(&id, &p); err != nil {
			t.Fatal(err)
		}
		out[id] = p
	}
	return out
}

// TC-1292-14: every store open removes a gear-admin profile level an older
// release stored, keeps the other levels, never parses a profile that isn't
// JSON, and changes nothing the second time; a fresh database opens; and
// the upgraded device's profile, sent back as an edit, saves.
func TestStore_TC1292_14_ClearsRetiredProfileLevel(t *testing.T) {
	ctx := testCtx(t)
	if s, err := OpenStore(ctx, filepath.Join(t.TempDir(), "fresh.db")); err != nil {
		t.Fatalf("a fresh database: %v", err)
	} else {
		_ = s.Close()
	}
	path := filepath.Join(t.TempDir(), "rasputin.db")
	s, err := OpenStore(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	for id, p := range map[string]string{
		"both":  `{"gear-admin":[{"name":"Service-Type","value":"Administrative-User"}],"gear-read":[{"name":"Filter-Id","value":"readers"}]}`,
		"alone": `{"gear-admin":[{"name":"Service-Type","value":"Administrative-User"}]}`,
		"empty": `{}`,
		"bad":   `not json`,
	} {
		if _, err := s.db.ExecContext(ctx, `INSERT INTO radius_devices (id, name, address, profile) VALUES (?, ?, ?, ?)`,
			id, id, "192.0.2."+map[string]string{"both": "1", "alone": "2", "empty": "3", "bad": "4"}[id]+"/32", p); err != nil {
			t.Fatal(err)
		}
	}
	_ = s.Close()
	if s, err = OpenStore(ctx, path); err != nil {
		t.Fatalf("the upgrade open: %v", err)
	}
	got := rawProfiles(t, s)
	want := map[string]string{"both": `{"gear-read":[{"name":"Filter-Id","value":"readers"}]}`, "alone": `{}`, "empty": `{}`, "bad": `not json`}
	if !maps.Equal(got, want) {
		t.Errorf("profiles %v, want %v", got, want)
	}
	// NewStore over the same handle changes nothing more.
	if _, err := NewStore(ctx, s.db); err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	if again := rawProfiles(t, s); !maps.Equal(again, got) {
		t.Errorf("a second open changed %v to %v", got, again)
	}
	_ = s.Close()

	// The registry's EDIT of an upgraded device saves its profile unchanged.
	r := newRegRig(t)
	id := r.deviceID(r.add(udpInput("sw", "192.168.1.5", regSecret)))
	if _, err := r.store.Store.db.ExecContext(ctx, `UPDATE radius_devices SET profile = ? WHERE id = ?`,
		`{"gear-admin":[{"name":"Service-Type","value":"Administrative-User"}],"gear-read":[{"name":"Filter-Id","value":"readers"}]}`, id); err != nil {
		t.Fatal(err)
	}
	if err := clearRetiredProfileLevel(ctx, r.store.Store.db); err != nil {
		t.Fatal(err)
	}
	in := udpInput("sw", "192.168.1.5", "")
	in.Profile = map[string][]Attr{}
	for lvl, attrs := range r.rows()[id].Profile.Custom {
		in.Profile[string(lvl)] = attrs
	}
	if j := r.edit(id, in); j.Status != jobs.StatusSucceeded {
		t.Errorf("the edit: %s %q", j.Status, j.Error)
	}
	if p := r.rows()[id].Profile.Custom; len(p) != 1 || len(p[LevelGearRead]) != 1 {
		t.Errorf("profile after the edit %v", p)
	}
}

// TC-1292-05: a device add carrying a gear-admin level is refused with the
// unknown-level sentence and nothing is stored; join and gear-read levels
// are accepted.
func TestRegistry_TC1292_05_RetiredProfileLevel(t *testing.T) {
	r := newRegRig(t)
	const sentence = "A device profile sets attributes only for join or gear-read."
	for _, lvl := range []string{"gear-admin", "gear-root"} {
		in := udpInput("sw", "192.168.1.5", regSecret)
		in.Profile = map[string][]Attr{lvl: {{Name: "Filter-Id", Value: "x"}}}
		if _, err := r.reg.CheckAdd(testCtx(t), regAdmin, in); refusal(err) != sentence {
			t.Errorf("%s: %v, want %q", lvl, err, sentence)
		}
	}
	if n := len(r.rows()); n != 0 {
		t.Errorf("%d devices stored after refusals", n)
	}
	in := udpInput("sw", "192.168.1.5", regSecret)
	in.Profile = map[string][]Attr{"join": {{Name: "Filter-Id", Value: "j"}}, "gear-read": {{Name: "Filter-Id", Value: "r"}}}
	id := r.deviceID(r.add(in))
	before := r.rows()[id]
	edit := udpInput("sw", "192.168.1.5", "")
	edit.Profile = map[string][]Attr{"gear-admin": {{Name: "Service-Type", Value: "Administrative-User"}}}
	if _, err := r.reg.CheckEdit(testCtx(t), regAdmin, id, edit); refusal(err) != sentence {
		t.Errorf("an edit with gear-admin: %v, want %q", err, sentence)
	}
	if after := r.rows()[id]; !reflect.DeepEqual(after.Profile, before.Profile) {
		t.Errorf("a refused edit changed the profile: %v", after.Profile)
	}
}
