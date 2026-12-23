package radius

import (
	"context"
	"encoding/json"
	"errors"
	"math/big"
	"net/netip"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/audit"
	"github.com/geekdojo/rasputin-control-plane/api/internal/auth"
	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/api/internal/dbutil"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

// geekdojo/geekdojo-brain#1047 (Identity 9.6): the RADIUS tab's read, the
// network reads, the landing and the retry advice.

// statusOver is a Status over store, with alerts as RADIUS's alert source
// and a clock fixed at at.
func statusOver(t *testing.T, store statusStore, alerts func(context.Context, time.Time) []proto.Alert, at time.Time) *Status {
	t.Helper()
	s, err := NewStatus(StatusDeps{Store: store, Alerts: alerts, ClusterID: "home1", Now: func() time.Time { return at }})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func adminView(t *testing.T, s *Status) AdminView {
	t.Helper()
	v, err := s.Admin(testCtx(t))
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func noAlerts(context.Context, time.Time) []proto.Alert { return nil }

// TC-1047-06: disableWarning is absent while RADIUS is disabled, and is
// radius.DisableWarning while enabled, running or failed.
func TestStatus_DisableWarningOnlyWhileEnabled_TC1047_06(t *testing.T) {
	ctx := testCtx(t)
	store := newStoreForTest(t)
	failed := func(context.Context, time.Time) []proto.Alert {
		return []proto.Alert{notRunning(time.Time{}, "why")}
	}
	body := func(s *Status) map[string]any {
		b, err := json.Marshal(adminView(t, s))
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]any
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	if m := body(statusOver(t, store, noAlerts, time.Now())); m["disableWarning"] != nil || m["enabled"] != false {
		t.Errorf("disabled: %v, want no disableWarning", m)
	}
	if err := store.SetEnabled(ctx, true); err != nil {
		t.Fatal(err)
	}
	if err := store.RecordOutcome(ctx, "h", OutcomeOK, ""); err != nil {
		t.Fatal(err)
	}
	if m := body(statusOver(t, store, noAlerts, time.Now())); m["disableWarning"] != DisableWarning || m["state"] != StateRunning {
		t.Errorf("running: %v", m)
	}
	if err := store.RecordOutcome(ctx, "", OutcomeFailed, "run"); err != nil {
		t.Fatal(err)
	}
	if m := body(statusOver(t, store, failed, time.Now())); m["disableWarning"] != DisableWarning || m["state"] != StateNotRunning {
		t.Errorf("failed: %v", m)
	}
}

// TC-1047-12: the state mapping, the ports and the certificate name, and a
// re-enable after Disable reading starting with no not-running alert.
func TestStatus_StateMapping_TC1047_12(t *testing.T) {
	ctx := testCtx(t)
	at := time.Date(2026, 12, 23, 9, 0, 0, 0, time.UTC)
	store := newStoreForTest(t)
	var seen []time.Time
	var raised []proto.Alert
	alerts := func(_ context.Context, now time.Time) []proto.Alert {
		seen = append(seen, now)
		return raised
	}
	s := statusOver(t, store, alerts, at)
	if v := adminView(t, s); v.Enabled || v.State != "" {
		t.Errorf("disabled: %+v", v)
	}
	if err := store.SetEnabled(ctx, true); err != nil {
		t.Fatal(err)
	}
	if v := adminView(t, s); v.State != StateStarting || v.Detail != "" {
		t.Errorf("no outcome: %+v, want starting", v)
	}
	if err := store.RecordOutcome(ctx, "h", OutcomeOK, ""); err != nil {
		t.Fatal(err)
	}
	raised = []proto.Alert{{ID: AlertGenerationKept, Detail: "a warning, not the crit"}}
	if v := adminView(t, s); v.State != StateRunning {
		t.Errorf("ok with no not-running alert: %+v, want running", v)
	}
	for _, outcome := range []string{OutcomeFailed, OutcomeRefused} {
		if err := store.RecordOutcome(ctx, "", outcome, "run"); err != nil {
			t.Fatal(err)
		}
		raised = []proto.Alert{notRunning(at, reasonDetail("run"))}
		if v := adminView(t, s); v.State != StateNotRunning || v.Detail != reasonDetail("run") {
			t.Errorf("%s: %+v, want not_running with the alert's detail", outcome, v)
		}
	}
	if len(seen) == 0 || !slices.ContainsFunc(seen, func(n time.Time) bool { return n.Equal(at) }) || slices.ContainsFunc(seen, func(n time.Time) bool { return !n.Equal(at) }) {
		t.Errorf("the alerts were read at %v, want the injected clock %v", seen, at)
	}
	v := adminView(t, s)
	if v.AuthPort != AuthPort || v.AccountingPort != AccountingPort || AuthPort != 1812 || AccountingPort != 1813 {
		t.Errorf("ports %d/%d", v.AuthPort, v.AccountingPort)
	}
	if v.CertificateName != proto.RadiusServerName("home1") {
		t.Errorf("certificate name %q", v.CertificateName)
	}

	// The real converger: ok with a stopped container is not running.
	r := newRig(t)
	r.enable()
	if err := r.conv.Converge(ctx); err != nil {
		t.Fatal(err)
	}
	rs := statusOver(t, r.store, r.conv.Alerts, at)
	if v := adminView(t, rs); v.State != StateRunning {
		t.Fatalf("after a converge: %+v", v)
	}
	r.docker.state = ContainerState{Exists: true, Running: false, Label: r.state().Hash}
	if v := adminView(t, rs); v.State != StateNotRunning || v.Detail != "The RADIUS container is stopped." {
		t.Errorf("stopped: %+v", v)
	}

	// F-1047-07: Disable clears the recorded converge, from ok and from
	// failed; a re-enable then reads starting with no not-running alert.
	for _, outcome := range []string{OutcomeOK, OutcomeFailed} {
		if err := r.store.RecordOutcome(ctx, "h", outcome, "run"); err != nil {
			t.Fatal(err)
		}
		if err := r.conv.Disable(ctx); err != nil {
			t.Fatal(err)
		}
		if st := r.state(); st.Hash != "" || st.Outcome != "" || st.Reason != "" || st.Enabled {
			t.Errorf("after Disable from %s: %+v, want all cleared", outcome, st)
		}
		if err := r.store.SetEnabled(ctx, true); err != nil {
			t.Fatal(err)
		}
		if slices.ContainsFunc(r.conv.Alerts(ctx, at), func(a proto.Alert) bool { return a.ID == AlertNotRunning }) {
			t.Errorf("re-enabled from %s: a not-running alert before any converge", outcome)
		}
		if v := adminView(t, rs); v.State != StateStarting {
			t.Errorf("re-enabled from %s: %+v, want starting", outcome, v)
		}
	}
}

// failingStatusStore fails the read named by fail.
type failingStatusStore struct {
	*Store
	fail string
}

func (f failingStatusStore) Get(ctx context.Context) (State, error) {
	if f.fail == "get" {
		return State{}, errors.New("disk I/O error")
	}
	return f.Store.Get(ctx)
}

func (f failingStatusStore) ListDevices(ctx context.Context) (int64, []DeviceRow, error) {
	if f.fail == "list" {
		return 0, nil, errors.New("disk I/O error")
	}
	return f.Store.ListDevices(ctx)
}

// A store that cannot be read is an error, wrapped with what failed.
func TestStatus_StoreFailures_TC1047_40(t *testing.T) {
	for _, fail := range []string{"get", "list"} {
		s := statusOver(t, failingStatusStore{Store: newStoreForTest(t), fail: fail}, noAlerts, time.Now())
		if _, err := s.Admin(testCtx(t)); err == nil || !strings.Contains(err.Error(), "disk I/O error") {
			t.Errorf("%s: %v, want the store's error", fail, err)
		}
	}
	if _, err := NewStatus(StatusDeps{}); err == nil {
		t.Error("NewStatus took no collaborators")
	}
}

// TC-1047-03 (the reflection half): no read type holds a secret.Value, or a
// field or JSON name naming a secret or a verifier.
func TestReads_HoldNoSecret_TC1047_03(t *testing.T) {
	secretType := reflect.TypeFor[secret.Value]()
	var walk func(path string, ty reflect.Type, seen map[reflect.Type]bool)
	walk = func(path string, ty reflect.Type, seen map[reflect.Type]bool) {
		for ty.Kind() == reflect.Slice || ty.Kind() == reflect.Pointer || ty.Kind() == reflect.Map {
			ty = ty.Elem()
		}
		if ty == secretType {
			t.Errorf("%s is a secret.Value", path)
		}
		if ty.Kind() != reflect.Struct || seen[ty] {
			return
		}
		seen[ty] = true
		for f := range ty.Fields() {
			names := strings.ToLower(f.Name + " " + f.Tag.Get("json"))
			if strings.Contains(names, "secret") || strings.Contains(names, "verifier") {
				t.Errorf("%s.%s names a secret or a verifier", path, f.Name)
			}
			walk(path+"."+f.Name, f.Type, seen)
		}
	}
	for _, ty := range []reflect.Type{reflect.TypeFor[AdminView](), reflect.TypeFor[DeviceView](),
		reflect.TypeFor[PersonView](), reflect.TypeFor[SelfView]()} {
		walk(ty.Name(), ty, map[reflect.Type]bool{})
	}
	// A registered udp device's view carries no part of its secret.
	r := newRegRig(t)
	r.deviceID(r.add(udpInput("switch A", "192.168.1.5", regSecret)))
	v := adminView(t, statusOver(t, r.store, noAlerts, time.Now()))
	b, _ := json.Marshal(v)
	if len(v.Devices) != 1 || strings.Contains(string(b), regSecret) || v.Devices[0].Transport != "udp" {
		t.Errorf("devices %s", b)
	}
	// Mine and Person over an account holding a verifier carry no part of it.
	const verifier = "$argon2id$v=19$m=65536,t=3,p=1$c2FsdA$aGFzaA"
	cr := newCredRig(t)
	cr.enable()
	cr.ids.mu.Lock()
	cr.ids.accounts[credAlice].verifier = []byte(verifier)
	cr.ids.mu.Unlock()
	mine, err := cr.c.Mine(testCtx(t), person(credAlice))
	if err != nil {
		t.Fatal(err)
	}
	pv, err := cr.c.Person(testCtx(t), credAlice)
	if err != nil {
		t.Fatal(err)
	}
	for _, view := range []any{mine, pv} {
		b, _ := json.Marshal(view)
		if strings.Contains(string(b), "argon2id") || strings.Contains(string(b), "c2FsdA") || !strings.Contains(string(b), `"passwordSet":true`) {
			t.Errorf("view %s", b)
		}
	}
}

// TC-1047-26: the one parser fills the platform, the date and the whole
// name, keeps a record whose date is in another form, and skips a malformed
// one.
func TestParseDeviceRecord_TC1047_26(t *testing.T) {
	created := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	rec := formatDeviceRecord("phone-1", big.NewInt(0x0a1b), PlatformApple, created, "Alice's: phone")
	d, ok := parseDeviceRecord(rec)
	if !ok || d.ID != "phone-1" || d.Serial.Int64() != 0xa1b || d.Platform != PlatformApple || !d.Created.Equal(created) ||
		d.Name != "Alice's: phone" {
		t.Errorf("%q → %+v %v", rec, d, ok)
	}
	if d, ok := parseDeviceRecord("phone:0a1b:ios:2026-12-01:x"); !ok || !d.Created.IsZero() || d.Serial.Int64() != 0xa1b {
		t.Errorf("a #1043-era record → %+v %v, want kept with no date", d, ok)
	}
	for _, bad := range []string{"bad record", "tablet:zz:android:1:y", "Bad_ID:0a:apple:1:n", "a:0a:apple:1"} {
		if _, ok := parseDeviceRecord(bad); ok {
			t.Errorf("%q parsed", bad)
		}
	}
}

// TC-1047-27: offerFor, the one offer rule.
func TestOfferFor_TC1047_27(t *testing.T) {
	for _, c := range []struct {
		name   string
		grants []Level
		st     State
		want   Offer
	}{
		{"no grants", nil, State{Enabled: true, PasswordWiFi: true}, Offer{}},
		{"join, on", []Level{LevelJoin}, State{Enabled: true}, Offer{Certificates: true}},
		{"join, off", []Level{LevelJoin}, State{}, Offer{}},
		{"gear-read, on", []Level{LevelGearRead}, State{Enabled: true}, Offer{Password: true}},
		{"join, password Wi-Fi, on", []Level{LevelJoin}, State{Enabled: true, PasswordWiFi: true}, Offer{Password: true, Certificates: true}},
		{"gear-read, off", []Level{LevelGearRead}, State{}, Offer{}},
	} {
		if got := offerFor(c.grants, c.st); got != c.want {
			t.Errorf("%s: %+v, want %+v", c.name, got, c.want)
		}
	}
}

// TC-1047-28: Mine is the caller's own offer, password fact, devices and
// the files of their current session only; the verifier read is destroyed.
func TestMine_TC1047_28(t *testing.T) {
	r := newCredRig(t)
	r.enable()
	alice := person(credAlice)
	r.ids.mu.Lock()
	r.ids.accounts[credAlice].verifier = []byte("$argon2id$v=19$m=65536,t=3,p=1$c2FsdA$aGFzaA")
	r.ids.accounts[credAlice].devices = []string{formatDeviceRecord("phone-1", big.NewInt(7), PlatformApple, time.Unix(1_800_000_000, 0), "phone")}
	r.ids.mu.Unlock()
	other := alice.Session
	other.SID = "sid-other"
	r.dl.Put("job-now", credAlice, alice.Session, DeviceFile{})
	r.dl.Put("job-other", credAlice, other, DeviceFile{})
	r.dl.Put("job-bob", credBob, person(credBob).Session, DeviceFile{})
	v, err := r.c.Mine(testCtx(t), alice)
	if err != nil {
		t.Fatal(err)
	}
	if v.Offer != (Offer{Certificates: true}) || !v.PasswordSet || len(v.Devices) != 1 || v.Devices[0].ID != "phone-1" ||
		v.Devices[0].Name != "phone" || v.Devices[0].Platform != "apple" || v.Devices[0].Created != 1_800_000_000_000 {
		t.Errorf("view %+v", v)
	}
	if !slices.Equal(v.Files, []string{"job-now"}) {
		t.Errorf("files %v, want job-now only", v.Files)
	}
	bob, err := r.c.Mine(testCtx(t), person(credBob))
	if err != nil || bob.PasswordSet || len(bob.Devices) != 0 || !slices.Equal(bob.Files, []string{"job-bob"}) {
		t.Errorf("bob %+v %v", bob, err)
	}
	r.ids.readErr = errors.New("identity down")
	if _, err := r.c.Mine(testCtx(t), alice); !errors.Is(err, ErrCheckUnavailable) {
		t.Errorf("identity down: %v", err)
	}
}

// The verifier read by Mine and Person is destroyed before they return.
func TestNetworkReads_DestroyTheVerifier_TC1047_25(t *testing.T) {
	held := secret.New([]byte("$argon2id$v=19$m=65536,t=3,p=1$c2FsdA$aGFzaA"))
	acc := oneAccount{a: NetworkAccount{ID: credAlice, Grants: []Level{LevelJoin}, Verifier: held}}
	c := &Credentials{d: CredentialDeps{Accounts: acc}}
	v, err := c.Person(testCtx(t), credAlice)
	if err != nil || !v.PasswordSet || !slices.Equal(v.Grants, []Level{LevelJoin}) || len(v.Devices) != 0 {
		t.Fatalf("person %+v %v", v, err)
	}
	if held.Len() != 0 {
		t.Error("the verifier was not destroyed")
	}
	c.d.Accounts = oneAccount{err: ErrAccountNotFound}
	if _, err := c.Person(testCtx(t), credAlice); !errors.Is(err, ErrAccountNotFound) {
		t.Errorf("missing: %v", err)
	}
	c.d.Accounts = oneAccount{err: errors.New("down")}
	if _, err := c.Person(testCtx(t), credAlice); !errors.Is(err, ErrCheckUnavailable) {
		t.Errorf("down: %v", err)
	}
	c.d.Accounts = oneAccount{a: NetworkAccount{ID: credBob}}
	if v, err := c.Person(testCtx(t), credBob); err != nil || v.PasswordSet || v.Grants == nil || v.Devices == nil {
		t.Errorf("no grants: %+v %v", v, err)
	}
}

// TC-1047-28 (the verifier): Mine destroys the verifier it reads, when it
// answers and when RADIUS's state read fails after the account read
// (F-1047-24).
func TestMine_DestroysTheVerifier_TC1047_28(t *testing.T) {
	const hash = "$argon2id$v=19$m=65536,t=3,p=1$c2FsdA$aGFzaA"
	store, err := OpenStore(testCtx(t), filepath.Join(t.TempDir(), "rasputin.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	held := secret.New([]byte(hash))
	c := &Credentials{d: CredentialDeps{Accounts: oneAccount{a: NetworkAccount{ID: credAlice, Grants: []Level{LevelJoin}, Verifier: held}},
		State: store, Downloads: NewDownloads()}}
	if v, err := c.Mine(testCtx(t), person(credAlice)); err != nil || !v.PasswordSet {
		t.Fatalf("mine %+v %v", v, err)
	}
	if held.Len() != 0 {
		t.Error("answered: the verifier was not destroyed")
	}
	held = secret.New([]byte(hash))
	c.d.Accounts = oneAccount{a: NetworkAccount{ID: credAlice, Grants: []Level{LevelJoin}, Verifier: held}}
	c.d.State = failingStatusStore{Store: store, fail: "get"}
	if _, err := c.Mine(testCtx(t), person(credAlice)); !errors.Is(err, ErrCheckUnavailable) {
		t.Fatalf("state down: %v", err)
	}
	if held.Len() != 0 {
		t.Error("state down: the verifier was not destroyed")
	}
}

// oneAccount answers every ByID with a, or err.
type oneAccount struct {
	a   NetworkAccount
	err error
}

func (o oneAccount) ByID(context.Context, string) (NetworkAccount, error) { return o.a, o.err }

// TC-1047-29: Ready lists only the owner's files for that session, and
// none once taken.
func TestDownloadsReady_TC1047_29(t *testing.T) {
	d := NewDownloads()
	s1 := auth.SessionRef{Kind: auth.SessionConsole, SID: "s1", CreatedAt: time.Unix(1, 0)}
	s2 := auth.SessionRef{Kind: auth.SessionConsole, SID: "s2", CreatedAt: time.Unix(1, 0)}
	d.Put("j-a1", "alice", s1, DeviceFile{})
	d.Put("j-a2", "alice", s2, DeviceFile{})
	d.Put("j-b1", "bob", s1, DeviceFile{})
	if got := d.Ready("alice", s1); !slices.Equal(got, []string{"j-a1"}) {
		t.Errorf("Ready(alice, s1) = %v", got)
	}
	if got := d.Ready("", s1); len(got) != 0 {
		t.Errorf("Ready with no sub = %v", got)
	}
	if _, ok := d.Take("j-a1", "alice", s1); !ok {
		t.Fatal("take")
	}
	if got := d.Ready("alice", s1); len(got) != 0 {
		t.Errorf("after Take: %v", got)
	}
}

// TC-1047-30 (the service): RevokeOwn submits one revocation naming the
// caller's own account; a device id of Bob's sent by Alice leaves Bob's
// records as they were.
func TestRevokeOwn_TC1047_30(t *testing.T) {
	r := newCredRig(t)
	r.enable()
	bobRec := formatDeviceRecord("bob-phone", big.NewInt(9), PlatformApple, time.Unix(1_800_000_000, 0), "bob's")
	aliceRec := formatDeviceRecord("alice-phone", big.NewInt(8), PlatformLinux, time.Unix(1_800_000_000, 0), "alice's")
	r.ids.mu.Lock()
	r.ids.accounts[credBob].devices = []string{bobRec}
	r.ids.accounts[credAlice].devices = []string{aliceRec}
	r.ids.mu.Unlock()
	alice := person(credAlice)
	j, err := r.c.RevokeOwn(testCtx(t), alice, "bob-phone")
	if err != nil {
		t.Fatal(err)
	}
	got := r.wait(j.ID)
	var spec accounts.DeviceSpec
	if err := json.Unmarshal(got.Spec, &spec); err != nil || spec.AccountID != credAlice || spec.DeviceID != "bob-phone" ||
		got.Kind != accounts.KindRevokeDeviceCertificate || got.CreatedBy != credAlice {
		t.Errorf("job %s %s %+v %v", got.Kind, got.Spec, spec, err)
	}
	if d := r.ids.get(credBob).devices; !slices.Equal(d, []string{bobRec}) {
		t.Errorf("bob's records %v", d)
	}
	j, err = r.c.RevokeOwn(testCtx(t), alice, "alice-phone")
	if err != nil {
		t.Fatal(err)
	}
	if got := r.wait(j.ID); got.Status != jobs.StatusSucceeded || len(r.ids.get(credAlice).devices) != 0 {
		t.Errorf("own revoke: %s %s, records %v", got.Status, got.Error, r.ids.get(credAlice).devices)
	}
	c := &Credentials{d: r.c.d, holds: &holds{m: map[string]held{}}, log: r.c.log}
	c.d.Runner = refusingRunner{}
	if _, err := c.RevokeOwn(testCtx(t), alice, "alice-phone"); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Errorf("refused submit: %v", err)
	}
}

// refusingRunner refuses every submission.
type refusingRunner struct{}

func (refusingRunner) SubmitFor(context.Context, authz.Submitter, string, any, func(string) error) (*jobs.Job, error) {
	return nil, errors.New("refused")
}

// TC-322-28 (DELETE /api/me/network/certificates/{id} marked selfRecorded):
// the gate writes no record for the revoke route because RevokeOwn submits
// the revocation as the caller, so the api's recorded runner records it
// started, naming the caller as actor and target, under the Job's kind.
func TestRevokeOwn_TC322_28_RecordedByItsJob(t *testing.T) {
	r := newCredRig(t)
	r.enable()
	r.ids.mu.Lock()
	r.ids.accounts[credAlice].devices = []string{formatDeviceRecord("alice-phone", big.NewInt(8), PlatformLinux, time.Unix(1_800_000_000, 0), "alice's")}
	r.ids.mu.Unlock()
	policy, err := authz.NewKindPolicy(noApps{})
	if err != nil {
		t.Fatal(err)
	}
	rec := &capturedRecords{}
	runner, err := jobs.NewRecordedRunner(r.jstore, nil, policy, rec, r.log.logger())
	if err != nil {
		t.Fatal(err)
	}
	for _, wf := range r.c.Workflows() {
		runner.Register(wf)
	}
	c := &Credentials{d: r.c.d, holds: &holds{m: map[string]held{}}, log: r.c.log}
	c.d.Runner = runner
	j, err := c.RevokeOwn(testCtx(t), person(credAlice), "alice-phone")
	if err != nil {
		t.Fatal(err)
	}
	runner.Wait()
	st, ok := rec.byID(audit.JobStartedID(j.ID))
	if !ok || st.Outcome != "started" || st.Actor != credAlice || st.Action != accounts.KindRevokeDeviceCertificate ||
		st.Ref != j.ID || st.TargetKind != "account" || st.TargetID != credAlice {
		t.Errorf("started record %+v (%v), all %+v", st, ok, rec.all())
	}
}

// capturedRecords is a jobs.Recorder that keeps every record it is given.
type capturedRecords struct {
	mu   sync.Mutex
	recs []audit.Record
}

func (c *capturedRecords) Record(_ context.Context, r audit.Record) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.recs = append(c.recs, r)
	return nil
}

func (c *capturedRecords) all() []audit.Record {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.recs)
}

func (c *capturedRecords) byID(id string) (audit.Record, bool) {
	for _, r := range c.all() {
		if r.ID == id {
			return r, true
		}
	}
	return audit.Record{}, false
}

// TC-1047-31: the set-password and issue actions land on the NETWORK
// section of the page the session started them from; a failed submit still
// drops what it held.
func TestActionsLanding_TC1047_31(t *testing.T) {
	r := newCredRig(t)
	r.enable()
	r.ids.setGrants(credAlice, LevelJoin, LevelGearRead)
	for _, c := range []struct {
		kind auth.SessionKind
		want string
	}{{auth.SessionConsole, "/profile#network"}, {auth.SessionAccount, "/account#network"}} {
		p := person(credAlice)
		p.Session.Kind = c.kind
		next, err := r.c.Actions()[accounts.KindSetNetworkPassword].Run(testCtx(t), p,
			&PasswordPayload{Sub: credAlice, Password: secret.New([]byte("a-long-network-pw-1"))})
		if err != nil || next != c.want {
			t.Errorf("%s set: %q %v, want %q", c.kind, next, err, c.want)
		}
		next, err = r.c.Actions()[accounts.KindIssueDeviceCertificate].Run(testCtx(t), p,
			&IssuePayload{Sub: credAlice, Session: p.Session, Request: IssueRequest{Platform: PlatformApple, Name: "phone",
				ImportPassword: secret.New([]byte("import-pw-1"))}})
		if err != nil || next != c.want {
			t.Errorf("%s issue: %q %v, want %q", c.kind, next, err, c.want)
		}
	}
	r.runner.Wait()
	c := &Credentials{d: r.c.d, holds: &holds{m: map[string]held{}}, log: r.c.log}
	c.d.Runner = refusingRunner{}
	pw := secret.New([]byte("a-long-network-pw-1"))
	if _, err := (&SetPasswordAction{c: c}).Run(testCtx(t), person(credAlice), &PasswordPayload{Sub: credAlice, Password: pw}); err == nil {
		t.Error("a refused submit landed")
	}
	if c.holds.size() != 0 {
		t.Error("a refused submit kept what it held")
	}
}

// TC-1047-45: no RADIUS alert says "enable RADIUS again"; every detail that
// asks for the apply again names the real path; the no-LAN detail still
// says RADIUS starts by itself; radius.enable's leaf sentence is unchanged.
func TestRetryAdvice_TC1047_45(t *testing.T) {
	ctx := testCtx(t)
	path := "turn Enable RADIUS off and on again in Accounts → SIGN-IN POLICY"
	var details []string
	for reason, d := range reasonDetails {
		if reason != reasonNoLANIPv4 {
			details = append(details, d)
		}
	}
	details = append(details, reasonDetail("some_new_reason"))
	r := newRig(t)
	r.enable()
	if err := r.conv.Converge(ctx); err != nil {
		t.Fatal(err)
	}
	r.docker.state = ContainerState{Exists: true, Running: true, Label: "other"}
	for _, a := range r.conv.Alerts(ctx, time.Now()) {
		details = append(details, a.Detail)
	}
	reg := newRegRig(t)
	reg.reg.mu.Lock()
	reg.reg.leftOut["dev-a"] = leftOutDevice{name: "switch A", address: netip.MustParsePrefix("192.168.1.5/32")}
	reg.reg.mu.Unlock()
	left := reg.reg.Alerts(ctx, time.Now())
	if len(left) != 1 {
		t.Fatalf("left-out alerts %+v", left)
	}
	details = append(details, left[0].Detail)
	for _, d := range details {
		if strings.Contains(strings.ToLower(d), "enable radius again") || !strings.Contains(d, path) {
			t.Errorf("detail %q does not name %q", d, path)
		}
	}
	if d := reasonDetails[reasonNoLANIPv4]; !strings.Contains(d, "RADIUS starts by itself") || strings.Contains(d, path) {
		t.Errorf("no LAN: %q", d)
	}
	if !strings.HasSuffix(sentenceEnableLeaf, "then enable RADIUS again.") {
		t.Errorf("radius.enable's leaf sentence changed: %q", sentenceEnableLeaf)
	}
}

// TC-1047-43 (the Go half): a database from before this release (9.1's
// row, disabled, no devices) reads enabled false, with no state, warning or
// device, and an empty Wi-Fi name list.
func TestStatus_UpgradeFromPreviousRelease_TC1047_43(t *testing.T) {
	ctx := testCtx(t)
	path := filepath.Join(t.TempDir(), "rasputin.db")
	old, err := dbutil.Open(ctx, path, schema91, "radius")
	if err != nil {
		t.Fatal(err)
	}
	_ = old.Close()
	store, err := OpenStore(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	v := adminView(t, statusOver(t, store, noAlerts, time.Now()))
	b, _ := json.Marshal(v)
	if v.Enabled || v.State != "" || v.DisableWarning != "" || len(v.Devices) != 0 || v.Devices == nil || v.WiFiNames == nil {
		t.Errorf("upgraded read %s", b)
	}
}
