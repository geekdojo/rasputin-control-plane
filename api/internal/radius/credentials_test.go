package radius

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/auth"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

// TC-1044-22: NewCredentials refuses each missing collaborator, and does no
// I/O: every collaborator here fails on use, and building succeeds.
func TestNewCredentials_TC1044_22(t *testing.T) {
	r := newCredRig(t)
	full := r.c.d
	full.Accounts, full.Users = &credFake{readErr: errFake, writeErr: errFake}, &credFake{readErr: errFake, writeErr: errFake}
	full.Rand = &failingRand{}
	if _, err := NewCredentials(full); err != nil {
		t.Fatalf("full deps: %v", err)
	}
	v := reflect.ValueOf(&full).Elem()
	for i := range v.NumField() {
		f := v.Type().Field(i)
		d := full
		dv := reflect.ValueOf(&d).Elem().Field(i)
		if f.Name == "CADeps" {
			d.CADeps.Log = nil
		} else {
			dv.Set(reflect.Zero(f.Type))
		}
		if _, err := NewCredentials(d); err == nil {
			t.Errorf("NewCredentials accepted a missing %s", f.Name)
		}
	}
}

// TC-1044-23 (the service's half; the handler's is in api): a platform,
// name or import password out of bounds is refused invalid_request with its
// sentence; the import password's minimum is importPasswordMinChars,
// counted in characters; an account or state read that fails is
// ErrCheckUnavailable.
func TestCheckIssue_Input_TC1044_23(t *testing.T) {
	r := newCredRig(t)
	r.enable()
	min := strings.Repeat("é", importPasswordMinChars)
	for _, tc := range []struct {
		what               string
		platform, name, pw string
		want               string
	}{
		{"android", "android", "laptop", min, sentencePlatform},
		{"empty platform", "", "laptop", min, sentencePlatform},
		{"empty name", "linux", "", min, sentenceDeviceName},
		{"65-character name", "linux", strings.Repeat("n", 65), min, sentenceDeviceName},
		{"control character", "linux", "lap\ttop", min, sentenceDeviceName},
		{"empty import password", "linux", "laptop", "", sentenceImportPassword},
		{"one below the minimum", "linux", "laptop", strings.Repeat("é", importPasswordMinChars-1), sentenceImportPassword},
		{"the minimum", "linux", "laptop", min, ""},
		{"64-character name", "apple", strings.Repeat("n", 64), min, ""},
	} {
		pl, err := r.c.CheckIssue(testCtx(t), person(credAlice), IssueRequest{Platform: Platform(tc.platform), Name: tc.name,
			ImportPassword: secret.New([]byte(tc.pw))})
		if tc.want == "" {
			if err != nil || pl == nil {
				t.Errorf("%s: %v", tc.what, err)
			}
			continue
		}
		refusedAs(t, tc.what, err, CodeInvalid, tc.want)
	}
	r.ids.readErr = errFake
	if _, err := r.c.CheckIssue(testCtx(t), person(credAlice), IssueRequest{Platform: PlatformLinux, Name: "laptop",
		ImportPassword: secret.New([]byte(min))}); !errors.Is(err, ErrCheckUnavailable) {
		t.Errorf("account read failed: %v", err)
	}
	if _, err := r.c.CheckPassword(testCtx(t), person(credAlice), secret.New([]byte("a-valid-network-password"))); !errors.Is(err, ErrCheckUnavailable) {
		t.Errorf("account read failed (password): %v", err)
	}
	r.ids.readErr = nil
	_ = r.store.Close()
	if _, err := r.c.CheckIssue(testCtx(t), person(credAlice), IssueRequest{Platform: PlatformLinux, Name: "laptop",
		ImportPassword: secret.New([]byte(min))}); !errors.Is(err, ErrCheckUnavailable) {
		t.Errorf("state read failed: %v", err)
	}
}

// TC-1044-06 (the service's half; the handler's is in api): an allowed
// request returns what the sign-in holds, the values and the request's
// session; the job is submitted only by the action, which holds its own
// copy beside the job and marks it fresh before it runs.
func TestCredentialActions_TC1044_06(t *testing.T) {
	r := newCredRig(t)
	r.enable()
	alice := person(credAlice)
	pl, err := r.c.CheckIssue(testCtx(t), alice, IssueRequest{Platform: PlatformApple, Name: "phone",
		ImportPassword: secret.New([]byte("import-pw-1"))})
	if err != nil || pl.Sub != credAlice || pl.Session != alice.Session || pl.Request.Name != "phone" ||
		string(pl.Request.ImportPassword.Reveal()) != "import-pw-1" {
		t.Fatalf("payload %+v, %v", pl, err)
	}
	if list, _ := r.jstore.ListJobs(testCtx(t), 10); len(list) != 0 {
		t.Fatalf("a check submitted %d jobs", len(list))
	}
	before := r.jobIDs(accounts.KindIssueDeviceCertificate)
	next, err := r.c.Actions()[accounts.KindIssueDeviceCertificate].Run(testCtx(t), alice, pl)
	pl.Destroy() // as the sign-in does once Run returns
	if err != nil || next != "/profile#network" {
		t.Fatalf("Run: %q %v", next, err)
	}
	j := r.wait(r.newJob(accounts.KindIssueDeviceCertificate, before))
	if j.Status != jobs.StatusSucceeded || j.Kind != accounts.KindIssueDeviceCertificate || j.CreatedBy != credAlice {
		t.Fatalf("job %s %s %s", j.Kind, j.Status, j.Error)
	}
	if _, ok := r.dl.Take(j.ID, credAlice, alice.Session); !ok {
		t.Error("the file is not held for the request's session")
	}
	// Another person's payload is refused, and submits nothing.
	if _, err := r.c.Actions()[accounts.KindSetNetworkPassword].Run(testCtx(t), person(credBob),
		&PasswordPayload{Sub: credAlice, Password: secret.New([]byte("x"))}); err == nil {
		t.Error("Bob's sign-in ran Alice's payload")
	}
	if list, _ := r.jstore.ListJobs(testCtx(t), 10); len(list) != 1 {
		t.Errorf("%d jobs", len(list))
	}
}

// TC-1044-13 (the store's half; the routes' is in api): a file is fetched
// once, only by its owner from the session that asked for it.
func TestDownloads_TC1044_13(t *testing.T) {
	d := NewDownloads()
	s := person(credAlice).Session
	d.Put("job-1", credAlice, s, DeviceFile{Body: []byte("file")})
	other := s
	other.SID = "sid-other"
	later := s
	later.CreatedAt = s.CreatedAt.Add(time.Second)
	acct := s
	acct.Kind = auth.SessionAccount
	for what, try := range map[string]func() bool{
		"Bob":              func() bool { _, ok := d.Take("job-1", credBob, s); return ok },
		"another session":  func() bool { _, ok := d.Take("job-1", credAlice, other); return ok },
		"a later session":  func() bool { _, ok := d.Take("job-1", credAlice, later); return ok },
		"an account door":  func() bool { _, ok := d.Take("job-1", credAlice, acct); return ok },
		"no session":       func() bool { _, ok := d.Take("job-1", credAlice, auth.SessionRef{}); return ok },
		"another job's id": func() bool { _, ok := d.Take("job-2", credAlice, s); return ok },
	} {
		if try() {
			t.Errorf("%s took the file", what)
		}
	}
	if f, ok := d.Take("job-1", credAlice, s); !ok || string(f.Body) != "file" {
		t.Fatal("the owner's session did not get the file")
	}
	if _, ok := d.Take("job-1", credAlice, s); ok || d.size() != 0 {
		t.Error("fetched twice")
	}
}

// hookFake is the account the hook reads and the writes it makes.
type hookFake struct {
	acct     NetworkAccount
	readErr  error
	writeErr error
	edits    int
	clears   int
	devices  []string
	cleared  bool
}

func (h *hookFake) ByID(context.Context, string) (NetworkAccount, error) {
	if h.readErr != nil {
		return NetworkAccount{}, h.readErr
	}
	return h.acct, nil
}

func (h *hookFake) EditNetworkDevices(_ context.Context, _ string, edit func([]string) []string) error {
	h.edits++
	if h.writeErr != nil {
		return h.writeErr
	}
	h.devices = edit(h.devices)
	return nil
}

func (h *hookFake) ClearNetworkVerifier(context.Context, string) error {
	h.clears++
	if h.writeErr != nil {
		return h.writeErr
	}
	h.cleared = true
	return nil
}

// TC-1044-18: network_change deletes every device record once join is
// gone, and clears the verifier once every grant that uses it is gone;
// disable, delete and remove_access are not_needed; a read or a write that
// fails is an error, which fails the network step.
func TestNetworkHook_TC1044_18(t *testing.T) {
	dev := []DeviceRecord{{ID: "0123456789abcdef"}}
	for _, tc := range []struct {
		name               string
		grants             []Level
		wantEdit, wantClr  bool
		wantOutcome        string
		readErr, writeErrs error
	}{
		{"join removed", nil, true, true, hookRemoved, nil, nil},
		{"join removed, gear-read kept", []Level{LevelGearRead}, true, false, hookRemoved, nil, nil},
		{"join kept", []Level{LevelJoin}, false, false, hookNotNeeded, nil, nil},
		// TC-1292-13: a stored gear-admin uses no password, and keeps none.
		{"gear-admin alone", []Level{levelRetired}, true, true, hookRemoved, nil, nil},
		{"gear-read and gear-admin", []Level{LevelGearRead, levelRetired}, true, false, hookRemoved, nil, nil},
		{"read fails", nil, false, false, "", errFake, nil},
		{"write fails", nil, true, false, "", nil, errFake},
	} {
		f := &hookFake{acct: NetworkAccount{ID: credAlice, Grants: tc.grants, Verifier: secret.New([]byte("phc")), Devices: dev},
			devices: []string{"0123456789abcdef:0a:linux:1800000000:x"}, readErr: tc.readErr, writeErr: tc.writeErrs}
		h, err := NewNetworkHook(f, f, &sync.Mutex{}, noSignOff)
		if err != nil {
			t.Fatal(err)
		}
		out, err := h.Revoke(testCtx(t), credAlice, accounts.NetworkChange)
		if tc.wantOutcome == "" {
			if err == nil {
				t.Errorf("%s: no error", tc.name)
			}
			continue
		}
		if err != nil || out.Outcome != tc.wantOutcome || (f.edits == 1) != tc.wantEdit || f.cleared != tc.wantClr {
			t.Errorf("%s: %+v %v, edits %d, cleared %v", tc.name, out, err, f.edits, f.cleared)
		}
		if tc.wantEdit && len(f.devices) != 0 {
			t.Errorf("%s: records left %v", tc.name, f.devices)
		}
	}
	for _, kind := range []accounts.RevokeKind{accounts.Disable, accounts.Delete, accounts.RemoveAccess} {
		f := &hookFake{acct: NetworkAccount{ID: credAlice, Devices: dev, Verifier: secret.New([]byte("phc"))}}
		h, _ := NewNetworkHook(f, f, &sync.Mutex{}, noSignOff)
		if out, err := h.Revoke(testCtx(t), credAlice, kind); err != nil || out.Outcome != hookNotNeeded || f.edits+f.clears != 0 {
			t.Errorf("%s: %+v %v", kind, out, err)
		}
	}
	if _, err := NewNetworkHook(nil, &hookFake{}, &sync.Mutex{}, noSignOff); err == nil {
		t.Error("NewNetworkHook accepted a nil reader")
	}
}

// recLock records Lock and Unlock into calls, and is a real mutex.
type recLock struct {
	mu    sync.Mutex
	calls *[]string
}

func (l *recLock) Lock()   { l.mu.Lock(); *l.calls = append(*l.calls, "lock") }
func (l *recLock) Unlock() { *l.calls = append(*l.calls, "unlock"); l.mu.Unlock() }

// recClearer records the write into calls.
type recClearer struct {
	calls *[]string
	err   error
}

func (c recClearer) ClearNetworkVerifier(context.Context, string) error {
	*c.calls = append(*c.calls, "write")
	return c.err
}

// TC-1044-34: LockedClearer locks, writes, then unlocks; a write error is
// returned unchanged and the lock is still released; a holder of the lock
// delays the clear until it unlocks.
func TestLockedClearer_TC1044_34(t *testing.T) {
	var calls []string
	lock := &recLock{calls: &calls}
	c := LockedClearer{Users: recClearer{calls: &calls}, Lock: lock}
	if err := c.ClearNetworkVerifier(testCtx(t), credAlice); err != nil || strings.Join(calls, ",") != "lock,write,unlock" {
		t.Errorf("calls %v, %v", calls, err)
	}
	calls = nil
	c.Users = recClearer{calls: &calls, err: errFake}
	if err := c.ClearNetworkVerifier(testCtx(t), credAlice); err != errFake || strings.Join(calls, ",") != "lock,write,unlock" {
		t.Errorf("error path: calls %v, %v", calls, err)
	}
	if !lock.mu.TryLock() {
		t.Fatal("the lock is held after an error")
	}
	lock.mu.Unlock()

	var mu sync.Mutex
	done := make(chan struct{})
	var order []string
	var omu sync.Mutex
	note := func(s string) { omu.Lock(); order = append(order, s); omu.Unlock() }
	mu.Lock()
	go func() {
		_ = LockedClearer{Users: noteClearer(note), Lock: &mu}.ClearNetworkVerifier(context.Background(), credAlice)
		close(done)
	}()
	// The write cannot be noted before the holder's note: it waits on mu.
	note("holder unlocks")
	mu.Unlock()
	<-done
	if strings.Join(order, ",") != "holder unlocks,write" {
		t.Errorf("order %v", order)
	}
}

// noteClearer notes its write.
type noteClearer func(string)

func (n noteClearer) ClearNetworkVerifier(context.Context, string) error { n("write"); return nil }
