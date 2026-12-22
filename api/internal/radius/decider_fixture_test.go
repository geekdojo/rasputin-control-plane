package radius

import (
	"context"
	"crypto/rand"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/secret"
)

// verifierCache holds one Argon2id verifier per password: each costs a real
// check to make, so a test run makes each once.
var verifierCache = struct {
	mu sync.Mutex
	m  map[string][]byte
}{m: map[string][]byte{}}

func verifierFor(t testing.TB, pw string) []byte {
	t.Helper()
	verifierCache.mu.Lock()
	defer verifierCache.mu.Unlock()
	if v, ok := verifierCache.m[pw]; ok {
		return v
	}
	v, err := NewVerifier(secret.New([]byte(pw)), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	b := append([]byte(nil), v.Reveal()...)
	verifierCache.m[pw] = b
	return b
}

// countingChecker counts Check and Dummy separately. A password checks when
// it equals right. With block set, Check signals entered and waits on block.
type countingChecker struct {
	mu      sync.Mutex
	right   map[string]bool
	checks  int
	dummies int
	entered chan struct{}
	block   chan struct{}
}

func (c *countingChecker) Check(_ Verifier, pw secret.Value) bool {
	c.mu.Lock()
	c.checks++
	entered, block := c.entered, c.block
	ok := false
	for r := range c.right {
		if secret.Equal(pw, secret.New([]byte(r))) {
			ok = true
		}
	}
	c.mu.Unlock()
	if block != nil {
		entered <- struct{}{}
		<-block
	}
	return ok
}

func (c *countingChecker) Dummy(Verifier, secret.Value) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.dummies++
}

func (c *countingChecker) counts() (checks, dummies int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.checks, c.dummies
}

func (c *countingChecker) reset() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.checks, c.dummies = 0, 0
}

// fakeAccount is an account the fake identity service holds. Verifier is
// the PHC bytes, or nil for none.
type fakeAccount struct {
	id, name string
	enabled  bool
	grants   []Level
	verifier []byte
	devices  []DeviceRecord
}

// fakeAccounts is the accountReader and the verifierClearer over the same
// accounts, as the identity service is.
type fakeAccounts struct {
	mu       sync.Mutex
	accounts map[string]*fakeAccount // by id
	err      error                   // every read
	clearErr error
	clears   int
}

func (f *fakeAccounts) add(a fakeAccount) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.accounts[a.id] = &a
}

func (f *fakeAccounts) setVerifier(id string, v []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.accounts[id].verifier = v
}

func (f *fakeAccounts) hasVerifier(id string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.accounts[id].verifier != nil
}

// read is a fresh NetworkAccount, as each Admin API read is: the decider
// destroys the verifier it was given.
func (a *fakeAccount) read() NetworkAccount {
	n := NetworkAccount{ID: a.id, Enabled: a.enabled, Grants: append([]Level(nil), a.grants...), Devices: a.devices}
	if a.verifier != nil {
		n.Verifier = secret.New(a.verifier)
	}
	return n
}

func (f *fakeAccounts) ByUsername(_ context.Context, name Username) (NetworkAccount, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return NetworkAccount{}, f.err
	}
	for _, a := range f.accounts {
		if a.name == string(name) {
			return a.read(), nil
		}
	}
	return NetworkAccount{}, ErrAccountNotFound
}

func (f *fakeAccounts) ByID(_ context.Context, id string) (NetworkAccount, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return NetworkAccount{}, f.err
	}
	if a, ok := f.accounts[id]; ok {
		return a.read(), nil
	}
	return NetworkAccount{}, ErrAccountNotFound
}

func (f *fakeAccounts) ClearNetworkVerifier(_ context.Context, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.clears++
	if f.clearErr != nil {
		return f.clearErr
	}
	f.accounts[id].verifier = nil
	return nil
}

// fakeDeviceLookup is the registry.
type fakeDeviceLookup struct {
	devices map[string]Device
	err     error
	// seen records each Seen call; its err fails them.
	seen *seenRecorder
}

// seenRecorder is the Seen calls a fakeDeviceLookup received.
type seenRecorder struct {
	mu    sync.Mutex
	calls []seenCall
	err   error
}

type seenCall struct {
	id string
	at time.Time
}

func (f fakeDeviceLookup) Seen(_ context.Context, id string, at time.Time) error {
	if f.seen == nil {
		return nil
	}
	f.seen.mu.Lock()
	defer f.seen.mu.Unlock()
	f.seen.calls = append(f.seen.calls, seenCall{id: id, at: at})
	return f.seen.err
}

func (r *seenRecorder) all() []seenCall {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]seenCall(nil), r.calls...)
}

func (f fakeDeviceLookup) DeviceInfo(_ context.Context, id string) (Device, error) {
	if f.err != nil {
		return Device{}, f.err
	}
	if d, ok := f.devices[id]; ok {
		return d, nil
	}
	return Device{}, ErrDeviceNotFound
}

type fakeState struct {
	st  State
	err error
}

func (f *fakeState) Get(context.Context) (State, error) { return f.st, f.err }

// faultyFailures is the real store with injectable faults.
type faultyFailures struct {
	*Store
	failuresErr, missErr, resetErr error
}

func (f *faultyFailures) Failures(ctx context.Context, id, sum string) (int, time.Time, error) {
	if f.failuresErr != nil {
		return 0, time.Time{}, f.failuresErr
	}
	return f.Store.Failures(ctx, id, sum)
}

func (f *faultyFailures) Miss(ctx context.Context, id, sum string, now time.Time) (int, error) {
	if f.missErr != nil {
		return 0, f.missErr
	}
	return f.Store.Miss(ctx, id, sum, now)
}

func (f *faultyFailures) ResetFailures(ctx context.Context, id string) error {
	if f.resetErr != nil {
		return f.resetErr
	}
	return f.Store.ResetFailures(ctx, id)
}

// The fixture's accounts and devices.
const (
	aliceID   = "11111111-1111-4111-8111-111111111111"
	disID     = "22222222-2222-4222-8222-222222222222"
	noVerID   = "33333333-3333-4333-8333-333333333333"
	noGrantID = "44444444-4444-4444-8444-444444444444"
	adminID   = "55555555-5555-4555-8555-555555555555"
	bobID     = "66666666-6666-4666-8666-666666666666"
	selfNode  = "cp1"

	rightPassword = "right-password"
	wrongPassword = "wrong-password"
)

var t0 = time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)

// drig is a decider over fakes for the identity service, the registry and
// the state, a real failure store, a clock the test sets and a counting
// checker.
type drig struct {
	t        *testing.T
	accounts *fakeAccounts
	devices  fakeDeviceLookup
	state    *fakeState
	store    *Store
	failures *faultyFailures
	checker  *countingChecker
	log      *recLog
	now      time.Time
	cap      int
	dbPath   string
	dec      *Decider
}

func newDrig(t *testing.T) *drig {
	t.Helper()
	r := &drig{
		t:        t,
		accounts: &fakeAccounts{accounts: map[string]*fakeAccount{}},
		devices: fakeDeviceLookup{devices: map[string]Device{
			"gear-1": {ID: "gear-1", Uses: Uses{Gear: true}},
			"ap-1":   {ID: "ap-1", Uses: Uses{Access: true}},
			"custom": {ID: "custom", Uses: Uses{Gear: true, Access: true}, Profile: Profile{Custom: map[Level][]Attr{
				LevelGearRead: {{Name: "Reply-Message", Value: "%{User-Password}"}, {Name: "Filter-Id", Value: "readers"}},
			}}},
		}, seen: &seenRecorder{}},
		state:   &fakeState{st: State{Enabled: true}},
		checker: &countingChecker{right: map[string]bool{rightPassword: true}},
		log:     &recLog{},
		now:     t0,
		cap:     maxConcurrentChecks,
		dbPath:  filepath.Join(t.TempDir(), "rasputin.db"),
	}
	r.openStore()
	v := verifierFor(t, rightPassword)
	for _, a := range []fakeAccount{
		{id: aliceID, name: "alice", enabled: true, grants: []Level{LevelGearRead, LevelJoin}, verifier: v},
		{id: bobID, name: "bob", enabled: true, grants: []Level{LevelGearRead}, verifier: v},
		{id: disID, name: "dis", enabled: false, grants: []Level{LevelGearRead}, verifier: v},
		{id: noVerID, name: "nov", enabled: true, grants: []Level{LevelGearRead}},
		{id: noGrantID, name: "nogrant", enabled: true, verifier: v},
		{id: adminID, name: "admin", enabled: true, grants: []Level{LevelGearAdmin, LevelGearRead}, verifier: v},
	} {
		r.accounts.add(a)
	}
	r.build()
	return r
}

// openStore (re)opens the failure store over the rig's database file, as
// an api restart does.
func (r *drig) openStore() {
	r.t.Helper()
	if r.store != nil {
		_ = r.store.Close()
	}
	s, err := OpenStore(context.Background(), r.dbPath)
	if err != nil {
		r.t.Fatal(err)
	}
	r.t.Cleanup(func() { _ = s.Close() })
	r.store = s
	r.failures = &faultyFailures{Store: s}
}

// build (re)makes the decider over the rig's current collaborators.
func (r *drig) build() {
	r.t.Helper()
	d, err := NewDecider(DeciderDeps{
		Accounts: r.accounts, Clearer: r.accounts, Checker: r.checker, Devices: r.devices,
		Failures: r.failures, State: r.state, Now: func() time.Time { return r.now },
		SelfNodeID: selfNode, Cap: r.cap, Rand: rand.Reader, Log: r.log.logger(),
	})
	if err != nil {
		r.t.Fatal(err)
	}
	r.dec = d
}

var self = Caller{NodeID: selfNode, CorrelationID: "corr-1"}

func pap(device, name, pw string) PasswordRequest {
	u, _ := ParseUsername(name)
	return PasswordRequest{Device: device, Username: u, Password: secret.New([]byte(pw))}
}

func (r *drig) pap(name, pw string) Decision {
	return r.dec.DecidePassword(context.Background(), self, pap("gear-1", name, pw))
}

// failures is the account's stored count and last failure, against the
// verifier for rightPassword.
func (r *drig) failuresOf(id string) (int, time.Time) {
	r.t.Helper()
	n, last, err := r.store.Failures(context.Background(), id, verifierSum(secret.New(verifierFor(r.t, rightPassword))))
	if err != nil {
		r.t.Fatal(err)
	}
	return n, last
}

// missPastWaits decides n wrong passwords for alice, stepping the clock past
// each wait first.
func (r *drig) missPastWaits(n int) {
	r.t.Helper()
	for i := 0; i < n; i++ {
		count, last := r.failuresOf(aliceID)
		if w := waitFor(count); w > 0 {
			r.now = last.Add(w)
		}
		if d := r.pap("alice", wrongPassword); d.Reason != reasonWrongPassword {
			r.t.Fatalf("miss %d: reason %q, want %q", i+1, d.Reason, reasonWrongPassword)
		}
	}
}

func (r *drig) cleared() []ClearedAccount {
	r.t.Helper()
	c, err := r.store.Cleared(context.Background())
	if err != nil {
		r.t.Fatal(err)
	}
	return c
}

func countLines(log, level, msg string) int {
	n := 0
	for _, l := range strings.Split(log, "\n") {
		if strings.Contains(l, "level="+level) && strings.Contains(l, msg) {
			n++
		}
	}
	return n
}

var errBoom = errors.New("boom")
