package events

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
)

// errRecordDown stands in for the audit record's ErrUnavailable.
var errRecordDown = errors.New("test: the audit record is unavailable")

// callLog is one interleaved log of record and delivery calls.
type callLog struct {
	mu    sync.Mutex
	calls []string
}

func (c *callLog) add(s string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls = append(c.calls, s)
}

func (c *callLog) all() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.calls...)
}

// fakeRecord records into log, failing the call whose id is failOn while
// failing is set. recorded is every id it took, once each.
type fakeRecord struct {
	log      *callLog
	mu       sync.Mutex
	failOn   string
	failing  bool
	recorded map[string]int
}

func (f *fakeRecord) take(kind, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failing && id == f.failOn {
		return fmt.Errorf("record: %w", errRecordDown)
	}
	if f.recorded == nil {
		f.recorded = map[string]int{}
	}
	f.recorded[id]++
	f.log.add(kind + ":" + id)
	return nil
}

func (f *fakeRecord) RecordUser(_ context.Context, e UserEvent) error { return f.take("record", e.ID) }
func (f *fakeRecord) RecordAdmin(_ context.Context, e AdminEvent) error {
	return f.take("record", e.ID)
}

// orderSink logs each delivery into the same log.
type orderSink struct{ log *callLog }

func (o orderSink) UserEvent(_ context.Context, e UserEvent)   { o.log.add("user:" + e.ID) }
func (o orderSink) AdminEvent(_ context.Context, e AdminEvent) { o.log.add("admin:" + e.ID) }

type recordRig struct {
	admin *fakeAdmin
	marks *fakeMarks
	rec   *fakeRecord
	log   *callLog
	logs  *logkittest.Recorder
	d     *Drainer
}

func newRecordRig(t *testing.T) *recordRig {
	t.Helper()
	log, logs := logkittest.New()
	cl := &callLog{}
	r := &recordRig{admin: &fakeAdmin{}, marks: &fakeMarks{m: map[string]string{}}, rec: &fakeRecord{log: cl}, log: cl, logs: logs}
	clock := &testClock{}
	clock.ms.Store(1 << 40)
	d, err := New(Deps{Admin: r.admin, Marks: r.marks, Signal: NewSignal(clock.now), Realm: "rasputin",
		UserSinks: []UserSink{orderSink{cl}}, AdminSinks: []AdminSink{orderSink{cl}}, Record: r.rec, Log: log})
	if err != nil {
		t.Fatal(err)
	}
	r.d = d
	return r
}

func (r *recordRig) warns(op string) []slog.Record {
	var out []slog.Record
	for _, w := range r.logs.Matching(slog.LevelWarn, "sign-in history not drained") {
		if o, _ := logkittest.Attr(w, "op"); o == op {
			out = append(out, w)
		}
	}
	return out
}

func (r *recordRig) delivered(prefix string) []string {
	var out []string
	for _, c := range r.log.all() {
		if id, ok := strings.CutPrefix(c, prefix+":"); ok {
			out = append(out, id)
		}
	}
	return out
}

// streamCase drives TC-323-21 (user) or TC-323-22 (admin) over r: three
// fresh events, the second's record failing for two passes, then a good one.
func streamCase(t *testing.T, r *recordRig, op, markKey, sinkKind string, afterFirst func()) {
	t.Helper()
	ctx := context.Background()
	before := r.marks.m[markKey]
	r.rec.failOn, r.rec.failing = "e2", true
	r.d.pass(ctx)
	afterFirst()
	if got := r.rec.recorded["e1"]; got != 1 {
		t.Errorf("e1 recorded %d times before the failure, want 1", got)
	}
	if got := r.delivered(sinkKind); len(got) != 0 {
		t.Fatalf("a failed record still delivered %v", got)
	}
	if r.marks.m[markKey] != before {
		t.Fatalf("a failed record moved the mark to %q", r.marks.m[markKey])
	}
	if !behind(t, r.d) {
		t.Fatal("a failed record left behind clear")
	}
	w := r.warns(op)
	if len(w) != 1 {
		t.Fatalf("%d WARN records after one failed pass, want 1", len(w))
	}
	keys := map[string]bool{}
	w[0].Attrs(func(a slog.Attr) bool {
		keys[a.Key] = true
		return true
	})
	if !reflect.DeepEqual(keys, map[string]bool{"op": true, "err": true, "component": true}) {
		t.Errorf("WARN attrs %v, want op and err only (and the logger's component)", keys)
	}
	r.d.pass(ctx)
	if n := len(r.warns(op)); n != 1 {
		t.Errorf("a second failing pass added a WARN: %d", n)
	}
	r.rec.failing = false
	r.d.pass(ctx)
	for _, id := range []string{"e1", "e2", "e3"} {
		if r.rec.recorded[id] < 1 {
			t.Errorf("%s never recorded", id)
		}
	}
	if got := r.delivered(sinkKind); !reflect.DeepEqual(got, []string{"e1", "e2", "e3"}) {
		t.Errorf("delivered %v, want e1 e2 e3 once each, oldest first", got)
	}
	if r.marks.m[markKey] == before {
		t.Error("the good pass stored no mark")
	}
	if behind(t, r.d) {
		t.Error("the good pass left behind set")
	}
	// TC-323-31 (the drainer): its failure and success paths log no fixture
	// user id or address.
	for _, n := range []string{"user-needle", "192.0.2.77"} {
		if strings.Contains(r.logs.Text(), n) {
			t.Errorf("the drain's logs hold %q", n)
		}
	}
}

// TC-323-21: a failed record on the user stream delivers nothing, keeps the
// mark, sets behind with one WARN per outage, and the next good pass
// records and delivers each event once.
func TestDrainer_TC323_21_RecordFailureUserStream(t *testing.T) {
	r := newRecordRig(t)
	r.admin.add(ev("e1", 1000), ev("e2", 2000), ev("e3", 3000))
	streamCase(t, r, "events.user", UserMarkKey, "user", func() {})
	// The record is idempotent on its id (ON CONFLICT DO NOTHING); the drain
	// may hand e1 to it again, but each sink hears each event once.
	if r.rec.recorded["e2"] != 1 || r.rec.recorded["e3"] != 1 {
		t.Errorf("recorded %v", r.rec.recorded)
	}
}

// TC-323-22: as TC-323-21 for the admin stream; the user stream in the same
// passes is unaffected.
func TestDrainer_TC323_22_RecordFailureAdminStream(t *testing.T) {
	r := newRecordRig(t)
	r.admin.admin = []adminRep{{ID: "e1", Time: 1000}, {ID: "e2", Time: 2000}, {ID: "e3", Time: 3000}}
	r.admin.add(ev("u1", 1500))
	streamCase(t, r, "events.admin", AdminMarkKey, "admin", func() {
		if got := r.delivered("user"); !reflect.DeepEqual(got, []string{"u1"}) {
			t.Fatalf("the user stream delivered %v beside a failing admin stream, want u1", got)
		}
		if r.marks.m[UserMarkKey] == "" {
			t.Fatal("the user stream stored no mark beside a failing admin stream")
		}
	})
	if got := r.delivered("user"); !reflect.DeepEqual(got, []string{"u1"}) {
		t.Errorf("the user stream delivered %v over three passes, want u1 once", got)
	}
}

// TC-323-23: every record call, oldest first, comes before any delivery.
func TestDrainer_TC323_23_RecordsComeFirst(t *testing.T) {
	r := newRecordRig(t)
	r.admin.add(ev("c", 3000), ev("a", 1000), ev("b", 2000))
	r.d.pass(context.Background())
	want := []string{"record:a", "record:b", "record:c", "user:a", "user:b", "user:c"}
	if got := r.log.all(); !reflect.DeepEqual(got, want) {
		t.Errorf("calls %v, want %v", got, want)
	}
}

// F-323-18: WaitPass returns once the pass after the one counted has ended,
// and with ctx's error when ctx ends first.
func TestDrainer_WaitPass(t *testing.T) {
	r := newRecordRig(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go r.d.Run(ctx)
	n := r.d.Pass()
	r.d.MarkDirty()
	wctx, wcancel := context.WithTimeout(ctx, time.Minute)
	defer wcancel()
	if err := r.d.WaitPass(wctx, n+1); err != nil {
		t.Fatalf("WaitPass(%d) = %v", n+1, err)
	}
	if r.d.Pass() < n+1 {
		t.Errorf("WaitPass returned before pass %d started", n+1)
	}
	dead, dcancel := context.WithCancel(ctx)
	dcancel()
	if err := r.d.WaitPass(dead, n+100); !errors.Is(err, context.Canceled) {
		t.Errorf("WaitPass on an ended ctx = %v", err)
	}
}

// TC-323-44: UserPath reads users/<id>[/rest] and nothing else.
func TestUserPath_TC323_44(t *testing.T) {
	for _, c := range []struct {
		in       string
		id, rest string
		ok       bool
	}{
		{"users/X", "X", "", true},
		{"users/X/role-mappings/realm", "X", "role-mappings/realm", true},
		{"users/", "", "", false},
		{"users", "", "", false},
		{"usersX/a", "", "", false},
		{"groups/g/role-mappings/clients/c", "", "", false},
	} {
		id, rest, ok := UserPath(c.in)
		if id != c.id || rest != c.rest || ok != c.ok {
			t.Errorf("UserPath(%q) = %q %q %v, want %q %q %v", c.in, id, rest, ok, c.id, c.rest, c.ok)
		}
	}
}
