package setup

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/api/internal/setup/setuptest"
)

// The first-install report prompt (geekdojo/geekdojo-brain#1209), against a
// real SQLite settings store in a temp dir.

// reportFixture is a service over a real store at path.
type reportFixture struct {
	path  string
	store *Store
	svc   *Service
}

func newReportFixture(t *testing.T) *reportFixture {
	t.Helper()
	path := filepath.Join(t.TempDir(), "setup.db")
	f := &reportFixture{path: path}
	f.open(t)
	return f
}

// open opens the store at f.path, as the api does at boot.
func (f *reportFixture) open(t *testing.T) {
	t.Helper()
	s, err := OpenStore(context.Background(), f.path)
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	f.store = s
	f.svc = NewService(s, Probes{}, "", "", "")
}

func (f *reportFixture) value(t *testing.T) string {
	t.Helper()
	v, err := f.store.Get(context.Background(), KeyInstallReport)
	if err != nil {
		t.Fatalf("Get %s: %v", KeyInstallReport, err)
	}
	return v
}

func (f *reportFixture) pending(t *testing.T) bool {
	t.Helper()
	st, err := f.svc.GetState(context.Background())
	if err != nil {
		t.Fatalf("GetState: %v", err)
	}
	return st.InstallReportPending
}

func (f *reportFixture) completedAt(t *testing.T) time.Time {
	t.Helper()
	at, err := f.store.GetTime(context.Background(), KeyWizardCompletedAt)
	if err != nil || at == nil {
		t.Fatalf("GetTime %s: %v %v", KeyWizardCompletedAt, at, err)
	}
	return *at
}

func (f *reportFixture) finish(t *testing.T) {
	t.Helper()
	if err := f.svc.MarkCompleted(context.Background()); err != nil {
		t.Fatalf("MarkCompleted: %v", err)
	}
}

func admin(sub string) authz.Submitter {
	return authz.Person(authz.Subject{Sub: sub, Roles: []string{"admin"}})
}

func decision(t *testing.T, choice, source string) InstallReportDecision {
	t.Helper()
	d, err := ParseInstallReportDecision(choice, source)
	if err != nil {
		t.Fatalf("parse %q %q: %v", choice, source, err)
	}
	return d
}

func (f *reportFixture) decide(t *testing.T, by authz.Submitter, choice, source string) bool {
	t.Helper()
	ok, err := f.svc.DecideInstallReport(context.Background(), by, decision(t, choice, source))
	if err != nil {
		t.Fatalf("DecideInstallReport: %v", err)
	}
	return ok
}

// TC-1209-01: the first Finish makes the cluster eligible.
func TestInstallReport_TC_1209_01_FirstFinishArms(t *testing.T) {
	f := newReportFixture(t)
	f.finish(t)
	if v := f.value(t); v != "pending" {
		t.Errorf("stored %q, want pending", v)
	}
	_ = f.completedAt(t)
	if !f.pending(t) {
		t.Error("GetState: InstallReportPending false after the first Finish")
	}
}

// TC-1209-02: a repeat Finish never re-arms, and still rewrites the timestamp.
func TestInstallReport_TC_1209_02_RepeatFinishNeverRearms(t *testing.T) {
	for _, tc := range []struct{ choice, source, want string }{
		{"skip", "", "skipped"},
		{"report", "youtube", "reported:youtube"},
	} {
		t.Run(tc.want, func(t *testing.T) {
			f := newReportFixture(t)
			f.finish(t)
			first := f.completedAt(t)
			if !f.decide(t, admin("a"), tc.choice, tc.source) {
				t.Fatal("the decision was not recorded")
			}
			time.Sleep(2 * time.Millisecond)
			f.finish(t)
			if v := f.value(t); v != tc.want {
				t.Errorf("stored %q after a repeat Finish, want %q", v, tc.want)
			}
			if f.pending(t) {
				t.Error("pending after a repeat Finish")
			}
			second := f.completedAt(t)
			if second.Before(first) || second.Equal(first) {
				t.Errorf("timestamp %v not rewritten past %v", second, first)
			}
		})
	}
}

// TC-1209-03: a cluster complete before the prompt existed (an upgrade, or a
// restore of a pre-release backup) stays quiet; a restored, decided cluster
// keeps its value.
func TestInstallReport_TC_1209_03_UpgradeAndRestoreStayQuiet(t *testing.T) {
	ctx := context.Background()
	t.Run("upgraded", func(t *testing.T) {
		f := newReportFixture(t)
		if err := f.store.SetTime(ctx, KeyWizardCompletedAt, time.Now().Add(-time.Hour)); err != nil {
			t.Fatal(err)
		}
		if f.pending(t) {
			t.Error("pending before Finish")
		}
		f.finish(t)
		if f.pending(t) {
			t.Error("pending after Finish")
		}
		if v := f.value(t); v != "" {
			t.Errorf("stored %q, want the key absent", v)
		}
	})
	t.Run("restored decided", func(t *testing.T) {
		f := newReportFixture(t)
		if err := f.store.SetTime(ctx, KeyWizardCompletedAt, time.Now().Add(-time.Hour)); err != nil {
			t.Fatal(err)
		}
		if err := f.store.Set(ctx, KeyInstallReport, "reported:friend"); err != nil {
			t.Fatal(err)
		}
		f.finish(t)
		if v := f.value(t); v != "reported:friend" {
			t.Errorf("stored %q, want reported:friend", v)
		}
	})
}

// TC-1209-04: setup never finished: nothing is pending and a decision writes
// nothing.
func TestInstallReport_TC_1209_04_IncompleteNeverArms(t *testing.T) {
	f := newReportFixture(t)
	if f.pending(t) {
		t.Error("pending on a fresh store")
	}
	ok, err := f.svc.DecideInstallReport(context.Background(), admin("a"), decision(t, "report", "search"))
	if err != nil || ok {
		t.Errorf("DecideInstallReport = %v, %v; want false, nil", ok, err)
	}
	if v := f.value(t); v != "" {
		t.Errorf("stored %q, want no row", v)
	}
}

// TC-1209-05: 20 concurrent Finishes: no error, one insert, pending.
func TestInstallReport_TC_1209_05_ConcurrentFinish(t *testing.T) {
	f := newReportFixture(t)
	const n = 20
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- f.svc.MarkCompleted(context.Background())
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Errorf("MarkCompleted: %v", err)
		}
	}
	if v := f.value(t); v != "pending" {
		t.Errorf("stored %q, want pending", v)
	}
	// Exactly one call inserted the timestamp: a further insert finds it.
	inserted, err := f.store.InsertIfAbsent(context.Background(), KeyWizardCompletedAt, "1")
	if err != nil || inserted {
		t.Errorf("InsertIfAbsent after the race = %v, %v; want false, nil", inserted, err)
	}
}

// TC-1209-06: the first decision wins across administrators.
func TestInstallReport_TC_1209_06_FirstWriteWins(t *testing.T) {
	for _, tc := range []struct {
		name           string
		a, aSrc, b, bS string
		want           string
	}{
		{"report then report", "report", "youtube", "report", "friend", "reported:youtube"},
		{"skip then report", "skip", "", "report", "search", "skipped"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newReportFixture(t)
			f.finish(t)
			if !f.decide(t, admin("a"), tc.a, tc.aSrc) {
				t.Error("admin A: not recorded")
			}
			if f.decide(t, admin("b"), tc.b, tc.bS) {
				t.Error("admin B: recorded over A")
			}
			if v := f.value(t); v != tc.want {
				t.Errorf("stored %q, want %q", v, tc.want)
			}
		})
	}
}

// TC-1209-07: 20 parallel tabs decide at once; exactly one wins, and the
// stored value is the winner's.
func TestInstallReport_TC_1209_07_ParallelDecisions(t *testing.T) {
	f := newReportFixture(t)
	f.finish(t)
	sources := ReportSources()
	const n = 20
	type result struct {
		d   InstallReportDecision
		ok  bool
		err error
	}
	results := make([]result, n)
	var wg sync.WaitGroup
	for i := range n {
		d := decision(t, "report", string(sources[i%len(sources)]))
		if i%3 == 0 {
			d = decision(t, "skip", "")
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			ok, err := f.svc.DecideInstallReport(context.Background(), admin(fmt.Sprintf("a%d", i)), d)
			results[i] = result{d, ok, err}
		}()
	}
	wg.Wait()
	var winners []InstallReportDecision
	for _, r := range results {
		if r.err != nil {
			t.Errorf("DecideInstallReport: %v", r.err)
		}
		if r.ok {
			winners = append(winners, r.d)
		}
	}
	if len(winners) != 1 {
		t.Fatalf("%d calls recorded, want exactly 1", len(winners))
	}
	if v := f.value(t); v != winners[0].stored() {
		t.Errorf("stored %q, want the winner's %q", v, winners[0].stored())
	}
}

// TC-1209-08: the service authorizes the decision (SEC-AUTHZ, ERR-CLOSED).
func TestInstallReport_TC_1209_08_ServiceAuthorizes(t *testing.T) {
	f := newReportFixture(t)
	f.finish(t)
	for name, by := range map[string]authz.Submitter{
		"viewer":   authz.Person(authz.Subject{Sub: "v", Roles: []string{"viewer"}}),
		"operator": authz.Person(authz.Subject{Sub: "o", Roles: []string{"operator"}}),
		"zero":     {},
	} {
		ok, err := f.svc.DecideInstallReport(context.Background(), by, decision(t, "report", "search"))
		if !errors.Is(err, ErrInstallReportNotPermitted) || ok {
			t.Errorf("%s: %v, %v; want ErrInstallReportNotPermitted", name, ok, err)
		}
	}
	if v := f.value(t); v != "pending" {
		t.Errorf("stored %q, want pending", v)
	}
	// The zero decision, never made by the parser, is refused too.
	if _, err := f.svc.DecideInstallReport(context.Background(), admin("a"), InstallReportDecision{}); !errors.Is(err, ErrInvalidInstallReport) {
		t.Errorf("zero decision: %v, want ErrInvalidInstallReport", err)
	}
	if v := f.value(t); v != "pending" {
		t.Errorf("stored %q after the zero decision, want pending", v)
	}
}

// TC-1209-09: the choice, and a pending prompt, survive a reboot.
func TestInstallReport_TC_1209_09_SurvivesReopen(t *testing.T) {
	t.Run("decided", func(t *testing.T) {
		f := newReportFixture(t)
		f.finish(t)
		if !f.decide(t, admin("a"), "report", "") {
			t.Fatal("not recorded")
		}
		_ = f.store.Close()
		f.open(t)
		if v := f.value(t); v != "reported:unknown" {
			t.Errorf("stored %q after reopen, want reported:unknown", v)
		}
		if f.pending(t) {
			t.Error("pending after reopen")
		}
	})
	t.Run("pending", func(t *testing.T) {
		f := newReportFixture(t)
		f.finish(t)
		_ = f.store.Close()
		f.open(t)
		if v := f.value(t); v != "pending" {
			t.Errorf("stored %q after reopen, want pending", v)
		}
		if !f.pending(t) {
			t.Error("not pending after reopen")
		}
	})
}

// TC-1209-10: input parsing and the URL slug set (SEC-INPUT).
func TestInstallReport_TC_1209_10_Parse(t *testing.T) {
	cases := []struct {
		choice, source, want string // want "" means ErrInvalidInstallReport
	}{
		{"report", "search", "reported:search"},
		{"report", "youtube", "reported:youtube"},
		{"report", "reddit-forum", "reported:reddit-forum"},
		{"report", "social", "reported:social"},
		{"report", "directory", "reported:directory"},
		{"report", "friend", "reported:friend"},
		{"report", "other", "reported:other"},
		{"report", "unknown", "reported:unknown"},
		{"report", "", "reported:unknown"},
		{"skip", "", "skipped"},
		{"skip", "youtube", "skipped"},
		{"skip", "../x", "skipped"},
		{"report", "YouTube", ""},
		{"report", " search ", ""},
		{"report", "../x", ""},
		{"report", "search?x=1", ""},
		{"report", "other/extra", ""},
		{"", "search", ""},
		{"accept", "search", ""},
	}
	for _, c := range cases {
		d, err := ParseInstallReportDecision(c.choice, c.source)
		if c.want == "" {
			if !errors.Is(err, ErrInvalidInstallReport) {
				t.Errorf("%q %q: err %v, want ErrInvalidInstallReport", c.choice, c.source, err)
			}
			continue
		}
		if err != nil {
			t.Errorf("%q %q: %v", c.choice, c.source, err)
			continue
		}
		if got := d.stored(); got != c.want {
			t.Errorf("%q %q: stored %q, want %q", c.choice, c.source, got, c.want)
		}
		if c.choice == "skip" && d.Source() != "" {
			t.Errorf("%q %q: a skip kept source %q", c.choice, c.source, d.Source())
		}
	}
	want := "search youtube reddit-forum social directory friend other unknown"
	var got []string
	for _, s := range ReportSources() {
		got = append(got, string(s))
	}
	if strings.Join(got, " ") != want {
		t.Errorf("ReportSources = %v, want %s", got, want)
	}
}

// TC-1209-11: an unreadable install-report key fails GetState, never reading
// as pending.
func TestInstallReport_TC_1209_11_UnreadableKeyFailsState(t *testing.T) {
	f := newReportFixture(t)
	f.finish(t)
	setuptest.UnreadableKey(t, f.path, KeyInstallReport)
	st, err := f.svc.GetState(context.Background())
	if err == nil || st != nil {
		t.Fatalf("GetState = %+v, %v; want nil and an error", st, err)
	}
	if !strings.Contains(err.Error(), KeyInstallReport) {
		t.Errorf("error %q does not name the key", err)
	}
}
