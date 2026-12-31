package proto

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// eventCase is one row of testdata/events/cases.json.
type eventCase struct {
	Name    string `json:"name"`
	Event   string `json:"event"`
	Ref     string `json:"ref"`
	Payload string `json:"payload"`
}

func loadCases(t *testing.T) []eventCase {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "events", "cases.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cs []eventCase
	if err := json.Unmarshal(b, &cs); err != nil {
		t.Fatal(err)
	}
	if len(cs) < 20 {
		t.Fatalf("%d cases, want the full fixture set", len(cs))
	}
	return cs
}

// payload is the case's payload, with repository.private set to private
// when the payload has a repository.
func (c eventCase) payload(t *testing.T, private bool) map[string]any {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "events", c.Payload))
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	if r, ok := m["repository"].(map[string]any); ok {
		r["private"] = private
	}
	return m
}

// facts reads EventFacts from a case the way jobgate does: the event name
// and ref from the context, the visibility and default branch from the
// payload.
func (c eventCase) facts(t *testing.T, private bool) EventFacts {
	f := EventFacts{EventName: c.Event, Ref: c.Ref}
	if r, ok := c.payload(t, private)["repository"].(map[string]any); ok {
		if p, ok := r["private"].(bool); ok {
			f.RepositoryPrivate = &p
		}
		f.DefaultBranch, _ = r["default_branch"].(string)
	}
	return f
}

func reason(err error) JobRefusalReason {
	var r *JobRefusal
	if errors.As(err, &r) {
		return r.Reason
	}
	return ""
}

func ptr(b bool) *bool { return &b }

// TC-1224-42: a private repository's job is admitted on every event and
// ref, fork pull requests included (README Decisions 2026-12-31).
func TestAdmitsEvent_PrivateEveryEvent_TC1224_42(t *testing.T) {
	for _, ev := range []string{"push", "pull_request", "pull_request_target", "issue_comment", "workflow_run", "merge_group",
		"release", "repository_dispatch", "workflow_dispatch", "schedule"} {
		for _, ref := range []string{"refs/heads/develop", "refs/heads/feature", "refs/tags/v1", "refs/pull/7/merge"} {
			if err := AdmitsEvent(EventFacts{EventName: ev, Ref: ref, DefaultBranch: "develop", RepositoryPrivate: ptr(true)}); err != nil {
				t.Errorf("private %s at %s: %v", ev, ref, err)
			}
		}
	}
	for _, c := range loadCases(t) {
		if err := AdmitsEvent(c.facts(t, true)); err != nil && c.Payload != "schedule-norepo.json" {
			t.Errorf("private fixture %s: %v", c.Name, err)
		}
	}
	if err := AdmitsEvent(EventFacts{EventName: "workflow_dispatch", Ref: "refs/heads/x", RepositoryPrivate: ptr(true)}); err != nil {
		t.Errorf("private dispatch with no default branch: %v", err)
	}
}

// TC-1224-43: a public repository's default-branch push and dispatch, and
// its schedule (with or without a repository in the payload), are admitted.
func TestAdmitsEvent_PublicAdmitted_TC1224_43(t *testing.T) {
	for _, f := range []EventFacts{
		{EventName: "push", Ref: "refs/heads/develop", DefaultBranch: "develop", RepositoryPrivate: ptr(false)},
		{EventName: "workflow_dispatch", Ref: "refs/heads/develop", DefaultBranch: "develop", RepositoryPrivate: ptr(false)},
		{EventName: "schedule", Ref: "refs/heads/develop", DefaultBranch: "develop", RepositoryPrivate: ptr(false)},
		{EventName: "schedule", Ref: "refs/heads/develop"},
	} {
		if err := AdmitsEvent(f); err != nil {
			t.Errorf("%+v: %v", f, err)
		}
	}
}

// TC-1224-44: a public (or unknown-visibility) repository's job outside the
// rule is refused, with the reason that names why.
func TestAdmitsEvent_PublicRefused_TC1224_44(t *testing.T) {
	for _, priv := range []*bool{ptr(false), nil} {
		f := func(ev, ref string) EventFacts {
			return EventFacts{EventName: ev, Ref: ref, DefaultBranch: "develop", RepositoryPrivate: priv}
		}
		for _, ref := range []string{"refs/heads/main", "refs/heads/develop2", "refs/heads/DEVELOP", "refs/tags/develop"} {
			if got := reason(AdmitsEvent(f("push", ref))); got != JobEventRefNotDefault {
				t.Errorf("push at %s (private %v) = %q, want event_ref_not_default", ref, priv, got)
			}
		}
		if got := reason(AdmitsEvent(f("workflow_dispatch", "refs/heads/feature"))); got != JobEventRefNotDefault {
			t.Errorf("dispatch at feature = %q", got)
		}
		for _, ev := range []string{"pull_request", "pull_request_target", "issue_comment", "workflow_run", "merge_group",
			"release", "repository_dispatch", "deployment"} {
			if got := reason(AdmitsEvent(f(ev, "refs/heads/develop"))); got != JobEventRefused {
				t.Errorf("%s at develop = %q, want event_refused", ev, got)
			}
		}
		if err := AdmitsEvent(f("schedule", "refs/tags/x")); err == nil {
			t.Error("schedule at a tag was admitted")
		}
	}
	// The fork and same-repository pull request fixtures alike.
	for _, c := range loadCases(t) {
		if c.Event == "pull_request" {
			if got := reason(AdmitsEvent(c.facts(t, false))); got != JobEventRefused {
				t.Errorf("%s = %q, want event_refused", c.Name, got)
			}
		}
	}
}

// TC-1224-45: missing data is refused as event_unreadable, and no fixture
// in either visibility is admitted except under the rule's conditions.
func TestAdmitsEvent_FailsClosed_TC1224_45(t *testing.T) {
	for _, f := range []EventFacts{
		{Ref: "refs/heads/develop", DefaultBranch: "develop", RepositoryPrivate: ptr(true)},
		{EventName: "push", DefaultBranch: "develop", RepositoryPrivate: ptr(true)},
		{EventName: "push", DefaultBranch: "develop", RepositoryPrivate: ptr(false)},
		{EventName: "push", Ref: "refs/heads/develop", RepositoryPrivate: ptr(false)},
		{EventName: "workflow_dispatch", Ref: "refs/heads/develop", RepositoryPrivate: ptr(false)},
		{EventName: "push", Ref: "refs/heads/develop"},
		{EventName: "workflow_dispatch", Ref: "refs/heads/develop"},
	} {
		if got := reason(AdmitsEvent(f)); got != JobEventUnreadable {
			t.Errorf("%+v = %q, want event_unreadable", f, got)
		}
	}
	for _, c := range loadCases(t) {
		for _, private := range []bool{true, false} {
			f := c.facts(t, private)
			err := AdmitsEvent(f)
			privateOK := f.RepositoryPrivate != nil && *f.RepositoryPrivate
			publicOK := (f.EventName == "push" || f.EventName == "workflow_dispatch") && f.DefaultBranch != "" && f.Ref == "refs/heads/"+f.DefaultBranch ||
				f.EventName == "schedule" && strings.HasPrefix(f.Ref, "refs/heads/")
			if err == nil && !privateOK && !publicOK {
				t.Errorf("%s (private %v) was admitted outside the rule", c.Name, private)
			}
			if err != nil && (privateOK || publicOK) {
				t.Errorf("%s (private %v) was refused inside the rule: %v", c.Name, private, err)
			}
		}
	}
}

// drift is every public fixture where the expression and AdmitsEvent
// disagree, except where the expression routes to the pool only because
// GitHub's == and startsWith ignore case, and AdmitsEvent refuses: there the
// board check is the stricter (F-1224-42). A fixture AdmitsEvent admits that
// the expression sends hosted is always drift.
func drift(t *testing.T, expr string) (mismatches []string, caseOnly []string) {
	t.Helper()
	for _, c := range loadCases(t) {
		p := c.payload(t, false)
		ctx := map[string]any{"github": map[string]any{"event_name": c.Event, "ref": c.Ref, "event": p}}
		v, err := evalExpr(expr, ctx)
		if err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		pool := v == "rp-public"
		if !pool && v != "ubuntu-latest" {
			t.Fatalf("%s: the expression gave %v", c.Name, v)
		}
		f := c.facts(t, false)
		admitted := AdmitsEvent(f) == nil
		switch {
		case pool == admitted:
		case pool && !admitted && caseFolded(f):
			caseOnly = append(caseOnly, c.Name)
		default:
			mismatches = append(mismatches, c.Name)
		}
	}
	return mismatches, caseOnly
}

// caseFolded is a fixture AdmitsEvent admits once its ref and default
// branch are lowercased: the only way GitHub's comparison can be looser.
func caseFolded(f EventFacts) bool {
	f.Ref, f.DefaultBranch = strings.ToLower(f.Ref), strings.ToLower(f.DefaultBranch)
	return AdmitsEvent(f) == nil
}

// TC-1224-46: the drift test (grant condition 3, F-1224-42). Over every
// public fixture, the label PoolRunsOn picks under GitHub's own semantics
// agrees with AdmitsEvent; where they differ, it is only the case-insensitive
// == routing a ref that differs from the default branch in case, and the
// board check refuses it.
func TestPoolRunsOn_Drift_TC1224_46(t *testing.T) {
	expr := PoolRunsOn("rp-public")
	mis, caseOnly := drift(t, expr)
	if len(mis) != 0 {
		t.Errorf("PoolRunsOn and AdmitsEvent disagree on %v", mis)
	}
	if strings.Join(caseOnly, ",") != "push-case" {
		t.Errorf("case-only differences = %v, want exactly push-case (refs/heads/DEVELOP)", caseOnly)
	}
	// Negative controls: altered expressions are caught.
	for name, altered := range map[string]string{
		"schedule on any ref":    strings.Replace(expr, " && startsWith(github.ref, 'refs/heads/')", "", 1),
		"dispatch on any branch": strings.Replace(expr, `github.ref == format('refs/heads/{0}', github.event.repository.default_branch)`, "startsWith(github.ref, 'refs/heads/')", 1),
		"pull requests admitted": strings.Replace(expr, `["push","workflow_dispatch"]`, `["push","workflow_dispatch","pull_request"]`, 1),
		"dispatch dropped":       strings.Replace(expr, `["push","workflow_dispatch"]`, `["push"]`, 1),
	} {
		if altered == expr {
			t.Fatalf("%s: the alteration did not apply", name)
		}
		if mis, _ := drift(t, altered); len(mis) == 0 {
			t.Errorf("%s: the drift test did not catch it", name)
		}
	}
	if PoolRunsOn("a b") != "ubuntu-latest" {
		t.Errorf("an invalid label rendered %q", PoolRunsOn("a b"))
	}
}

// TC-1224-47: the refusal line, and the last one that parses in a log
// tail.
func TestJobRefusalLine_TC1224_47(t *testing.T) {
	if got := FormatJobRefusal(JobEventRefused, "issue_comment"); got != "rasputin-jobgate: refused reason=event_refused event=issue_comment" {
		t.Errorf("format = %q", got)
	}
	if got := FormatJobRefusal("made_up", "Bad Event!"); got != "rasputin-jobgate: refused reason=gate_error event=unknown" {
		t.Errorf("format of an unknown reason and event = %q", got)
	}
	for _, r := range []JobRefusalReason{JobEventRefused, JobEventRefNotDefault, JobEventUnreadable, JobGateError} {
		got, ok := ParseJobRefusal(FormatJobRefusal(r, "push"))
		if !ok || got.Reason != r || got.Event != "push" {
			t.Errorf("round trip %s = %+v, %v", r, got, ok)
		}
	}
	for _, bad := range []string{
		"rasputin-jobgate: refused reason=event_fork event=push",
		"rasputin-jobgate: refused reason=event_refused event=Push",
		"rasputin-jobgate: refused reason=event_refused event=" + strings.Repeat("a", 65),
		"x rasputin-jobgate: refused reason=event_refused event=push",
		"rasputin-jobgate: refused reason=event_refused event=push extra",
	} {
		if _, ok := ParseJobRefusal(bad); ok {
			t.Errorf("%q parsed", bad)
		}
	}
	// A synthetic copy of P1's log tail (verification/pretest-p1-p2): the
	// refusal is followed by run.sh's two lines.
	tail := "[WORKER 2026-12-31 19:00:25Z INFO ProcessInvokerWrapper] Process started with process id 53, waiting for process exit.\n" +
		"rasputin-jobgate: refused reason=event_refused event=issue_comment\n" +
		"/opt/runner/run.sh: line 44:    10 Killed                  \"$DIR\"/run-helper.sh $*\n" +
		"Exiting runner...\n"
	if got, ok := LastJobRefusal([]byte(tail)); !ok || got.Reason != JobEventRefused || got.Event != "issue_comment" {
		t.Errorf("P1 tail = %+v, %v", got, ok)
	}
	two := "rasputin-jobgate: refused reason=event_refused event=push\nrasputin-jobgate: refused reason=event_unreadable event=schedule\r\nExiting runner...\n"
	if got, ok := LastJobRefusal([]byte(two)); !ok || got.Reason != JobEventUnreadable || got.Event != "schedule" {
		t.Errorf("two lines = %+v, %v, want the later", got, ok)
	}
	for _, none := range []string{"", "Exiting runner...\n", "rasputin-jobgate: refused reason=nope event=push\n"} {
		if _, ok := LastJobRefusal([]byte(none)); ok {
			t.Errorf("%q gave a refusal", none)
		}
	}
	if (&JobRefusal{Reason: JobEventRefused, Event: "push"}).Error() == "" {
		t.Error("empty error text")
	}
}
