package identitytest

// TC-322-42 (geekdojo/geekdojo-brain#322; audit-record.md §13): on the
// console stack, the real rasputin-api built from this tree with the real
// rasputin.db against the pinned identity service under the runner's
// systemd. A role-less person is refused on a control route; an
// administrator makes one gated write and starts one Job, giving that person
// the viewer role. GET /api/audit-records then holds the administrator's two
// entries, each a started and an outcome under the administrator's id with
// their name, and the person's refusal in personal. The person's own read
// holds only their records and the Job about them, with no administrator
// source. Every wait is on a fact, bounded only by the test's deadline. It
// skips without the stack's prerequisites, and fails under
// RASPUTIN_IDENTITY_SYSTEMD_FUNCTIONAL=required.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/audit"
	"github.com/geekdojo/rasputin-control-plane/api/internal/proctest"
)

const (
	auditAdmin    = "audit-admin"
	auditRoleless = "audit-roleless"
	// auditWrite is the administrator's gated write: removing a node,
	// whatever it answers (no such node here), is a control route the gate
	// records per request.
	auditWrite = "DELETE /api/nodes/{id}"
	// auditWritePath is auditWrite's request: a node that does not exist.
	auditWritePath = "api/nodes/audit-no-such-node"
)

// auditEntryView is the part of a read route's entry this test reads.
type auditEntryView struct {
	ID        string `json:"id"`
	Class     string `json:"class"`
	Outcome   string `json:"outcome"`
	Actor     string `json:"actor"`
	ActorName string `json:"actorName"`
	Subject   string `json:"subject"`
	Action    string `json:"action"`
	Ref       string `json:"ref"`
	Source    string `json:"source"`
	Budget    string `json:"budget"`
}

// auditRead is one read route's first page, failing unless it answers 200.
func auditRead(t *testing.T, c consoleClient, path string) []auditEntryView {
	t.Helper()
	status, b := c.call(t, http.MethodGet, path, "")
	var p struct {
		Records []auditEntryView `json:"records"`
	}
	if status != http.StatusOK || json.Unmarshal(b, &p) != nil {
		t.Fatalf("GET /%s = %d %s, want 200", path, status, b)
	}
	return p.Records
}

func TestIdentitySystemd_AuditRecord_TC322_42(t *testing.T) {
	started := time.Now()
	s, ctx, admin := startConsoleStack(t, consoleStackOpts{})
	if s == nil {
		return
	}
	adminID, adminPw := s.account(t, admin, auditAdmin, "admin")
	defer adminPw.Destroy()
	rolelessID, rolelessPw := s.account(t, admin, auditRoleless, "")
	defer rolelessPw.Destroy()
	t.Cleanup(func() {
		for _, id := range []string{adminID, rolelessID} {
			if _, err := admin.Admin(context.Background(), http.MethodDelete, "/admin/realms/"+baselineRealm+"/users/"+id, nil, nil); err != nil {
				t.Errorf("delete the fixture %s: %v", id, err)
			}
		}
	})
	s.awaitGrantDrained(ctx, admin, adminID)
	adminSrc, rolelessSrc := netip.MustParseAddr("127.0.0.2"), netip.MustParseAddr("127.0.0.3")
	adminC := s.consoleClient(s.signInGoAs(ctx, adminSrc, auditAdmin, adminPw))
	rolelessC := s.consoleClient(s.signInGoAs(ctx, rolelessSrc, auditRoleless, rolelessPw))

	// The role-less person is refused on a control route.
	if status, b := rolelessC.call(t, http.MethodDelete, auditWritePath, ""); status != http.StatusForbidden {
		t.Fatalf("the role-less person's node removal: %d %s, want 403", status, b)
	}
	// The administrator's gated write, whatever it answers, and Job.
	status, b := adminC.call(t, http.MethodDelete, auditWritePath, "")
	t.Logf("the administrator's node removal: %d %s", status, b)
	body := fmt.Sprintf(`{"changes":[{"kind":%q,"spec":{"accountId":%q,"roles":["viewer"]}}]}`, accounts.KindSetRoles, rolelessID)
	status, b = adminC.call(t, http.MethodPost, "api/accounts/jobs", body)
	var submitted struct {
		Jobs []string `json:"jobs"`
	}
	if status != http.StatusAccepted || json.Unmarshal(b, &submitted) != nil || len(submitted.Jobs) != 1 {
		t.Fatalf("GIVE ACCESS: %d %s, want 202 with one Job", status, b)
	}
	job := submitted.Jobs[0]

	// The Job's outcome is written when it ends: wait on that record.
	var all []auditEntryView
	err := proctest.Await(ctx, nil, func(context.Context) (bool, string, error) {
		if err := s.apiAlive(); err != nil {
			return false, "", &proctest.Final{Err: err}
		}
		all = auditRead(t, adminC, "api/audit-records?limit=200")
		for _, e := range all {
			if e.ID == "job:"+job+":outcome" {
				return true, "", nil
			}
		}
		return false, fmt.Sprintf("%d records, no outcome of %s", len(all), job), nil
	}, func(last string) { s.cfg.Logger.Info("audit record: waiting for the Job's outcome", "last", last) })
	if err != nil {
		t.Fatal(errNamed("the GIVE ACCESS Job's outcome was recorded", err))
	}

	byID := map[string]auditEntryView{}
	var writeRef string
	refused := 0
	for _, e := range all {
		byID[e.ID] = e
		if e.Action == auditWrite && e.Outcome == "started" && e.Actor == adminID {
			writeRef = e.Ref
		}
		if e.Action == auditWrite && e.Outcome == "refused" && e.Actor == rolelessID && e.Budget == "personal" {
			refused++
		}
	}
	if writeRef == "" {
		t.Fatalf("no started record of the administrator's write in %+v", all)
	}
	for _, id := range []string{"req:" + writeRef + ":started", "req:" + writeRef + ":outcome", "job:" + job + ":started", "job:" + job + ":outcome"} {
		e, ok := byID[id]
		if !ok || e.Actor != adminID || e.ActorName == "" {
			t.Errorf("%s: %+v (found %v), want it under %s with a name", id, e, ok, adminID)
		}
	}
	if refused != 1 {
		t.Errorf("%d refused records of the role-less person's write in personal, want 1", refused)
	}

	// The person's own read: their records and the Job about them only,
	// and no administrator source.
	status, raw := rolelessC.call(t, http.MethodGet, "api/me/audit-records?limit=200", "")
	if status != http.StatusOK {
		t.Fatalf("the person's own read: %d %s", status, raw)
	}
	if strings.Contains(string(raw), adminSrc.String()) {
		t.Errorf("the person's own read holds the administrator's source: %s", raw)
	}
	own := auditRead(t, rolelessC, "api/me/audit-records?limit=200")
	sawJob := false
	for _, e := range own {
		if e.Actor != rolelessID && e.Subject != rolelessID {
			t.Errorf("the person read another's record: %+v", e)
		}
		if e.Actor != rolelessID && e.Source != "" {
			t.Errorf("another's source in the person's read: %+v", e)
		}
		sawJob = sawJob || e.ID == "job:"+job+":started"
	}
	if !sawJob {
		t.Errorf("the person's own read lacks the Job about them: %+v", own)
	}

	// geekdojo/geekdojo-brain#323 on the same stack.
	t.Run("TC-323-36 the sign-in and the Job's identity change", func(t *testing.T) {
		signins := 0
		awaitSessions(t, s, ctx, adminC, "the administrator's sign-in and the Job's identity-change", func(rs []auditEntryView) bool {
			signins = 0
			joined := false
			for _, e := range rs {
				if e.Class == string(audit.ClassSignIn) && e.Actor == adminID {
					signins++
				}
				joined = joined || (e.Class == string(audit.ClassIdentityChange) && e.Ref == job && e.Actor == adminID && e.Budget == audit.BudgetActions)
			}
			return signins > 0 && joined
		})
		if signins != 1 {
			t.Errorf("%d signin records for the administrator's one sign-in, want 1", signins)
		}
	})
	t.Run("TC-323-37 opening the view drains a direct write", func(t *testing.T) {
		seen := map[string]bool{}
		for _, e := range auditRead(t, adminC, "api/audit-records?view=sessions&limit=200") {
			seen[e.ID] = true
		}
		path := "/admin/realms/" + baselineRealm + "/users/" + rolelessID
		var rep map[string]any
		if _, err := admin.Admin(ctx, http.MethodGet, path, nil, &rep); err != nil {
			t.Fatal(err)
		}
		attrs, _ := rep["attributes"].(map[string]any)
		if attrs == nil {
			attrs = map[string]any{}
		}
		attrs["tc323"] = []string{"37"}
		rep["attributes"] = attrs
		if _, err := admin.Admin(ctx, http.MethodPut, path, rep, nil); err != nil {
			t.Fatal(err)
		}
		awaitSessions(t, s, ctx, adminC, "the direct write's unattributed identity-change", func(rs []auditEntryView) bool {
			for _, e := range rs {
				if !seen[e.ID] && e.Class == string(audit.ClassIdentityChange) && e.Subject == rolelessID && e.Action == "USER.UPDATE" && e.Actor == "" && e.Ref == "" {
					return true
				}
			}
			return false
		})
	})
	t.Run("TC-323-48 the filtered reads against the real api", func(t *testing.T) {
		for _, e := range auditRead(t, adminC, "api/audit-records?view=sessions&limit=200") {
			if !slices.Contains(audit.SessionClasses, audit.Class(e.Class)) {
				t.Errorf("the administrator's view=sessions holds a %s record: %+v", e.Class, e)
			}
		}
		if _, ok := byID[audit.JobStartedID(job)]; !ok {
			t.Errorf("the unfiltered read lacks the Job's started record")
		}
		about := false
		for _, e := range auditRead(t, rolelessC, "api/me/audit-records?view=sessions&limit=200") {
			if !slices.Contains(audit.SessionClasses, audit.Class(e.Class)) {
				t.Errorf("the person's view=sessions holds a %s record: %+v", e.Class, e)
			}
			if e.Actor != rolelessID && e.Subject != rolelessID {
				t.Errorf("the person's view=sessions holds another's record: %+v", e)
			}
			about = about || (e.Class == string(audit.ClassIdentityChange) && e.Ref == job)
		}
		if !about {
			t.Error("the person's view=sessions lacks the Job's identity-change about them")
		}
		for _, p := range []string{"api/audit-records?view=bogus", "api/me/audit-records?view=bogus"} {
			if status, b := adminC.call(t, http.MethodGet, p, ""); status != http.StatusBadRequest {
				t.Errorf("GET /%s = %d %s, want 400", p, status, b)
			}
		}
	})
	t.Run("TC-323-38 the leak census", func(t *testing.T) {
		needles := []string{auditAdmin, auditRoleless, auditAdmin + "@console.invalid", auditRoleless + "@console.invalid",
			"Console Fixture", string(adminPw.Reveal()), string(rolelessPw.Reveal()), adminSrc.String(), rolelessSrc.String()}
		texts := s.censusSources(t, ctx, started)
		lines := 0
		for _, text := range texts {
			if text == "" {
				t.Fatal("a census source read no lines: the scan would prove nothing")
			}
			lines += strings.Count(text, "\n")
		}
		if len(needles) < 9 || len(texts) < 3 || lines == 0 {
			t.Fatalf("needles %d, sources %d, lines %d: the scan would prove nothing", len(needles), len(texts), lines)
		}
		for where, text := range texts {
			hits := 0
			for i, n := range needles {
				if len(n) < 8 {
					t.Fatalf("needle %d is %d bytes, too short to scan for", i+1, len(n))
				}
				if strings.Contains(text, n) {
					hits++
					t.Errorf("%s holds needle %d of %d (%d bytes); the value is not printed", where, i+1, len(needles), len(n))
				}
			}
			t.Logf("TC-323-38: %s: %d lines, %d needle hits", where, strings.Count(text, "\n"), hits)
		}
	})
	t.Logf("TC-322-42: %d records for the administrator, %d in the person's own read", len(all), len(own))
}

// awaitSessions reads the administrator's view=sessions until done holds,
// bounded by the test's deadline as the Job's outcome wait is.
func awaitSessions(t *testing.T, s *consoleStack, ctx context.Context, c consoleClient, what string, done func([]auditEntryView) bool) {
	t.Helper()
	err := proctest.Await(ctx, nil, func(context.Context) (bool, string, error) {
		if err := s.apiAlive(); err != nil {
			return false, "", &proctest.Final{Err: err}
		}
		rs := auditRead(t, c, "api/audit-records?view=sessions&limit=200")
		if done(rs) {
			return true, "", nil
		}
		return false, fmt.Sprintf("%d session records", len(rs)), nil
	}, func(last string) { s.cfg.Logger.Info("audit record: waiting for "+what, "last", last) })
	if err != nil {
		t.Fatal(errNamed(what+" was recorded", err))
	}
}

// censusSources is TC-323-38's sources, each read whole: the api's log, the
// identity service unit's journal since the stack started, and that unit's
// own output file. A read error fails the test.
func (s *consoleStack) censusSources(t *testing.T, ctx context.Context, since time.Time) map[string]string {
	t.Helper()
	texts := map[string]string{}
	for name, path := range map[string]string{"api.log": filepath.Join(s.out, "api.log"), "kc.out": filepath.Join(s.pair.root, "kc.out")} {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s for the census: %v", name, err)
		}
		texts[name] = string(b)
	}
	unit := s.pair.KCUnit
	out, err := s.cfg.Run(ctx, "journalctl", "--no-pager", "--since", "@"+strconv.FormatInt(since.Unix(), 10), "-u", unit)
	if err != nil {
		t.Fatalf("read the %s journal for the census: %v: %s", unit, err, out)
	}
	texts["the "+unit+" journal"] = string(out)
	return texts
}
