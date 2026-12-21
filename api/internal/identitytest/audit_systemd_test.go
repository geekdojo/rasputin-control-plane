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
	"strings"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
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
	body := fmt.Sprintf(`{"changes":[{"kind":%q,"spec":{"accountId":%q,"role":"viewer"}}]}`, accounts.KindSetRoles, rolelessID)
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
	t.Logf("TC-322-42: %d records for the administrator, %d in the person's own read", len(all), len(own))
}
