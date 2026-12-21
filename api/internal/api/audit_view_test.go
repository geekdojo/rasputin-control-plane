package api

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/audit"
)

// TC-323-45: view=sessions is the one view; anything else is refused, and
// through the handler a refused view is 400 audit_query_invalid with a
// sentence that names view=sessions.
func TestParseAuditQuery_TC323_45_View(t *testing.T) {
	for _, c := range []struct {
		q        string
		ok       bool
		sessions bool
		limit    int
		before   int64
	}{
		{"view=sessions", true, true, defaultAuditLimit, 0},
		{"view=sessions&limit=50&before=9", true, true, 50, 9},
		{"view=all", false, false, 0, 0},
		{"view=", false, false, 0, 0},
		{"view=sessions&view=sessions", false, false, 0, 0},
		{"limit=50", true, false, 50, 0},
	} {
		q, ok := parseAuditQuery(httptest.NewRequest(http.MethodGet, "/api/audit-records?"+c.q, nil))
		if ok != c.ok {
			t.Errorf("?%s ok %v, want %v", c.q, ok, c.ok)
			continue
		}
		if ok && (q.Sessions != c.sessions || q.Limit != c.limit || q.Before != c.before) {
			t.Errorf("?%s = %+v", c.q, q)
		}
	}
	f := newAPIFixture(t)
	c := f.authenticate(t)
	for _, route := range []string{"/api/audit-records", "/api/me/audit-records"} {
		for _, q := range []string{"view=all", "view=", "view=sessions&view=sessions", "view=bogus"} {
			w := f.do(t, http.MethodGet, route+"?"+q, "", c)
			if e := coded(t, w); w.Code != http.StatusBadRequest || e.Code != codeAuditQueryInvalid || !strings.Contains(e.Error, "view=sessions") {
				t.Errorf("%s?%s: %d %+v", route, q, w.Code, e)
			}
		}
	}
}

// The handler passes view=sessions through: both routes answer only the
// session-event classes.
func TestAuditRead_TC323_45_SessionsThroughTheRoutes(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	sub := "sub-alice"
	ctx := context.Background()
	for i, cl := range append([]audit.Class{audit.ClassRoute, audit.ClassJob}, audit.SessionClasses...) {
		if err := f.audit.Record(ctx, audit.Record{ID: fmt.Sprintf("r%d", i), Class: cl, Outcome: audit.OutcomeSucceeded,
			Actor: sub, Subject: sub}); err != nil {
			t.Fatal(err)
		}
	}
	for _, route := range []string{"/api/audit-records?view=sessions", "/api/me/audit-records?view=sessions"} {
		p := readPage(t, f.do(t, http.MethodGet, route, "", c))
		if len(p.Records) != len(audit.SessionClasses) {
			t.Errorf("%s: %d records, want %d", route, len(p.Records), len(audit.SessionClasses))
		}
		for _, e := range p.Records {
			if !slices.Contains(audit.SessionClasses, audit.Class(e.Class)) {
				t.Errorf("%s answered class %s", route, e.Class)
			}
		}
	}
}

// TC-323-31 (the read-route parser): a refused view logs none of what the
// requester sent.
func TestAuditRead_TC323_31_ParserLogsNoPerson(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	needle := "maya-needle@example.test"
	_ = f.do(t, http.MethodGet, "/api/audit-records?view="+needle, "", c)
	f.logs.mu.Lock()
	defer f.logs.mu.Unlock()
	for _, r := range f.logs.recs {
		text := r.Message
		r.Attrs(func(a slog.Attr) bool { text += " " + a.Value.String(); return true })
		if strings.Contains(text, needle) || strings.Contains(text, "maya-needle") {
			t.Errorf("a log record holds the needle: %s", text)
		}
	}
}
