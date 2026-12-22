package auth

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/audit"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

// The sign-out's own signout record (geekdojo/geekdojo-brain#323): the
// identity service stores no sign-out event of the account for the Admin
// API session end a console sign-out makes, so logout writes the record.

// nopRecorder takes every audit record and keeps none.
type nopRecorder struct{}

func (nopRecorder) Record(context.Context, audit.Record) error { return nil }

// captureRecorder keeps every record it is given, then hands it to to when
// set, returning to's answer.
type captureRecorder struct {
	mu   sync.Mutex
	recs []audit.Record
	to   Recorder
}

func (c *captureRecorder) Record(ctx context.Context, r audit.Record) error {
	c.mu.Lock()
	c.recs = append(c.recs, r)
	to := c.to
	c.mu.Unlock()
	if to != nil {
		return to.Record(ctx, r)
	}
	return nil
}

func (c *captureRecorder) records() []audit.Record {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.recs)
}

// failingStore is an audit store whose every call fails, as a database
// that cannot take a write does.
type failingStore struct{}

var errStoreDown = errors.New("the test's audit store is down")

func (failingStore) Insert(context.Context, audit.Row) (bool, string, error) {
	return false, "", errStoreDown
}
func (failingStore) Counts(context.Context) (map[string]int, error) { return nil, errStoreDown }
func (failingStore) TrimOldest(context.Context, string, int, func(audit.Trimmed) audit.Row) (audit.Trimmed, error) {
	return audit.Trimmed{}, errStoreDown
}
func (failingStore) Query(context.Context, audit.Filter, int64, int) ([]audit.Row, error) {
	return nil, errStoreDown
}
func (failingStore) Started(context.Context, string) (string, string, bool, error) {
	return "", "", false, errStoreDown
}

// postSignOut posts POST /api/auth/logout to h at host from remote, with
// cookies.
func postSignOut(h http.Handler, host, remote string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "https://"+host+"/api/auth/logout", nil)
	req.Host, req.RemoteAddr = host, remote
	for _, c := range cookies {
		req.AddCookie(c)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

// cleared reports whether w clears the cookie name.
func cleared(w *httptest.ResponseRecorder, name string) bool {
	for _, c := range w.Result().Cookies() {
		if c.Name == name && c.MaxAge < 0 {
			return true
		}
	}
	return false
}

// Term 1: a sign-out whose session end succeeds writes one signout record
// in the drain's shape: the account as actor and subject, the sign-in's
// client, the request's address, the identity session as ref, succeeded.
// Both doors' sign-outs record, each under its own client.
func TestLogout_323_RecordsSignOut(t *testing.T) {
	for _, c := range []struct {
		door, host, client, cookieName string
	}{
		{"console", rigConsole, "rasputin-console", SessionCookieName},
		{"app", rigApp, accountClient, AccountCookieName},
	} {
		t.Run(c.door, func(t *testing.T) {
			a := newAccountRig(t)
			p := Principal{Sub: rigSub, Name: "alice", Session: SessionRef{SID: "sid-out"}}
			ck, h := consoleCookie(t, a.f, p), a.h
			if c.door == "app" {
				ck, h = accountCookie(t, a.f, p), a.ah
			}
			w := postSignOut(h, c.host, "192.0.2.7:5555", ck)
			if w.Code != http.StatusOK || !cleared(w, c.cookieName) {
				t.Fatalf("answer %d, cookie cleared %v", w.Code, cleared(w, c.cookieName))
			}
			want := audit.Record{ID: "auth:signout:sid-out", Class: audit.ClassSignOut, Outcome: audit.OutcomeSucceeded,
				Actor: rigSub, Subject: rigSub, Via: c.client, Ref: "sid-out", Source: netip.MustParseAddr("192.0.2.7")}
			if got := a.f.audit.records(); len(got) != 1 || got[0] != want {
				t.Errorf("records %+v, want exactly %+v", got, want)
			}
			if !slices.Equal(a.ender.sids, []string{"sid-out"}) {
				t.Errorf("identity sessions ended %v, want [sid-out]", a.ender.sids)
			}
		})
	}
}

// Term 1: no record without a session cookie, nor for a cookie that names
// no session; the sign-out still answers 200 and clears the cookie.
func TestLogout_323_NoSessionNoRecord(t *testing.T) {
	for name, cookies := range map[string][]*http.Cookie{
		"no cookie":      nil,
		"a dead session": {{Name: SessionCookieName, Value: "not-a-live-session"}},
	} {
		t.Run(name, func(t *testing.T) {
			r := newSigninRig(t)
			w := postSignOut(r.h, rigConsole, "192.0.2.7:5555", cookies...)
			if w.Code != http.StatusOK || !cleared(w, SessionCookieName) {
				t.Errorf("answer %d, cookie cleared %v", w.Code, cleared(w, SessionCookieName))
			}
			if got := r.f.audit.records(); len(got) != 0 {
				t.Errorf("records %+v, want none", got)
			}
			if len(r.ender.sids) != 0 {
				t.Errorf("identity sessions ended %v, want none", r.ender.sids)
			}
		})
	}
}

// Term 1: a session end that fails answers 500 and writes no record, though
// the session resolved to an account.
func TestLogout_323_EndFailsNoRecord(t *testing.T) {
	r := newSigninRig(t)
	d := r.f.svc.consoleSide()
	d.resolve = func(*http.Request) (Principal, secret.Value, sessionOutcome, error) {
		return Principal{Sub: rigSub, Session: SessionRef{SID: "sid-out"}}, secret.New([]byte("v")), sessionFound, nil
	}
	d.end = func(context.Context, secret.Value) (string, error) { return "sid-out", errTest }
	req := httptest.NewRequest(http.MethodPost, "https://"+rigConsole+"/api/auth/logout", nil)
	req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: "v"})
	w := httptest.NewRecorder()
	r.f.svc.logout(w, req, d)
	if w.Code != http.StatusInternalServerError {
		t.Errorf("answer %d, want 500", w.Code)
	}
	if got := r.f.audit.records(); len(got) != 0 {
		t.Errorf("records %+v, want none", got)
	}
}

// Term 2: a record the audit record cannot take never fails the sign-out:
// it answers 200, clears the cookie and ends the identity session, and the
// Recorder logs the failure once at ERROR with the record's ref, class,
// action and outcome, as AR §4.4 says for an outcome record.
func TestLogout_323_RecorderFailureLogged(t *testing.T) {
	r := newSigninRig(t)
	log, logs := logkittest.New()
	rec, err := audit.NewRecorder(audit.RecorderDeps{Store: failingStore{}, Now: time.Now, Log: log,
		Tailnet: func() []netip.Prefix { return nil }, Caps: audit.DefaultCaps})
	if err != nil {
		t.Fatal(err)
	}
	r.f.audit.to = rec
	c := consoleCookie(t, r.f, Principal{Sub: rigSub, Session: SessionRef{SID: "sid-out"}})
	w := postSignOut(r.h, rigConsole, "192.0.2.7:5555", c)
	if w.Code != http.StatusOK || !cleared(w, SessionCookieName) || r.f.countRows(t, "console_sessions") != 0 {
		t.Errorf("answer %d, cookie cleared %v, rows %d", w.Code, cleared(w, SessionCookieName), r.f.countRows(t, "console_sessions"))
	}
	if !slices.Equal(r.ender.sids, []string{"sid-out"}) {
		t.Errorf("identity sessions ended %v, want [sid-out]", r.ender.sids)
	}
	if len(r.f.audit.records()) != 1 {
		t.Fatalf("records offered %d, want 1", len(r.f.audit.records()))
	}
	errs := logs.AtLevel(slog.LevelError)
	if len(errs) != 1 || errs[0].Message != "audit: record not written" {
		t.Fatalf("ERROR lines %d: %s", len(errs), logs.Text())
	}
	for k, want := range map[string]string{"ref": "sid-out", "class": string(audit.ClassSignOut), "outcome": string(audit.OutcomeSucceeded)} {
		if got, _ := logkittest.Attr(errs[0], k); got != want {
			t.Errorf("the ERROR line's %s is %q, want %q", k, got, want)
		}
	}
}

// Term 3: the signout record does not depend on the identity session's
// end. When that end fails the sign-out still writes its one record, and
// SignIn.EndSession's signout.sid_not_ended WARN is logged as before.
func TestLogout_323_IdentityEndFailureStillRecords(t *testing.T) {
	r := newSigninRig(t)
	r.ender.err = errTest
	c := consoleCookie(t, r.f, Principal{Sub: rigSub, Session: SessionRef{SID: "sid-out"}})
	if w := postSignOut(r.h, rigConsole, "192.0.2.7:5555", c); w.Code != http.StatusOK {
		t.Fatalf("answer %d", w.Code)
	}
	if got := r.f.audit.records(); len(got) != 1 || got[0].Class != audit.ClassSignOut || got[0].Actor != rigSub {
		t.Errorf("records %+v, want one signout of the account", got)
	}
	if recs := r.events("signout.sid_not_ended"); len(recs) != 1 || recs[0].Level != slog.LevelWarn {
		t.Errorf("signout.sid_not_ended lines %d: %s", len(recs), r.log.Text())
	}
}

// ARCH-IOC: NewService refuses a nil recorder, as the package refuses its
// other missing collaborators.
func TestNewService_323_RefusesNilRecorder(t *testing.T) {
	if svc, err := NewService(nil, Config{}, nil); err == nil || svc != nil {
		t.Errorf("NewService with a nil recorder = %v, %v; want a refusal", svc, err)
	}
}
