package api

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
)

// geekdojo/geekdojo-brain#1287: POST /api/accounts/jobs behind the accounts
// start sweep.

// errRequests answers every account request with err.
type errRequests struct{ err error }

func (r errRequests) Request(context.Context, authz.Submitter, string, accounts.RequestInput) (accounts.Answer, error) {
	return accounts.Answer{}, r.err
}

func (r errRequests) RequestAll(context.Context, authz.Submitter, string, []accounts.RequestInput, string) (accounts.Answer, error) {
	return accounts.Answer{}, r.err
}

type sweepOK bool

func (s sweepOK) CheckLocked(context.Context) bool { return bool(s) }

type sweepNone struct{}

func (sweepNone) Groups(context.Context) ([]accounts.Group, error)       { return nil, nil }
func (sweepNone) Normalize(context.Context) (int, error)                 { return 0, nil }
func (sweepNone) Ready(context.Context) error                            { return nil }
func (sweepNone) Set(context.Context, string, []string) error            { return nil }
func (sweepNone) ClearNetworkGrant(context.Context, string) (int, error) { return 0, nil }
func (sweepNone) Delete(context.Context, string) error                   { return nil }
func (sweepNone) All(context.Context) (map[string][]string, error)       { return nil, nil }

// failedSweep is a start sweep whose console-role step failed, identity
// ready.
func failedSweep(t *testing.T) *accounts.StartSweep {
	t.Helper()
	s, err := accounts.NewStartSweep(accounts.StartSweepDeps{Lock: &sync.Mutex{}, ConsoleRoles: sweepOK(false), Groups: sweepOK(true),
		Record: sweepNone{}, Users: sweepNone{}, Designations: sweepNone{}, Ready: sweepNone{}, Now: time.Now,
		Log: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	s.PassEnded(t.Context(), 1)
	if err := s.Gate(t.Context()); !errors.Is(err, accounts.ErrAccountsUpdateFailed) {
		t.Fatalf("the sweep did not fail: %v", err)
	}
	return s
}

// TC-1287-35: the three 503s. A running sweep answers accounts_updating
// with its sentence; a failed one its own code, with a sentence saying
// Rasputin couldn't finish updating accounts and no "Try again in a
// moment"; identity not ready answers identity_not_ready and logs
// cause=not_ready.
func TestAccountJobs_TC1287_35_SweepAnswers(t *testing.T) {
	for _, c := range []struct {
		err   error
		code  string
		check func(msg string) bool
	}{
		{accounts.ErrAccountsUpdating, "accounts_updating", func(m string) bool { return m == "Rasputin is updating accounts. Try again in a moment." }},
		{accounts.ErrAccountsUpdateFailed, "accounts_update_failed", func(m string) bool {
			return strings.Contains(m, "Rasputin couldn't finish updating accounts") && !strings.Contains(m, "Try again in a moment")
		}},
		{accounts.ErrIdentityNotReady, "identity_not_ready", func(m string) bool {
			return m == "The sign-in service isn't ready, so the change wasn't started. Try again."
		}},
	} {
		f := newAPIFixture(t)
		f.srv.SetAccountRequests(errRequests{c.err})
		admin := f.authenticateAs(t, "sub-alice", "alice", "admin")
		for _, body := range []string{
			`{"kind":"accounts.set_roles","spec":{"accountId":"sub-bob","roles":["viewer"]}}`,
			`{"changes":[{"kind":"accounts.set_roles","spec":{"accountId":"sub-bob","roles":["viewer"]}}]}`,
		} {
			w := postAccountJob(f, body, admin)
			if e := coded(t, w); w.Code != http.StatusServiceUnavailable || e.Code != c.code || !c.check(e.Error) {
				t.Errorf("%v: %d %+v", c.err, w.Code, e)
			}
		}
		if c.code == "identity_not_ready" && len(f.logs.withAttr("cause", "not_ready")) != 2 {
			t.Errorf("%d cause=not_ready records", len(f.logs.withAttr("cause", "not_ready")))
		}
	}
}

// TC-1287-44 (the route's part): with the start sweep failed and identity
// ready, the reset route answers 200 {next} while POST /api/accounts/jobs on
// the same server answers 503: the reset never passes the gate.
func TestAccountJobs_TC1287_44_ResetWhileSweepFailed(t *testing.T) {
	f, _ := resetRoute(t, true)
	f.srv.SetAccountRequests(accounts.GatedRequests{Next: errRequests{errors.New("never reached")}, Sweep: failedSweep(t)})
	admin := f.authenticateAs(t, "sub-alice", "alice", "admin")
	w := postReset(f, "sub-bob", `{"password":"a long unlisted passphrase"}`, admin)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"next":`) {
		t.Errorf("the reset: %d %s", w.Code, w.Body.String())
	}
	w = postAccountJob(f, `{"kind":"accounts.set_roles","spec":{"accountId":"sub-bob","roles":["viewer"]}}`, admin)
	if e := coded(t, w); w.Code != http.StatusServiceUnavailable || e.Code != "accounts_update_failed" {
		t.Errorf("the jobs route: %d %+v", w.Code, e)
	}
}
