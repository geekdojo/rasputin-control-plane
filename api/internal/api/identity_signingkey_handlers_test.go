package api

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	idclient "github.com/geekdojo/rasputin-control-plane/api/internal/identity/client"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/signingkey"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
)

// The signing key's compromise rotation route (geekdojo/geekdojo-brain#1033).

const currentToken = "tok-current"

// fakeConfirm is the rotation's confirmation: currentToken is current.
type fakeConfirm struct{ err error }

func (f fakeConfirm) Confirm(_ context.Context, tok string) (*signingkey.Confirmation, error) {
	if f.err != nil {
		return nil, f.err
	}
	if tok == currentToken {
		return nil, nil
	}
	return &signingkey.Confirmation{Sentence: "Rotating replaces it for good.", Token: currentToken}, nil
}

// writesAdmin is an Admin API that answers every read empty and counts the
// calls that write.
type writesAdmin struct {
	mu     sync.Mutex
	writes []string
}

func (a *writesAdmin) Admin(_ context.Context, method, path string, _, _ any) (idclient.Response, error) {
	if method != http.MethodGet {
		a.mu.Lock()
		a.writes = append(a.writes, method+" "+path)
		a.mu.Unlock()
	}
	return idclient.Response{Status: 200}, nil
}

type memKV struct {
	mu sync.Mutex
	m  map[string]string
}

func (s *memKV) Get(_ context.Context, k string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.m[k], nil
}

func (s *memKV) Set(_ context.Context, k, v string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[k] = v
	return nil
}

type alwaysReady struct{}

func (alwaysReady) Ready(context.Context) error { return nil }

// noRestores is a ledger that holds no identity restore.
type noRestores struct{}

func (noRestores) LatestRestore(context.Context) (string, error) { return "", nil }

// rotationFixture is the api with the rotation's workflow registered over a
// real Keeper on writesAdmin.
func rotationFixture(t *testing.T) (*apiFixture, *writesAdmin) {
	t.Helper()
	f := newAPIFixture(t)
	admin := &writesAdmin{}
	k, err := signingkey.New(signingkey.Deps{Admin: admin, Settings: &memKV{m: map[string]string{}}, Restores: noRestores{}, Realm: "rasputin",
		Lock: &sync.Mutex{}, Rand: strings.NewReader(""), Now: time.Now, Log: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	f.runner.Register(signingkey.RotateWorkflow(k, alwaysReady{}, time.Minute))
	return f, admin
}

func (f *apiFixture) job(t *testing.T, id string) *jobs.Job {
	t.Helper()
	waitForJobs(t, f.runner)
	j, err := f.jobsStore.GetJob(f.ctx, id)
	if err != nil || j == nil {
		t.Fatalf("job %s: %v", id, err)
	}
	return j
}

const staleSentence = "The signing key or its network devices changed since this was confirmed, so nothing was rotated. Confirm it again."

// TC-1033-25: the route.
func TestRotateSigningKey_TC1033_25_TheRoute(t *testing.T) {
	f, _ := rotationFixture(t)
	admin := f.authenticateAs(t, "sub-admin", "admin", "admin")
	const path = "/api/identity/signing-key/rotate"

	// Unwired: 503.
	if w := f.do(t, http.MethodPost, path, `{}`, admin); w.Code != http.StatusServiceUnavailable || coded(t, w).Code != "identity_not_ready" {
		t.Errorf("unwired: %d %s", w.Code, w.Body.String())
	}
	f.srv.SetSigningKeyRotation(fakeConfirm{})

	for _, body := range []string{``, `{}`, `{"stateToken":"stale"}`} {
		w := f.do(t, http.MethodPost, path, body, admin)
		var b confirmNeededBody
		if w.Code != http.StatusConflict || json.Unmarshal(w.Body.Bytes(), &b) != nil || b.Code != "confirm_needed" ||
			b.Error != "Rotating replaces it for good." || b.StateToken != currentToken {
			t.Errorf("body %q: %d %s, want 409 confirm_needed", body, w.Code, w.Body.String())
		}
	}

	w := f.do(t, http.MethodPost, path, `{"stateToken":"`+currentToken+`"}`, admin)
	var acc struct {
		Job string `json:"job"`
	}
	if w.Code != http.StatusAccepted || json.Unmarshal(w.Body.Bytes(), &acc) != nil || acc.Job == "" {
		t.Fatalf("the current token: %d %s, want 202 with a job", w.Code, w.Body.String())
	}
	j := f.job(t, acc.Job)
	if j.Kind != signingkey.RotateKind || string(j.Spec) != `{"stateToken":"`+currentToken+`"}` {
		t.Errorf("job %s spec %s", j.Kind, j.Spec)
	}

	for _, body := range []string{`{"stateToken":"x","extra":1}`, `{"stateToken":`, `[]`} {
		w := f.do(t, http.MethodPost, path, body, admin)
		if e := coded(t, w); w.Code != http.StatusBadRequest || e.Code != "invalid_request" || e.Error == "" {
			t.Errorf("body %q: %d %+v, want 400 invalid_request", body, w.Code, e)
		}
	}

	f.srv.SetSigningKeyRotation(fakeConfirm{err: &idclient.Error{Op: "admin", Path: "/admin/realms/rasputin/keys", Kind: idclient.ErrUnreachable}})
	w = f.do(t, http.MethodPost, path, `{"stateToken":"x"}`, admin)
	if e := coded(t, w); w.Code != http.StatusServiceUnavailable || e.Code != "identity_not_ready" || e.CorrelationID == "" ||
		strings.Contains(w.Body.String(), "/admin/realms") {
		t.Errorf("Confirm failing: %d %s", w.Code, w.Body.String())
	}

	f.srv.SetSigningKeyRotation(fakeConfirm{})
	viewer := f.authenticateAs(t, "sub-viewer", "viewer", "viewer")
	if w := f.do(t, http.MethodPost, path, `{"stateToken":"`+currentToken+`"}`, viewer); w.Code != http.StatusForbidden {
		t.Errorf("a viewer: %d %s, want 403", w.Code, w.Body.String())
	}
}

// TC-1033-24: POST /api/jobs takes the kind, and the job fails with the
// stale sentence whether the token is missing or stale; no key is written.
func TestRotateSigningKey_TC1033_24_JobsRouteCannotSkipTheToken(t *testing.T) {
	f, kc := rotationFixture(t)
	admin := f.authenticateAs(t, "sub-admin", "admin", "admin")
	for _, spec := range []string{`{}`, `{"stateToken":"stale"}`} {
		w := f.do(t, http.MethodPost, "/api/jobs", `{"kind":"identity.rotate_signing_key","spec":`+spec+`}`, admin)
		if w.Code != http.StatusCreated {
			t.Fatalf("spec %s: %d %s", spec, w.Code, w.Body.String())
		}
		var created jobs.Job
		if err := json.Unmarshal(w.Body.Bytes(), &created); err != nil {
			t.Fatal(err)
		}
		j := f.job(t, created.ID)
		if j.Status != jobs.StatusFailed || j.Error != staleSentence {
			t.Errorf("spec %s: job %s %q, want failed with the stale sentence", spec, j.Status, j.Error)
		}
	}
	if len(kc.writes) != 0 {
		t.Errorf("writes %v, want none", kc.writes)
	}
}
