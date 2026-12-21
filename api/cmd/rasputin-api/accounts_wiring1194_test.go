package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/auth"
	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	idclient "github.com/geekdojo/rasputin-control-plane/api/internal/identity/client"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
)

// roleReadsAdmin answers the reads the guard's Raises makes: one console
// client, enabled accounts holding no role and in no group, and groups with
// no role and no member. Every other call is refused.
type roleReadsAdmin struct{}

func (roleReadsAdmin) Admin(_ context.Context, method, path string, _, out any) (idclient.Response, error) {
	rel, ok := strings.CutPrefix(path, "/admin/realms/"+identityRealm+"/")
	if !ok || method != http.MethodGet {
		return idclient.Response{}, idclient.ErrDisabled
	}
	parts := strings.Split(strings.SplitN(rel, "?", 2)[0], "/")
	var v any
	switch {
	case parts[0] == "clients" && len(parts) == 1:
		v = []map[string]string{{"id": "console-uuid"}}
	case parts[0] == "users" && len(parts) == 2:
		v = map[string]any{"id": parts[1], "username": parts[1], "enabled": true}
	case parts[0] == "users" || parts[0] == "groups":
		v = []any{}
	default:
		return idclient.Response{}, idclient.ErrDisabled
	}
	b, _ := json.Marshal(v)
	_ = json.Unmarshal(b, out)
	return idclient.Response{Status: http.StatusOK}, nil
}

// recordingRunner records the kinds a person's job is submitted for.
type recordingRunner struct {
	mu    sync.Mutex
	kinds []string
}

func (r *recordingRunner) SubmitFor(_ context.Context, _ authz.Submitter, kind string, _ any, _ func(string) error) (*jobs.Job, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.kinds = append(r.kinds, kind)
	return &jobs.Job{ID: "job-1", Kind: kind}, nil
}

func (*recordingRunner) Submit(context.Context, string, any, string) (*jobs.Job, error) {
	return nil, errors.New("not here")
}

// TC-1194-26: the wired Requests judge another person's set_groups with
// the guard: joining a group with no role submits a job, never a fresh
// sign-in, which a missing Raises would ask for.
func TestWireAccounts_TC1194_26_RaisesWired(t *testing.T) {
	d, _ := accountsFixture(t, filepath.Join(t.TempDir(), "rasputin.db"))
	runner := &recordingRunner{}
	d.admin, d.runner = roleReadsAdmin{}, runner
	w, err := wireAccounts(t.Context(), d)
	if err != nil {
		t.Fatal(err)
	}
	admin := auth.Principal{Sub: "sub-a", Roles: []string{"admin"}}.Submitter()
	ans, err := w.requests.Request(t.Context(), admin, "sid", accounts.RequestInput{Kind: accounts.KindSetGroups,
		Spec: []byte(`{"accountId":"sub-t","groupIds":["g1"]}`)})
	if err != nil || ans.Fresh != nil || ans.Job == nil || len(runner.kinds) != 1 || runner.kinds[0] != accounts.KindSetGroups {
		t.Errorf("TC-1194-26: %+v, %v, submitted %v; want one set_groups job", ans, err, runner.kinds)
	}
}
