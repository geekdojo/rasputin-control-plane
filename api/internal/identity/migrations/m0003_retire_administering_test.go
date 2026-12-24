package migrations

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	idclient "github.com/geekdojo/rasputin-control-plane/api/internal/identity/client"
)

// flowRealm is the Admin API over a realm's top-level flows and its
// attributes, recording every write; fail names a "METHOD path" that fails.
type flowRealm struct {
	flows  map[string]string // id -> alias
	attrs  map[string]string
	writes []string
	fail   map[string]error
}

func (f *flowRealm) Admin(_ context.Context, method, path string, in, out any) (idclient.Response, error) {
	if err := f.fail[method+" "+path]; err != nil {
		return idclient.Response{}, err
	}
	rt := func(v any) error { b, _ := json.Marshal(v); return json.Unmarshal(b, out) }
	const realm = "/admin/realms/rasputin"
	if method != http.MethodGet {
		f.writes = append(f.writes, method+" "+path)
	}
	switch {
	case path == realm && method == http.MethodGet:
		return idclient.Response{Status: 200}, rt(map[string]any{"attributes": f.attrs})
	case path == realm && method == http.MethodPut:
		var body struct{ Attributes map[string]string }
		b, _ := json.Marshal(in)
		_ = json.Unmarshal(b, &body)
		f.attrs = body.Attributes
		return idclient.Response{Status: 204}, nil
	case path == realm+"/authentication/flows" && method == http.MethodGet:
		var list []map[string]string
		for id, alias := range f.flows {
			list = append(list, map[string]string{"id": id, "alias": alias})
		}
		return idclient.Response{Status: 200}, rt(list)
	case strings.HasPrefix(path, realm+"/authentication/flows/") && method == http.MethodDelete:
		delete(f.flows, strings.TrimPrefix(path, realm+"/authentication/flows/"))
		return idclient.Response{Status: 204}, nil
	}
	return idclient.Response{}, &idclient.Error{Op: "admin", Kind: idclient.ErrNotFound}
}

func retireEnv(f *flowRealm) Env {
	return Env{Admin: f, Realm: "rasputin", Rand: rand.Reader, Now: time.Now}
}

// TC-1032-05: m0003 deletes the administering flow by its id when present,
// makes no write when absent, and returns a failed GET or DELETE, which
// leaves the runner's record at 2; All's IDs are 1..3.
func TestRetireAdministering_TC1032_05(t *testing.T) {
	f := &flowRealm{flows: map[string]string{"f-adm": "rasputin-signin-administering", "f-app": "rasputin-signin-app-clients"}}
	if err := applyRetireAdministering(t.Context(), retireEnv(f)); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(f.writes, []string{"DELETE /admin/realms/rasputin/authentication/flows/f-adm"}) {
		t.Errorf("writes %v, want the one DELETE by id", f.writes)
	}
	if _, ok := f.flows["f-app"]; !ok || len(f.flows) != 1 {
		t.Errorf("flows left %v", f.flows)
	}
	f.writes = nil
	if err := applyRetireAdministering(t.Context(), retireEnv(f)); err != nil || len(f.writes) != 0 {
		t.Errorf("absent: err %v writes %v, want none", err, f.writes)
	}

	for _, failed := range []string{"GET /admin/realms/rasputin/authentication/flows", "DELETE /admin/realms/rasputin/authentication/flows/f-adm"} {
		t.Run(failed, func(t *testing.T) {
			f := &flowRealm{flows: map[string]string{"f-adm": "rasputin-signin-administering"}, attrs: map[string]string{RecordAttr: "2"},
				fail: map[string]error{failed: &idclient.Error{Op: "admin", Kind: idclient.ErrUnreachable}}}
			if err := applyRetireAdministering(t.Context(), retireEnv(f)); err == nil {
				t.Fatal("Apply passed")
			}
			r, err := New(Deps{Admin: f, Realm: "rasputin", Lock: &sync.Mutex{}, All: All, Rand: rand.Reader, Now: time.Now, Log: slog.New(slog.DiscardHandler)})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := r.Run(t.Context()); err == nil || err.Error() != string(errApply) {
				t.Errorf("Run = %v, want %q", err, errApply)
			}
			if f.attrs[RecordAttr] != "2" {
				t.Errorf("record %q, want 2", f.attrs[RecordAttr])
			}
		})
	}

	ids := make([]int, len(All))
	for i, m := range All {
		ids[i] = m.ID
	}
	if !slices.Equal(ids, []int{1, 2, 3}) || All[2].Name != "retire-administering-flow" || applyFile(All[2].Apply) != "m0003_retire_administering.go" {
		t.Errorf("All = %v, %s", ids, All[2].Name)
	}
}
