package migrations

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"log/slog"
	"net/http"
	"reflect"
	"slices"
	"sync"
	"testing"

	idclient "github.com/geekdojo/rasputin-control-plane/api/internal/identity/client"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/signingkey"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
)

// locRealm is keyRealm answering a component POST with a Location naming
// id, and GET /keys with nothing, as Keycloak does for a create.
type locRealm struct {
	*keyRealm
	id string
}

func (f *locRealm) Admin(ctx context.Context, method, path string, in, out any) (idclient.Response, error) {
	if method == http.MethodGet && path == "/admin/realms/rasputin/keys" {
		f.mu.Lock()
		f.calls = append(f.calls, method+" "+path)
		f.mu.Unlock()
		return idclient.Response{Status: 200}, nil
	}
	resp, err := f.keyRealm.Admin(ctx, method, path, in, out)
	if err == nil && method == http.MethodPost && path == "/admin/realms/rasputin/components" && f.id != "" {
		resp.Location = "https://ci.local:8443/admin/realms/rasputin/components/" + f.id
	}
	return resp, err
}

func (f *locRealm) note(s string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, s)
}

func ptr(fn func(context.Context, Env) error) uintptr { return reflect.ValueOf(fn).Pointer() }

// TC-1033-54 (the copy): Around wraps only the entry named, leaves the
// others and All itself alone, and refuses an id All lacks.
func TestAround_TC1033_54_Copy(t *testing.T) {
	before := []uintptr{ptr(All[0].Apply), ptr(All[1].Apply), ptr(All[2].Apply)}
	w := func(ctx context.Context, _ string, apply func(context.Context) ([]signingkey.Posted, error)) error {
		_, err := apply(ctx)
		return err
	}
	got, err := Around(All, SigningKeyID, w)
	if err != nil || len(got) != 3 {
		t.Fatalf("Around = %d entries, %v", len(got), err)
	}
	if ptr(got[0].Apply) == before[0] || ptr(got[1].Apply) != before[1] || ptr(got[2].Apply) != before[2] {
		t.Error("Around did not wrap entry 1 alone")
	}
	for i, m := range All {
		if ptr(m.Apply) != before[i] {
			t.Errorf("All[%d] changed", i)
		}
	}
	for i := range got {
		if got[i].ID != All[i].ID || got[i].Name != All[i].Name {
			t.Errorf("entry %d is %d %s", i, got[i].ID, got[i].Name)
		}
	}
	if _, err := Around(All, 9, w); err == nil {
		t.Error("Around accepted an id All lacks")
	}
	if _, err := Around(All, SigningKeyID, nil); err == nil {
		t.Error("Around accepted no wrapper")
	}
}

// TC-1033-54 (through RunJob): w gets the job id and an apply that runs
// m0001 and reports the component its POST created, with the kid and hash
// it carried; the calls come in order; w's error fails the job unrecorded.
func TestAround_TC1033_54_RunJob(t *testing.T) {
	run := func(t *testing.T, f *locRealm, w func(context.Context, string, func(context.Context) ([]signingkey.Posted, error)) error) ([]int, *logkittest.Recorder, error) {
		t.Helper()
		all, err := Around(All[:1], SigningKeyID, w)
		if err != nil {
			t.Fatal(err)
		}
		log, rec := logkittest.New()
		env := testEnv(f.keyRealm)
		r, err := New(Deps{Admin: f, Realm: "rasputin", Lock: &sync.Mutex{}, All: all, Rand: env.Rand, Now: env.Now, Log: log})
		if err != nil {
			t.Fatal(err)
		}
		ids, err := r.RunJob(t.Context(), "J")
		return ids, rec, err
	}

	t.Run("one POST", func(t *testing.T) {
		f := &locRealm{keyRealm: &keyRealm{comps: baselineKeys()}, id: "c2"}
		var gotJob string
		var created []signingkey.Posted
		w := func(ctx context.Context, jobID string, apply func(context.Context) ([]signingkey.Posted, error)) error {
			gotJob = jobID
			f.note("w entered")
			var err error
			if created, err = apply(ctx); err != nil {
				return err
			}
			f.note("w reads")
			_, err = f.Admin(ctx, http.MethodGet, "/admin/realms/rasputin/keys", nil, nil)
			return err
		}
		ids, _, err := run(t, f, w)
		if err != nil || !slices.Equal(ids, []int{1}) || gotJob != "J" {
			t.Fatalf("RunJob = %v, %v; job %q", ids, err, gotJob)
		}
		var body struct {
			Config map[string][]string `json:"config"`
		}
		if err := json.Unmarshal(f.posts[0], &body); err != nil {
			t.Fatal(err)
		}
		blk, _ := pem.Decode([]byte(body.Config["certificate"][0]))
		sum := sha256.Sum256(blk.Bytes)
		want := []signingkey.Posted{{ID: "c2", Kid: body.Config["kid"][0], CertSHA256: hex.EncodeToString(sum[:])}}
		if !slices.Equal(created, want) {
			t.Errorf("apply reported %+v, want %+v", created, want)
		}
		order := []string{
			"GET /admin/realms/rasputin", // the runner's read
			"w entered",
			"GET " + keysPath, "GET /admin/realms/rasputin", "POST /admin/realms/rasputin/components",
			"DELETE /admin/realms/rasputin/components/k-rsa", // m0001
			"w reads", "GET /admin/realms/rasputin/keys",
			"GET /admin/realms/rasputin", "PUT /admin/realms/rasputin", // the runner's record
		}
		if !slices.Equal(f.calls, order) {
			t.Errorf("calls\n%v\nwant\n%v", f.calls, order)
		}
		if f.attrs[RecordAttr] != "1" {
			t.Errorf("recorded %q, want 1", f.attrs[RecordAttr])
		}
	})

	t.Run("no POST", func(t *testing.T) {
		f := &locRealm{keyRealm: &keyRealm{comps: append(baselineKeys(), map[string]string{"id": "k-s", "name": signingkey.ComponentName})}, id: "c2"}
		var created []signingkey.Posted
		w := func(ctx context.Context, _ string, apply func(context.Context) ([]signingkey.Posted, error)) error {
			var err error
			created, err = apply(ctx)
			return err
		}
		if _, _, err := run(t, f, w); err != nil || len(created) != 0 || len(f.posts) != 0 {
			t.Errorf("err %v, created %v, %d POSTs; want none", err, created, len(f.posts))
		}
	})

	t.Run("w fails", func(t *testing.T) {
		f := &locRealm{keyRealm: &keyRealm{comps: baselineKeys()}, id: "c2"}
		w := func(ctx context.Context, _ string, apply func(context.Context) ([]signingkey.Posted, error)) error {
			return errors.New("refused")
		}
		ids, rec, err := run(t, f, w)
		if !errors.Is(err, errApply) || len(ids) != 0 {
			t.Errorf("RunJob = %v, %v; want errApply", ids, err)
		}
		if _, ok := f.attrs[RecordAttr]; ok {
			t.Error("the migration was recorded")
		}
		if len(rec.Matching(slog.LevelError, "A realm migration failed.")) != 1 {
			t.Errorf("records:\n%s", rec.Text())
		}
	})

	t.Run("the job id reaches the original Apply", func(t *testing.T) {
		var got string
		own := []Migration{{ID: 1, Name: "probe", Apply: func(_ context.Context, env Env) error { got = env.JobID; return nil }}}
		all, err := Around(own, 1, func(ctx context.Context, _ string, apply func(context.Context) ([]signingkey.Posted, error)) error {
			_, err := apply(ctx)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		f := &keyRealm{}
		env := testEnv(f)
		r, err := New(Deps{Admin: f, Realm: "rasputin", Lock: &sync.Mutex{}, All: all, Rand: env.Rand, Now: env.Now, Log: slog.New(slog.DiscardHandler)})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := r.RunJob(t.Context(), "J"); err != nil || got != "J" {
			t.Errorf("RunJob = %v; Apply saw job %q, want J", err, got)
		}
	})
}

// echoAdmin answers every call with resp and err, and keeps what it was
// given.
type echoAdmin struct {
	method, path string
	in, out      any
	resp         idclient.Response
	err          error
}

func (e *echoAdmin) Admin(_ context.Context, method, path string, in, out any) (idclient.Response, error) {
	e.method, e.path, e.in, e.out = method, path, in, out
	return e.resp, e.err
}

// TC-1033-54 (the recorder): every call passes through unchanged; only a
// successful component POST with a Location is noted.
func TestAround_TC1033_54_Recorder(t *testing.T) {
	const comps = "/admin/realms/rasputin/components"
	in, out := &struct{ A int }{1}, &struct{ B int }{}
	refused := errors.New("refused")
	for _, c := range []struct {
		name, method, path string
		resp               idclient.Response
		err                error
		noted              bool
	}{
		{"a component POST", http.MethodPost, comps, idclient.Response{Status: 201, Location: "https://h" + comps + "/c2"}, nil, true},
		{"a POST that errs", http.MethodPost, comps, idclient.Response{Location: "https://h" + comps + "/c2"}, refused, false},
		{"a POST with no Location", http.MethodPost, comps, idclient.Response{Status: 201}, nil, false},
		{"a POST elsewhere", http.MethodPost, "/admin/realms/rasputin/client-scopes", idclient.Response{Status: 201, Location: "https://h/x/c9"}, nil, false},
		{"a GET", http.MethodGet, comps, idclient.Response{Status: 200, Location: "https://h" + comps + "/c2"}, nil, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := &echoAdmin{resp: c.resp, err: c.err}
			r := &createdRecorder{next: e, components: comps}
			resp, err := r.Admin(t.Context(), c.method, c.path, in, out)
			if e.method != c.method || e.path != c.path || e.in != any(in) || e.out != any(out) || resp != c.resp || err != c.err {
				t.Errorf("not passed through: %+v -> %+v, %v", e, resp, err)
			}
			if c.noted != (len(r.created) == 1) || (c.noted && r.created[0].ID != "c2") {
				t.Errorf("created %+v, noted want %v", r.created, c.noted)
			}
		})
	}
}
