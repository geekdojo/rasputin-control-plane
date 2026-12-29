package radius

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/tlsca"
	"github.com/geekdojo/rasputin-control-plane/api/internal/tlsca/tlscatest"
)

// fakeConverger counts Converge and Disable.
type fakeConverger struct {
	mu                  sync.Mutex
	converges, disables int
	disableErr          error
}

func (f *fakeConverger) Converge(context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.converges++
	return nil
}

func (f *fakeConverger) Disable(context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.disables++
	return f.disableErr
}

type noApps struct{}

func (noApps) AppFacts(context.Context, string, string) (authz.AppFacts, error) {
	return authz.AppFacts{}, authz.ErrNoApp
}

var admin = authz.Person(authz.Subject{Sub: "s-admin", Roles: []string{"admin"}})

// jobsRig is the five workflows on the api's real runner and kind table.
type jobsRig struct {
	t        *testing.T
	store    *Store
	jstore   *jobs.Store
	runner   *jobs.Runner
	conv     *fakeConverger
	trustDir string
	leafDir  string
	cp       *tlsca.CA
	log      *recLog
}

func newJobsRig(t *testing.T) *jobsRig {
	t.Helper()
	base := t.TempDir()
	js, err := jobs.OpenStore(t.Context(), filepath.Join(base, "jobs.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = js.Close() })
	policy, err := authz.NewKindPolicy(noApps{})
	if err != nil {
		t.Fatal(err)
	}
	runner, err := jobs.NewAuthorizedRunner(js, nil, policy)
	if err != nil {
		t.Fatal(err)
	}
	r := &jobsRig{t: t, store: newStoreForTest(t), jstore: js, runner: runner, conv: &fakeConverger{},
		trustDir: filepath.Join(base, "trust"), leafDir: filepath.Join(base, "tls", "radius"),
		cp: tlscatest.Controlplane(t, filepath.Join(base, "cp")), log: &recLog{}}
	deps := tlscatest.Deps()
	deps.Log = r.log.logger()
	j, err := NewJobs(JobDeps{Store: r.store, Converger: r.conv, TrustDir: r.trustDir, CADeps: deps,
		ControlplaneCA: r.cp, LeafDir: r.leafDir, ClusterID: "home1", Jobs: runner})
	if err != nil {
		t.Fatal(err)
	}
	for _, wf := range j.Workflows() {
		runner.Register(wf)
	}
	return r
}

// submit runs kind with spec as an administrator through
// SubmitOperatorSpec and waits for it and its children.
func (r *jobsRig) submit(kind, spec string) *jobs.Job {
	r.t.Helper()
	j, err := r.runner.SubmitOperatorSpec(testCtx(r.t), kind, json.RawMessage(spec), admin)
	if err != nil {
		r.t.Fatalf("submit %s %s: %v", kind, spec, err)
	}
	r.runner.Wait()
	got, err := r.jstore.GetJob(testCtx(r.t), j.ID)
	if err != nil {
		r.t.Fatal(err)
	}
	return got
}

// children is the radius.converge jobs.
func (r *jobsRig) children() int {
	r.t.Helper()
	list, err := r.jstore.ListAllJobsByKind(testCtx(r.t), KindConverge)
	if err != nil {
		r.t.Fatal(err)
	}
	return len(list)
}

func (r *jobsRig) state() State {
	r.t.Helper()
	st, err := r.store.Get(testCtx(r.t))
	if err != nil {
		r.t.Fatal(err)
	}
	return st
}

func readCert(t *testing.T, path string) *x509.Certificate {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		t.Fatalf("%s holds no PEM", path)
	}
	c, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// TC-1042-09: enable mints the CA and the leaf, then sets enabled and
// submits a converge; a second enable keeps both; an unknown field is
// refused before anything is written; a failed CA mint fails the job.
func TestEnable(t *testing.T) {
	r := newJobsRig(t)
	j := r.submit(KindEnable, `{}`)
	if j.Status != jobs.StatusSucceeded {
		t.Fatalf("enable = %s %s", j.Status, j.Error)
	}
	ca := readCert(t, filepath.Join(r.trustDir, tlsca.NetworkAccessCertFile))
	if _, err := os.Stat(filepath.Join(r.trustDir, tlsca.NetworkAccessKeyFile)); err != nil {
		t.Fatal(err)
	}
	loaded, err := tlsca.Load(tlsca.NetworkAccessConfig(), r.trustDir, tlscatest.Deps())
	if err != nil || !ca.IsCA {
		t.Fatalf("Load = %v (IsCA %v)", err, ca.IsCA)
	}
	if _, _, err := loaded.MintLeaf(ServerLeafSpec("home1")); err == nil {
		t.Error("the network-access CA minted a server leaf: it is not client-only")
	}
	leaf := readCert(t, filepath.Join(r.leafDir, "leaf.pem"))
	if !r.state().Enabled || r.children() != 1 || r.conv.converges != 1 {
		t.Errorf("enabled %v, children %d, converges %d", r.state().Enabled, r.children(), r.conv.converges)
	}
	j = r.submit(KindEnable, `{}`)
	if j.Status != jobs.StatusSucceeded {
		t.Fatalf("second enable = %s %s", j.Status, j.Error)
	}
	if !readCert(t, filepath.Join(r.trustDir, tlsca.NetworkAccessCertFile)).Equal(ca) ||
		readCert(t, filepath.Join(r.leafDir, "leaf.pem")).SerialNumber.Cmp(leaf.SerialNumber) != 0 {
		t.Error("a second enable replaced the CA or the leaf")
	}

	t.Run("unknown field", func(t *testing.T) {
		r := newJobsRig(t)
		j := r.submit(KindEnable, `{"token":"x"}`)
		if j.Status != jobs.StatusFailed || r.state().Enabled {
			t.Errorf("status %s, enabled %v", j.Status, r.state().Enabled)
		}
		if _, err := os.Stat(r.trustDir); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("trust dir written: %v", err)
		}
		if _, err := os.Stat(r.leafDir); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("leaf dir written: %v", err)
		}
	})
	t.Run("CA mint fails", func(t *testing.T) {
		r := newJobsRig(t)
		// Half a CA: Ensure refuses to use it.
		if err := os.MkdirAll(r.trustDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(r.trustDir, tlsca.NetworkAccessCertFile), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		j := r.submit(KindEnable, `{}`)
		if j.Status != jobs.StatusFailed || r.state().Enabled || r.children() != 0 {
			t.Errorf("status %s, enabled %v, children %d", j.Status, r.state().Enabled, r.children())
		}
		if l := r.log.String(); !strings.Contains(l, "level=ERROR") || !strings.Contains(l, "ca=network-access") {
			t.Errorf("log: %s", l)
		}
		// F-1042-37 (ERR-MESSAGE): the job's error is the sentence, with no
		// host path or internal chain; the cause goes to the log.
		if j.Error != sentenceEnableCA {
			t.Errorf("job error = %q, want %q", j.Error, sentenceEnableCA)
		}
		assertNoInternals(t, j.Error, r.trustDir)
		if l := r.log.String(); !strings.Contains(l, "event=radius.job.failed") || !strings.Contains(l, "cause=ca") ||
			!strings.Contains(l, "job_id="+j.ID) || !strings.Contains(l, r.trustDir) {
			t.Errorf("log lacks the cause: %s", l)
		}
	})
}

// assertNoInternals fails when msg, a job error a person reads, carries a
// host path, docker output or a Go error chain (F-1042-37).
func assertNoInternals(t *testing.T, msg string, paths ...string) {
	t.Helper()
	for _, bad := range append([]string{"exit status", "radius:", "tlsca", "docker", "/"}, paths...) {
		if strings.Contains(msg, bad) {
			t.Errorf("job error %q carries %q", msg, bad)
		}
	}
}

// TC-1042-10: the one warning, and no confirmation export or token field.
func TestOnlyWarning(t *testing.T) {
	if DisableWarning != "Disabling RADIUS will disable login capabilities for any service currently pointing to this RADIUS server." {
		t.Errorf("DisableWarning = %q", DisableWarning)
	}
	fset := token.NewFileSet()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	warningSeen := false
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, file, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for name, obj := range f.Scope.Objects {
			if !ast.IsExported(name) {
				continue
			}
			if name == "DisableWarning" {
				warningSeen = true
				continue
			}
			low := strings.ToLower(name)
			if strings.Contains(low, "confirm") || strings.Contains(low, "warning") || strings.Contains(low, "token") {
				t.Errorf("exported %s %s", obj.Kind, name)
			}
		}
	}
	if !warningSeen {
		t.Error("the scan did not find DisableWarning, so it read nothing")
	}
	for _, spec := range []any{EmptySpec{}, PasswordWiFiSpec{}, WiFiNamesSpec{}} {
		ty := reflect.TypeOf(spec)
		for i := range ty.NumField() {
			if strings.Contains(strings.ToLower(ty.Field(i).Name+ty.Field(i).Tag.Get("json")), "token") {
				t.Errorf("%s has a token field", ty.Name())
			}
		}
	}
}

// TC-1042-11: on and off with no token; {}, a non-bool and an unknown field
// are refused with the flag unchanged and no converge.
func TestSetPasswordWiFi(t *testing.T) {
	r := newJobsRig(t)
	for i, tc := range []struct {
		spec string
		want bool
	}{{`{"on":true}`, true}, {`{"on":false}`, false}} {
		if j := r.submit(KindSetPasswordWiFi, tc.spec); j.Status != jobs.StatusSucceeded {
			t.Fatalf("%s = %s %s", tc.spec, j.Status, j.Error)
		}
		if r.state().PasswordWiFi != tc.want || r.children() != i+1 {
			t.Errorf("%s: flag %v, children %d", tc.spec, r.state().PasswordWiFi, r.children())
		}
	}
	if err := r.store.SetPasswordWiFi(testCtx(t), true); err != nil {
		t.Fatal(err)
	}
	for _, spec := range []string{`{}`, `{"on":"yes"}`, `{"on":false,"token":"x"}`, `{"on":false} {}`} {
		if j := r.submit(KindSetPasswordWiFi, spec); j.Status != jobs.StatusFailed {
			t.Errorf("%s = %s, want failed", spec, j.Status)
		}
		if !r.state().PasswordWiFi || r.children() != 2 {
			t.Errorf("%s: flag %v, children %d", spec, r.state().PasswordWiFi, r.children())
		}
	}
}

// TC-1042-12: 0 and 33 bytes refused with the sentence; 1 and 32 bytes,
// multibyte counted in bytes, stored; no converge.
func TestSetWiFiNames(t *testing.T) {
	r := newJobsRig(t)
	for _, bad := range []string{"", strings.Repeat("a", 33), strings.Repeat("é", 17)} {
		spec, _ := json.Marshal(map[string][]string{"names": {"ok", bad}})
		j := r.submit(KindSetWiFiNames, string(spec))
		if j.Status != jobs.StatusFailed || !strings.Contains(j.Error, "Each Wi-Fi name must be 1 to 32 bytes.") {
			t.Errorf("%d bytes: %s %q", len(bad), j.Status, j.Error)
		}
	}
	good := []string{"a", strings.Repeat("b", 32), strings.Repeat("é", 16)}
	spec, _ := json.Marshal(map[string][]string{"names": good})
	if j := r.submit(KindSetWiFiNames, string(spec)); j.Status != jobs.StatusSucceeded {
		t.Fatalf("good names = %s %s", j.Status, j.Error)
	}
	if got := r.state().WiFiNames; !slices.Equal(got, good) {
		t.Errorf("stored %v", got)
	}
	if r.children() != 0 {
		t.Errorf("%d converges submitted", r.children())
	}
}

// TC-1042-13 (job half): radius.disable with {} runs, with no token or
// confirmation; a failed disable fails the job.
func TestDisableJob(t *testing.T) {
	r := newJobsRig(t)
	if j := r.submit(KindDisable, `{}`); j.Status != jobs.StatusSucceeded || r.conv.disables != 1 {
		t.Errorf("disable = %s %s, disables %d", j.Status, j.Error, r.conv.disables)
	}
	// F-1042-37 (ERR-MESSAGE): a docker rm failure is the sentence on the
	// job, and the docker output goes to the log.
	r.conv.disableErr = errors.New("radius: docker rm rasputin-radius: docker rm -f rasputin-radius: exit status 1 (output: /var/run/docker.sock: denied)")
	j := r.submit(KindDisable, `{}`)
	if j.Status != jobs.StatusFailed || j.Error != sentenceDisable {
		t.Errorf("failed disable = %s %q, want %q", j.Status, j.Error, sentenceDisable)
	}
	assertNoInternals(t, j.Error, "/var/run")
	if l := r.log.String(); !strings.Contains(l, "level=ERROR") || !strings.Contains(l, "event=radius.job.failed") ||
		!strings.Contains(l, "kind=radius.disable") || !strings.Contains(l, "cause=disable") ||
		!strings.Contains(l, "job_id="+j.ID) || !strings.Contains(l, "exit status 1") {
		t.Errorf("log lacks the cause: %s", l)
	}
	if j := r.submit(KindDisable, `{"confirm":true}`); j.Status != jobs.StatusFailed || r.conv.disables != 2 {
		t.Errorf("unknown field: %s, disables %d", j.Status, r.conv.disables)
	}
}

// radius.converge is System: an operator cannot submit it.
func TestConverge_IsSystem(t *testing.T) {
	r := newJobsRig(t)
	if _, err := r.runner.SubmitOperatorSpec(testCtx(t), KindConverge, nil, admin); !errors.Is(err, jobs.ErrSystemKind) {
		t.Errorf("operator converge = %v, want ErrSystemKind", err)
	}
}
