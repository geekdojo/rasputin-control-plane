package aliastune

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"unicode"

	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/secretstore"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

// sentinelToken is the token the fake login hands out; TC-1173-08 looks for
// it in every output.
const sentinelToken = "s.sentinel-token-1173"

// fakeStore is the login and the tuner, counting calls and checking the
// token it is handed is the one it issued.
type fakeStore struct {
	loginErr, readErr, writeErr error
	value                       bool

	logins, reads, writes int
	roles                 []string
	badToken              bool
}

func (f *fakeStore) CertLogin(_ context.Context, role string) (secret.Value, error) {
	f.logins++
	f.roles = append(f.roles, role)
	if f.loginErr != nil {
		return secret.Value{}, f.loginErr
	}
	return secret.New([]byte(sentinelToken)), nil
}

func (f *fakeStore) check(tok secret.Value) {
	if string(tok.Reveal()) != sentinelToken {
		f.badToken = true
	}
}

func (f *fakeStore) CertAliasCaseSensitive(_ context.Context, tok secret.Value) (bool, error) {
	f.reads++
	f.check(tok)
	return f.value, f.readErr
}

func (f *fakeStore) SetCertAliasCaseSensitive(_ context.Context, tok secret.Value) error {
	f.writes++
	f.check(tok)
	return f.writeErr
}

// run is one tune job against f: the step's result, its error, the job log
// lines and the recorder.
type run struct {
	raw   json.RawMessage
	err   error
	lines []string
	rec   *logkittest.Recorder
}

func runTune(t *testing.T, f *fakeStore) run {
	t.Helper()
	log, rec := logkittest.New()
	wf, err := Workflow(Deps{Login: f, Tuner: f, Log: log})
	if err != nil {
		t.Fatal(err)
	}
	if wf.Kind != Kind || !wf.System || len(wf.Steps) != 1 || wf.Steps[0].Name != "tune" || wf.Steps[0].Timeout != stepTimeout {
		t.Fatalf("workflow = %+v", wf)
	}
	var r run
	r.rec = rec
	r.raw, r.err = wf.Steps[0].Do(&jobs.StepCtx{Ctx: t.Context(), JobID: "job-1173", Log: func(level, msg string) {
		r.lines = append(r.lines, level+": "+msg)
	}})
	if f.badToken {
		t.Error("the tuner was handed a token the login did not issue")
	}
	return r
}

func storeErr(op string, status int, kind error) error {
	return &secretstore.Error{Op: op, Status: status, Kind: kind, StoreMessages: []string{"permission denied"}}
}

func changed(t *testing.T, raw json.RawMessage) bool {
	t.Helper()
	var res map[string]any
	if err := json.Unmarshal(raw, &res); err != nil || len(res) != 1 {
		t.Fatalf("result %s is not exactly {\"changed\":bool}", raw)
	}
	b, ok := res["changed"].(bool)
	if !ok {
		t.Fatalf("result %s has no boolean changed", raw)
	}
	return b
}

// one is the single record at level whose event is event.
func one(t *testing.T, rec *logkittest.Recorder, level slog.Level, event string) slog.Record {
	t.Helper()
	var got []slog.Record
	for _, r := range rec.AtLevel(level) {
		if e, _ := logkittest.Attr(r, "event"); e == event {
			got = append(got, r)
		}
	}
	if len(got) != 1 {
		t.Fatalf("%d %v records with event=%s, want 1:\n%s", len(got), level, event, rec.Text())
	}
	return got[0]
}

func wantAttrs(t *testing.T, r slog.Record, want map[string]string) {
	t.Helper()
	for k, v := range want {
		if got, ok := logkittest.Attr(r, k); !ok || got != v {
			t.Errorf("record %q: %s=%q, want %q", r.Message, k, got, v)
		}
	}
}

func isSentence(t *testing.T, s string) {
	t.Helper()
	if s == "" || !unicode.IsUpper(rune(s[0])) || !strings.HasSuffix(s, ".") {
		t.Errorf("%q does not start with a capital and end with a full stop", s)
	}
}

// noSentinel is TC-1173-08: the token appears in no record, job log line,
// result or error.
func noSentinel(t *testing.T, r run) {
	t.Helper()
	out := r.rec.Text() + strings.Join(r.lines, "\n") + string(r.raw)
	if r.err != nil {
		out += r.err.Error()
	}
	if strings.Contains(out, sentinelToken) {
		t.Errorf("the token appears in the output:\n%s", out)
	}
}

// TC-1173-01: unset reads false and is set: one login as the tune role, one
// read, one write; {"changed":true}; one INFO outcome=set.
func TestTune_Unset(t *testing.T) {
	f := &fakeStore{}
	r := runTune(t, f)
	if r.err != nil {
		t.Fatal(r.err)
	}
	if f.logins != 1 || f.reads != 1 || f.writes != 1 || len(f.roles) != 1 || f.roles[0] != "rasputin-app-cert-tune" {
		t.Errorf("logins %d %v, reads %d, writes %d; want 1 as rasputin-app-cert-tune, 1, 1", f.logins, f.roles, f.reads, f.writes)
	}
	if !changed(t, r.raw) {
		t.Errorf("result %s, want changed true", r.raw)
	}
	wantAttrs(t, one(t, r.rec, slog.LevelInfo, "secretstore.cert_alias_tuned"),
		map[string]string{"component": "secretstore", "outcome": "set", "job_id": "job-1173"})
	if n := len(r.rec.AtLevel(slog.LevelError)); n != 0 {
		t.Errorf("%d ERROR records, want none", n)
	}
	noSentinel(t, r)
}

// TC-1173-02: already true is a no-op: no write, {"changed":false}, one INFO
// outcome=already.
func TestTune_AlreadyTrue(t *testing.T) {
	f := &fakeStore{value: true}
	r := runTune(t, f)
	if r.err != nil {
		t.Fatal(r.err)
	}
	if f.writes != 0 || f.reads != 1 {
		t.Errorf("reads %d writes %d, want 1 and 0", f.reads, f.writes)
	}
	if changed(t, r.raw) {
		t.Errorf("result %s, want changed false", r.raw)
	}
	wantAttrs(t, one(t, r.rec, slog.LevelInfo, "secretstore.cert_alias_tuned"),
		map[string]string{"outcome": "already", "job_id": "job-1173"})
	noSentinel(t, r)
}

// TC-1173-03: an explicit false is tuned: one write, {"changed":true}. (The
// client reads an absent key and an explicit false the same, TC-1173-10; the
// job sees the false either way.)
func TestTune_ExplicitFalse(t *testing.T) {
	f := &fakeStore{value: false}
	r := runTune(t, f)
	if r.err != nil || f.writes != 1 || !changed(t, r.raw) {
		t.Errorf("err %v, writes %d, result %s; want nil, 1, changed true", r.err, f.writes, r.raw)
	}
	noSentinel(t, r)
}

// failedStep checks the failure shape every step shares: the sentence, the
// one ERROR record and its fields, the store error's attributes.
func failedStep(t *testing.T, r run, step string, want error, status int) {
	t.Helper()
	if !errors.Is(r.err, want) {
		t.Fatalf("err = %v, want %q", r.err, want)
	}
	isSentence(t, r.err.Error())
	rec := one(t, r.rec, slog.LevelError, "secretstore.cert_alias_tune_failed")
	wantAttrs(t, rec, map[string]string{"component": "secretstore", "step": step, "job_id": "job-1173"})
	if status != 0 {
		wantAttrs(t, rec, map[string]string{"status": fmt.Sprint(status)})
	}
	if _, ok := logkittest.Attr(rec, "kind"); !ok {
		t.Errorf("the ERROR record lacks the store error's kind")
	}
	if n := len(r.rec.AtLevel(slog.LevelError)); n != 1 {
		t.Errorf("%d ERROR records, want 1", n)
	}
	if len(r.rec.Matching(slog.LevelInfo, "exact case")) != 0 {
		t.Error("a failed tune logged success")
	}
	if r.raw != nil {
		t.Errorf("a failed tune returned a result %s", r.raw)
	}
	noSentinel(t, r)
}

// TC-1173-04 (F-1173-04): a refused sign-in and an unreachable store at
// sign-in each fail with their own sentence; the refused one names the role
// and points to provisioning, the unreachable one does not; no read or write.
func TestTune_LoginFailures(t *testing.T) {
	denied := &fakeStore{loginErr: storeErr("login", http.StatusForbidden, secretstore.ErrDenied)}
	rd := runTune(t, denied)
	failedStep(t, rd, "login", errLoginRefused, http.StatusForbidden)
	if !strings.Contains(rd.err.Error(), "rasputin-app-cert-tune") || !strings.Contains(rd.err.Error(), "provisioning job") {
		t.Errorf("refused sentence %q does not name the role and the provisioning job", rd.err)
	}
	for name, kind := range map[string]error{"unreachable": secretstore.ErrUnreachable, "sealed": secretstore.ErrSealed} {
		t.Run(name, func(t *testing.T) {
			f := &fakeStore{loginErr: storeErr("login", 0, kind)}
			ru := runTune(t, f)
			failedStep(t, ru, "login", errLoginUnreachable, 0)
			if strings.Contains(ru.err.Error(), "provisioning") || !strings.Contains(ru.err.Error(), "could not be reached") {
				t.Errorf("unreachable sentence %q points to provisioning or does not say the store could not be reached", ru.err)
			}
			if ru.err.Error() == rd.err.Error() {
				t.Errorf("the refused and unreachable sign-ins share the sentence %q", ru.err)
			}
			if f.reads != 0 || f.writes != 0 {
				t.Errorf("reads %d writes %d after a failed sign-in", f.reads, f.writes)
			}
		})
	}
	if denied.reads != 0 || denied.writes != 0 {
		t.Errorf("reads %d writes %d after a refused sign-in", denied.reads, denied.writes)
	}
}

// TC-1173-05 (ERR-CLOSED): every read failure fails with the read sentence,
// writes nothing and logs step=read.
func TestTune_ReadFailures(t *testing.T) {
	for name, err := range map[string]error{
		"unreachable": storeErr("cert_tune_read", 0, secretstore.ErrUnreachable),
		"403":         storeErr("cert_tune_read", http.StatusForbidden, secretstore.ErrDenied),
		"500":         storeErr("cert_tune_read", http.StatusInternalServerError, secretstore.ErrUnreachable),
		"not a bool":  storeErr("cert_tune_read", http.StatusOK, secretstore.ErrProtocol),
	} {
		t.Run(name, func(t *testing.T) {
			f := &fakeStore{readErr: err, value: true}
			r := runTune(t, f)
			failedStep(t, r, "read", errRead, err.(*secretstore.Error).Status)
			if f.writes != 0 {
				t.Errorf("%d writes after a failed read", f.writes)
			}
		})
	}
}

// TC-1173-06: a refused write fails with the write sentence and logs
// step=write.
func TestTune_WriteRefused(t *testing.T) {
	f := &fakeStore{writeErr: storeErr("cert_tune_write", http.StatusForbidden, secretstore.ErrDenied)}
	r := runTune(t, f)
	failedStep(t, r, "write", errWrite, http.StatusForbidden)
	if f.writes != 1 {
		t.Errorf("writes %d, want 1", f.writes)
	}
}

// The four sentences are distinct (F-1173-04), and a plain error, which is
// not a store error, is logged under err.
func TestTune_SentencesDistinct_AndPlainError(t *testing.T) {
	seen := map[string]bool{}
	for _, e := range []error{errLoginRefused, errLoginUnreachable, errRead, errWrite} {
		isSentence(t, e.Error())
		if seen[e.Error()] {
			t.Errorf("sentence %q is shared", e)
		}
		seen[e.Error()] = true
	}
	f := &fakeStore{loginErr: errors.New("boom")}
	r := runTune(t, f)
	if !errors.Is(r.err, errLoginRefused) {
		t.Errorf("err = %v, want the refused sentence", r.err)
	}
	wantAttrs(t, one(t, r.rec, slog.LevelError, "secretstore.cert_alias_tune_failed"), map[string]string{"err": "boom"})
}

// TC-1173-07: Workflow refuses a nil Login, Tuner or Log, and NewGate a nil
// Submit or Log, with no workflow or gate.
func TestConstructors_RefuseNil(t *testing.T) {
	log, _ := logkittest.New()
	f := &fakeStore{}
	full := Deps{Login: f, Tuner: f, Log: log}
	for name, clear := range map[string]func(*Deps){
		"Login": func(d *Deps) { d.Login = nil },
		"Tuner": func(d *Deps) { d.Tuner = nil },
		"Log":   func(d *Deps) { d.Log = nil },
	} {
		d := full
		clear(&d)
		if wf, err := Workflow(d); err == nil || wf.Kind != "" || wf.Steps != nil {
			t.Errorf("nil %s: %+v, %v; want an error and no workflow", name, wf, err)
		}
	}
	fullG := GateDeps{Submit: func(context.Context) error { return nil }, Log: log}
	for name, clear := range map[string]func(*GateDeps){
		"Submit": func(d *GateDeps) { d.Submit = nil },
		"Log":    func(d *GateDeps) { d.Log = nil },
	} {
		d := fullG
		clear(&d)
		if g, err := NewGate(d); err == nil || g != nil {
			t.Errorf("nil %s: %v, %v; want an error and no gate", name, g, err)
		}
	}
}
