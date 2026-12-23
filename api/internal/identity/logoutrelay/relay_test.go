package logoutrelay

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/apps"
	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/geekdojo/rasputin-control-plane/tileschema"
	"github.com/nats-io/nats.go"

	_ "modernc.org/sqlite"
)

const loopback = "127.0.0.1:41234"

// TC-1029-01: a token whose aud is another app's client is refused with 400
// and its sentence, and nothing is submitted, held or attributed; one WARN
// reason=token, and the log holds no token text.
func TestRelay_TC1029_01_WrongAudience(t *testing.T) {
	r := newRig(t)
	c := logoutClaims(appA, r.now)
	c["aud"] = clientOf(appB)
	tok := r.ks.sign(t, c)
	r.reg.open(testSub, "01JREVOKEJOB0000000000000A")
	w := r.post(clientOf(appA), loopback, form(tok))
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "The logout token was refused.") {
		t.Fatalf("answer %d %s", w.Code, w.Body.String())
	}
	if r.runner.submits.Load() != 0 {
		t.Error("a job was submitted")
	}
	if len(r.reg.inflight) != 0 {
		t.Error("the register holds a handle")
	}
	recs := r.rec.Matching(slog.LevelWarn, "refused")
	if len(recs) != 1 {
		t.Fatalf("%d WARN records: %s", len(recs), r.rec.Text())
	}
	if v, _ := logkittest.Attr(recs[0], "reason"); v != "token" {
		t.Errorf("reason %q", v)
	}
	if strings.Contains(r.rec.Text(), tok) || strings.Contains(r.rec.Text(), testSub) || strings.Contains(r.rec.Text(), testSID) {
		t.Error("the log holds the token, the sub or the sid")
	}
}

// TC-1029-04: every other token check refuses with 400 and submits nothing;
// an unfetchable key set logs reason=keys_unavailable; a token with only a
// sid and one with only a sub are each accepted.
func TestRelay_TC1029_04_TokenChecks(t *testing.T) {
	stranger, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name   string
		edit   func(*rig, map[string]any)
		sign   func(*rig, map[string]any) string
		reason string
	}{
		{"wrong issuer", func(_ *rig, c map[string]any) { c["iss"] = "https://ci.local/realms/rasputin" }, nil, "token"},
		{"expired", func(r *rig, c map[string]any) { c["exp"] = r.now.Add(-time.Second).Unix() }, nil, "token"},
		{"no event", func(_ *rig, c map[string]any) { c["events"] = map[string]any{"urn:other": map[string]any{}} }, nil, "token"},
		{"unknown key", nil, func(r *rig, c map[string]any) string { return signWith(r.t, stranger, "kid-z", c) }, "token"},
		{"a nonce", func(_ *rig, c map[string]any) { c["nonce"] = "n" }, nil, "token"},
		{"no jti", func(_ *rig, c map[string]any) { delete(c, "jti") }, nil, "token"},
		{"neither sid nor sub", func(_ *rig, c map[string]any) { delete(c, "sid"); delete(c, "sub") }, nil, "token"},
		{"keys unavailable", func(r *rig, _ map[string]any) { r.ks.down.Store(true) }, nil, "keys_unavailable"},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			claims := logoutClaims(appA, r.now)
			if c.edit != nil {
				c.edit(r, claims)
			}
			tok := ""
			if c.sign != nil {
				tok = c.sign(r, claims)
			} else {
				tok = r.ks.sign(t, claims)
			}
			if w := r.post(clientOf(appA), loopback, form(tok)); w.Code != http.StatusBadRequest {
				t.Errorf("answer %d, want 400", w.Code)
			}
			if r.runner.submits.Load() != 0 {
				t.Error("a job was submitted")
			}
			recs := r.rec.Matching(slog.LevelWarn, "refused")
			if len(recs) != 1 {
				t.Fatalf("%d WARN records", len(recs))
			}
			if v, _ := logkittest.Attr(recs[0], "reason"); v != c.reason {
				t.Errorf("reason %q, want %q", v, c.reason)
			}
		})
	}
	for name, drop := range map[string]string{"sid only": "sub", "sub only": "sid"} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			claims := logoutClaims(appA, r.now)
			delete(claims, drop)
			if w := r.post(clientOf(appA), loopback, form(r.ks.sign(t, claims))); w.Code != http.StatusOK {
				t.Errorf("answer %d %s, want 200", w.Code, w.Body.String())
			}
			if r.runner.submits.Load() != 1 {
				t.Errorf("%d submissions, want 1", r.runner.submits.Load())
			}
		})
	}
}

// sentinel fails the test if anything reads it.
type sentinel struct{ t *testing.T }

func (s sentinel) Read([]byte) (int, error) {
	s.t.Error("the body was read")
	return 0, errors.New("read")
}

// TC-1029-05: a peer that is not loopback is refused with 403 before the
// body is read and before anything is looked up, verified or submitted; the
// IPv4-mapped and IPv6 loopback forms are accepted.
func TestRelay_TC1029_05_LoopbackOnly(t *testing.T) {
	r := newRig(t)
	w := r.postBody(clientOf(appA), "192.168.1.9:4000", sentinel{t})
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "This address answers only the cluster's own sign-in service.") {
		t.Fatalf("answer %d %s", w.Code, w.Body.String())
	}
	if r.targets.count() != 0 || r.runner.submits.Load() != 0 || len(r.relay.verifiers) != 0 {
		t.Errorf("targets %d submits %d verifiers %d, want none", r.targets.count(), r.runner.submits.Load(), len(r.relay.verifiers))
	}
	recs := r.rec.Matching(slog.LevelWarn, "refused")
	if len(recs) != 1 {
		t.Fatalf("%d WARN records", len(recs))
	}
	if v, _ := logkittest.Attr(recs[0], "reason"); v != "peer" {
		t.Errorf("reason %q", v)
	}
	for _, peer := range []string{"[::ffff:127.0.0.1]:4000", "[::1]:4000"} {
		if w := r.post(clientOf(appA), peer, form(r.ks.sign(t, logoutClaims(appA, r.now)))); w.Code != http.StatusOK {
			t.Errorf("%s: answer %d %s, want 200", peer, w.Code, w.Body.String())
		}
	}
}

// TC-1029-06: no logout_token, two, an empty one, or a body over 64 KiB is
// 400 with reason=form, and nothing is verified or submitted.
func TestRelay_TC1029_06_Form(t *testing.T) {
	tok := "a.b.c"
	for name, body := range map[string]string{
		"none":     "other=1",
		"two":      form(tok, tok),
		"empty":    form(""),
		"too long": form(strings.Repeat("a", 64<<10)),
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			if w := r.post(clientOf(appA), loopback, body); w.Code != http.StatusBadRequest {
				t.Errorf("answer %d, want 400", w.Code)
			}
			if r.runner.submits.Load() != 0 || len(r.relay.verifiers) != 0 {
				t.Error("something was verified or submitted")
			}
			recs := r.rec.Matching(slog.LevelWarn, "refused")
			if len(recs) != 1 {
				t.Fatalf("%d WARN records", len(recs))
			}
			if v, _ := logkittest.Attr(recs[0], "reason"); v != "form" {
				t.Errorf("reason %q", v)
			}
		})
	}
}

// TC-1029-07 (the relay's half; the real target rules are TC-1029-14 and the
// no-relay-installed path TC-1029-08): a client the targets do not resolve
// is 404 with nothing submitted; a target read error is 500 with one ERROR
// backchannel.relay_failed.
func TestRelay_TC1029_07_UnknownClient(t *testing.T) {
	r := newRig(t)
	for _, client := range []string{"app-01JQ3K7Z9V2M8X4N6R5T0B1C2Z", "app-notaulid"} {
		w := r.post(client, loopback, form(r.ks.sign(t, logoutClaims(appA, r.now))))
		if w.Code != http.StatusNotFound || !strings.Contains(w.Body.String(), "There is no such client.") {
			t.Errorf("%s: %d %s", client, w.Code, w.Body.String())
		}
	}
	if r.runner.submits.Load() != 0 {
		t.Error("a job was submitted")
	}
	r.targets.err = errors.New("disk gone")
	w := r.post(clientOf(appA), loopback, form(r.ks.sign(t, logoutClaims(appA, r.now))))
	if w.Code != http.StatusInternalServerError || !strings.Contains(w.Body.String(), "The sign-out could not be relayed.") {
		t.Errorf("read error: %d %s", w.Code, w.Body.String())
	}
	if n := len(r.rec.Matching(slog.LevelError, "could not be relayed")); n != 1 || r.events("backchannel.relay_failed") != 1 {
		t.Errorf("%d ERROR records: %s", n, r.rec.Text())
	}
}

// rowsText is every row of every table in the jobs database, as text.
func rowsText(t *testing.T, path string) string {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	tables, err := db.Query(`SELECT name FROM sqlite_master WHERE type = 'table'`)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for tables.Next() {
		var n string
		_ = tables.Scan(&n)
		names = append(names, n)
	}
	_ = tables.Close()
	var b strings.Builder
	for _, n := range names {
		rows, err := db.Query(`SELECT * FROM "` + n + `"`)
		if err != nil {
			t.Fatal(err)
		}
		cols, _ := rows.Columns()
		for rows.Next() {
			vals := make([]any, len(cols))
			ptrs := make([]any, len(cols))
			for i := range vals {
				ptrs[i] = &vals[i]
			}
			_ = rows.Scan(ptrs...)
			for _, v := range vals {
				fmt.Fprintf(&b, "%s|", v)
			}
			b.WriteString("\n")
		}
		_ = rows.Close()
	}
	return b.String()
}

// TC-1029-03: the spec is exactly {"appId":"<id>"}; the token is held under
// the job's id before the step runs and nothing is held after its terminal,
// the kept copy destroyed; no job, step or event row holds any part of it.
func TestRelay_TC1029_03_NoTokenInTheSpec(t *testing.T) {
	r := newRig(t)
	tok := r.ks.sign(t, logoutClaims(appA, r.now))
	heldBefore := false
	r.runner.onPrepare = func(id string, h *accounts.Held) {
		v, ok := h.Take(id)
		heldBefore = ok && string(v.Reveal()) == tok
		h.Put(id, v)
	}
	id, owned, kept, err := r.accept(appA, tok)
	if err != nil || !owned {
		t.Fatalf("accept: %v %v", owned, err)
	}
	j := r.job(id)
	if string(j.Spec) != `{"appId":"`+appA+`"}` {
		t.Errorf("spec %s", j.Spec)
	}
	if !heldBefore {
		t.Error("the token was not held under the job's id before it started")
	}
	if !r.nothingHeld(id) || kept.Len() != 0 {
		t.Errorf("after terminal: held %v, kept Len %d", !r.nothingHeld(id), kept.Len())
	}
	if j.Status != jobs.StatusSucceeded {
		t.Errorf("job %s %s", j.Status, j.Error)
	}
	dump := rowsText(t, r.dbPath)
	parts := strings.Split(tok, ".")
	for _, p := range append(parts, testSub, testSID) {
		if strings.Contains(dump, p) {
			t.Errorf("a jobs row holds %.12q…", p)
		}
	}
}

// relayed accepts a valid token for appA inside revocation job jobID and
// returns the relay job's terminal state, the kept value and the hook's
// outcome.
func (r *rig) relayed(t *testing.T) (*jobs.Job, int, accounts.Outcome) {
	t.Helper()
	const revoke = "01JREVOKEJOB0000000000000A"
	r.reg.open(testSub, revoke)
	id, _, kept, err := r.accept(appA, r.ks.sign(t, logoutClaims(appA, r.now)))
	if err != nil {
		t.Fatalf("accept: %v", err)
	}
	j := r.job(id)
	ctx, cancel := context.WithTimeout(jobs.ContextWithJobID(t.Context(), revoke), 5*time.Second)
	defer cancel()
	out, err := AppsHook{Reg: r.reg}.Revoke(ctx, testSub, accounts.SignOut)
	if err != nil {
		t.Fatalf("hook: %v", err)
	}
	if !r.nothingHeld(id) {
		t.Error("the token is still held after terminal")
	}
	return j, kept.Len(), out
}

// TC-1029-20 and TC-1029-35's too-old path: each answer the deliver step can
// get becomes its outcome and sentence; in every case nothing stays held,
// the posted value is destroyed and the handle closes with the result.
func TestRelay_TC1029_20_DeliverOutcomes(t *testing.T) {
	online := func(v string) *proto.Node { return &proto.Node{ID: testNode, AgentVersion: v, LastSeen: time.Now()} }
	noResponders := func(string, proto.AppLogoutCmd) (*nats.Msg, error) { return nil, nats.ErrNoResponders }
	for _, c := range []struct {
		name     string
		answer   func(string, proto.AppLogoutCmd) (*nats.Msg, error)
		node     *proto.Node
		mut      func(*rig)
		result   accounts.Result
		sentence string
	}{
		{"delivered", nil, online("2026.12.1-dev.251"), nil, accounts.Delivered, ""},
		{"refused 400", func(string, proto.AppLogoutCmd) (*nats.Msg, error) {
			return ackMsg(proto.AppLogoutAck{Outcome: proto.LogoutRefused, Status: 400}), nil
		}, nil, nil, accounts.Refused, "Immich on node node-1 refused the sign-out (HTTP 400)."},
		{"offline", noResponders, &proto.Node{ID: testNode, AgentVersion: "2026.12.1-dev.251", LastSeen: time.Now().Add(-time.Hour)}, nil,
			accounts.Offline, "Immich's sign-out could not be delivered because its node, node-1, is offline."},
		{"unknown node", noResponders, nil, nil,
			accounts.Offline, "Immich's sign-out could not be delivered because its node, node-1, is offline."},
		{"below the floor (TC-1029-35: v2026.12.0)", noResponders, online("2026.12.0"), nil,
			accounts.Unreachable, "Immich's sign-out could not be delivered because the agent on node-1 is too old to deliver sign-outs. Update the node."},
		{"at the floor", noResponders, online("2026.12.1-dev.251"), nil,
			accounts.Unreachable, "Immich on node node-1 did not answer the sign-out."},
		{"bus timeout", func(string, proto.AppLogoutCmd) (*nats.Msg, error) { return nil, nats.ErrTimeout }, nil, nil,
			accounts.Unreachable, "Immich on node node-1 did not answer the sign-out."},
		{"app gone", nil, nil, func(r *rig) {
			r.runner.onPrepare = func(string, *accounts.Held) { r.targets.forget(clientOf(appA)) }
		}, accounts.Unreachable, "The sign-out was not delivered because the app is no longer installed."},
		{"no token held", nil, nil, func(r *rig) {
			r.runner.onPrepare = func(id string, h *accounts.Held) { h.Drop(id) }
		}, accounts.Unreachable, "The sign-out was not delivered because the control plane restarted before sending it."},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			r.bus.answer = c.answer
			r.silence.node = c.node
			if c.mut != nil {
				c.mut(r)
			}
			j, keptLen, out := r.relayed(t)
			if c.sentence == "" {
				if j.Status != jobs.StatusSucceeded {
					t.Fatalf("job %s %q", j.Status, j.Error)
				}
				steps, _ := r.store.ListSteps(t.Context(), j.ID)
				want := `{"appId":"` + appA + `","node":"` + testNode + `","outcome":"delivered"}`
				if len(steps) != 1 || string(steps[0].Result) != want {
					t.Errorf("step result %s, want %s", steps[0].Result, want)
				}
				if len(r.bus.subjects) != 1 || r.bus.subjects[0] != proto.AppLogoutSubject(testNode) {
					t.Errorf("subjects %v", r.bus.subjects)
				}
			} else if j.Status != jobs.StatusFailed || !strings.Contains(j.Error, c.sentence) {
				t.Errorf("job %s %q, want failed with %q", j.Status, j.Error, c.sentence)
			}
			if keptLen != 0 {
				t.Errorf("the posted value's Len() = %d, want 0", keptLen)
			}
			if out.Outcome != OutcomeRelayed || len(out.Targets) != 1 || out.Targets[0] != (accounts.TargetResult{Target: testName, Result: c.result}) {
				t.Errorf("hook %+v, want %s %s", out, testName, c.result)
			}
			if strings.Contains(r.rec.Text(), testSub) || strings.Contains(r.rec.Text(), testSID) || strings.Contains(r.rec.Text(), "eyJ") {
				t.Error("the log holds the token, the sub or the sid")
			}
		})
	}
}

// fakeInner is the revoker's session ender: during each call it runs
// during(), and it records the open entry it saw.
type fakeInner struct {
	reg    *Register
	sub    string
	during func(ctx context.Context)
	saw    []string
}

func (f *fakeInner) seen(ctx context.Context) {
	f.reg.mu.Lock()
	e := f.reg.bySub[f.sub]
	jobID := ""
	if e != nil {
		jobID = e.jobID
	}
	f.reg.mu.Unlock()
	f.saw = append(f.saw, jobID)
	if f.during != nil {
		f.during(ctx)
	}
}

func (f *fakeInner) EndAll(ctx context.Context, _ string) error { f.seen(ctx); return nil }
func (f *fakeInner) EndOffline(ctx context.Context, _ string) (int, error) {
	f.seen(ctx)
	return 0, nil
}
func (f *fakeInner) EndAllExcept(ctx context.Context, _, _ string) (int, error) {
	f.seen(ctx)
	return 0, nil
}

// TC-1029-21: Recording opens the entry before each inner call; EndOffline
// in the same job keeps the relays EndAll attributed (F-1029-01); a relay
// for a sub with no entry is attributed nowhere; a second job's entry
// replaces the first's; a job with no relays is none_told; a context that
// ends first is an error. That the revoke step turns a hook error into "Rasputin
// couldn't end this person's app sessions. Try again." is accounts' own test
// (revoke_test.go, TestRevoke's hook failures), not re-proved here.
func TestRegister_TC1029_21_Attribution(t *testing.T) {
	const j1, j2 = "01JREVOKEJOB0000000000000A", "01JREVOKEJOB0000000000000B"
	reg := NewRegister()
	inner := &fakeInner{reg: reg, sub: testSub}
	inner.during = func(context.Context) {
		if len(inner.saw) == 1 {
			reg.attribute(testSub, "relay-1", "Immich")
			reg.attribute(testSub, "relay-2", "Mealie")
			reg.attribute("someone-else", "relay-3", "Karakeep")
		}
	}
	rec := Recording{Inner: inner, Reg: reg}
	ctx1 := jobs.ContextWithJobID(t.Context(), j1)
	if err := rec.EndAll(ctx1, testSub); err != nil {
		t.Fatal(err)
	}
	if _, err := rec.EndOffline(ctx1, testSub); err != nil {
		t.Fatal(err)
	}
	if len(inner.saw) != 2 || inner.saw[0] != j1 || inner.saw[1] != j1 {
		t.Fatalf("the inner calls saw entries %v, want %s twice", inner.saw, j1)
	}
	reg.record("relay-1", accounts.Delivered)
	reg.finish("relay-1", accounts.Unreachable)
	reg.finish("relay-2", accounts.Offline)
	reg.finish("relay-3", accounts.Delivered)
	out, err := AppsHook{Reg: reg}.Revoke(ctx1, testSub, accounts.SignOut)
	want := []accounts.TargetResult{{Target: "Immich", Result: accounts.Delivered}, {Target: "Mealie", Result: accounts.Offline}}
	if err != nil || out.Outcome != OutcomeRelayed || len(out.Targets) != 2 || out.Targets[0] != want[0] || out.Targets[1] != want[1] {
		t.Errorf("J1's hook %+v %v, want relayed %v", out, err, want)
	}

	if err := rec.EndAll(ctx1, testSub); err != nil {
		t.Fatal(err)
	}
	ctx2 := jobs.ContextWithJobID(t.Context(), j2)
	if _, err := rec.EndAllExcept(ctx2, testSub, "keep"); err != nil {
		t.Fatal(err)
	}
	if out, _ := (AppsHook{Reg: reg}).Revoke(ctx1, testSub, accounts.SignOut); out.Outcome != OutcomeNotRecorded {
		t.Errorf("J1 after J2 opened: %+v, want not_recorded", out)
	}
	if out, _ := (AppsHook{Reg: reg}).Revoke(ctx2, testSub, accounts.SignOut); out.Outcome != OutcomeNoneTold {
		t.Errorf("J2 with no relays: %+v, want none_told", out)
	}

	const j3 = "01JREVOKEJOB0000000000000C"
	ctx3 := jobs.ContextWithJobID(t.Context(), j3)
	reg.open(testSub, j3)
	reg.attribute(testSub, "relay-4", "Immich")
	ended, cancel := context.WithCancel(ctx3)
	cancel()
	if _, err := (AppsHook{Reg: reg}).Revoke(ended, testSub, accounts.Delete); !errors.Is(err, context.Canceled) {
		t.Errorf("a context that ends first: %v, want an error", err)
	}
}

// TC-1029-22: a submit that fails after prepare answers 500 with one ERROR
// carrying client_id and err, holds nothing, destroys the value and closes
// the handle with unreachable at once; one that fails before prepare also
// answers 500, holds and attributes nothing, and destroys the value.
func TestRelay_TC1029_22_SubmitFailure(t *testing.T) {
	const revoke = "01JREVOKEJOB0000000000000A"
	t.Run("after prepare", func(t *testing.T) {
		r := newRig(t)
		r.runner.failAfter = true
		w := r.post(clientOf(appA), loopback, form(r.ks.sign(t, logoutClaims(appA, r.now))))
		if w.Code != http.StatusInternalServerError || !strings.Contains(w.Body.String(), "The sign-out could not be relayed.") {
			t.Fatalf("answer %d %s", w.Code, w.Body.String())
		}
		recs := r.rec.Matching(slog.LevelError, "could not be relayed")
		if len(recs) != 1 {
			t.Fatalf("%d ERROR records", len(recs))
		}
		if v, _ := logkittest.Attr(recs[0], "client_id"); v != clientOf(appA) {
			t.Errorf("client_id %q", v)
		}
		if v, _ := logkittest.Attr(recs[0], "err"); !strings.Contains(v, errSubmit.Error()) {
			t.Errorf("err %q", v)
		}

		r.reg.open(testSub, revoke)
		_, owned, kept, err := r.accept(appA, r.ks.sign(t, logoutClaims(appA, r.now)))
		if err == nil || !owned || kept.Len() != 0 || !r.nothingHeld("01JJOBFA1LED0000000000000A") {
			t.Errorf("accept: owned %v err %v Len %d", owned, err, kept.Len())
		}
		ctx, cancel := context.WithTimeout(jobs.ContextWithJobID(t.Context(), revoke), time.Second)
		defer cancel()
		out, err := AppsHook{Reg: r.reg}.Revoke(ctx, testSub, accounts.SignOut)
		if err != nil || len(out.Targets) != 1 || out.Targets[0].Result != accounts.Unreachable {
			t.Errorf("hook %+v %v, want one unreachable at once", out, err)
		}
	})
	t.Run("before prepare", func(t *testing.T) {
		r := newRig(t)
		r.runner.failBefore = true
		if w := r.post(clientOf(appA), loopback, form(r.ks.sign(t, logoutClaims(appA, r.now)))); w.Code != http.StatusInternalServerError {
			t.Errorf("answer %d", w.Code)
		}
		_, owned, kept, err := r.accept(appA, r.ks.sign(t, logoutClaims(appA, r.now)))
		if err == nil || owned || kept.Len() != 0 || len(r.reg.inflight) != 0 {
			t.Errorf("accept: owned %v err %v Len %d handles %d", owned, err, kept.Len(), len(r.reg.inflight))
		}
	})
}

// TC-1029-23: app.backchannel_logout is system-only: a person's POST
// /api/jobs is refused with ErrSystemKind before any job row exists, and the
// system's submission runs.
func TestRelay_TC1029_23_SystemOnly(t *testing.T) {
	r := newRig(t)
	if !authz.SystemOnly(KindBackchannelLogout) {
		t.Error("the kind is not system-only")
	}
	if !r.relay.Workflow().System {
		t.Error("the workflow is not System")
	}
	person := authz.Person(authz.Subject{Sub: "admin-sub", Roles: []string{string(authz.Admin)}})
	_, err := r.jr.SubmitOperatorSpec(t.Context(), KindBackchannelLogout, json.RawMessage(`{"appId":"`+appA+`"}`), person)
	if !errors.Is(err, jobs.ErrSystemKind) {
		t.Errorf("a person's submission: %v, want ErrSystemKind", err)
	}
	if all, _ := r.store.ListJobs(t.Context(), 10); len(all) != 0 {
		t.Errorf("%d job rows after the refusal", len(all))
	}
	if w := r.post(clientOf(appA), loopback, form(r.ks.sign(t, logoutClaims(appA, r.now)))); w.Code != http.StatusOK {
		t.Errorf("the system's relay: %d %s", w.Code, w.Body.String())
	}
}

// TC-1029-39: no served sign-out line and no step sentence names a vendor
// or says "signed out of all apps".
func TestCopy_TC1029_39_VendorNeutral(t *testing.T) {
	var copyLines []string
	logout := &tileschema.SSOLogout{BackchannelPath: "/bc"}
	for _, s := range []tileschema.SSO{
		{Logout: logout}, {RefreshChecksIdP: true}, {SessionBound: "30 days"}, {},
		{Logout: logout, LocalCredentials: []string{"App passwords", "API keys"}},
		{LocalCredentials: []string{"App passwords"}},
	} {
		copyLines = append(copyLines, apps.SignOutOf(&s).Lines...)
	}
	copyLines = append(copyLines, sentenceGone, sentenceRestart, sentenceReadFail,
		sentenceOffline("A", "n"), sentenceRefused("A", "n", 400), sentenceNoAnswer("A", "n"), sentenceTooOld("A", "n"),
		msgPeer, msgNoClient, msgForm, msgRefused, msgFailed)
	for _, l := range copyLines {
		for _, bad := range []string{"Keycloak", "PostgreSQL", "FreeRADIUS", "Headscale", "Java", "signed out of all apps"} {
			if strings.Contains(strings.ToLower(l), strings.ToLower(bad)) {
				t.Errorf("%q names %q", l, bad)
			}
		}
	}
}
