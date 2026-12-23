package mesh

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/auth"
	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/api/internal/inventory"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
	"github.com/geekdojo/rasputin-control-plane/proto"
)

// A person's own devices (geekdojo/geekdojo-brain#1036, Identity 8.2).

const (
	ownIssuer = "https://sso-ci.local/realms/rasputin"
	subAlice  = "sub-alice-1036"
	subBob    = "sub-bob-1036"
)

var ownNow = time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)

// nodesServer is Headscale's GET /api/v1/node answering body, counting its
// calls, behind a RealClient.
func nodesServer(t *testing.T, body string) (*RealClient, *int) {
	t.Helper()
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls++
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)
	c, err := NewRealClient(RealClientConfig{BaseURL: srv.URL, APIKey: "k"})
	if err != nil {
		t.Fatal(err)
	}
	return c, &calls
}

func ownStore(t *testing.T, path string) *Store {
	t.Helper()
	st, err := OpenStore(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func deviceIDs(ds []PersonDevice) []string {
	out := []string{}
	for _, d := range ds {
		out = append(out, d.ID)
	}
	return out
}

// TC-1036-08: a device is a person's by its owner id alone. Another person
// with the same name and email, a tagged node, a command-line user's node
// and the same sub under another issuer are not theirs; an empty sub or
// issuer matches nothing, and an empty issuer makes no call.
func TestDevicesOf_OwnerMatching_TC1036_08(t *testing.T) {
	c, calls := nodesServer(t, `{"nodes":[
		{"id":"1","givenName":"laptop","online":true,"user":{"id":"5","name":"alice","email":"a@example.invalid","provider":"oidc","providerId":"`+ownIssuer+`/`+subAlice+`"}},
		{"id":"2","givenName":"twin","user":{"id":"6","name":"alice","email":"a@example.invalid","provider":"oidc","providerId":"`+ownIssuer+`/`+subBob+`"}},
		{"id":"3","givenName":"node-a","tags":["tag:rasputin-node"],"user":{"id":"2147455555","name":"tagged-devices"}},
		{"id":"4","givenName":"cli","user":{"id":"1","name":"`+subAlice+`"}},
		{"id":"5","givenName":"other","user":{"id":"7","name":"alice","providerId":"https://elsewhere.invalid/realms/rasputin/`+subAlice+`"}}]}`)
	st := ownStore(t, filepath.Join(t.TempDir(), "m.db"))
	svc := NewService(Config{SignInIssuer: ownIssuer}, st, c, NewNoopSupervisor())
	ds, err := svc.DevicesOf(t.Context(), subAlice)
	if err != nil || !slices.Equal(deviceIDs(ds), []string{"1"}) || ds[0].Name != "laptop" || !ds[0].Online {
		t.Errorf("devices %+v, %v, want only 1", ds, err)
	}
	if ds, err := svc.DevicesOf(t.Context(), ""); err != nil || len(ds) != 0 {
		t.Errorf("an empty sub: %+v, %v", ds, err)
	}
	*calls = 0
	off := NewService(Config{}, st, c, NewNoopSupervisor())
	for _, sub := range []string{subAlice, ""} {
		if ds, err := off.DevicesOf(t.Context(), sub); err != nil || len(ds) != 0 {
			t.Errorf("no issuer, sub %q: %+v, %v", sub, ds, err)
		}
	}
	if out, err := off.ExpireDevicesOf(t.Context(), subAlice); err != nil || out.Outcome != "none" {
		t.Errorf("no issuer, expiry: %+v, %v", out, err)
	}
	if *calls != 0 {
		t.Errorf("%d Headscale calls with no issuer, want none", *calls)
	}
}

// TC-1036-09: ExpireNode is POST /api/v1/node/{id}/expire; an answer with an
// expiry and a node already gone are success, and everything else an error.
func TestRealClient_ExpireNode_TC1036_09(t *testing.T) {
	for _, tc := range []struct {
		what   string
		status int
		body   string
		ok     bool
	}{
		{"expired", 200, `{"node":{"id":"7","expiry":"2026-12-23T12:00:00Z"}}`, true},
		{"already gone", 500, `{"code":2,"message":"node no longer exists in NodeStore: 7","details":[]}`, true},
		{"no expiry", 200, `{"node":{"id":"7","expiry":null}}`, false},
		{"no node", 200, `{}`, false},
		{"a 5xx", 503, `{"code":14,"message":"unavailable"}`, false},
		{"unreadable", 200, `<html>`, false},
	} {
		t.Run(tc.what, func(t *testing.T) {
			var got []string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				got = append(got, r.Method+" "+r.URL.Path)
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.body)
			}))
			defer srv.Close()
			c, err := NewRealClient(RealClientConfig{BaseURL: srv.URL, APIKey: "k"})
			if err != nil {
				t.Fatal(err)
			}
			if err := c.ExpireNode(t.Context(), "7"); (err == nil) != tc.ok {
				t.Errorf("err %v, want success %v", err, tc.ok)
			}
			if !slices.Equal(got, []string{"POST /api/v1/node/7/expire"}) {
				t.Errorf("requests %v", got)
			}
		})
	}
	c, _ := nodesServer(t, `{}`)
	if err := c.ExpireNode(t.Context(), ""); err == nil {
		t.Error("an empty node id was accepted")
	}
}

// The backends that are not Headscale: the mock expires and keeps the node,
// and one that isn't up says so.
func TestExpireNode_OtherBackends_TC1036_09(t *testing.T) {
	m, err := NewMockClient(filepath.Join(t.TempDir(), "mock.json"))
	if err != nil {
		t.Fatal(err)
	}
	m.state.Nodes["7"] = HSNode{ID: "7"}
	if err := errors.Join(m.ExpireNode(t.Context(), "7"), m.ExpireNode(t.Context(), "gone")); err != nil {
		t.Fatal(err)
	}
	if ns, err := m.ListNodes(t.Context()); err != nil || len(ns) != 1 || ns[0].Expiry.IsZero() {
		t.Errorf("mock nodes %+v, %v", ns, err)
	}
	if err := (&notReadyClient{}).ExpireNode(t.Context(), "7"); !errors.Is(err, ErrMeshNotReady) {
		t.Errorf("not ready: %v", err)
	}
	if err := (&UnavailableClient{}).ExpireNode(t.Context(), "7"); err == nil {
		t.Error("an unavailable client expired a node")
	}
}

// ownRig is a service with sign-in set over the fake client: Alice's nodes
// a1 and a2, Bob's b1, a key-joined device k1 and a Rasputin node r1.
type ownRig struct {
	svc    *Service
	st     *Store
	path   string
	client *fakeClient
	sup    *dnsSupervisor
	rec    *logkittest.Recorder
	log    *slog.Logger
}

// dnsSupervisor counts the app-name projections, and fails them on demand.
type dnsSupervisor struct {
	Supervisor
	calls int
	err   error
}

func (s *dnsSupervisor) ReconcileAppRecords(map[string]string) error { s.calls++; return s.err }

func newOwnRig(t *testing.T) *ownRig {
	t.Helper()
	r := &ownRig{path: filepath.Join(t.TempDir(), "mesh.db"), client: newFakeClient(), sup: &dnsSupervisor{Supervisor: NewNoopSupervisor()}}
	r.log, r.rec = logkittest.New()
	for id, owner := range map[string]string{"a1": subAlice, "a2": subAlice, "b1": subBob} {
		r.client.nodes[id] = HSNode{ID: id, GivenName: "name-" + id, User: "user-" + owner, OwnerID: ownIssuer + "/" + owner}
	}
	r.client.nodes["k1"] = HSNode{ID: "k1", User: "tagged-devices", Tags: []string{"tag:user-device"}}
	r.client.nodes["r1"] = HSNode{ID: "r1", User: "tagged-devices", Tags: []string{meshNodeTag}}
	r.st = ownStore(t, r.path)
	r.wire()
	return r
}

// wire builds the service over the rig's store.
func (r *ownRig) wire() {
	r.svc = NewService(Config{SignInIssuer: ownIssuer, Log: r.log, Now: func() time.Time { return ownNow }}, r.st, r.client, r.sup)
	r.svc.SetAppLister(func() []AppDNS { return nil })
}

func (r *ownRig) owed(t *testing.T) []string {
	t.Helper()
	rows, err := r.st.ListOwedExpiries(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	out := []string{}
	for _, o := range rows {
		out = append(out, o.AccountID)
	}
	return out
}

// noNames fails when a record carries a device's or a person's name.
func (r *ownRig) noNames(t *testing.T) {
	t.Helper()
	if text := r.rec.Text(); strings.Contains(text, "name-a") || strings.Contains(text, "user-") {
		t.Errorf("a record names a device or a person:\n%s", text)
	}
}

// removal runs the removal Job's one step for Alice's device id.
func (r *ownRig) removal(t *testing.T, id string, changed *[]string) (string, error) {
	t.Helper()
	wf, err := RemovalWorkflow(RemovalDeps{Devices: r.svc, Changed: func(sub string) { *changed = append(*changed, sub) }, Log: r.log, StepTimeout: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	if wf.Kind != accounts.KindRemoveMeshDevice || wf.System || len(wf.Steps) != 1 || wf.Steps[0].Name != "remove" {
		t.Fatalf("workflow %+v", wf)
	}
	raw, err := wf.Steps[0].Do(stepCtx(t.Context(), nil, accounts.DeviceSpec{AccountID: subAlice, DeviceID: id}))
	var o struct {
		Outcome string `json:"outcome"`
	}
	_ = json.Unmarshal(raw, &o)
	return o.Outcome, err
}

// TC-1036-10: the removal checks the owner when it runs.
func TestRemoval_TC1036_10(t *testing.T) {
	t.Run("the account's device", func(t *testing.T) {
		r := newOwnRig(t)
		var changed []string
		if err := r.st.UpsertDevice(t.Context(), &Device{HSID: "a1", User: "user-" + subAlice, Kind: "user"}); err != nil {
			t.Fatal(err)
		}
		o, err := r.removal(t, "a1", &changed)
		rows, _ := r.st.ListDevices(t.Context())
		if err != nil || o != "removed" || !slices.Equal(r.client.deletedNodes, []string{"a1"}) || len(rows) != 0 || r.sup.calls != 1 ||
			!slices.Equal(changed, []string{subAlice}) {
			t.Errorf("%q %v, deleted %v, rows %d, dns %d, changed %v", o, err, r.client.deletedNodes, len(rows), r.sup.calls, changed)
		}
		if recs := r.rec.Matching(slog.LevelInfo, "remove: removed"); len(recs) != 1 {
			t.Errorf("records:\n%s", r.rec.Text())
		} else if id, _ := logkittest.Attr(recs[0], "hs_id"); id != "a1" {
			t.Errorf("hs_id %q", id)
		}
		r.noNames(t)
	})
	t.Run("missing, or another's by now", func(t *testing.T) {
		r := newOwnRig(t)
		var changed []string
		n := r.client.nodes["a1"]
		n.OwnerID = ownIssuer + "/" + subBob
		r.client.nodes["a1"] = n
		for _, id := range []string{"gone", "a1", "k1", "r1"} {
			if o, err := r.removal(t, id, &changed); err != nil || o != "absent" {
				t.Errorf("%s: %q, %v, want absent", id, o, err)
			}
		}
		if len(r.client.deletedNodes) != 0 {
			t.Errorf("deleted %v", r.client.deletedNodes)
		}
	})
	t.Run("the coordinator is down", func(t *testing.T) {
		for _, fail := range []func(*fakeClient){
			func(c *fakeClient) { c.listNodesErr = errors.New("dial: refused") },
			func(c *fakeClient) { c.deleteNodeErr = errors.New("dial: refused") },
		} {
			r := newOwnRig(t)
			fail(r.client)
			var changed []string
			_, err := r.removal(t, "a1", &changed)
			if err == nil || err.Error() != "The private network isn't answering, so the device wasn't removed. Try again." || len(changed) != 0 {
				t.Errorf("job error %v, changed %v", err, changed)
			}
			recs := r.rec.AtLevel(slog.LevelError)
			if len(recs) != 1 {
				t.Fatalf("records:\n%s", r.rec.Text())
			}
			ev, _ := logkittest.Attr(recs[0], "event")
			id, _ := logkittest.Attr(recs[0], "hs_id")
			if ev != "mesh.device_remove_failed" || id != "a1" {
				t.Errorf("event %q hs_id %q", ev, id)
			}
		}
	})
	t.Run("only the local row or the names fail", func(t *testing.T) {
		r := newOwnRig(t)
		var changed []string
		r.sup.err = errors.New("read-only file system")
		if o, err := r.removal(t, "a1", &changed); err != nil || o != "removed" || len(r.rec.AtLevel(slog.LevelWarn)) != 1 {
			t.Errorf("names: %q, %v\n%s", o, err, r.rec.Text())
		}
		_ = r.st.Close()
		if o, err := r.removal(t, "a2", &changed); err != nil || o != "removed" || len(r.rec.AtLevel(slog.LevelWarn)) != 3 {
			t.Errorf("the store closed: %q, %v\n%s", o, err, r.rec.Text())
		}
		r.noNames(t)
	})
	t.Run("a spec that names nothing", func(t *testing.T) {
		r := newOwnRig(t)
		var changed []string
		if _, err := r.removal(t, "", &changed); err == nil || err.Error() != sentenceRemovalSpec || r.client.listNodesCalls != 0 {
			t.Errorf("err %v, %d lists", err, r.client.listNodesCalls)
		}
	})
}

// vanishing is a client on which a node disappears between the list and its
// expiry; Headscale's own answer for it is success (TC-1036-09).
type vanishing struct {
	*fakeClient
	id string
}

func (v *vanishing) ExpireNode(ctx context.Context, id string) error {
	if id == v.id {
		v.mu.Lock()
		delete(v.nodes, id)
		v.mu.Unlock()
	}
	return v.fakeClient.ExpireNode(ctx, id)
}

// TC-1036-11: each ending expires that person's devices and nothing else,
// one already expired and one that disappears included.
func TestDeviceHook_EachEnding_TC1036_11(t *testing.T) {
	for _, kind := range []accounts.RevokeKind{accounts.RemoveAccess, accounts.Disable, accounts.Delete} {
		t.Run(string(kind), func(t *testing.T) {
			r := newOwnRig(t)
			n := r.client.nodes["a1"]
			n.Expiry = ownNow.Add(-time.Hour)
			r.client.nodes["a1"] = n
			r.svc.setClient(&vanishing{fakeClient: r.client, id: "a2"})
			h, err := NewDeviceHook(r.svc)
			if err != nil {
				t.Fatal(err)
			}
			out, err := h.Revoke(t.Context(), subAlice, kind)
			want := []accounts.TargetResult{{Target: "a1", Result: accounts.Delivered}, {Target: "a2", Result: accounts.Delivered}}
			if err != nil || out.Outcome != "ended" || !slices.Equal(out.Targets, want) {
				t.Errorf("%+v, %v", out, err)
			}
			if !slices.Equal(r.client.expiredNodes, []string{"a1", "a2"}) || len(r.client.deletedNodes) != 0 || len(r.owed(t)) != 0 {
				t.Errorf("expired %v, deleted %v, owed %v", r.client.expiredNodes, r.client.deletedNodes, r.owed(t))
			}
		})
	}
}

// TC-1036-12 (the mesh half): a revocation that can't finish is pending, not
// an error; what could be expired is, and the owed row stays.
func TestDeviceHook_Pending_TC1036_12(t *testing.T) {
	down := errors.New("dial: refused")
	for _, tc := range []struct {
		what    string
		fail    func(*fakeClient)
		targets []accounts.TargetResult
		expired []string
	}{
		{"listing fails", func(c *fakeClient) { c.listNodesErr = down }, []accounts.TargetResult{{Target: "coordinator", Result: accounts.Unreachable}}, nil},
		{"one expiry fails", func(c *fakeClient) { c.expireNodeErrs = map[string]error{"a1": down} },
			[]accounts.TargetResult{{Target: "a1", Result: accounts.Unreachable}, {Target: "a2", Result: accounts.Delivered}}, []string{"a1", "a2"}},
	} {
		t.Run(tc.what, func(t *testing.T) {
			r := newOwnRig(t)
			tc.fail(r.client)
			out, err := r.svc.ExpireDevicesOf(jobs.ContextWithJobID(t.Context(), "job-1036"), subAlice)
			if err != nil || out.Outcome != "pending" || !slices.Equal(out.Targets, tc.targets) || !slices.Equal(r.client.expiredNodes, tc.expired) ||
				!slices.Equal(r.owed(t), []string{subAlice}) {
				t.Errorf("%+v, %v; expired %v, owed %v", out, err, r.client.expiredNodes, r.owed(t))
			}
			recs := r.rec.AtLevel(slog.LevelError)
			if len(recs) != 1 {
				t.Fatalf("records:\n%s", r.rec.Text())
			}
			ev, _ := logkittest.Attr(recs[0], "event")
			sub, _ := logkittest.Attr(recs[0], "account_id")
			job, _ := logkittest.Attr(recs[0], "job_id")
			if ev != "mesh.device_expiry_owed" || sub != subAlice || job != "job-1036" {
				t.Errorf("event %q account_id %q job_id %q", ev, sub, job)
			}
		})
	}
}

// TC-1036-13: a reconcile finishes an owed row, after a restart too; one
// that still fails keeps the row and the reconcile goes on; with no row no
// device is expired.
func TestReconcile_FinishesOwedExpiries_TC1036_13(t *testing.T) {
	r := newOwnRig(t)
	nc := embeddedNATS(t)
	js, err := jobs.OpenStore(t.Context(), filepath.Join(t.TempDir(), "jobs.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = js.Close() })
	inv, err := inventory.OpenStore(t.Context(), filepath.Join(t.TempDir(), "inv.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = inv.Close() })
	runner := jobs.NewRunner(js, nc)
	reconcile := func() []string {
		t.Helper()
		runner.Register(ReconcileWorkflow(r.svc, inv, js, runner, nc))
		j, err := runner.Submit(t.Context(), "mesh.reconcile", struct{}{}, "test")
		if err != nil {
			t.Fatal(err)
		}
		runner.Wait()
		steps, err := js.ListSteps(t.Context(), j.ID)
		if err != nil {
			t.Fatal(err)
		}
		var done []string
		for _, s := range steps {
			if s.Status == jobs.StepSucceeded {
				done = append(done, s.Name)
			}
		}
		return done
	}
	all := []string{"fetch_observed", "finish_owed_expiries", "compare", "converge_enrollment", "converge_trust", "reconcile_app_dns"}

	if got := reconcile(); !slices.Equal(got, all) || len(r.client.expiredNodes) != 0 {
		t.Fatalf("no owed row: steps %v, expired %v", got, r.client.expiredNodes)
	}
	if err := r.st.PutOwedExpiry(t.Context(), subAlice, ownNow); err != nil {
		t.Fatal(err)
	}
	r.client.expireNodeErrs = map[string]error{"a1": errors.New("dial: refused")}
	if got := reconcile(); !slices.Equal(got, all) || !slices.Equal(r.owed(t), []string{subAlice}) || len(r.rec.AtLevel(slog.LevelWarn)) != 1 {
		t.Errorf("still failing: steps %v, owed %v\n%s", got, r.owed(t), r.rec.Text())
	}

	if err := r.st.Close(); err != nil {
		t.Fatal(err)
	}
	r.st = ownStore(t, r.path)
	r.wire()
	r.client.expireNodeErrs, r.client.expiredNodes = nil, nil
	if got := reconcile(); !slices.Equal(got, all) || !slices.Equal(r.client.expiredNodes, []string{"a1", "a2"}) || len(r.owed(t)) != 0 {
		t.Errorf("after a restart: steps %v, expired %v, owed %v", got, r.client.expiredNodes, r.owed(t))
	}
	recs := r.rec.AtLevel(slog.LevelInfo)
	if len(recs) != 1 {
		t.Fatalf("records:\n%s", r.rec.Text())
	}
	if ev, _ := logkittest.Attr(recs[0], "event"); ev != "mesh.device_expiry_finished" {
		t.Errorf("event %q", ev)
	}
}

// Rows that can't be read, or that no sign-in issuer can place, are kept and
// never fail the reconcile.
func TestFinishOwedExpiries_Unreadable_TC1036_13(t *testing.T) {
	r := newOwnRig(t)
	if err := r.st.PutOwedExpiry(t.Context(), subAlice, ownNow); err != nil {
		t.Fatal(err)
	}
	r.svc.cfg.SignInIssuer = ""
	if fin, owed, err := r.svc.FinishOwedExpiries(t.Context()); fin != 0 || owed != 1 || err != nil || len(r.owed(t)) != 1 || len(r.client.expiredNodes) != 0 {
		t.Errorf("no issuer: finished %d owed %d %v", fin, owed, err)
	}
	_ = r.st.Close()
	if _, err := reconcileOwedExpiries(r.svc)(stepCtx(t.Context(), nil, struct{}{})); err != nil || len(r.rec.AtLevel(slog.LevelWarn)) != 1 {
		t.Errorf("a closed store: %v\n%s", err, r.rec.Text())
	}
	if got := r.svc.OwedExpiryAlerts(t.Context(), ownNow); got != nil || len(r.rec.AtLevel(slog.LevelWarn)) != 2 {
		t.Errorf("alerts from a closed store: %+v\n%s", got, r.rec.Text())
	}
}

// TC-1036-14 (the mesh half): one warning while any row exists, naming no
// person, and none after.
func TestOwedExpiryAlerts_TC1036_14(t *testing.T) {
	r := newOwnRig(t)
	for i, sub := range []string{subAlice, subBob} {
		if err := r.st.PutOwedExpiry(t.Context(), sub, ownNow.Add(time.Duration(i)*time.Minute)); err != nil {
			t.Fatal(err)
		}
	}
	got := r.svc.OwedExpiryAlerts(t.Context(), ownNow)
	if len(got) != 1 || got[0].ID != "mesh-device-expiry-owed" || got[0].Severity != proto.AlertWarn || !got[0].Since.Equal(ownNow) ||
		got[0].Title != "Some devices may still be on the private network after their owner lost access." ||
		got[0].Detail != "Rasputin removes their access when the private network's coordinator answers." {
		t.Errorf("alerts %+v", got)
	}
	if b, _ := json.Marshal(got); strings.Contains(string(b), subAlice) || strings.Contains(string(b), subBob) {
		t.Errorf("the alert names a person: %s", b)
	}
	if err := errors.Join(r.st.DeleteOwedExpiry(t.Context(), subAlice), r.st.DeleteOwedExpiry(t.Context(), subBob)); err != nil {
		t.Fatal(err)
	}
	if got := r.svc.OwedExpiryAlerts(t.Context(), ownNow); len(got) != 0 {
		t.Errorf("after the rows went: %+v", got)
	}
}

// TC-1036-15: an owed row that can't be written is the hook's error, with
// one ERROR record, and nothing is reported as done.
func TestDeviceHook_StoreRefusesWrites_TC1036_15(t *testing.T) {
	r := newOwnRig(t)
	if _, err := r.st.db.ExecContext(t.Context(), `CREATE TRIGGER no_owed BEFORE INSERT ON mesh_owed_expiries BEGIN SELECT RAISE(ABORT, 'read-only'); END`); err != nil {
		t.Fatal(err)
	}
	h, err := NewDeviceHook(r.svc)
	if err != nil {
		t.Fatal(err)
	}
	out, err := h.Revoke(t.Context(), subAlice, accounts.Disable)
	if err == nil || out.Outcome != "" || len(r.client.expiredNodes) != 0 {
		t.Errorf("%+v, %v, expired %v", out, err, r.client.expiredNodes)
	}
	if n := len(r.rec.AtLevel(slog.LevelError)); n != 1 {
		t.Errorf("%d ERROR records:\n%s", n, r.rec.Text())
	}
}

// previousMeshSchema is the mesh store as the release before
// geekdojo/geekdojo-brain#1036 wrote it.
const previousMeshSchema = `
CREATE TABLE mesh_intents (id TEXT PRIMARY KEY, kind TEXT NOT NULL, name TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1,
    spec TEXT NOT NULL, hs_id TEXT NOT NULL DEFAULT '', hs_value TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
CREATE INDEX idx_mesh_intents_kind ON mesh_intents(kind);
CREATE TABLE mesh_state (id INTEGER PRIMARY KEY CHECK (id = 1), intent_hash TEXT NOT NULL DEFAULT '', observed_hash TEXT NOT NULL DEFAULT '',
    last_applied INTEGER, last_reconciled INTEGER);
CREATE TABLE mesh_devices (hs_id TEXT PRIMARY KEY, user TEXT NOT NULL, hostname TEXT NOT NULL DEFAULT '', tailnet_ip TEXT NOT NULL DEFAULT '',
    tags TEXT NOT NULL DEFAULT '[]', advertised_routes TEXT NOT NULL DEFAULT '[]', rasputin_node_id TEXT NOT NULL DEFAULT '',
    kind TEXT NOT NULL DEFAULT 'user', first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL,
    online INTEGER NOT NULL DEFAULT 0, enrol_job_id TEXT NOT NULL DEFAULT '');
CREATE INDEX idx_mesh_devices_rasputin ON mesh_devices(rasputin_node_id);
CREATE INDEX idx_mesh_devices_kind ON mesh_devices(kind);
CREATE UNIQUE INDEX ux_mesh_devices_bound_node ON mesh_devices(rasputin_node_id) WHERE rasputin_node_id != '';
INSERT INTO mesh_intents VALUES ('i1','preauth_key','phone',1,'{"user":"u"}','9','',1000,2000);
INSERT INTO mesh_state VALUES (1,'h1','h2',3000,4000);
INSERT INTO mesh_devices VALUES ('1','tagged-devices','node-a','100.64.0.2','["tag:rasputin-node"]','[]','node-a','rasputin',1000,2000,1,'job-1');
INSERT INTO mesh_devices VALUES ('2','rasputin-operator','phone','100.64.0.3','[]','[]','','user',1000,2000,0,'');`

// dump is every row of the earlier release's tables.
func dump(t *testing.T, db *sql.DB) string {
	t.Helper()
	var b strings.Builder
	for _, table := range []string{"mesh_intents", "mesh_state", "mesh_devices"} {
		rows, err := db.QueryContext(t.Context(), "SELECT * FROM "+table+" ORDER BY 1")
		if err != nil {
			t.Fatal(err)
		}
		cols, _ := rows.Columns()
		for rows.Next() {
			vals := make([]any, len(cols))
			for i := range vals {
				vals[i] = new(any)
			}
			if err := rows.Scan(vals...); err != nil {
				t.Fatal(err)
			}
			b.WriteString(table)
			for i := range vals {
				fmt.Fprintf(&b, " %s=%v", cols[i], *(vals[i].(*any)))
			}
			b.WriteString("\n")
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil {
			t.Fatal(err)
		}
	}
	return b.String()
}

// TC-1036-16: a database the previous release wrote opens, twice, with an
// empty owed table and every earlier row unchanged.
func TestStore_UpgradeFromPreviousRelease_TC1036_16(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mesh.db")
	old, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := old.ExecContext(t.Context(), previousMeshSchema); err != nil {
		t.Fatal(err)
	}
	before := dump(t, old)
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}
	if strings.Count(before, "\n") != 4 {
		t.Fatalf("the fixture holds\n%s", before)
	}
	for i := range 2 {
		st, err := OpenStore(t.Context(), path)
		if err != nil {
			t.Fatal(err)
		}
		if rows, err := st.ListOwedExpiries(t.Context()); err != nil || len(rows) != 0 {
			t.Errorf("open %d: owed %v, %v", i+1, rows, err)
		}
		if after := dump(t, st.db); after != before {
			t.Errorf("open %d changed rows:\n%s\nwere\n%s", i+1, after, before)
		}
		if err := st.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

// TC-1036-27 (the mesh half): signedOut is Headscale's own rule, against the
// injected clock.
func TestDevicesOf_SignedOut_TC1036_27(t *testing.T) {
	owner := `"user":{"name":"alice","providerId":"` + ownIssuer + `/` + subAlice + `"}`
	c, _ := nodesServer(t, `{"nodes":[{"id":"1","expiry":"2026-12-23T11:59:59Z",`+owner+`},{"id":"2","expiry":"2026-12-23T12:00:01Z",`+owner+`},
		{"id":"3","expiry":null,`+owner+`},{"id":"4","expiry":"0001-01-01T00:00:00Z",`+owner+`}]}`)
	svc := NewService(Config{SignInIssuer: ownIssuer, Now: func() time.Time { return ownNow }}, ownStore(t, filepath.Join(t.TempDir(), "m.db")), c, NewNoopSupervisor())
	ds, err := svc.DevicesOf(t.Context(), subAlice)
	if err != nil || len(ds) != 4 {
		t.Fatalf("%+v, %v", ds, err)
	}
	for i, want := range []bool{true, false, false, false} {
		if ds[i].SignedOut != want {
			t.Errorf("device %s: signedOut %v, want %v", ds[i].ID, ds[i].SignedOut, want)
		}
	}
}

type recRequester struct{ got []accounts.RequestInput }

func (r *recRequester) Request(_ context.Context, _ authz.Submitter, _ string, in accounts.RequestInput) (accounts.Answer, error) {
	r.got = append(r.got, in)
	return accounts.Answer{}, nil
}

// The request checks the owner first (TC-1036-18, -19 and -20's service
// half): what isn't the account's is one refusal, a list that can't be read
// another, and neither reaches the kind table.
func TestDeviceRequests_OwnerFirst_TC1036_18(t *testing.T) {
	r, rq := newOwnRig(t), &recRequester{}
	d, err := NewDeviceRequests(DeviceRequestsDeps{Devices: r.svc, Requests: rq})
	if err != nil {
		t.Fatal(err)
	}
	p := auth.Principal{Sub: subAlice}
	for _, id := range []string{"gone", "b1", "k1", "r1", ""} {
		if _, err := d.Request(t.Context(), p, subAlice, id, ""); !errors.Is(err, ErrNotTheirDevice) {
			t.Errorf("%q: %v", id, err)
		}
	}
	if _, err := d.Request(t.Context(), p, subAlice, "a1", "tok"); err != nil || len(rq.got) != 1 || rq.got[0].Kind != accounts.KindRemoveMeshDevice ||
		rq.got[0].StateToken != "tok" || string(rq.got[0].Spec) != `{"accountId":"`+subAlice+`","deviceId":"a1"}` {
		t.Errorf("own: %v, %+v", err, rq.got)
	}
	r.client.listNodesErr = errors.New("dial: refused")
	if _, err := d.Request(t.Context(), p, subAlice, "a1", ""); !errors.Is(err, ErrCoordinator) || len(rq.got) != 1 {
		t.Errorf("coordinator down: %v, %d requests", err, len(rq.got))
	}
}

// TC-1036-23 (the constructors): each refuses a nil collaborator.
func TestPersonDevices_NilCollaborators_TC1036_23(t *testing.T) {
	r := newOwnRig(t)
	if _, err := NewDeviceHook(nil); err == nil {
		t.Error("NewDeviceHook(nil)")
	}
	if _, err := NewDeviceRequests(DeviceRequestsDeps{Devices: r.svc}); err == nil {
		t.Error("NewDeviceRequests without requests")
	}
	if _, err := NewDeviceRequests(DeviceRequestsDeps{Requests: &recRequester{}}); err == nil {
		t.Error("NewDeviceRequests without devices")
	}
	full := RemovalDeps{Devices: r.svc, Changed: func(string) {}, Log: r.log, StepTimeout: time.Minute}
	for name, edit := range map[string]func(*RemovalDeps){
		"devices": func(d *RemovalDeps) { d.Devices = nil }, "changed": func(d *RemovalDeps) { d.Changed = nil },
		"log": func(d *RemovalDeps) { d.Log = nil }, "timeout": func(d *RemovalDeps) { d.StepTimeout = 0 },
	} {
		d := full
		edit(&d)
		if _, err := RemovalWorkflow(d); err == nil {
			t.Errorf("RemovalWorkflow without %s", name)
		}
	}
}
