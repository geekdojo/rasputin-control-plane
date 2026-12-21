package firewall

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/audit"
	"github.com/geekdojo/rasputin-control-plane/api/internal/credmac/credmactest"
	"github.com/geekdojo/rasputin-control-plane/proto"
)

// captureHistory keeps every record it is given. While refuse is set, a record
// it returns an error for is not kept.
type captureHistory struct {
	mu     sync.Mutex
	recs   []audit.Record
	refuse func(audit.Record) error
}

func (c *captureHistory) Record(_ context.Context, r audit.Record) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.refuse != nil {
		if err := c.refuse(r); err != nil {
			return err
		}
	}
	c.recs = append(c.recs, r)
	return nil
}

func (c *captureHistory) all() []audit.Record {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.recs)
}

// detail is r's firewall-intent detail.
func detail(t *testing.T, r audit.Record) audit.FirewallIntentDetail {
	t.Helper()
	d, ok := r.Detail.(audit.FirewallIntentDetail)
	if !ok {
		t.Fatalf("%s: detail %T, want a FirewallIntentDetail", r.ID, r.Detail)
	}
	return d
}

// historyService is a Service over st recording into a new captureHistory.
func historyService(t *testing.T, st stateStore) (*Service, *captureHistory) {
	t.Helper()
	h := &captureHistory{}
	svc, err := NewService(st, credmactest.Key(t), h)
	if err != nil {
		t.Fatal(err)
	}
	return svc, h
}

func portForward(id, name string) *Intent {
	now := time.Now().UTC()
	return &Intent{ID: id, Kind: string(proto.IntentPortForward), Name: name, Enabled: true,
		Spec: json.RawMessage(`{"wanPort":80,"lanPort":80,"lanHost":"h","protocol":"tcp"}`), CreatedAt: now, UpdatedAt: now}
}

var webReq = audit.Request{Ref: "cid-1", Via: "rasputin-console", Source: netip.MustParseAddr("192.168.1.10")}

// wantPair asserts recs[i] is a started of action on id and recs[i+1] its
// outcome.
func wantPair(t *testing.T, recs []audit.Record, i int, action, id string, outcome audit.Outcome) {
	t.Helper()
	if len(recs) < i+2 {
		t.Fatalf("%d records, want a pair at %d: %+v", len(recs), i, recs)
	}
	s, o := recs[i], recs[i+1]
	if s.Outcome != audit.OutcomeStarted || s.Action != action || s.TargetID != id {
		t.Errorf("record %d: %s %s %s, want started %s on %s", i, s.Outcome, s.Action, s.TargetID, action, id)
	}
	if o.Outcome != outcome || o.Follows != s.ID || o.Action != action || o.TargetID != id {
		t.Errorf("record %d: %s follows %q, want %s following %s", i+1, o.Outcome, o.Follows, outcome, s.ID)
	}
}

// TC-324-05: a create is a started record with every field, then succeeded.
func TestService_TC324_05_Create(t *testing.T) {
	st := newStore(t)
	svc, h := historyService(t, st)
	ctx := audit.WithRequest(context.Background(), webReq)
	in := portForward("pf1", "web")
	if err := svc.CreateIntent(ctx, Change{Actor: "acct-1"}, in); err != nil {
		t.Fatal(err)
	}
	recs := h.all()
	if len(recs) != 2 {
		t.Fatalf("%d records, want 2", len(recs))
	}
	s := recs[0]
	want := audit.Record{ID: "fwi:cid-1:pf1:create:started", Class: audit.ClassFirewallIntent, Outcome: audit.OutcomeStarted,
		Actor: "acct-1", Via: "rasputin-console", TargetKind: "firewall-intent", TargetID: "pf1",
		Action: "firewall.intent.create", Ref: "cid-1", Source: webReq.Source, Capability: "firewall"}
	got := s
	got.Detail = nil
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("started\n %+v\nwant\n %+v", got, want)
	}
	d := detail(t, s)
	if d.Before != nil || d.After == nil || d.After.Name != "web" || d.After.Kind != "port_forward" || !d.After.Enabled ||
		string(d.After.Spec) != string(in.Spec) {
		t.Errorf("detail %+v", d)
	}
	wantPair(t, recs, 0, "firewall.intent.create", "pf1", audit.OutcomeSucceeded)
	if recs[1].ID != "fwi:cid-1:pf1:create:outcome" || recs[1].Detail != nil {
		t.Errorf("outcome %+v", recs[1])
	}
	if got, _ := st.GetIntent(ctx, "pf1"); got == nil {
		t.Error("the intent was not stored")
	}
}

// TC-324-06: an update's before is the stored row, not the caller's copy.
func TestService_TC324_06_UpdateReadsItsOwnBefore(t *testing.T) {
	st := newStore(t)
	ctx := context.Background()
	if err := st.CreateIntent(ctx, portForward("pf1", "a")); err != nil {
		t.Fatal(err)
	}
	stored, _ := st.GetIntent(ctx, "pf1")
	svc, h := historyService(t, st)
	in := portForward("pf1", "b")
	in.Enabled = false
	in.Spec = json.RawMessage(`{"wanPort":81,"lanPort":80,"lanHost":"h","protocol":"tcp"}`)
	if err := svc.UpdateIntent(ctx, Change{Actor: "acct-1", Ref: "r"}, in); err != nil {
		t.Fatal(err)
	}
	recs := h.all()
	wantPair(t, recs, 0, "firewall.intent.update", "pf1", audit.OutcomeSucceeded)
	d := detail(t, recs[0])
	if d.Before.Name != stored.Name || d.Before.Enabled != stored.Enabled || string(d.Before.Spec) != string(stored.Spec) {
		t.Errorf("before %+v, want the stored %+v", d.Before, stored)
	}
	if d.After.Name != "b" || d.After.Enabled {
		t.Errorf("after %+v, want the caller's", d.After)
	}
	if !slices.Equal(d.Changed, []string{"name", "enabled", "spec.wanPort"}) {
		t.Errorf("changed %v", d.Changed)
	}
}

// TC-324-07: a delete returns the prior intent and is recorded; a missing id
// is ErrIntentNotFound with nothing written or recorded.
func TestService_TC324_07_DeleteAndNotFound(t *testing.T) {
	st := newStore(t)
	ctx := context.Background()
	if err := st.CreateIntent(ctx, portForward("pf1", "a")); err != nil {
		t.Fatal(err)
	}
	svc, h := historyService(t, st)
	prior, err := svc.DeleteIntent(ctx, Change{Actor: "acct-1", Ref: "r"}, "pf1")
	if err != nil || prior == nil || prior.Name != "a" {
		t.Fatalf("DeleteIntent = %+v, %v", prior, err)
	}
	if got, _ := st.GetIntent(ctx, "pf1"); got != nil {
		t.Error("the intent is still stored")
	}
	recs := h.all()
	wantPair(t, recs, 0, "firewall.intent.delete", "pf1", audit.OutcomeSucceeded)
	if d := detail(t, recs[0]); d.After != nil || d.Before == nil || d.Before.Name != "a" {
		t.Errorf("detail %+v", d)
	}

	h2 := &captureHistory{}
	svc.history = h2
	if _, err := svc.DeleteIntent(ctx, Change{}, "ghost"); !errors.Is(err, ErrIntentNotFound) {
		t.Errorf("delete ghost: %v", err)
	}
	if err := svc.UpdateIntent(ctx, Change{}, portForward("ghost", "g")); !errors.Is(err, ErrIntentNotFound) {
		t.Errorf("update ghost: %v", err)
	}
	if n := len(h2.all()); n != 0 {
		t.Errorf("%d records for missing ids, want 0", n)
	}
	if all, _ := st.ListIntents(ctx); len(all) != 0 {
		t.Errorf("intents %v, want none", all)
	}
}

// writeFailStore fails every intent write, or the lookups, as told.
type writeFailStore struct {
	*Store
	writeErr, getErr, listErr, disableErr error
}

func (w *writeFailStore) CreateIntent(ctx context.Context, i *Intent) error {
	if w.writeErr != nil {
		return w.writeErr
	}
	return w.Store.CreateIntent(ctx, i)
}

func (w *writeFailStore) UpdateIntent(ctx context.Context, i *Intent) error {
	if w.writeErr != nil {
		return w.writeErr
	}
	return w.Store.UpdateIntent(ctx, i)
}

func (w *writeFailStore) DeleteIntent(ctx context.Context, id string) error {
	if w.writeErr != nil {
		return w.writeErr
	}
	return w.Store.DeleteIntent(ctx, id)
}

func (w *writeFailStore) GetIntent(ctx context.Context, id string) (*Intent, error) {
	if w.getErr != nil {
		return nil, w.getErr
	}
	return w.Store.GetIntent(ctx, id)
}

func (w *writeFailStore) ListIntents(ctx context.Context) ([]*Intent, error) {
	if w.listErr != nil {
		return nil, w.listErr
	}
	return w.Store.ListIntents(ctx)
}

func (w *writeFailStore) DisableOtherWANConfigs(ctx context.Context, keepID string) (int64, error) {
	if w.disableErr != nil {
		return 0, w.disableErr
	}
	return w.Store.DisableOtherWANConfigs(ctx, keepID)
}

// TC-324-08: a store write that fails is a started then a failed outcome, and
// the error is not ErrUnrecorded.
func TestService_TC324_08_StoreWriteFails(t *testing.T) {
	ctx := context.Background()
	st := newStore(t)
	if err := st.CreateIntent(ctx, portForward("pf1", "a")); err != nil {
		t.Fatal(err)
	}
	svc, h := historyService(t, &writeFailStore{Store: st, writeErr: errInjected})
	for name, write := range map[string]func() error{
		"create": func() error { return svc.CreateIntent(ctx, Change{Ref: "c"}, portForward("pf2", "b")) },
		"update": func() error { return svc.UpdateIntent(ctx, Change{Ref: "u"}, portForward("pf1", "b")) },
		"delete": func() error { _, err := svc.DeleteIntent(ctx, Change{Ref: "d"}, "pf1"); return err },
	} {
		h.recs = nil
		err := write()
		if !errors.Is(err, errInjected) || errors.Is(err, ErrUnrecorded) {
			t.Errorf("%s: %v, want the store error and not ErrUnrecorded", name, err)
		}
		id := map[string]string{"create": "pf2", "update": "pf1", "delete": "pf1"}[name]
		wantPair(t, h.all(), 0, "firewall.intent."+name, id, audit.OutcomeFailed)
	}
}

// The reads a write makes first fail closed, with nothing recorded.
func TestService_ReadsFail(t *testing.T) {
	ctx := context.Background()
	st := newStore(t)
	if err := st.CreateIntent(ctx, portForward("pf1", "a")); err != nil {
		t.Fatal(err)
	}
	svc, h := historyService(t, &writeFailStore{Store: st, getErr: errInjected, listErr: errInjected})
	wan := makeWANIntent(t, "w1", "isp", true, proto.WANConfigSpec{Proto: proto.WANProtoDHCP})
	if err := svc.CreateIntent(ctx, Change{}, wan); !errors.Is(err, errInjected) {
		t.Errorf("create, list fails: %v", err)
	}
	if err := svc.UpdateIntent(ctx, Change{}, portForward("pf1", "b")); !errors.Is(err, errInjected) {
		t.Errorf("update, get fails: %v", err)
	}
	if _, err := svc.DeleteIntent(ctx, Change{}, "pf1"); !errors.Is(err, errInjected) {
		t.Errorf("delete, get fails: %v", err)
	}
	if n := len(h.all()); n != 0 {
		t.Errorf("%d records, want 0", n)
	}
	bad := makeWANIntent(t, "w2", "isp", false, proto.WANConfigSpec{})
	bad.Spec = json.RawMessage(`{"proto":"pppoe","secret":7}`)
	if err := svc.CreateIntent(ctx, Change{}, bad); err == nil || strings.Contains(err.Error(), "7") {
		t.Errorf("a secret that is not a string: %v", err)
	}
}

// TC-324-09: a refused started record makes no write, and the error is
// ErrUnrecorded wrapping the Recorder's.
func TestService_TC324_09_FailClosed(t *testing.T) {
	for _, cause := range []error{audit.ErrUnavailable, audit.ErrInvalid} {
		ctx := context.Background()
		st := newStore(t)
		if err := st.CreateIntent(ctx, portForward("pf1", "a")); err != nil {
			t.Fatal(err)
		}
		before, _ := st.ListIntents(ctx)
		svc, h := historyService(t, st)
		h.refuse = func(audit.Record) error { return fmt.Errorf("%w: test", cause) }
		upd := portForward("pf1", "b")
		for name, err := range map[string]error{
			"create": svc.CreateIntent(ctx, Change{}, portForward("pf2", "x")),
			"update": svc.UpdateIntent(ctx, Change{}, upd),
			"delete": func() error { _, err := svc.DeleteIntent(ctx, Change{}, "pf1"); return err }(),
		} {
			if !errors.Is(err, ErrUnrecorded) || !errors.Is(err, cause) {
				t.Errorf("%v %s: %v, want ErrUnrecorded wrapping it", cause, name, err)
			}
		}
		after, _ := st.ListIntents(ctx)
		if len(after) != 1 || after[0].Name != before[0].Name || !after[0].UpdatedAt.Equal(before[0].UpdatedAt) {
			t.Errorf("%v: intents %+v, want unchanged %+v", cause, after, before)
		}
	}
}

// enabledWANs is the ids of the enabled wan_configs in st.
func enabledWANs(t *testing.T, st *Store) []string {
	t.Helper()
	all, err := st.ListIntents(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, in := range all {
		if in.Kind == string(proto.IntentWANConfig) && in.Enabled {
			out = append(out, in.ID)
		}
	}
	slices.Sort(out)
	return out
}

// TC-324-10: an enabled wan_config, created or updated, disables its enabled
// siblings, each recorded as a disable under the same ref; a disabled one or a
// non-WAN intent records no disable.
func TestService_TC324_10_SiblingDisables(t *testing.T) {
	dhcp := proto.WANConfigSpec{Proto: proto.WANProtoDHCP}
	for name, c := range map[string]struct {
		write func(svc *Service, ctx context.Context) error
		keep  string
	}{
		"create C": {func(svc *Service, ctx context.Context) error {
			return svc.CreateIntent(ctx, Change{Actor: "acct-1"}, makeWANIntent(t, "C", "c", true, dhcp))
		}, "C"},
		"update D": {func(svc *Service, ctx context.Context) error {
			return svc.UpdateIntent(ctx, Change{Actor: "acct-1"}, makeWANIntent(t, "D", "d", true, dhcp))
		}, "D"},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := audit.WithRequest(context.Background(), webReq)
			st := newStore(t)
			for _, in := range []*Intent{makeWANIntent(t, "A", "a", true, dhcp), makeWANIntent(t, "B", "b", true, dhcp),
				makeWANIntent(t, "D", "d", false, dhcp)} {
				if err := st.CreateIntent(ctx, in); err != nil {
					t.Fatal(err)
				}
			}
			// The store keeps one enabled only through the service; seed both.
			svc, h := historyService(t, st)
			if err := c.write(svc, ctx); err != nil {
				t.Fatal(err)
			}
			if got := enabledWANs(t, st); !slices.Equal(got, []string{c.keep}) {
				t.Errorf("enabled %v, want [%s]", got, c.keep)
			}
			recs := h.all()
			// own started, A's and B's starteds, own outcome, A's and B's outcomes.
			if len(recs) != 6 {
				t.Fatalf("%d records, want 6: %+v", len(recs), recs)
			}
			disabled := map[string]bool{}
			for _, r := range recs {
				if r.Ref != "cid-1" {
					t.Errorf("%s ref %q, want cid-1", r.ID, r.Ref)
				}
				if r.Action != "firewall.intent.disable" {
					continue
				}
				if r.Outcome == audit.OutcomeStarted {
					d := detail(t, r)
					if !d.Before.Enabled || d.After.Enabled || !slices.Equal(d.Changed, []string{"enabled"}) {
						t.Errorf("%s detail %+v", r.ID, d)
					}
					disabled[r.TargetID] = true
				} else if r.Outcome != audit.OutcomeSucceeded || !strings.HasSuffix(r.Follows, ":disable:started") {
					t.Errorf("%s: %s following %s", r.ID, r.Outcome, r.Follows)
				}
			}
			if !disabled["A"] || !disabled["B"] || len(disabled) != 2 {
				t.Errorf("disables %v, want A and B", disabled)
			}
		})
	}

	// A disabled wan_config and a port forward disable nothing.
	ctx := context.Background()
	st := newStore(t)
	if err := st.CreateIntent(ctx, makeWANIntent(t, "A", "a", true, dhcp)); err != nil {
		t.Fatal(err)
	}
	svc, h := historyService(t, st)
	if err := svc.CreateIntent(ctx, Change{}, makeWANIntent(t, "E", "e", false, dhcp)); err != nil {
		t.Fatal(err)
	}
	if err := svc.CreateIntent(ctx, Change{}, portForward("pf", "p")); err != nil {
		t.Fatal(err)
	}
	for _, r := range h.all() {
		if r.Action == "firewall.intent.disable" {
			t.Errorf("disable recorded: %+v", r)
		}
	}
	if got := enabledWANs(t, st); !slices.Equal(got, []string{"A"}) {
		t.Errorf("enabled %v, want [A]", got)
	}
}

// A failed sibling disable after the write is recorded as failed, and the
// write's own outcome as succeeded.
func TestService_SiblingDisableFails(t *testing.T) {
	ctx := context.Background()
	dhcp := proto.WANConfigSpec{Proto: proto.WANProtoDHCP}
	st := newStore(t)
	if err := st.CreateIntent(ctx, makeWANIntent(t, "A", "a", true, dhcp)); err != nil {
		t.Fatal(err)
	}
	svc, h := historyService(t, &writeFailStore{Store: st, disableErr: errInjected})
	if err := svc.CreateIntent(ctx, Change{Ref: "r"}, makeWANIntent(t, "C", "c", true, dhcp)); !errors.Is(err, errInjected) {
		t.Fatalf("CreateIntent: %v", err)
	}
	out := map[string]audit.Outcome{}
	for _, r := range h.all() {
		if r.Outcome != audit.OutcomeStarted {
			out[r.Action] = r.Outcome
		}
	}
	if out["firewall.intent.create"] != audit.OutcomeSucceeded || out["firewall.intent.disable"] != audit.OutcomeFailed {
		t.Errorf("outcomes %v", out)
	}
}

// TC-324-11: a sibling's started that is refused fails the whole change
// closed: no write, the sibling still enabled, and the written started failed.
func TestService_TC324_11_SiblingRecordFailsClosed(t *testing.T) {
	ctx := context.Background()
	dhcp := proto.WANConfigSpec{Proto: proto.WANProtoDHCP}
	st := newStore(t)
	if err := st.CreateIntent(ctx, makeWANIntent(t, "A", "a", true, dhcp)); err != nil {
		t.Fatal(err)
	}
	svc, h := historyService(t, st)
	starteds := 0
	h.refuse = func(r audit.Record) error {
		if r.Outcome != audit.OutcomeStarted {
			return nil
		}
		if starteds++; starteds > 1 {
			return audit.ErrUnavailable
		}
		return nil
	}
	err := svc.CreateIntent(ctx, Change{Ref: "r"}, makeWANIntent(t, "C", "c", true, dhcp))
	if !errors.Is(err, ErrUnrecorded) {
		t.Fatalf("CreateIntent: %v, want ErrUnrecorded", err)
	}
	if got, _ := st.GetIntent(ctx, "C"); got != nil {
		t.Error("C was stored")
	}
	if got := enabledWANs(t, st); !slices.Equal(got, []string{"A"}) {
		t.Errorf("enabled %v, want [A]", got)
	}
	recs := h.all()
	wantPair(t, recs, 0, "firewall.intent.create", "C", audit.OutcomeFailed)
	if len(recs) != 2 {
		t.Errorf("%d records, want 2: %+v", len(recs), recs)
	}
}

// realHistory is a real Recorder over a temp audit store, and its database.
func realHistory(t *testing.T) (*audit.Recorder, *sql.DB) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "audit.db")
	st, err := audit.OpenStore(context.Background(), path, time.Now, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	rec, err := audit.NewRecorder(audit.RecorderDeps{Store: st, Now: time.Now, Log: slog.New(slog.DiscardHandler),
		Tailnet: func() []netip.Prefix { return nil }, Caps: audit.DefaultCaps})
	if err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return rec, db
}

// tee writes each record to both histories.
type tee struct{ a, b IntentHistory }

func (t tee) Record(ctx context.Context, r audit.Record) error {
	if err := t.a.Record(ctx, r); err != nil {
		return err
	}
	return t.b.Record(ctx, r)
}

// TC-324-12: the PPPoE password reaches no record, in any field, captured or
// stored; Changed names spec.secret only on a write that typed it.
func TestService_TC324_12_NoSecretInHistory(t *testing.T) {
	const canary = "Pw-324-canary"
	ctx := context.Background()
	st := newStore(t)
	rec, db := realHistory(t)
	h := &captureHistory{}
	svc, err := NewService(st, credmactest.Key(t), tee{h, rec})
	if err != nil {
		t.Fatal(err)
	}
	typed := json.RawMessage(`{"proto":"pppoe","username":"u@isp","secret":"` + canary + `","secretSet":true}`)
	in := &Intent{ID: "w1", Kind: string(proto.IntentWANConfig), Name: "isp", Enabled: true, Spec: typed}
	if err := svc.CreateIntent(ctx, Change{Ref: "c1"}, in); err != nil {
		t.Fatal(err)
	}
	in = &Intent{ID: "w1", Kind: string(proto.IntentWANConfig), Name: "isp2", Enabled: true, Spec: typed}
	if err := svc.UpdateIntent(ctx, Change{Ref: "c2"}, in); err != nil {
		t.Fatal(err)
	}
	in = &Intent{ID: "w1", Kind: string(proto.IntentWANConfig), Name: "isp3", Enabled: true,
		Spec: json.RawMessage(`{"proto":"pppoe","username":"u@isp"}`)}
	if err := svc.UpdateIntent(ctx, Change{Ref: "c3"}, in); err != nil {
		t.Fatal(err)
	}
	starteds := 0
	for _, r := range h.all() {
		b, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(b), canary) {
			t.Errorf("%s carries the secret: %s", r.ID, b)
		}
		if r.Outcome != audit.OutcomeStarted {
			continue
		}
		starteds++
		d := detail(t, r)
		for _, s := range []*audit.IntentState{d.Before, d.After} {
			if s != nil && (strings.Contains(string(s.Spec), `"secret"`) || strings.Contains(string(s.Spec), "secretSet")) {
				t.Errorf("%s state spec %s", r.ID, s.Spec)
			}
		}
		if want := r.Ref != "c3"; slices.Contains(d.Changed, "spec.secret") != want {
			t.Errorf("%s changed %v, want spec.secret %v", r.ID, d.Changed, want)
		}
	}
	if starteds != 3 {
		t.Errorf("%d started records, want 3", starteds)
	}
	rows, err := db.Query(`SELECT id, actor, via, subject, target_kind, target_id, action, ref, source, detail FROM audit_records`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		var cols [10]string
		if err := rows.Scan(&cols[0], &cols[1], &cols[2], &cols[3], &cols[4], &cols[5], &cols[6], &cols[7], &cols[8], &cols[9]); err != nil {
			t.Fatal(err)
		}
		n++
		if strings.Contains(strings.Join(cols[:], "|"), canary) {
			t.Errorf("stored row %s carries the secret", cols[0])
		}
	}
	if n != 6 {
		t.Errorf("%d stored rows, want 6", n)
	}
}

// TC-324-13: the ref is the request's when ctx carries one, else Change.Ref;
// via and source come only from the request.
func TestService_TC324_13_RefSource(t *testing.T) {
	ctx := context.Background()
	st := newStore(t)
	if err := st.CreateIntent(ctx, portForward("pf1", "a")); err != nil {
		t.Fatal(err)
	}
	svc, h := historyService(t, st)
	if err := svc.UpdateIntent(ctx, Change{Actor: "system", Ref: "job-9"}, portForward("pf1", "b")); err != nil {
		t.Fatal(err)
	}
	if r := h.all()[0]; r.Ref != "job-9" || r.Via != "" || r.Source.IsValid() || r.ID != "fwi:job-9:pf1:update:started" {
		t.Errorf("no request: %+v", r)
	}
	h.recs = nil
	req := audit.WithRequest(ctx, audit.Request{Ref: "cid-2", Via: "v", Source: webReq.Source})
	if err := svc.UpdateIntent(req, Change{Actor: "system", Ref: "job-9"}, portForward("pf1", "c")); err != nil {
		t.Fatal(err)
	}
	if r := h.all()[0]; r.Ref != "cid-2" || r.Via != "v" || r.Source != webReq.Source {
		t.Errorf("with a request: %+v", r)
	}
}

// actionsRows is how many of the database's rows are in the actions budget,
// and how many there are.
func actionsRows(t *testing.T, db *sql.DB) (int, int) {
	t.Helper()
	var actions, all int
	if err := db.QueryRow(`SELECT count(*) FILTER (WHERE budget = 'actions'), count(*) FROM audit_records`).Scan(&actions, &all); err != nil {
		t.Fatal(err)
	}
	return actions, all
}

// TC-324-14: the seed records each baseline rule under system, in actions;
// a second run adds nothing.
func TestSeed_TC324_14_Recorded(t *testing.T) {
	ctx := context.Background()
	st := newStore(t)
	rec, db := realHistory(t)
	h := &captureHistory{}
	svc, err := NewService(st, credmactest.Key(t), tee{h, rec})
	if err != nil {
		t.Fatal(err)
	}
	if n, err := SeedBaselineRules(ctx, st, svc, noOtherFirewalls, unreadHistory{}, discardLog, "node-fw"); err != nil || n != 3 {
		t.Fatalf("seed: %d %v", n, err)
	}
	recs := h.all()
	if len(recs) != 6 {
		t.Fatalf("%d records, want 6", len(recs))
	}
	for i := 0; i < 6; i += 2 {
		wantPair(t, recs, i, "firewall.intent.create", recs[i].TargetID, audit.OutcomeSucceeded)
		d := detail(t, recs[i])
		if recs[i].Actor != audit.ActorSystem || d.After == nil || d.After.Kind != string(proto.IntentFirewallRule) {
			t.Errorf("record %d: %+v", i, recs[i])
		}
	}
	if a, all := actionsRows(t, db); a != 6 || all != 6 {
		t.Errorf("%d of %d rows in actions, want 6 of 6", a, all)
	}
	if n, err := SeedBaselineRules(ctx, st, svc, noOtherFirewalls, unreadHistory{}, discardLog, "node-fw"); err != nil || n != 0 {
		t.Fatalf("second seed: %d %v", n, err)
	}
	if n := len(h.all()); n != 6 {
		t.Errorf("second seed recorded %d more", n-6)
	}
	if all, _ := st.ListIntents(ctx); len(all) != 3 {
		t.Errorf("%d intents, want 3", len(all))
	}
}

// TC-324-15: the dns_forward step records its create, update and delete as
// system under the job id, and nothing when nothing changed.
func TestDNSForward_TC324_15_Recorded(t *testing.T) {
	st := newStore(t)
	svc, h := historyService(t, st)
	target, want := "192.168.1.5", true
	cfg := DNSForwardConfig{
		Zone:    func() string { return "home1.internal" },
		Target:  func() string { return target },
		Managed: func(context.Context) (bool, error) { return want, nil },
	}
	run := func() []audit.Record {
		t.Helper()
		h.recs = nil
		sc := newStepCtxNATS(`{}`, nil)
		sc.JobID = "job-dnsf"
		if _, err := dnsForwardReconcile(st, svc, nil, cfg)(sc); err != nil {
			t.Fatal(err)
		}
		return h.all()
	}
	check := func(recs []audit.Record, action string) audit.FirewallIntentDetail {
		t.Helper()
		if len(recs) != 2 {
			t.Fatalf("%s: %d records, want 2", action, len(recs))
		}
		wantPair(t, recs, 0, action, recs[0].TargetID, audit.OutcomeSucceeded)
		for _, r := range recs {
			if r.Actor != audit.ActorSystem || r.Ref != "job-dnsf" {
				t.Errorf("%s: actor %q ref %q", r.ID, r.Actor, r.Ref)
			}
		}
		return detail(t, recs[0])
	}
	check(run(), "firewall.intent.create")
	if recs := run(); len(recs) != 0 {
		t.Errorf("unchanged sweep recorded %d", len(recs))
	}
	target = "192.168.1.9"
	d := check(run(), "firewall.intent.update")
	if !strings.Contains(string(d.Before.Spec), "192.168.1.5") || !strings.Contains(string(d.After.Spec), "192.168.1.9") ||
		!slices.Equal(d.Changed, []string{"spec.target"}) {
		t.Errorf("update detail %+v", d)
	}
	want = false
	check(run(), "firewall.intent.delete")
}
