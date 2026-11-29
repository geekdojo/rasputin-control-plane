package apps

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/inventory"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/nats-io/nats.go"
)

// A custom app's web port declared HTTPS (geekdojo/geekdojo-brain#1153): the
// store writes of the flag, and the reason a plain-HTTP answer gets on the
// app's status from every delivery the api runs after a deploy.

const upstreamReason = "The app's web port answered in plain HTTP, but the app is set to serve HTTPS on it, so its HTTPS name is not served."

func boolp(b bool) *bool { return &b }

// TC-1153-11: EditCompose and SetCustomWebPort keep web_tls for a nil flag
// and set it otherwise; SetCustomWebPort with port 0 changes only web_tls and
// leaves the previous record alone; the refusals are unchanged.
func TestStore_WebTLSWrites(t *testing.T) {
	ctx := context.Background()
	store, _ := seedCustomApp(t, "a") // customV1, port 8080, web_tls 1
	if err := store.Create(ctx, installedApp("cat")); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()

	if err := store.EditCompose(ctx, "a", ComposeHash(customV1), customV2, 0, nil, now); err != nil {
		t.Fatal(err)
	}
	if got, _ := store.Get(ctx, "a"); !got.WebTLS || !got.PreviousWebTLS {
		t.Errorf("EditCompose nil: web_tls=%v previous=%v, want both true", got.WebTLS, got.PreviousWebTLS)
	}
	if err := store.EditCompose(ctx, "a", ComposeHash(customV2), customV1, 0, boolp(false), now); err != nil {
		t.Fatal(err)
	}
	if got, _ := store.Get(ctx, "a"); got.WebTLS || !got.PreviousWebTLS {
		t.Errorf("EditCompose false: web_tls=%v previous=%v, want false and true", got.WebTLS, got.PreviousWebTLS)
	}
	if err := store.EditCompose(ctx, "a", ComposeHash(customV1), customV2, 0, boolp(true), now); err != nil {
		t.Fatal(err)
	}
	if got, _ := store.Get(ctx, "a"); !got.WebTLS || got.PreviousWebTLS {
		t.Errorf("EditCompose true: web_tls=%v previous=%v, want true and false", got.WebTLS, got.PreviousWebTLS)
	}

	before, _ := store.Get(ctx, "a")
	later := before.UpdatedAt.Add(time.Minute)
	if err := store.SetCustomWebPort(ctx, "a", before.ComposeSHA256, 0, nil, later); err != nil {
		t.Fatal(err)
	}
	if got, _ := store.Get(ctx, "a"); !got.WebTLS || got.PublishedPort != 8080 {
		t.Errorf("SetCustomWebPort(0, nil): web_tls=%v port=%d, want true and 8080", got.WebTLS, got.PublishedPort)
	}
	if err := store.SetCustomWebPort(ctx, "a", before.ComposeSHA256, 0, boolp(false), later); err != nil {
		t.Fatal(err)
	}
	after, _ := store.Get(ctx, "a")
	if after.WebTLS || after.PublishedPort != 8080 || !after.UpdatedAt.Equal(later.Truncate(time.Millisecond)) {
		t.Errorf("SetCustomWebPort(0, false): web_tls=%v port=%d updated=%v, want false, 8080, %v",
			after.WebTLS, after.PublishedPort, after.UpdatedAt, later)
	}
	if after.ComposeSHA256 != before.ComposeSHA256 || after.PreviousComposeYAML != before.PreviousComposeYAML ||
		after.PreviousWebTLS != before.PreviousWebTLS || after.PreviousPublishedPort != before.PreviousPublishedPort {
		t.Errorf("SetCustomWebPort touched the compose or the previous record: before %+v after %+v", before, after)
	}

	catBefore, _ := store.Get(ctx, "cat")
	if err := store.SetCustomWebPort(ctx, "cat", catBefore.ComposeSHA256, 0, boolp(true), later); !errors.Is(err, ErrEditCatalogApp) {
		t.Errorf("catalog app: want ErrEditCatalogApp, got %v", err)
	}
	if err := store.SetCustomWebPort(ctx, "a", ComposeHash("stale"), 0, boolp(true), later); !errors.Is(err, ErrComposeChanged) {
		t.Errorf("stale hash: want ErrComposeChanged, got %v", err)
	}
	if err := store.EditCompose(ctx, "a", ComposeHash("stale"), customV1, 0, boolp(true), now); !errors.Is(err, ErrComposeChanged) {
		t.Errorf("EditCompose stale hash: want ErrComposeChanged, got %v", err)
	}
	if err := store.SetCustomWebPort(ctx, "ghost", before.ComposeSHA256, 0, boolp(true), later); !errors.Is(err, sql.ErrNoRows) {
		t.Errorf("unknown id: want sql.ErrNoRows, got %v", err)
	}
	if got, _ := store.Get(ctx, "a"); got.WebTLS {
		t.Error("a refused write changed web_tls")
	}
	if got, _ := store.Get(ctx, "cat"); got.WebTLS {
		t.Error("a refused write changed the catalog app's web_tls")
	}
}

// TC-1153-12: NoteStatusDetail writes last_detail only while the status
// matches, and leaves the status and last_status_at alone.
func TestStore_NoteStatusDetail(t *testing.T) {
	ctx := context.Background()
	store, _ := seedOnlineApp(t, "n", "a", "web")
	at := time.Now().UTC().Add(-time.Hour).Truncate(time.Millisecond)
	if err := store.RecordStatus(ctx, "a", proto.AppStatusRunning, "deployed", at); err != nil {
		t.Fatal(err)
	}
	before, _ := store.Get(ctx, "a")

	ok, err := store.NoteStatusDetail(ctx, "a", proto.AppStatusRunning, "x", time.Now().UTC())
	if err != nil || !ok {
		t.Fatalf("NoteStatusDetail running: ok=%v err=%v, want true", ok, err)
	}
	got, _ := store.Get(ctx, "a")
	if got.LastDetail != "x" || got.LastStatus != proto.AppStatusRunning || got.LastStatusAt == nil || !got.LastStatusAt.Equal(*before.LastStatusAt) {
		t.Errorf("after: detail=%q status=%s status_at=%v, want x, running, %v", got.LastDetail, got.LastStatus, got.LastStatusAt, before.LastStatusAt)
	}

	ok, err = store.NoteStatusDetail(ctx, "a", proto.AppStatusStopped, "y", time.Now().UTC())
	if err != nil || ok {
		t.Errorf("NoteStatusDetail stopped on a running app: ok=%v err=%v, want false", ok, err)
	}
	if got, _ := store.Get(ctx, "a"); got.LastDetail != "x" {
		t.Errorf("a mismatched status wrote detail %q", got.LastDetail)
	}
	ok, err = store.NoteStatusDetail(ctx, "ghost", proto.AppStatusRunning, "z", time.Now().UTC())
	if err != nil || ok {
		t.Errorf("unknown id: ok=%v err=%v, want false and nil", ok, err)
	}
}

// --- the reason on the app's status ----------------------------------------

// logLines records a step's log lines.
type logLines struct {
	mu    sync.Mutex
	lines []string
}

func (l *logLines) log(level, text string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, level+": "+text)
}

// matching is every line at level containing sub.
func (l *logLines) matching(level, sub string) []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []string
	for _, s := range l.lines {
		if strings.HasPrefix(s, level+": ") && strings.Contains(s, sub) {
			out = append(out, s)
		}
	}
	return out
}

func (l *logLines) all() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Join(l.lines, "\n")
}

func stepCtx(nc *nats.Conn, spec string, l *logLines) *jobs.StepCtx {
	return &jobs.StepCtx{Ctx: context.Background(), JobID: "job-1153", NATS: nc, Spec: json.RawMessage(spec), Log: l.log}
}

// changeEvents captures every app change event published on nc.
type changeEvents struct {
	nc *nats.Conn
	ch chan *nats.Msg
}

func captureChanges(t *testing.T, nc *nats.Conn) *changeEvents {
	t.Helper()
	ch := make(chan *nats.Msg, 64)
	sub, err := nc.ChanSubscribe("rasputin.apps.>", ch)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sub.Unsubscribe() })
	if err := nc.Flush(); err != nil {
		t.Fatal(err)
	}
	return &changeEvents{nc: nc, ch: ch}
}

// take returns the events published since the last call. Flush makes the
// server answer after every earlier publish on this connection, so they are
// already queued when it returns.
func (c *changeEvents) take(t *testing.T) []proto.AppChangeEvt {
	t.Helper()
	if err := c.nc.Flush(); err != nil {
		t.Fatal(err)
	}
	var out []proto.AppChangeEvt
	for {
		select {
		case m := <-c.ch:
			var ev proto.AppChangeEvt
			if err := json.Unmarshal(m.Data, &ev); err != nil {
				t.Fatal(err)
			}
			if !strings.HasSuffix(m.Subject, "."+string(ev.Change)) {
				t.Errorf("event subject %s does not end in its change %s", m.Subject, ev.Change)
			}
			out = append(out, ev)
		default:
			return out
		}
	}
}

// leafReply is how the fake node answers one app's leaf.
type leafReply struct {
	silent   bool // never answer: the delivery times out
	reject   bool
	upstream string
	onLeaf   func() // runs before the answer
}

// tlsLeafNode stands in for the node's proxy handler, answering each app's leaf
// as replies says and counting deliveries per app.
type tlsLeafNode struct {
	mu      sync.Mutex
	replies map[string]leafReply
	count   map[string]int
}

func newTLSLeafNode(t *testing.T, nc *nats.Conn, nodeID string) *tlsLeafNode {
	t.Helper()
	n := &tlsLeafNode{replies: map[string]leafReply{}, count: map[string]int{}}
	sub, err := nc.Subscribe(proto.AppLeafSubject(nodeID), func(m *nats.Msg) {
		var cmd proto.AppLeafCmd
		_ = json.Unmarshal(m.Data, &cmd)
		n.mu.Lock()
		n.count[cmd.AppID]++
		r := n.replies[cmd.AppID]
		n.mu.Unlock()
		if r.onLeaf != nil {
			r.onLeaf()
		}
		if r.silent {
			return
		}
		ack, _ := json.Marshal(proto.AppLeafAck{OK: !r.reject, Detail: map[bool]string{true: "refused by the test"}[r.reject], UpstreamDetail: r.upstream})
		_ = m.Respond(ack)
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sub.Unsubscribe() })
	return n
}

func (n *tlsLeafNode) set(appID string, r leafReply) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.replies[appID] = r
}

func (n *tlsLeafNode) delivered(appID string) int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.count[appID]
}

// statusNode answers every status probe with the app's entry in observed,
// running when it has none, and runs onStatus first.
func statusNode(t *testing.T, nc *nats.Conn, nodeID string, observed map[string]proto.AppStatus, onStatus func(appID string)) {
	t.Helper()
	sub, err := nc.Subscribe(proto.AppStatusSubject(nodeID), func(m *nats.Msg) {
		var cmd proto.AppStatusCmd
		_ = json.Unmarshal(m.Data, &cmd)
		if onStatus != nil {
			onStatus(cmd.AppID)
		}
		st, ok := observed[cmd.AppID]
		if !ok {
			st = proto.AppStatusRunning
		}
		ack, _ := json.Marshal(proto.AppStatusAck{AppID: cmd.AppID, Status: st})
		_ = m.Respond(ack)
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sub.Unsubscribe() })
}

// tlsFixture is an online compute node "n" with a store the test seeds.
type tlsFixture struct {
	ctx   context.Context
	nc    *nats.Conn
	store *Store
	inv   *inventory.Store
}

func newTLSFixture(t *testing.T) *tlsFixture {
	t.Helper()
	ctx := context.Background()
	inv := newInventory(t)
	if err := inv.Insert(ctx, &proto.Node{
		ID: "n", Role: proto.RoleCompute, Hostname: "n.test", FirstSeen: time.Now().UTC(), LastSeen: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	return &tlsFixture{ctx: ctx, nc: startNATS(t), store: newStore(t), inv: inv}
}

// seed creates an app on n with port (0 = headless) and webTLS, then records
// status and detail as a deploy would.
func (f *tlsFixture) seed(t *testing.T, id, name string, port int, webTLS bool, status proto.AppStatus, detail string) {
	t.Helper()
	a := makeApp(id, name)
	a.TargetNode = "n"
	a.PublishedPort = port
	a.WebTLS = webTLS
	if err := f.store.Create(f.ctx, a); err != nil {
		t.Fatal(err)
	}
	if err := f.store.RecordStatus(f.ctx, id, status, detail, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
}

func (f *tlsFixture) row(t *testing.T, id string) *App {
	t.Helper()
	a, err := f.store.Get(f.ctx, id)
	if err != nil || a == nil {
		t.Fatalf("get %s: %v", id, err)
	}
	return a
}

func passRotate(app *App) (Leaf, bool, func() error, error) {
	return Leaf{Cmd: proto.AppLeafCmd{AppID: app.ID, Name: app.Name, UpstreamPort: app.PublishedPort, UpstreamTLS: app.WebTLS}}, false, nil, nil
}

// TC-1153-13: the leaf step puts the node's reason on the app's status, keeps
// the status, logs one warn line and publishes one AppDeployed with running.
func TestLeafStep_RecordsUpstreamReason(t *testing.T) {
	f := newTLSFixture(t)
	f.seed(t, testAppID, "ae2", 8443, true, proto.AppStatusRunning, "deployed")
	node := newTLSLeafNode(t, f.nc, "n")
	node.set(testAppID, leafReply{upstream: upstreamReason})
	events := captureChanges(t, f.nc)
	var logs logLines

	if _, err := deployLeaf(f.store, f.inv, f.nc, passRotate)(stepCtx(f.nc, `{"appId":"`+testAppID+`"}`, &logs)); err != nil {
		t.Fatalf("leaf step failed: %v", err)
	}
	got := f.row(t, testAppID)
	if got.LastDetail != upstreamReason || got.LastStatus != proto.AppStatusRunning {
		t.Errorf("row detail=%q status=%s, want the reason and running", got.LastDetail, got.LastStatus)
	}
	if w := logs.matching("warn", upstreamReason); len(w) != 1 {
		t.Errorf("warn lines with the reason = %v, want 1; log:\n%s", w, logs.all())
	}
	evs := events.take(t)
	if len(evs) != 1 || evs[0].Change != proto.AppDeployed || evs[0].Status != proto.AppStatusRunning || evs[0].Detail != upstreamReason || evs[0].AppID != testAppID {
		t.Errorf("events = %+v, want one AppDeployed running with the reason", evs)
	}
}

// TC-1153-14: an ack with no reason changes nothing.
func TestLeafStep_NoReasonNoChange(t *testing.T) {
	f := newTLSFixture(t)
	f.seed(t, testAppID, "ae2", 8443, true, proto.AppStatusRunning, "deployed")
	newTLSLeafNode(t, f.nc, "n")
	events := captureChanges(t, f.nc)
	var logs logLines

	if _, err := deployLeaf(f.store, f.inv, f.nc, passRotate)(stepCtx(f.nc, `{"appId":"`+testAppID+`"}`, &logs)); err != nil {
		t.Fatalf("leaf step failed: %v", err)
	}
	if got := f.row(t, testAppID); got.LastDetail != "deployed" {
		t.Errorf("detail = %q, want the deploy's", got.LastDetail)
	}
	if w := logs.matching("warn", ""); len(w) != 0 {
		t.Errorf("warn lines = %v, want none", w)
	}
	if evs := events.take(t); len(evs) != 0 {
		t.Errorf("events = %+v, want none", evs)
	}
}

// TC-1153-15: a status that moved on, or a store write that fails, still
// lets the leaf step succeed, leaves the detail alone, and warns.
func TestLeafStep_RecordingFailureDoesNotFailTheDeploy(t *testing.T) {
	t.Run("status changed before the write", func(t *testing.T) {
		f := newTLSFixture(t)
		f.seed(t, testAppID, "ae2", 8443, true, proto.AppStatusRunning, "deployed")
		node := newTLSLeafNode(t, f.nc, "n")
		node.set(testAppID, leafReply{upstream: upstreamReason, onLeaf: func() {
			_ = f.store.RecordStatus(f.ctx, testAppID, proto.AppStatusStopped, "stopped by the owner", time.Now().UTC())
		}})
		events := captureChanges(t, f.nc)
		var logs logLines
		if _, err := deployLeaf(f.store, f.inv, f.nc, passRotate)(stepCtx(f.nc, `{"appId":"`+testAppID+`"}`, &logs)); err != nil {
			t.Fatalf("leaf step failed: %v", err)
		}
		if got := f.row(t, testAppID); got.LastDetail != "stopped by the owner" || got.LastStatus != proto.AppStatusStopped {
			t.Errorf("row detail=%q status=%s, want the stop's own", got.LastDetail, got.LastStatus)
		}
		if w := logs.matching("warn", "ae2: its status changed"); len(w) != 1 {
			t.Errorf("warn lines = %v, want one naming the mismatch; log:\n%s", w, logs.all())
		}
		for _, ev := range events.take(t) {
			if ev.Change == proto.AppDeployed {
				t.Errorf("published %+v after a mismatch, want none", ev)
			}
		}
	})
	t.Run("store write errors", func(t *testing.T) {
		f := newTLSFixture(t)
		f.seed(t, testAppID, "ae2", 8443, true, proto.AppStatusRunning, "deployed")
		node := newTLSLeafNode(t, f.nc, "n")
		node.set(testAppID, leafReply{upstream: upstreamReason})
		if _, err := f.store.db.ExecContext(f.ctx, `CREATE TRIGGER refuse_detail BEFORE UPDATE OF last_detail ON apps
			BEGIN SELECT RAISE(ABORT, 'detail write refused by the test'); END`); err != nil {
			t.Fatal(err)
		}
		events := captureChanges(t, f.nc)
		var logs logLines
		if _, err := deployLeaf(f.store, f.inv, f.nc, passRotate)(stepCtx(f.nc, `{"appId":"`+testAppID+`"}`, &logs)); err != nil {
			t.Fatalf("leaf step failed: %v", err)
		}
		if got := f.row(t, testAppID); got.LastDetail != "deployed" {
			t.Errorf("detail = %q, want the deploy's", got.LastDetail)
		}
		if w := logs.matching("warn", "ae2: could not record why its HTTPS upstream is unreachable"); len(w) != 1 ||
			!strings.Contains(w[0], "detail write refused by the test") {
			t.Errorf("warn lines = %v, want one naming the failure; log:\n%s", w, logs.all())
		}
		if evs := events.take(t); len(evs) != 0 {
			t.Errorf("events = %+v, want none", evs)
		}
	})
}

// TC-1153-20: an app whose deploy ack carried no reason gets it from the next
// apps.reconcile run, once; plain and headless apps are never re-asserted.
func TestReconcileSweep_RecordsUpstreamReasonOnce(t *testing.T) {
	const plainID, headlessID = "01J8Z3K5QW6X7Y8Z9A0B1C2D3P", "01J8Z3K5QW6X7Y8Z9A0B1C2D3H"
	f := newTLSFixture(t)
	f.seed(t, testAppID, "ae2", 8443, true, proto.AppStatusRunning, "deployed")
	f.seed(t, plainID, "plain", 8080, false, proto.AppStatusRunning, "deployed")
	f.seed(t, headlessID, "headless", 0, true, proto.AppStatusRunning, "deployed")
	statusNode(t, f.nc, "n", nil, nil)
	node := newTLSLeafNode(t, f.nc, "n")
	node.set(testAppID, leafReply{upstream: upstreamReason})
	events := captureChanges(t, f.nc)

	var first logLines
	if _, err := reconcileSweep(f.store, f.inv, f.nc, passRotate)(stepCtx(f.nc, `{}`, &first)); err != nil {
		t.Fatalf("sweep: %v", err)
	}
	got := f.row(t, testAppID)
	if got.LastDetail != upstreamReason || got.LastStatus != proto.AppStatusRunning {
		t.Errorf("row detail=%q status=%s, want the reason and running", got.LastDetail, got.LastStatus)
	}
	evs := events.take(t)
	if len(evs) != 1 || evs[0].Change != proto.AppDeployed || evs[0].Status != proto.AppStatusRunning {
		t.Errorf("first sweep events = %+v, want one AppDeployed running", evs)
	}
	if w := first.matching("warn", "ae2: "+upstreamReason); len(w) != 1 {
		t.Errorf("warn lines naming the app = %v, want 1; log:\n%s", w, first.all())
	}
	written := got.UpdatedAt

	var second logLines
	if _, err := reconcileSweep(f.store, f.inv, f.nc, passRotate)(stepCtx(f.nc, `{}`, &second)); err != nil {
		t.Fatalf("second sweep: %v", err)
	}
	if again := f.row(t, testAppID); !again.UpdatedAt.Equal(written) || again.LastDetail != upstreamReason {
		t.Errorf("second sweep rewrote the row: updated %v → %v", written, again.UpdatedAt)
	}
	if evs := events.take(t); len(evs) != 0 {
		t.Errorf("second sweep events = %+v, want none", evs)
	}
	if w := second.matching("warn", ""); len(w) != 0 {
		t.Errorf("second sweep warn lines = %v, want none", w)
	}
	if n := node.delivered(testAppID); n != 2 {
		t.Errorf("HTTPS app re-asserted %d times over two sweeps, want 2", n)
	}
	if n := node.delivered(plainID) + node.delivered(headlessID); n != 0 {
		t.Errorf("plain or headless app got %d leaf deliveries, want 0", n)
	}
}

// TC-1153-26: the re-assert's failures are warned by app name and do not stop
// the sweep; only apps stored and observed running are re-asserted. And the
// row is re-read first, so an edit turning HTTPS off mid-sweep is not
// overwritten by the old route (ledger F-1153-09).
func TestReconcileSweep_ReassertFailuresAndScope(t *testing.T) {
	const (
		silentID   = "01J8Z3K5QW6X7Y8Z9A0B1C2D31"
		rejectID   = "01J8Z3K5QW6X7Y8Z9A0B1C2D32"
		reasonID   = "01J8Z3K5QW6X7Y8Z9A0B1C2D33"
		stoppedID  = "01J8Z3K5QW6X7Y8Z9A0B1C2D34"
		deployID   = "01J8Z3K5QW6X7Y8Z9A0B1C2D35"
		editedID   = "01J8Z3K5QW6X7Y8Z9A0B1C2D36"
		editedName = "turned-off"
	)
	f := newTLSFixture(t)
	f.seed(t, silentID, "silent", 8443, true, proto.AppStatusRunning, "deployed")
	f.seed(t, rejectID, "rejecting", 8443, true, proto.AppStatusRunning, "deployed")
	f.seed(t, reasonID, "plain-answer", 8443, true, proto.AppStatusRunning, "deployed")
	f.seed(t, stoppedID, "observed-stopped", 8443, true, proto.AppStatusRunning, "deployed")
	f.seed(t, deployID, "deploying", 8443, true, proto.AppStatusDeploying, "")
	f.seed(t, editedID, editedName, 8443, true, proto.AppStatusRunning, "deployed")
	statusNode(t, f.nc, "n", map[string]proto.AppStatus{stoppedID: proto.AppStatusStopped}, func(appID string) {
		if appID == editedID {
			// The owner turns HTTPS off after the sweep listed the apps.
			a, _ := f.store.Get(f.ctx, editedID)
			_ = f.store.SetCustomWebPort(f.ctx, editedID, a.ComposeSHA256, 0, boolp(false), time.Now().UTC())
		}
	})
	node := newTLSLeafNode(t, f.nc, "n")
	node.set(silentID, leafReply{silent: true})
	node.set(rejectID, leafReply{reject: true})
	node.set(reasonID, leafReply{upstream: upstreamReason})
	var logs logLines

	out, err := reconcileSweep(f.store, f.inv, f.nc, passRotate)(stepCtx(f.nc, `{}`, &logs))
	if err != nil {
		t.Fatalf("sweep: %v", err)
	}
	var counts map[string]int
	if err := json.Unmarshal(out, &counts); err != nil {
		t.Fatal(err)
	}
	if counts["checked"] != 6 || counts["drifted"] != 1 || counts["failed"] != 0 {
		t.Errorf("counts = %v, want checked=6 drifted=1 failed=0", counts)
	}
	if w := logs.matching("warn", "silent: deliver rotated leaf"); len(w) != 1 {
		t.Errorf("timeout warn lines = %v, want one naming the app; log:\n%s", w, logs.all())
	}
	if w := logs.matching("warn", "rejecting: node rejected rotated leaf"); len(w) != 1 {
		t.Errorf("rejection warn lines = %v, want one naming the app; log:\n%s", w, logs.all())
	}
	if got := f.row(t, reasonID); got.LastDetail != upstreamReason {
		t.Errorf("third app detail = %q, want the reason", got.LastDetail)
	}
	if n := node.delivered(stoppedID) + node.delivered(deployID); n != 0 {
		t.Errorf("observed-stopped or deploying app got %d leaf deliveries, want 0", n)
	}
	if got := f.row(t, stoppedID); got.LastStatus != proto.AppStatusStopped || got.LastDetail != "reconcile: was running, observed stopped" {
		t.Errorf("observed-stopped app status=%s detail=%q, want the drift as today", got.LastStatus, got.LastDetail)
	}
	if got := f.row(t, deployID); got.LastStatus != proto.AppStatusDeploying {
		t.Errorf("deploying app status=%s, want left deploying", got.LastStatus)
	}
	if n := node.delivered(editedID); n != 0 {
		t.Errorf("app whose HTTPS was turned off mid-sweep got %d leaf deliveries from the stale snapshot, want 0", n)
	}
}

// TC-1153-27: the recovery path notes the reason against the post-drift
// status, and the renewal sweep never overwrites a failed or stopped row's
// detail, but records a running app's reason once.
func TestRecoveryAndRenewal_NoteAgainstCurrentStatus(t *testing.T) {
	t.Run("recovery path", func(t *testing.T) {
		f := newTLSFixture(t)
		f.seed(t, testAppID, "ae2", 8443, true, proto.AppStatusFailed, "deploy rpc: context deadline exceeded")
		statusNode(t, f.nc, "n", nil, nil)
		node := newTLSLeafNode(t, f.nc, "n")
		node.set(testAppID, leafReply{upstream: upstreamReason})
		var logs logLines
		if _, err := reconcileSweep(f.store, f.inv, f.nc, passRotate)(stepCtx(f.nc, `{}`, &logs)); err != nil {
			t.Fatalf("sweep: %v", err)
		}
		got := f.row(t, testAppID)
		if got.LastDetail != upstreamReason || got.LastStatus != proto.AppStatusRunning {
			t.Errorf("row detail=%q status=%s, want the reason and running", got.LastDetail, got.LastStatus)
		}
		if w := logs.matching("warn", "status changed"); len(w) != 0 {
			t.Errorf("mismatch warn lines = %v, want none", w)
		}
		if n := node.delivered(testAppID); n != 1 {
			t.Errorf("leaf delivered %d times, want 1 (the recovery, no second re-assert)", n)
		}
	})
	for _, st := range []proto.AppStatus{proto.AppStatusFailed, proto.AppStatusStopped} {
		t.Run("renewal leaves a "+string(st)+" row's detail", func(t *testing.T) {
			f := newTLSFixture(t)
			f.seed(t, testAppID, "ae2", 8443, true, st, "its own reason")
			node := newTLSLeafNode(t, f.nc, "n")
			node.set(testAppID, leafReply{upstream: upstreamReason})
			events := captureChanges(t, f.nc)
			var logs logLines
			if _, err := rotateLeavesSweep(f.store, f.inv, f.nc, passRotate)(stepCtx(f.nc, `{}`, &logs)); err != nil {
				t.Fatalf("rotate: %v", err)
			}
			if got := f.row(t, testAppID); got.LastDetail != "its own reason" || got.LastStatus != st {
				t.Errorf("row detail=%q status=%s, want its own", got.LastDetail, got.LastStatus)
			}
			if evs := events.take(t); len(evs) != 0 {
				t.Errorf("events = %+v, want none", evs)
			}
		})
	}
	t.Run("renewal records a running app's reason once", func(t *testing.T) {
		f := newTLSFixture(t)
		f.seed(t, testAppID, "ae2", 8443, true, proto.AppStatusRunning, "deployed")
		node := newTLSLeafNode(t, f.nc, "n")
		node.set(testAppID, leafReply{upstream: upstreamReason})
		events := captureChanges(t, f.nc)
		for i := 0; i < 2; i++ {
			var logs logLines
			if _, err := rotateLeavesSweep(f.store, f.inv, f.nc, passRotate)(stepCtx(f.nc, `{}`, &logs)); err != nil {
				t.Fatalf("rotate: %v", err)
			}
			if w := logs.matching("warn", "ae2: "+upstreamReason); len(w) != 1-i {
				t.Errorf("rotate %d warn lines = %v, want %d", i+1, w, 1-i)
			}
		}
		if got := f.row(t, testAppID); got.LastDetail != upstreamReason {
			t.Errorf("detail = %q, want the reason", got.LastDetail)
		}
		if evs := events.take(t); len(evs) != 1 || evs[0].Change != proto.AppDeployed {
			t.Errorf("events over two rotations = %+v, want one AppDeployed", evs)
		}
	})
}
