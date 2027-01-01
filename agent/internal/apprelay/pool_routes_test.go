package apprelay

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/nats-io/nats.go"
)

// poolCalls records fakeForwarder's pool calls, keyed by the forwarder, so
// helpers_test.go's fake is left as it was.
var poolCalls sync.Map // *fakeForwarder → *poolLog

type poolLog struct {
	mu    sync.Mutex
	calls []proto.RunnerPoolCall
	reply proto.RunnerPoolReply
}

func poolLogOf(f *fakeForwarder) *poolLog {
	v, _ := poolCalls.LoadOrStore(f, &poolLog{reply: proto.RunnerPoolReply{Code: proto.RunnerPoolOK}})
	return v.(*poolLog)
}

func (f *fakeForwarder) ForwardPool(appID string, call proto.RunnerPoolCall, cid string) proto.RunnerPoolReply {
	l := poolLogOf(f)
	l.mu.Lock()
	defer l.mu.Unlock()
	call.AppID = appID
	l.calls = append(l.calls, call)
	r := l.reply
	if r.CorrelationID == "" {
		r.CorrelationID = cid
	}
	return r
}

func (f *fakeForwarder) poolSeen() []proto.RunnerPoolCall {
	l := poolLogOf(f)
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]proto.RunnerPoolCall(nil), l.calls...)
}

func (f *fakeForwarder) poolReply(r proto.RunnerPoolReply) {
	l := poolLogOf(f)
	l.mu.Lock()
	l.reply = r
	l.mu.Unlock()
}

const poolID = "01JPOOL0000000000000000000"
const attempt = "01JATTEMPT0000000000000000"

func poolDo(t *testing.T, h http.Handler, method, path, body string) (int, map[string]any) {
	t.Helper()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(method, "https://"+proto.AppRelayServerName+path, strings.NewReader(body)))
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

// TC-1228-21: each pool route's success status and body, its method and
// body refusals with no forward, the socket's own app ID on every forward,
// and the api's codes as HTTP statuses.
func TestPoolRoutes_HTTPContract_TC1228_21(t *testing.T) {
	routesOK := []struct {
		method, path, body string
		status             int
		want               proto.RunnerPoolCall
	}{
		{http.MethodGet, "/v1/pool/capacity", "", http.StatusOK, proto.RunnerPoolCall{Op: proto.RunnerPoolCapacityOp}},
		{http.MethodPost, "/v1/pool/reservations", `{"poolId":"` + poolID + `","generation":3,"targetKey":"repo:1"}`, http.StatusCreated,
			proto.RunnerPoolCall{Op: proto.RunnerPoolReserveOp, PoolID: poolID, Generation: 3, TargetKey: "repo:1"}},
		{http.MethodPost, "/v1/pool/reservations/" + attempt + "/start", `{"poolId":"` + poolID + `","generation":3}`, http.StatusAccepted,
			proto.RunnerPoolCall{Op: proto.RunnerPoolStartOp, PoolID: poolID, Generation: 3, AttemptID: attempt}},
		{http.MethodPost, "/v1/pool/reservations/" + attempt + "/release", `{"poolId":"` + poolID + `"}`, http.StatusOK,
			proto.RunnerPoolCall{Op: proto.RunnerPoolReleaseOp, PoolID: poolID, AttemptID: attempt}},
		{http.MethodPost, "/v1/pool/reservations/" + attempt + "/retire", `{"poolId":"` + poolID + `"}`, http.StatusAccepted,
			proto.RunnerPoolCall{Op: proto.RunnerPoolRetireOp, PoolID: poolID, AttemptID: attempt}},
		{http.MethodGet, "/v1/pool/reservations?poolId=" + poolID + "&afterSeq=7", "", http.StatusOK,
			proto.RunnerPoolCall{Op: proto.RunnerPoolReservationsOp, PoolID: poolID, AfterSeq: 7}},
	}
	for _, c := range routesOK {
		t.Run("ok "+c.method+" "+c.path, func(t *testing.T) {
			fwd := &fakeForwarder{}
			if c.want.Op == proto.RunnerPoolStartOp {
				fwd.poolReply(proto.RunnerPoolReply{Code: proto.RunnerPoolAccepted, JobID: "J1", Seq: 9, Generation: 3})
			}
			status, body := poolDo(t, routes(appA, fwd, counter()), c.method, c.path, c.body)
			if status != c.status {
				t.Fatalf("status %d, want %d (%v)", status, c.status, body)
			}
			seen := fwd.poolSeen()
			c.want.AppID, c.want.Version = appA, proto.RunnerPoolOpVersion
			if len(seen) != 1 || seen[0] != c.want {
				t.Errorf("forwarded %+v, want %+v", seen, c.want)
			}
			if c.want.Op == proto.RunnerPoolStartOp && (len(body) != 2 || body["jobId"] != "J1" || body["seq"] != float64(9)) {
				t.Errorf("start body %v, want exactly {jobId, seq}", body)
			}
		})
	}

	refusals := []struct {
		name, method, path, body string
		status                   int
		code                     string
	}{
		{"wrong method capacity", http.MethodPost, "/v1/pool/capacity", "", http.StatusMethodNotAllowed, proto.RunnerPoolMethodNotAllowed},
		{"wrong method reservations", http.MethodDelete, "/v1/pool/reservations", "", http.StatusMethodNotAllowed, proto.RunnerPoolMethodNotAllowed},
		{"wrong method start", http.MethodGet, "/v1/pool/reservations/" + attempt + "/start", "", http.StatusMethodNotAllowed, proto.RunnerPoolMethodNotAllowed},
		{"unknown body field", http.MethodPost, "/v1/pool/reservations", `{"poolId":"P","generation":1,"targetKey":"repo:1","x":1}`, http.StatusBadRequest, proto.RunnerPoolInvalid},
		{"appId in the body", http.MethodPost, "/v1/pool/reservations/" + attempt + "/release", `{"poolId":"P","appId":"` + appB + `"}`, http.StatusBadRequest, proto.RunnerPoolInvalid},
		{"not JSON", http.MethodPost, "/v1/pool/reservations/" + attempt + "/retire", `poolId=P`, http.StatusBadRequest, proto.RunnerPoolInvalid},
		{"trailing data", http.MethodPost, "/v1/pool/reservations/" + attempt + "/retire", `{"poolId":"P"}{}`, http.StatusBadRequest, proto.RunnerPoolInvalid},
		{"too large", http.MethodPost, "/v1/pool/reservations", `{"targetKey":"` + strings.Repeat("x", maxPoolBodyBytes) + `"}`, http.StatusRequestEntityTooLarge, proto.RunnerPoolTooLarge},
		{"unknown query", http.MethodGet, "/v1/pool/reservations?appId=" + appB, "", http.StatusBadRequest, proto.RunnerPoolInvalid},
		{"bad afterSeq", http.MethodGet, "/v1/pool/reservations?afterSeq=-1", "", http.StatusBadRequest, proto.RunnerPoolInvalid},
		{"query on capacity", http.MethodGet, "/v1/pool/capacity?appId=" + appB, "", http.StatusBadRequest, proto.RunnerPoolInvalid},
	}
	for _, c := range refusals {
		t.Run(c.name, func(t *testing.T) {
			fwd := &fakeForwarder{}
			status, body := poolDo(t, routes(appA, fwd, counter()), c.method, c.path, c.body)
			if status != c.status || body["code"] != c.code || body["correlationId"] == "" || !strings.HasSuffix(body["message"].(string), ".") {
				t.Errorf("= %d %v, want %d %s with a sentence and a correlation id", status, body, c.status, c.code)
			}
			if n := len(fwd.poolSeen()); n != 0 {
				t.Errorf("an agent-side refusal forwarded %d calls", n)
			}
		})
	}

	codes := map[string]int{
		proto.RunnerPoolInvalid: 400, proto.RunnerPoolUnsupportedVersion: 400,
		proto.RunnerPoolForbidden: 403, proto.RunnerPoolOtherScope: 403,
		proto.RunnerPoolUnbound: 404, proto.RunnerPoolNotFound: 404,
		proto.RunnerPoolStaleGrantCode: 409, proto.RunnerPoolPaused: 409, proto.RunnerPoolStaleGeneration: 409,
		proto.RunnerPoolAtLimit: 409, proto.RunnerPoolNoEligibleNode: 409, proto.RunnerPoolStarting: 409, proto.RunnerPoolConflict: 409,
		proto.RunnerPoolUnsupported: 501, proto.RunnerPoolUnavailable: 503,
		"upgrade_required": 502, "something_new": 502,
	}
	for code, status := range codes {
		fwd := &fakeForwarder{}
		fwd.poolReply(proto.RunnerPoolReply{Code: code, Message: "Refused.", CorrelationID: "api-cid", CurrentGeneration: 5})
		got, body := poolDo(t, routes(appA, fwd, counter()), http.MethodGet, "/v1/pool/capacity", "")
		if got != status || body["code"] != code || body["correlationId"] != "api-cid" || body["message"] != "Refused." {
			t.Errorf("%s = %d %v, want %d", code, got, body, status)
		}
		_, hasGen := body["currentGeneration"]
		if hasGen != (code == proto.RunnerPoolStaleGeneration) || hasGen && body["currentGeneration"] != float64(5) {
			t.Errorf("%s body %v: currentGeneration only on stale_generation", code, body)
		}
	}
}

// TC-1228-25: an agent from before the pool routes answers every /v1/pool/*
// path with 404 not_found from its fallback, and forwards nothing. baseRoutes
// is origin/main's table, unchanged: the secret, key and token routes and the
// fallback.
func TestOldAgent_PoolPathsAre404_TC1228_25(t *testing.T) {
	fwd := &fakeForwarder{}
	h := baseRoutes(appA, fwd, counter())
	for _, p := range []struct{ method, path string }{
		{http.MethodGet, "/v1/pool/capacity"}, {http.MethodPost, "/v1/pool/reservations"}, {http.MethodGet, "/v1/pool/reservations"},
		{http.MethodPost, "/v1/pool/reservations/" + attempt + "/start"}, {http.MethodPost, "/v1/pool/reservations/" + attempt + "/release"},
		{http.MethodPost, "/v1/pool/reservations/" + attempt + "/retire"},
	} {
		status, body := poolDo(t, h, p.method, p.path, `{}`)
		if status != http.StatusNotFound || body["code"] != proto.AppSecretNotFound {
			t.Errorf("%s %s = %d %v, want 404 not_found", p.method, p.path, status, body)
		}
	}
	if len(fwd.seen()) != 0 || len(fwd.poolSeen()) != 0 {
		t.Errorf("the old table forwarded a call")
	}
}

// TC-1228-22: ForwardPool with no bus connection answers unavailable, not
// connected; with no answer inside the bound (an api from before the pool
// handler) it answers unavailable and logs one WARN with app_id, op and
// correlation_id.
func TestRelay_ForwardPool_TC1228_22(t *testing.T) {
	log, rec := logkittest.New()
	relay, err := NewRelay("n1", 200*time.Millisecond, log)
	if err != nil {
		t.Fatal(err)
	}
	r := relay.ForwardPool(appA, proto.RunnerPoolCall{Op: proto.RunnerPoolCapacityOp}, "CID1")
	if r.Code != proto.RunnerPoolUnavailable || r.Message != msgNotConnected || r.CorrelationID != "CID1" {
		t.Errorf("not connected = %+v", r)
	}

	nc := startNATS(t)
	relay.Attach(nc)
	type got struct {
		subject, reply string
		call           proto.RunnerPoolCall
	}
	calls := make(chan got, 1)
	sub, err := nc.Subscribe(proto.RunnerPoolCallFilter, func(m *nats.Msg) {
		var c proto.RunnerPoolCall
		_ = json.Unmarshal(m.Data, &c)
		calls <- got{m.Subject, m.Reply, c}
		b, _ := json.Marshal(proto.RunnerPoolReply{Code: proto.RunnerPoolOK, CorrelationID: "api", Seq: 4})
		_ = m.Respond(b)
	})
	if err != nil {
		t.Fatal(err)
	}
	r = relay.ForwardPool(appA, proto.RunnerPoolCall{AppID: appB, Op: proto.RunnerPoolReleaseOp, PoolID: poolID, AttemptID: attempt}, "CID2")
	g := <-calls
	if r.Code != proto.RunnerPoolOK || r.Seq != 4 || g.call.AppID != appA || g.subject != proto.RunnerPoolCallSubject("n1") ||
		!strings.HasPrefix(g.reply, proto.AppSecretReplyPrefix("n1")) {
		t.Errorf("answered %+v; published %+v", r, g)
	}
	_ = sub.Unsubscribe()

	start := time.Now()
	r = relay.ForwardPool(appA, proto.RunnerPoolCall{Op: proto.RunnerPoolCapacityOp}, "CID3")
	if r.Code != proto.RunnerPoolUnavailable || r.Message != msgNoAnswer || time.Since(start) > 5*time.Second {
		t.Errorf("old api = %+v after %v", r, time.Since(start))
	}
	warns := rec.AtLevel(slog.LevelWarn)
	if len(warns) != 1 {
		t.Fatalf("%d WARN records, want 1", len(warns))
	}
	for k, v := range map[string]string{"app_id": appA, "op": proto.RunnerPoolCapacityOp, "correlation_id": "CID3"} {
		if got, _ := logkittest.Attr(warns[0], k); got != v {
			t.Errorf("WARN %s = %q, want %q", k, got, v)
		}
	}
}
