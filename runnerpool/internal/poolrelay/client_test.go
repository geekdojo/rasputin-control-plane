package poolrelay

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/runnerpool/internal/demand"
)

// recorded is one request the fake relay saw.
type recorded struct {
	method, path, rawQuery string
	body                   []byte
}

// fakeRelay answers every request with status and body, and records it.
type fakeRelay struct {
	mu     sync.Mutex
	status int
	body   string
	reqs   []recorded
}

func (f *fakeRelay) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	f.reqs = append(f.reqs, recorded{r.Method, r.URL.Path, r.URL.RawQuery, b})
	status, body := f.status, f.body
	f.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body)
}

func (f *fakeRelay) last(t *testing.T) recorded {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.reqs) == 0 {
		t.Fatal("the relay saw no request")
	}
	return f.reqs[len(f.reqs)-1]
}

// relayClient is an HTTPS client that reaches srv under the relay's server
// name, as ghclient.NewRelayClient's reaches the socket.
func relayClient(srv *httptest.Server) *http.Client {
	c := srv.Client()
	tr := c.Transport.(*http.Transport).Clone()
	tr.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", srv.Listener.Addr().String())
	}
	tr.TLSClientConfig.ServerName = "example.com"
	c.Transport = tr
	return c
}

func newClient(t *testing.T, f *fakeRelay) *Client {
	t.Helper()
	srv := httptest.NewTLSServer(f)
	t.Cleanup(srv.Close)
	c, err := New(relayClient(srv))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// strictKeys decodes b strictly into a map and returns its keys.
func strictKeys(t *testing.T, b []byte) map[string]json.RawMessage {
	t.Helper()
	var m map[string]json.RawMessage
	dec := json.NewDecoder(bytes.NewReader(b))
	if err := dec.Decode(&m); err != nil {
		t.Fatalf("the body %q is not a JSON object: %v", b, err)
	}
	return m
}

func keysAre(t *testing.T, m map[string]json.RawMessage, want ...string) {
	t.Helper()
	if len(m) != len(want) {
		t.Fatalf("body keys %v, want exactly %v", m, want)
	}
	for _, k := range want {
		if _, ok := m[k]; !ok {
			t.Fatalf("body keys %v, want exactly %v", m, want)
		}
	}
}

func TestNewRefusesNilClient(t *testing.T) {
	if _, err := New(nil); err == nil {
		t.Fatal("New(nil) succeeded")
	}
}

// TC-1230-01: Capacity is GET /v1/pool/capacity with no query and no body,
// mapped field for field.
func TestCapacity_TC1230_01(t *testing.T) {
	f := &fakeRelay{status: 200, body: `{"code":"ok","correlationId":"c1","capacity":{"poolId":"P1","generation":7,"limit":6,"eligible":4}}`}
	c := newClient(t, f)
	got, err := c.Capacity(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	want := demand.Capacity{PoolID: "P1", Generation: 7, Limit: 6, Eligible: 4}
	if got != want {
		t.Errorf("Capacity = %+v, want %+v", got, want)
	}
	r := f.last(t)
	if r.method != http.MethodGet || r.path != "/v1/pool/capacity" || r.rawQuery != "" || len(r.body) != 0 {
		t.Errorf("request %+v, want GET /v1/pool/capacity with no query and no body", r)
	}
	f.body = `{"code":"ok","correlationId":"c1"}`
	if _, err := c.Capacity(t.Context()); err == nil {
		t.Error("a 200 with no capacity succeeded")
	}
}

// TC-1230-02: Reserve's body is exactly poolId, generation and targetKey,
// and every reservation field maps.
func TestReserve_TC1230_02(t *testing.T) {
	f := &fakeRelay{status: 201, body: `{"code":"ok","correlationId":"c","seq":42,"reservation":{"attemptId":"A1","nodeId":"N1","targetKey":"group:7","phase":"reserved","runnerId":55,"scaleSetId":9,"nodeClean":false,"generation":3}}`}
	c := newClient(t, f)
	r, seq, err := c.Reserve(t.Context(), demand.ReserveRequest{PoolID: "P1", Generation: 3, TargetKey: "group:7"})
	if err != nil {
		t.Fatal(err)
	}
	want := demand.Reservation{AttemptID: "A1", TargetKey: "group:7", NodeID: "N1", Phase: "reserved", RunnerID: 55, ScaleSetID: 9}
	if r != want || seq != 42 {
		t.Errorf("Reserve = %+v, %d, want %+v, 42", r, seq, want)
	}
	req := f.last(t)
	if req.method != http.MethodPost || req.path != "/v1/pool/reservations" {
		t.Errorf("request %s %s", req.method, req.path)
	}
	var body struct {
		PoolID     string `json:"poolId"`
		Generation uint64 `json:"generation"`
		TargetKey  string `json:"targetKey"`
	}
	dec := json.NewDecoder(bytes.NewReader(req.body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil || body.PoolID != "P1" || body.Generation != 3 || body.TargetKey != "group:7" {
		t.Errorf("body %s decoded %+v, %v", req.body, body, err)
	}
	keysAre(t, strictKeys(t, req.body), "poolId", "generation", "targetKey")

	f.body = `{"code":"ok","correlationId":"c","seq":42}`
	_, _, err = c.Reserve(t.Context(), demand.ReserveRequest{PoolID: "P1"})
	var rf *demand.Refusal
	if err == nil || errors.As(err, &rf) {
		t.Errorf("a 201 with no reservation = %v, want a plain error", err)
	}
}

// TC-1230-03: Start, Release and Retire paths, bodies and seq values.
func TestStartReleaseRetire_TC1230_03(t *testing.T) {
	f := &fakeRelay{status: 202, body: `{"jobId":"J1","seq":11}`}
	c := newClient(t, f)
	seq, err := c.Start(t.Context(), demand.StartRequest{PoolID: "P1", Generation: 4, AttemptID: "A9"})
	if err != nil || seq != 11 {
		t.Fatalf("Start = %d, %v", seq, err)
	}
	r := f.last(t)
	if r.method != http.MethodPost || r.path != "/v1/pool/reservations/A9/start" {
		t.Errorf("start request %s %s", r.method, r.path)
	}
	m := strictKeys(t, r.body)
	keysAre(t, m, "poolId", "generation")
	if string(m["poolId"]) != `"P1"` || string(m["generation"]) != "4" {
		t.Errorf("start body %s", r.body)
	}

	f.status, f.body = 200, `{"code":"ok","correlationId":"c","seq":12}`
	if seq, err := c.Release(t.Context(), "P1", "A9"); err != nil || seq != 12 {
		t.Fatalf("Release = %d, %v", seq, err)
	}
	r = f.last(t)
	if r.path != "/v1/pool/reservations/A9/release" {
		t.Errorf("release path %s", r.path)
	}
	keysAre(t, strictKeys(t, r.body), "poolId")

	f.status, f.body = 202, `{"code":"accepted","correlationId":"c","seq":13}`
	if seq, err := c.Retire(t.Context(), "P1", "A9"); err != nil || seq != 13 {
		t.Fatalf("Retire = %d, %v", seq, err)
	}
	r = f.last(t)
	if r.path != "/v1/pool/reservations/A9/retire" {
		t.Errorf("retire path %s", r.path)
	}
	keysAre(t, strictKeys(t, r.body), "poolId")
	if string(strictKeys(t, r.body)["poolId"]) != `"P1"` {
		t.Errorf("retire body %s", r.body)
	}
}

// TC-1230-04: Reservations' query holds poolId and afterSeq once each, and
// every row maps.
func TestReservations_TC1230_04(t *testing.T) {
	f := &fakeRelay{status: 200, body: `{"code":"ok","correlationId":"c","seq":99,"reservations":[` +
		`{"attemptId":"A1","nodeId":"N1","targetKey":"group:7","phase":"started","runnerId":5,"scaleSetId":9,"nodeClean":false,"generation":1},` +
		`{"attemptId":"A2","nodeId":"N2","targetKey":"repo:3","phase":"start_refused","refusalCode":"node_refused","nodeClean":true,"generation":1}]}`}
	c := newClient(t, f)
	snap, err := c.Reservations(t.Context(), "P1", 17)
	if err != nil {
		t.Fatal(err)
	}
	r := f.last(t)
	q, err := urlQuery(r.rawQuery)
	if err != nil || r.method != http.MethodGet || r.path != "/v1/pool/reservations" || len(q) != 2 ||
		len(q["poolId"]) != 1 || q["poolId"][0] != "P1" || len(q["afterSeq"]) != 1 || q["afterSeq"][0] != "17" {
		t.Errorf("request %s %s?%s", r.method, r.path, r.rawQuery)
	}
	want := []demand.Reservation{
		{AttemptID: "A1", TargetKey: "group:7", NodeID: "N1", Phase: "started", RunnerID: 5, ScaleSetID: 9},
		{AttemptID: "A2", TargetKey: "repo:3", NodeID: "N2", Phase: "start_refused", RefusalCode: "node_refused"},
	}
	if snap.Seq != 99 || len(snap.Rows) != 2 || snap.Rows[0] != want[0] || snap.Rows[1] != want[1] {
		t.Errorf("snapshot %+v, want seq 99 and %+v", snap, want)
	}
}

// TC-1230-05: each refusal status with a code becomes a *demand.Refusal
// with no message text; an unsafe code or correlation ID comes back empty.
func TestRefusals_TC1230_05(t *testing.T) {
	cases := []struct {
		status int
		code   string
	}{
		{409, "at_limit"}, {409, "no_eligible_node"}, {409, "paused"}, {409, "stale_generation"},
		{409, "starting"}, {409, "conflict"}, {404, "not_found"}, {501, "unsupported"},
		{400, "invalid"}, {403, "forbidden"},
	}
	for _, tc := range cases {
		f := &fakeRelay{status: tc.status, body: `{"code":"` + tc.code + `","message":"SECRET sentence here","correlationId":"CID-1"}`}
		c := newClient(t, f)
		_, err := c.Start(t.Context(), demand.StartRequest{PoolID: "P", AttemptID: "A"})
		var rf *demand.Refusal
		if !errors.As(err, &rf) || rf.Op != "start" || rf.Code != tc.code || rf.CorrelationID != "CID-1" {
			t.Errorf("%d %s: %v, want a Refusal", tc.status, tc.code, err)
			continue
		}
		if strings.Contains(err.Error(), "SECRET") {
			t.Errorf("%d %s: the error carries the message: %v", tc.status, tc.code, err)
		}
	}
	f := &fakeRelay{status: 409, body: `{"code":"bad code!","correlationId":"has space"}`}
	_, err := newClient(t, f).Capacity(t.Context())
	var rf *demand.Refusal
	if !errors.As(err, &rf) || rf.Code != "" || rf.CorrelationID != "" || rf.Op != "capacity" {
		t.Errorf("unsafe fields: %+v, %v, want a Refusal with both empty", rf, err)
	}
}

// TC-1230-06: malformed replies are plain errors; an extra field in a
// success body still decodes (F-1230-07).
func TestMalformed_TC1230_06(t *testing.T) {
	big := `{"code":"at_limit","pad":"` + strings.Repeat("x", maxReply) + `"}`
	for name, f := range map[string]*fakeRelay{
		"no body":         {status: 409},
		"not JSON":        {status: 409, body: `<html>busy</html>`},
		"over the bound":  {status: 409, body: big},
		"second document": {status: 409, body: `{"code":"at_limit"}{"code":"x"}`},
		"no code":         {status: 502, body: `{"message":"x"}`},
		"success trailer": {status: 200, body: `{"code":"ok","capacity":{"poolId":"P"}}{}`},
		"success big":     {status: 200, body: big},
	} {
		_, err := newClient(t, f).Capacity(t.Context())
		var rf *demand.Refusal
		if err == nil || errors.As(err, &rf) {
			t.Errorf("%s: %v, want a plain error", name, err)
		}
	}
	// A dial failure.
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	hc := relayClient(srv)
	srv.Close()
	c, _ := New(hc)
	_, err := c.Capacity(t.Context())
	var rf *demand.Refusal
	if err == nil || errors.As(err, &rf) {
		t.Errorf("dial failure: %v, want a plain error", err)
	}
	// An unknown field in a success body (ARCH-COMPAT).
	f := &fakeRelay{status: 200, body: `{"code":"ok","correlationId":"c","future":{"x":1},"capacity":{"poolId":"P","generation":1,"limit":2,"eligible":2,"later":true}}`}
	got, err := newClient(t, f).Capacity(t.Context())
	if err != nil || got.Limit != 2 {
		t.Errorf("unknown field: %+v, %v, want it to decode", got, err)
	}
}

// urlQuery parses a raw query.
func urlQuery(raw string) (map[string][]string, error) { return url.ParseQuery(raw) }
