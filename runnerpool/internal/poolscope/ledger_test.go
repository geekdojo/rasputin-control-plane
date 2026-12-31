package poolscope

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/runnerpool/internal/ghclient"
)

// fakeRelay is the relay socket's /v1/secrets/{name} for one secret: GET
// 200 or 404, POST 201 or 409, PUT 200 or 404, as the agent's listener
// answers, or status for every call when set.
type fakeRelay struct {
	mu     sync.Mutex
	value  *string
	status int
	raw    string
	calls  []string
}

func (f *fakeRelay) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, r.Method+" "+r.URL.Path)
	if r.URL.Path != "/v1/secrets/"+LedgerName {
		http.Error(w, "unexpected", http.StatusTeapot)
		return
	}
	reply := func(status int, body string) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}
	if f.status != 0 {
		reply(f.status, `{"code":"unavailable","message":"x","correlationId":"CID7"}`)
		return
	}
	if f.raw != "" && r.Method == http.MethodGet {
		reply(http.StatusOK, f.raw)
		return
	}
	var body valueBody
	if r.Method == http.MethodPost || r.Method == http.MethodPut {
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			reply(http.StatusBadRequest, `{"code":"invalid"}`)
			return
		}
	}
	switch {
	case r.Method == http.MethodGet && f.value == nil, r.Method == http.MethodPut && f.value == nil:
		reply(http.StatusNotFound, `{"code":"not_found"}`)
	case r.Method == http.MethodGet:
		b, _ := json.Marshal(valueBody{Value: *f.value})
		reply(http.StatusOK, string(b))
	case r.Method == http.MethodPost && f.value != nil:
		reply(http.StatusConflict, `{"code":"exists"}`)
	case r.Method == http.MethodPost:
		f.value = &body.Value
		reply(http.StatusCreated, `{}`)
	case r.Method == http.MethodPut:
		f.value = &body.Value
		reply(http.StatusOK, `{}`)
	}
}

func (f *fakeRelay) log() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...)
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

func newLedger(t *testing.T, f *fakeRelay) *RelayLedger {
	t.Helper()
	srv := httptest.NewTLSServer(f)
	t.Cleanup(srv.Close)
	l, err := NewRelayLedger(relayClient(srv))
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// TC-1224-23: the ledger over the relay's secret route.
func TestRelayLedger_TC1224_23(t *testing.T) {
	f := &fakeRelay{}
	l := newLedger(t, f)
	o, err := l.Load(t.Context())
	if err != nil || o.Version != 1 || len(o.Sets) != 0 {
		t.Fatalf("Load of a missing secret = %+v, %v, want an empty ledger", o, err)
	}
	two := Owned{AccountID: 777, InstallationID: 4242, Sets: []OwnedEntry{
		{Key: "group:7", ScaleSetID: 100, Name: "rp", RunnerGroupID: 7}, {Key: "group:9", ScaleSetID: 101, Name: "rp-public", RunnerGroupID: 9}}}
	if err := l.Save(t.Context(), two); err != nil {
		t.Fatal(err)
	}
	if err := l.Save(t.Context(), two); err != nil {
		t.Fatal(err)
	}
	want := []string{"GET /v1/secrets/" + LedgerName, "POST /v1/secrets/" + LedgerName, "POST /v1/secrets/" + LedgerName, "PUT /v1/secrets/" + LedgerName}
	if got := f.log(); !slices.Equal(got, want) {
		t.Errorf("calls %v, want %v", got, want)
	}
	got, err := l.Load(t.Context())
	two.Version = 1
	if err != nil || got.AccountID != two.AccountID || got.InstallationID != two.InstallationID || !slices.Equal(got.Sets, two.Sets) || got.Version != 1 {
		t.Errorf("round trip %+v, %v, want %+v", got, err, two)
	}

	entry := `{"key":"group:7","scaleSetId":100,"name":"rp","runnerGroupId":7}`
	for name, value := range map[string]string{
		"unknown field":   `{"version":1,"accountId":777,"installationId":1,"sets":[],"extra":1}`,
		"another version": `{"version":2,"accountId":777,"installationId":1,"sets":[]}`,
		"trailing":        `{"version":1,"accountId":777,"installationId":1,"sets":[]}{}`,
		"repeated key":    `{"version":1,"accountId":777,"installationId":1,"sets":[` + entry + `,` + entry + `]}`,
		"bad name":        `{"version":1,"accountId":777,"installationId":1,"sets":[{"key":"group:7","scaleSetId":100,"name":"r p","runnerGroupId":7}]}`,
		"no set ID":       `{"version":1,"accountId":777,"installationId":1,"sets":[{"key":"group:7","scaleSetId":0,"name":"rp","runnerGroupId":7}]}`,
	} {
		v := value
		l := newLedger(t, &fakeRelay{value: &v})
		if _, err := l.Load(t.Context()); err == nil {
			t.Errorf("%s: Load accepted it", name)
		}
	}
	for name, raw := range map[string]string{
		"envelope field":    `{"value":"{}","extra":1}`,
		"envelope trailing": `{"value":"{}"}{}`,
	} {
		l := newLedger(t, &fakeRelay{raw: raw})
		if _, err := l.Load(t.Context()); err == nil {
			t.Errorf("%s: Load accepted it", name)
		}
	}
	for _, status := range []int{http.StatusBadGateway, http.StatusForbidden} {
		l := newLedger(t, &fakeRelay{status: status})
		_, err := l.Load(t.Context())
		var re *ghclient.RelayError
		if !errors.As(err, &re) || re.Status != status || re.Code != "unavailable" {
			t.Errorf("Load on %d = %v, want a relay error, not an empty ledger", status, err)
		}
		if err := l.Save(t.Context(), two); err == nil || !strings.Contains(err.Error(), "save the ledger") {
			t.Errorf("Save on %d = %v", status, err)
		}
	}
}
