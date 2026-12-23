package api

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	idclient "github.com/geekdojo/rasputin-control-plane/api/internal/identity/client"
	"github.com/geekdojo/rasputin-control-plane/api/internal/inventory"
	"github.com/geekdojo/rasputin-control-plane/api/internal/radius"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

const (
	radiusSelf     = "cp1"
	radiusAliceID  = "11111111-1111-4111-8111-111111111111"
	radiusPassword = "right-password"
)

// syncBuf is a log buffer the handler and the test share.
type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *syncBuf) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

// radiusRig is the bridge on a real TLS node listener, with the self node's
// radius key registered, and the client that presents it.
type radiusRig struct {
	s      *Server
	inv    *inventory.Store
	it     *ingressTLS
	cert   tls.Certificate
	log    *syncBuf
	client *http.Client
}

func newRadiusRig(t *testing.T, bridge RadiusBridge) *radiusRig {
	t.Helper()
	s, inv, it := keyListener(t, radiusSelf, "c02")
	cert, hash := selfSignedClient(t, "radius-bridge")
	if _, err := inv.SetNodeKeys(context.Background(), radiusSelf, proto.NodeKeys{proto.NodeKeyRadius: hash}); err != nil {
		t.Fatal(err)
	}
	r := &radiusRig{s: s, inv: inv, it: it, cert: cert, log: &syncBuf{}}
	s.log = slog.New(slog.NewTextHandler(r.log, nil))
	if bridge != nil {
		s.SetRadiusBridge(bridge)
	}
	r.client = &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: it.keyClientTLS(cert)}}
	return r
}

// post sends form to path with an optional Basic header, and returns the
// response with its body read.
func (r *radiusRig) post(t *testing.T, path, form string, basic *[2]string) (*http.Response, []byte) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, r.it.srv.URL+path, strings.NewReader(form))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if basic != nil {
		req.SetBasicAuth(basic[0], basic[1])
	}
	resp, err := r.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, b
}

// radiusAdmin is the identity service's Admin API, holding alice.
type radiusAdmin struct{ verifier string }

func (a radiusAdmin) Admin(_ context.Context, _, path string, _, out any) (idclient.Response, error) {
	switch {
	case strings.Contains(path, "/users?"):
		return idclient.Response{Status: 200}, json.Unmarshal([]byte(`[{"id":"`+radiusAliceID+`","username":"alice"}]`), out)
	case strings.HasSuffix(path, "/users/"+radiusAliceID):
		rep := fmt.Sprintf(`{"id":%q,"username":"alice","enabled":true,"attributes":{"rasputin_network":["gear-read"],"rasputin_network_verifier":[%q]}}`,
			radiusAliceID, a.verifier)
		return idclient.Response{Status: 200}, json.Unmarshal([]byte(rep), out)
	}
	return idclient.Response{}, &idclient.Error{Op: "admin", Path: path, Status: 404, Kind: idclient.ErrNotFound}
}

type radiusClearer struct{}

func (radiusClearer) ClearNetworkVerifier(context.Context, string) error { return nil }

type radiusDevices struct{}

func (radiusDevices) DeviceInfo(_ context.Context, id string) (radius.Device, error) {
	if id == "gear-1" {
		return radius.Device{ID: id, Uses: radius.Uses{Gear: true}}, nil
	}
	return radius.Device{}, radius.ErrDeviceNotFound
}

// Seen keeps no record (geekdojo/geekdojo-brain#1045 extended the lookup).
func (radiusDevices) Seen(context.Context, string, time.Time) error { return nil }

type radiusState struct{}

func (radiusState) Get(context.Context) (radius.State, error) {
	return radius.State{Enabled: true}, nil
}

// realDecider is the production decider over the real account reader and
// Argon2Checker, with fakes only at the identity service and the registry.
func realDecider(t *testing.T) *radius.Decider {
	t.Helper()
	v, err := radius.NewVerifier(secret.New([]byte(radiusPassword)), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	accounts, err := radius.NewKeycloakAccounts(radiusAdmin{verifier: string(v.Reveal())}, "rasputin", rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	store, err := radius.OpenStore(context.Background(), filepath.Join(t.TempDir(), "rasputin.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	d, err := radius.NewDecider(radius.DeciderDeps{
		Accounts: accounts, Clearer: radiusClearer{}, Checker: radius.Argon2Checker{}, Devices: radiusDevices{},
		Failures: store, State: radiusState{}, Sessions: store, Now: time.Now, SelfNodeID: radiusSelf, Cap: 2, Rand: rand.Reader,
		Log: slog.New(slog.DiscardHandler),
	})
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// rawDump is the response as written on the wire, without its Date header.
func rawDump(t *testing.T, r *radiusRig, form, user, pw string) string {
	t.Helper()
	conn, err := tls.Dial("tcp", strings.TrimPrefix(r.it.srv.URL, "https://"), r.it.keyClientTLS(r.cert))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	auth := base64.StdEncoding.EncodeToString([]byte(user + ":" + pw))
	fmt.Fprintf(conn, "POST /radius/v1/password HTTP/1.1\r\nHost: x\r\nAuthorization: Basic %s\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		auth, len(form), form)
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	raw, _ := io.ReadAll(bufio.NewReader(conn))
	var keep []string
	for _, l := range strings.Split(string(raw), "\r\n") {
		if !strings.HasPrefix(l, "Date: ") {
			keep = append(keep, l)
		}
	}
	return strings.Join(keep, "\r\n")
}

// TC-1043-02: an unknown user and a wrong password for a real account get
// byte-identical answers apart from Date: 401, empty, Content-Length 0.
func TestRadiusBridge_IdenticalRefusals_TC1043_02(t *testing.T) {
	r := newRadiusRig(t, realDecider(t))
	unknown := rawDump(t, r, "device=gear-1", "nobody", radiusPassword)
	wrong := rawDump(t, r, "device=gear-1", "alice", "wrong-password")
	if unknown != wrong {
		t.Errorf("the refusals differ:\n%q\n%q", unknown, wrong)
	}
	if !strings.HasPrefix(unknown, "HTTP/1.1 401 ") || !strings.Contains(unknown, "Content-Length: 0\r\n") || !strings.HasSuffix(unknown, "\r\n\r\n") {
		t.Errorf("the refusal is not an empty 401:\n%q", unknown)
	}
	if got := rawDump(t, r, "device=gear-1", "alice", radiusPassword); !strings.HasPrefix(got, "HTTP/1.1 200 ") {
		t.Errorf("the right password: %q", got)
	}
}

// fakeBridge answers every route with one decision and records requests.
type fakeBridge struct {
	mu   sync.Mutex
	d    radius.Decision
	pw   []radius.PasswordRequest
	cert []radius.CertificateRequest
}

func (f *fakeBridge) DecidePassword(_ context.Context, c radius.Caller, req radius.PasswordRequest) radius.Decision {
	f.mu.Lock()
	defer f.mu.Unlock()
	req.Password = secret.New(append([]byte(nil), req.Password.Reveal()...))
	f.pw = append(f.pw, req)
	return f.forCaller(c)
}

func (f *fakeBridge) DecideCertificate(_ context.Context, c radius.Caller, req radius.CertificateRequest) radius.Decision {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cert = append(f.cert, req)
	return f.forCaller(c)
}

func (f *fakeBridge) Account(_ context.Context, c radius.Caller, _ radius.AccountingRequest) radius.Decision {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.forCaller(c)
}

func (f *fakeBridge) forCaller(c radius.Caller) radius.Decision {
	if c.NodeID != radiusSelf {
		return radius.Decision{Answer: radius.Answer{Outcome: radius.OutcomeForbidden}}
	}
	return f.d
}

func accept() radius.Decision {
	return radius.Decision{Answer: radius.Answer{Outcome: radius.OutcomeAccept, List: radius.ListReply,
		Attrs: []radius.Attr{{Name: "Service-Type", Value: "NAS-Prompt-User"}}}, AccountID: radiusAliceID}
}

// TC-1043-32: malformed input is a coded 400, never a 401; no bridge is
// 503; another node is 403; an invalid username goes to the decider.
func TestRadiusBridge_HandlerInput_TC1043_32(t *testing.T) {
	fb := &fakeBridge{d: radius.Decision{Answer: radius.Answer{Outcome: radius.OutcomeRefuse}, Reason: "invalid_username"}}
	r := newRadiusRig(t, fb)
	good := &[2]string{"alice", radiusPassword}
	big := "device=gear-1&pad=" + strings.Repeat("a", 4100)
	for _, c := range []struct {
		name, path, form string
		basic            *[2]string
		header           string
	}{
		{"no Basic header", "/radius/v1/password", "device=gear-1", nil, ""},
		{"a malformed Basic header", "/radius/v1/password", "device=gear-1", nil, "Basic !!!"},
		{"a Basic header without a colon", "/radius/v1/password", "device=gear-1", nil, "Basic " + base64.StdEncoding.EncodeToString([]byte("alice"))},
		{"an invalid device", "/radius/v1/password", "device=Bad_ID", good, ""},
		{"no device", "/radius/v1/password", "", good, ""},
		{"two devices", "/radius/v1/password", "device=gear-1&device=gear-2", good, ""},
		{"inner not 1", "/radius/v1/password", "device=gear-1&inner=yes", good, ""},
		{"a malformed serial", "/radius/v1/certificate", "device=ap-1&serial=zz&cn=x", nil, ""},
		{"no serial", "/radius/v1/certificate", "device=ap-1&cn=x", nil, ""},
		{"no CN field", "/radius/v1/certificate", "device=ap-1&serial=0a", nil, ""},
		{"an empty CN", "/radius/v1/certificate", "device=ap-1&serial=0a&cn=", nil, ""},
		{"a body over 4096 bytes", "/radius/v1/password", big, good, ""},
		{"accounting with no device", "/radius/v1/accounting", "", nil, ""},
	} {
		req, _ := http.NewRequest(http.MethodPost, r.it.srv.URL+c.path, strings.NewReader(c.form))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if c.basic != nil {
			req.SetBasicAuth(c.basic[0], c.basic[1])
		}
		if c.header != "" {
			req.Header.Set("Authorization", c.header)
		}
		resp, err := r.client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		var body codedError
		_ = json.NewDecoder(resp.Body).Decode(&body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest || body.Code != codeRadiusRequestInvalid || body.CorrelationID == "" {
			t.Errorf("%s: %d %+v, want a coded 400", c.name, resp.StatusCode, body)
		}
	}
	if len(fb.pw)+len(fb.cert) != 0 {
		t.Errorf("a malformed request reached the decider: %d, %d", len(fb.pw), len(fb.cert))
	}
	// An invalid username is decided, as an empty name.
	resp, b := r.post(t, "/radius/v1/password", "device=gear-1", &[2]string{"x&inner=1", radiusPassword})
	if resp.StatusCode != http.StatusUnauthorized || len(b) != 0 {
		t.Errorf("an invalid username: %d %q, want the empty 401", resp.StatusCode, b)
	}
	if len(fb.pw) != 1 || fb.pw[0].Username != "" || fb.pw[0].Inner || string(fb.pw[0].Password.Reveal()) != radiusPassword {
		t.Errorf("the decider got %+v", fb.pw)
	}
	// Form fields in the query string are not read.
	resp, _ = r.post(t, "/radius/v1/password?device=gear-1", "", good)
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("a device in the query string: %d, want 400", resp.StatusCode)
	}
	// The certificate route hands the decider the parsed CN and serial.
	resp, _ = r.post(t, "/radius/v1/certificate", "device=ap-1&serial=0a1b&cn=nas.switch-1", nil)
	if resp.StatusCode != http.StatusUnauthorized || len(fb.cert) != 1 || fb.cert[0].NameRefusal != "gear_cert" || fb.cert[0].Serial.Int64() != 0xa1b {
		t.Errorf("certificate: %d, %+v", resp.StatusCode, fb.cert)
	}

	// No bridge set: 503.
	r2 := newRadiusRig(t, nil)
	resp, _ = r2.post(t, "/radius/v1/password", "device=gear-1", good)
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("no bridge: %d, want 503", resp.StatusCode)
	}

	// Another node's radius key: the decider refuses the caller, 403.
	r3 := newRadiusRig(t, fb)
	other, hash := selfSignedClient(t, "other")
	if _, err := r3.inv.SetNodeKeys(context.Background(), "c02", proto.NodeKeys{proto.NodeKeyRadius: hash}); err != nil {
		t.Fatal(err)
	}
	r3.client = &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: r3.it.keyClientTLS(other)}}
	resp, _ = r3.post(t, "/radius/v1/password", "device=gear-1", good)
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("another node: %d, want 403", resp.StatusCode)
	}
	// The self node's collector key is the wrong purpose: 403.
	coll, chash := selfSignedClient(t, "coll")
	if _, err := r3.inv.SetNodeKeys(context.Background(), radiusSelf, proto.NodeKeys{proto.NodeKeyCollector: chash}); err != nil {
		t.Fatal(err)
	}
	r3.client = &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: r3.it.keyClientTLS(coll)}}
	resp, _ = r3.post(t, "/radius/v1/password", "device=gear-1", good)
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("the collector key: %d, want 403", resp.StatusCode)
	}
}

// TC-1043-22: one INFO record per decision with its fields, the reason as
// decided, a coded error under the same correlation id, and nothing secret.
func TestRadiusBridge_LogRecord_TC1043_22(t *testing.T) {
	fb := &fakeBridge{}
	r := newRadiusRig(t, fb)
	refuse := func(reason string) radius.Decision {
		return radius.Decision{Answer: radius.Answer{Outcome: radius.OutcomeRefuse}, Reason: reason, AccountID: radiusAliceID}
	}
	for _, c := range []struct {
		name   string
		d      radius.Decision
		status int
	}{
		{"accept", accept(), 200},
		{"wrong password", refuse("wrong_password"), 401},
		{"waiting", refuse("waiting"), 401},
		{"waiting again", refuse("waiting"), 401},
		{"locked", refuse("locked"), 401},
		{"busy", radius.Decision{Answer: radius.Answer{Outcome: radius.OutcomeBusy}}, 503},
		{"unavailable", radius.Decision{Answer: radius.Answer{Outcome: radius.OutcomeUnavailable}, Reason: "identity"}, 503},
	} {
		fb.mu.Lock()
		fb.d = c.d
		fb.mu.Unlock()
		before := len(r.log.String())
		resp, body := r.post(t, "/radius/v1/password", "device=gear-1", &[2]string{"alice", "s3cret-pw"})
		if resp.StatusCode != c.status {
			t.Errorf("%s: %d, want %d", c.name, resp.StatusCode, c.status)
		}
		log := r.log.String()[before:]
		var info []string
		for _, l := range strings.Split(log, "\n") {
			if strings.Contains(l, `msg="radius bridge"`) {
				info = append(info, l)
			}
		}
		if len(info) != 1 {
			t.Fatalf("%s: %d bridge records:\n%s", c.name, len(info), log)
		}
		rec := info[0]
		for _, want := range []string{"level=INFO", "correlation_id=", `route="POST /radius/v1/password"`,
			"outcome=" + c.d.Outcome.String(), "reason=" + c.d.Reason, "device_id=gear-1", "account_id=" + c.d.AccountID} {
			if !strings.Contains(rec, want) {
				t.Errorf("%s: the record lacks %q: %s", c.name, want, rec)
			}
		}
		if c.status == 503 {
			var coded codedError
			if err := json.Unmarshal(body, &coded); err != nil || !strings.Contains(rec, "correlation_id="+coded.CorrelationID+" ") {
				t.Errorf("%s: coded error %+v does not carry the record's id: %s", c.name, coded, rec)
			}
		}
		if c.status == 200 && resp.Header.Get("Content-Type") != "application/json" {
			t.Errorf("accept Content-Type %q", resp.Header.Get("Content-Type"))
		}
	}
	all := r.log.String()
	for _, secretish := range []string{"alice ", "username", "s3cret-pw", base64.StdEncoding.EncodeToString([]byte("alice:s3cret-pw")), "Basic"} {
		if strings.Contains(all, secretish) {
			t.Errorf("the log holds %q:\n%s", secretish, all)
		}
	}
	// The certificate record holds no CN.
	fb.d = refuse("bad_cn")
	r.post(t, "/radius/v1/certificate", "device=ap-1&serial=0a&cn="+url.QueryEscape(radiusAliceID+".phone"), nil)
	if strings.Contains(r.log.String(), ".phone") {
		t.Error("the log holds the CN")
	}
	// Accounting accepted is 204.
	fb.d = accept()
	if resp, _ := r.post(t, "/radius/v1/accounting", "device=ap-1", nil); resp.StatusCode != http.StatusNoContent {
		t.Errorf("accounting: %d, want 204", resp.StatusCode)
	}
}

// The bridge record's values are each one line: an account id or reason
// holding CR/LF cannot forge a second record (CodeQL go/log-injection).
func TestRadiusBridge_LogRecordIsOneLine(t *testing.T) {
	const forged = "x\r\nlevel=ERROR msg=forged"
	fb := &fakeBridge{d: radius.Decision{Answer: radius.Answer{Outcome: radius.OutcomeRefuse}, Reason: "wrong_password" + forged, AccountID: radiusAliceID + forged}}
	r := newRadiusRig(t, fb)
	before := len(r.log.String())
	r.post(t, "/radius/v1/password", "device=gear-1", &[2]string{"alice", "s3cret-pw"})
	log := r.log.String()[before:]
	var recs []string
	for _, l := range strings.Split(log, "\n") {
		if strings.Contains(l, "forged") {
			recs = append(recs, l)
		}
	}
	if len(recs) != 1 || strings.Contains(recs[0], "\r") || strings.Contains(recs[0], `\r`) || strings.Contains(recs[0], `\n`) {
		t.Fatalf("want one bridge record with no line break, raw or escaped:\n%q", log)
	}
	if !strings.Contains(recs[0], `msg="radius bridge"`) || !strings.Contains(recs[0], "account_id="+`"`+radiusAliceID+"xlevel=ERROR msg=forged") {
		t.Errorf("the record does not keep the value on its one line: %q", recs[0])
	}
}

// TC-1043-24 (inventory half): the self agent's report of its agent and
// collector keys leaves the self node's radius key in place.
func TestRadiusKey_SurvivesTheAgentsReport_TC1043_24(t *testing.T) {
	r := newRadiusRig(t, nil)
	ctx := context.Background()
	_, agent := selfSignedClient(t, "a")
	_, coll := selfSignedClient(t, "c")
	if _, err := r.inv.SetNodeKeys(ctx, radiusSelf, proto.NodeKeys{proto.NodeKeyAgent: agent, proto.NodeKeyCollector: coll}); err != nil {
		t.Fatal(err)
	}
	keys, err := r.inv.NodeKeys(ctx, radiusSelf)
	if err != nil {
		t.Fatal(err)
	}
	got := slices.Sorted(func(yield func(string) bool) {
		for p := range keys {
			if !yield(string(p)) {
				return
			}
		}
	})
	if !slices.Equal(got, []string{"agent", "collector", "radius"}) || keys[proto.NodeKeyRadius] == "" {
		t.Errorf("keys after the agent's report = %v", keys)
	}
}

// The accounting route keeps the live sessions (geekdojo/geekdojo-brain#1046,
// Identity 9.5): the real handler, the real decider and a real store, with
// the decider's clock fixed.

var acctNow = time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)

// sessionRig is the bridge over a decider whose sessions are store.
func sessionRig(t *testing.T) (*radiusRig, *radius.Store) {
	t.Helper()
	store, err := radius.OpenStore(context.Background(), filepath.Join(t.TempDir(), "rasputin.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	accounts, err := radius.NewKeycloakAccounts(radiusAdmin{}, "rasputin", rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	d, err := radius.NewDecider(radius.DeciderDeps{
		Accounts: accounts, Clearer: radiusClearer{}, Checker: radius.Argon2Checker{}, Devices: radiusDevices{},
		Failures: store, State: radiusState{}, Sessions: store, Now: func() time.Time { return acctNow },
		SelfNodeID: radiusSelf, Cap: 2, Rand: rand.Reader, Log: slog.New(slog.DiscardHandler),
	})
	if err != nil {
		t.Fatal(err)
	}
	return newRadiusRig(t, d), store
}

// acctTag is the Class FreeRADIUS forwards for tag: its octets as 0x<hex>.
func acctTag(tag string) string { return "0x" + fmt.Sprintf("%x", tag) }

// accounting posts one Accounting-Request's fields as rest.tmpl sends them.
func accounting(t *testing.T, r *radiusRig, status, session, src, class string, extra ...string) (*http.Response, []byte) {
	t.Helper()
	form := url.Values{"device": {"gear-1"}, "status": {status}, "session": {session}, "station": {"02-00-00-00-00-01"},
		"user": {"alice@example"}, "class": {class}, "src": {src}}
	for i := 0; i+1 < len(extra); i += 2 {
		form.Set(extra[i], extra[i+1])
	}
	return r.post(t, "/radius/v1/accounting", form.Encode(), nil)
}

func sessionsOf(t *testing.T, store *radius.Store) []radius.Session {
	t.Helper()
	got, err := store.SessionsFor(context.Background(), radiusAliceID)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

// accountingLogClean is TC-1046-25 for the bridge's log: the request's
// User-Name, Calling-Station-Id and Acct-Session-Id are never in it.
func accountingLogClean(t *testing.T, r *radiusRig) {
	t.Helper()
	for _, bad := range []string{"alice@example", "02-00-00-00-00-01", "S-00"} {
		if strings.Contains(r.log.String(), bad) {
			t.Errorf("TC-1046-25: the bridge log holds %q", bad)
		}
	}
}

// TC-1046-17: a Start records the session with every field and the clock's
// time; an Interim-Update keeps an unconfirmed mark and its person; a Stop
// deletes the row, with or without Class; each is 204.
func TestRadiusAccounting_RecordsSessions_TC1046_17(t *testing.T) {
	r, store := sessionRig(t)
	tag := acctTag("rasputin:join:" + radiusAliceID + ":aaaaaaaaaaaaaaaa")
	for _, withClass := range []bool{true, false} {
		if resp, _ := accounting(t, r, "Start", "S-0001", "192.0.2.10", tag); resp.StatusCode != http.StatusNoContent {
			t.Fatalf("start: %d", resp.StatusCode)
		}
		want := radius.Session{SessionKey: radius.SessionKey{Device: "gear-1", NASIP: "192.0.2.10", SessionID: "S-0001"},
			AccountID: radiusAliceID, Level: radius.LevelJoin, RecordID: "aaaaaaaaaaaaaaaa", UserName: "alice@example",
			Station: "02-00-00-00-00-01", Updated: acctNow}
		if got := sessionsOf(t, store); len(got) != 1 || !got[0].Updated.Equal(acctNow) || got[0].SessionKey != want.SessionKey ||
			got[0].AccountID != want.AccountID || got[0].Level != want.Level || got[0].RecordID != want.RecordID ||
			got[0].UserName != want.UserName || got[0].Station != want.Station {
			t.Fatalf("after the start %+v, want %+v", got, want)
		}
		mark := acctNow.Add(-time.Minute)
		if err := store.MarkUnconfirmed(context.Background(), want.SessionKey, mark, "alice"); err != nil {
			t.Fatal(err)
		}
		if resp, _ := accounting(t, r, "Interim-Update", "S-0001", "192.0.2.10", tag); resp.StatusCode != http.StatusNoContent {
			t.Fatalf("interim: %d", resp.StatusCode)
		}
		if got := sessionsOf(t, store); len(got) != 1 || !got[0].Unconfirmed.Equal(mark) || got[0].Person != "alice" {
			t.Errorf("after the interim %+v, want the mark kept", got)
		}
		class := tag
		if !withClass {
			class = ""
		}
		if resp, _ := accounting(t, r, "Stop", "S-0001", "192.0.2.10", class); resp.StatusCode != http.StatusNoContent {
			t.Fatalf("stop: %d", resp.StatusCode)
		}
		if got := sessionsOf(t, store); len(got) != 0 {
			t.Errorf("after the stop (Class %v) %+v", withClass, got)
		}
	}
	accountingLogClean(t, r)
}

// TC-1046-18: sessions are per NAS within one device's range (F-1046-01).
func TestRadiusAccounting_PerNAS_TC1046_18(t *testing.T) {
	r, store := sessionRig(t)
	tag := acctTag("rasputin:gear-read:" + radiusAliceID + ":")
	keys := func() []string {
		var out []string
		for _, s := range sessionsOf(t, store) {
			out = append(out, s.NASIP+"/"+s.SessionID)
		}
		return out
	}
	start := func() {
		for _, k := range [][2]string{{"192.0.2.10", "S-0001"}, {"192.0.2.11", "S-0002"}, {"192.0.2.11", "S-0001"}} {
			if resp, _ := accounting(t, r, "Start", k[1], k[0], tag); resp.StatusCode != http.StatusNoContent {
				t.Fatalf("start %v: %d", k, resp.StatusCode)
			}
		}
	}
	start()
	if got := keys(); !slices.Equal(got, []string{"192.0.2.10/S-0001", "192.0.2.11/S-0001", "192.0.2.11/S-0002"}) {
		t.Fatalf("the same session id from two NASes: %v", got)
	}
	for _, status := range []string{"Accounting-On", "Accounting-Off"} {
		if resp, _ := accounting(t, r, status, "", "192.0.2.10", ""); resp.StatusCode != http.StatusNoContent {
			t.Fatalf("%s: %d", status, resp.StatusCode)
		}
		if got := keys(); !slices.Equal(got, []string{"192.0.2.11/S-0001", "192.0.2.11/S-0002"}) {
			t.Errorf("after %s from .10: %v", status, got)
		}
		start()
	}
	if resp, _ := accounting(t, r, "Stop", "S-0001", "192.0.2.10", ""); resp.StatusCode != http.StatusNoContent {
		t.Fatalf("stop: %d", resp.StatusCode)
	}
	if got := keys(); !slices.Equal(got, []string{"192.0.2.11/S-0001", "192.0.2.11/S-0002"}) {
		t.Errorf("after a stop from .10: %v", got)
	}
	accountingLogClean(t, r)
}

// TC-1046-19: accounting the api can't use is answered 204 and records
// nothing; a store that fails is 503, which FreeRADIUS takes as silence.
func TestRadiusAccounting_Unusable_TC1046_19(t *testing.T) {
	r, store := sessionRig(t)
	good := "rasputin:join:" + radiusAliceID + ":"
	long := strings.Repeat("x", 254)
	for name, form := range map[string]string{
		"a foreign Class":   url.Values{"device": {"gear-1"}, "status": {"Start"}, "session": {"S-0001"}, "src": {"192.0.2.10"}, "class": {acctTag("other:join:" + radiusAliceID + ":")}}.Encode(),
		"no class field":    url.Values{"device": {"gear-1"}, "status": {"Start"}, "session": {"S-0001"}, "src": {"192.0.2.10"}}.Encode(),
		"an unknown level":  url.Values{"device": {"gear-1"}, "status": {"Start"}, "session": {"S-0001"}, "src": {"192.0.2.10"}, "class": {acctTag("rasputin:root:" + radiusAliceID + ":")}}.Encode(),
		"bad hex":           url.Values{"device": {"gear-1"}, "status": {"Start"}, "session": {"S-0001"}, "src": {"192.0.2.10"}, "class": {"0xzz"}}.Encode(),
		"too few fields":    url.Values{"device": {"gear-1"}, "status": {"Start"}, "session": {"S-0001"}, "src": {"192.0.2.10"}, "class": {acctTag("rasputin:join:" + radiusAliceID)}}.Encode(),
		"a field over 253":  url.Values{"device": {"gear-1"}, "status": {"Start"}, "session": {"S-0001"}, "src": {"192.0.2.10"}, "class": {acctTag(good)}, "user": {long}}.Encode(),
		"a newline":         url.Values{"device": {"gear-1"}, "status": {"Start"}, "session": {"S-0001\nx"}, "src": {"192.0.2.10"}, "class": {acctTag(good)}}.Encode(),
		"the previous body": "device=gear-1",
		"no source address": url.Values{"device": {"gear-1"}, "status": {"Start"}, "session": {"S-0001"}, "class": {acctTag(good)}}.Encode(),
		"no session id":     url.Values{"device": {"gear-1"}, "status": {"Start"}, "src": {"192.0.2.10"}, "class": {acctTag(good)}}.Encode(),
		"an unknown status": url.Values{"device": {"gear-1"}, "status": {"Bogus"}, "session": {"S-0001"}, "src": {"192.0.2.10"}, "class": {acctTag(good)}}.Encode(),
	} {
		if resp, _ := r.post(t, "/radius/v1/accounting", form, nil); resp.StatusCode != http.StatusNoContent {
			t.Errorf("%s: %d, want 204", name, resp.StatusCode)
		}
		if got := sessionsOf(t, store); len(got) != 0 {
			t.Errorf("%s recorded %+v", name, got)
		}
	}
	_ = store.Close()
	resp, body := accounting(t, r, "Start", "S-0001", "192.0.2.10", acctTag(good))
	if resp.StatusCode != http.StatusServiceUnavailable || !strings.Contains(string(body), codeRadiusUnavailable) {
		t.Errorf("a store that fails: %d %s, want 503 %s", resp.StatusCode, body, codeRadiusUnavailable)
	}
	accountingLogClean(t, r)
}
