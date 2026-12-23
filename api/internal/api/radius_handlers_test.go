package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/auth"
	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/radius"
	"github.com/geekdojo/rasputin-control-plane/proto"
)

// geekdojo/geekdojo-brain#1047 (Identity 9.6): GET /api/radius, GET
// /api/accounts/{id}/network, GET /api/me/network and DELETE
// /api/me/network/certificates/{id}, on the console mux and at the app
// door's account mux.

// The handlers' account ids: the identity service's UUID form.
const (
	rhAlice = "a11ce000-0000-4000-8000-0000000000a1"
	rhBob   = "b0b00000-0000-4000-8000-0000000000b2"
	// rhVerifier is a network password verifier a fake holds; no body may
	// carry it.
	rhVerifier = "$argon2id$v=19$m=65536,t=3,p=1$c2FsdA$aGFzaA"
)

// fakeReads is the network views over per-account records: each account's
// view, its device ids, and the files a real Downloads holds. It records
// every Person id it is asked for and every revocation spec.
type fakeReads struct {
	mu      sync.Mutex
	views   map[string]radius.SelfView
	persons map[string]radius.PersonView
	records map[string][]string
	dl      *radius.Downloads
	err     error
	asked   []string
	revoked []accounts.DeviceSpec
	submit  error
}

func newFakeReads() *fakeReads {
	return &fakeReads{views: map[string]radius.SelfView{}, persons: map[string]radius.PersonView{}, records: map[string][]string{},
		dl: radius.NewDownloads()}
}

func (f *fakeReads) Mine(_ context.Context, p auth.Principal) (radius.SelfView, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return radius.SelfView{}, f.err
	}
	v := f.views[p.Sub]
	v.Files = f.dl.Ready(p.Sub, p.Session)
	return v, nil
}

func (f *fakeReads) Person(_ context.Context, id string) (radius.PersonView, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.asked = append(f.asked, id)
	if f.err != nil {
		return radius.PersonView{}, f.err
	}
	v, ok := f.persons[id]
	if !ok {
		return radius.PersonView{}, radius.ErrAccountNotFound
	}
	return v, nil
}

func (f *fakeReads) RevokeOwn(_ context.Context, p auth.Principal, deviceID string) (*jobs.Job, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.submit != nil {
		return nil, f.submit
	}
	spec := accounts.DeviceSpec{AccountID: p.Sub, DeviceID: deviceID}
	f.revoked = append(f.revoked, spec)
	f.records[p.Sub] = slices.DeleteFunc(f.records[p.Sub], func(id string) bool { return id == deviceID })
	return &jobs.Job{ID: "job-revoke-" + p.Sub}, nil
}

// fakeStatus answers Admin with v, or err.
type fakeStatus struct {
	v   radius.AdminView
	err error
}

func (f fakeStatus) Admin(context.Context) (radius.AdminView, error) { return f.v, f.err }

// rhDo sends method path to h with body and cookie.
func rhDo(h http.Handler, method, path, body string, c *http.Cookie) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if c != nil {
		req.AddCookie(c)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

// readsFixture is the api fixture with the network credentials and views
// wired, Alice and Bob each holding a device and a view.
func readsFixture(t *testing.T) (*apiFixture, *fakeNet, *fakeReads) {
	t.Helper()
	f, n := networkRoute(t, true)
	reads := newFakeReads()
	reads.views[rhAlice] = radius.SelfView{Offer: radius.Offer{Certificates: true}, Devices: []radius.NetworkDevice{{ID: "alice-phone", Name: "alice's"}}}
	reads.views[rhBob] = radius.SelfView{Offer: radius.Offer{Password: true}, PasswordSet: true,
		Devices: []radius.NetworkDevice{{ID: "bob-phone", Name: "bob-device-77"}}}
	reads.persons[rhBob] = radius.PersonView{Grants: []radius.Level{radius.LevelJoin}, PasswordSet: true,
		Devices: []radius.NetworkDevice{{ID: "bob-phone", Name: "bob-device-77", Platform: "apple", Created: 1_800_000_000_000}}}
	reads.records[rhAlice] = []string{"alice-phone"}
	reads.records[rhBob] = []string{"bob-phone"}
	f.srv.SetNetworkReads(reads)
	return f, n, reads
}

// radiusStatusFixture is a real radius.Status over a real store holding
// one udp device, RADIUS enabled and running.
func radiusStatusFixture(t *testing.T) *radius.Status {
	t.Helper()
	ctx := t.Context()
	store, err := radius.OpenStore(ctx, filepath.Join(t.TempDir(), "rasputin.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if err := store.InsertDevice(ctx, radius.DeviceRow{ID: "switch-1", Name: "Office switch",
		Address: netip.MustParsePrefix("192.0.2.20/32"), Uses: radius.Uses{Gear: true}, Transport: radius.TransportUDP,
		DisconnectPort: radius.DefaultDisconnectPort}); err != nil {
		t.Fatal(err)
	}
	if err := store.SetEnabled(ctx, true); err != nil {
		t.Fatal(err)
	}
	if err := store.RecordOutcome(ctx, "h", radius.OutcomeOK, ""); err != nil {
		t.Fatal(err)
	}
	st, err := radius.NewStatus(radius.StatusDeps{Store: store, ClusterID: "ci", Now: time.Now,
		Alerts: func(context.Context, time.Time) []proto.Alert { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	return st
}

// TC-1047-03 (the body half): no read's body carries a shared secret, the
// verifier or an Argon2id string, on either mux.
func TestRadiusReads_NoSecretInAnyBody_TC1047_03(t *testing.T) {
	f, _, _ := readsFixture(t)
	f.srv.SetRadiusStatus(radiusStatusFixture(t))
	admin := f.authenticateAs(t, "sub-admin", "admin", "admin")
	alice := f.authenticateAs(t, rhAlice, "alice")
	bodies := map[string]string{}
	for path, c := range map[string]*http.Cookie{"/api/radius": admin, "/api/accounts/" + rhBob + "/network": admin, "/api/me/network": alice} {
		w := rhDo(f.handler, http.MethodGet, path, "", c)
		if w.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", path, w.Code, w.Body.String())
		}
		bodies[path] = w.Body.String()
	}
	h := accountMuxOn(t, f)
	w := accountDo(h, http.MethodGet, "/api/me/network", "", f.accountSession(t, rhAlice), nil)
	if w.Code != http.StatusOK {
		t.Fatalf("app door: %d %s", w.Code, w.Body.String())
	}
	bodies["door /api/me/network"] = w.Body.String()
	for path, b := range bodies {
		for _, bad := range []string{rhVerifier, "$argon2id", "secret\":", "verifier"} {
			if strings.Contains(b, bad) {
				t.Errorf("%s holds %q: %s", path, bad, b)
			}
		}
	}
	var v struct {
		Enabled        bool   `json:"enabled"`
		State          string `json:"state"`
		DisableWarning string `json:"disableWarning"`
		Devices        []map[string]any
	}
	if err := json.Unmarshal([]byte(bodies["/api/radius"]), &v); err != nil || !v.Enabled || v.State != radius.StateRunning ||
		v.DisableWarning != radius.DisableWarning || len(v.Devices) != 1 || v.Devices[0]["name"] != "Office switch" {
		t.Errorf("GET /api/radius: %s %v", bodies["/api/radius"], err)
	}
}

// GET /api/radius carries the control plane's LAN address and hardware
// address from the host hook, as the DNS view does.
func TestRadius_HostLAN_TC1047_14(t *testing.T) {
	f := newAPIFixture(t)
	f.srv.SetRadiusStatus(fakeStatus{v: radius.AdminView{Enabled: true, AuthPort: 1812}})
	f.srv.SetHostLANInfo(func() (string, string) { return "192.0.2.10", "2c:cf:67:00:00:01" })
	w := rhDo(f.handler, http.MethodGet, "/api/radius", "", f.authenticateAs(t, "sub-admin", "admin", "admin"))
	var v struct {
		IP   string `json:"controlPlaneIp"`
		MAC  string `json:"controlPlaneMac"`
		Port int    `json:"authPort"`
	}
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &v) != nil || v.IP != "192.0.2.10" || v.MAC != "2c:cf:67:00:00:01" || v.Port != 1812 {
		t.Errorf("%d %s", w.Code, w.Body.String())
	}
}

// TC-1047-25: GET /api/accounts/{id}/network: the view, a well-formed
// unknown id and a malformed one answering 404 (the malformed one with no
// identity call), identity down 503, and the class.
func TestAccountNetwork_TC1047_25(t *testing.T) {
	f, _, reads := readsFixture(t)
	admin := f.authenticateAs(t, "sub-admin", "admin", "admin")
	w := rhDo(f.handler, http.MethodGet, "/api/accounts/"+rhBob+"/network", "", admin)
	var v struct {
		Grants      []string `json:"grants"`
		PasswordSet bool     `json:"passwordSet"`
		Devices     []struct {
			ID, Name, Platform string
			Created            int64
		} `json:"devices"`
	}
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &v) != nil || !slices.Equal(v.Grants, []string{"join"}) || !v.PasswordSet ||
		len(v.Devices) != 1 || v.Devices[0].ID != "bob-phone" || v.Devices[0].Name != "bob-device-77" || v.Devices[0].Platform != "apple" ||
		v.Devices[0].Created != 1_800_000_000_000 {
		t.Errorf("view: %d %s", w.Code, w.Body.String())
	}
	unknown := "c0000000-0000-4000-8000-0000000000c3"
	if w := rhDo(f.handler, http.MethodGet, "/api/accounts/"+unknown+"/network", "", admin); w.Code != http.StatusNotFound ||
		coded(t, w).Error != "There's no such account." {
		t.Errorf("unknown: %d %s", w.Code, w.Body.String())
	}
	asked := len(reads.asked)
	for _, bad := range []string{"%2E%2E", "a%2Fb", "not-a-uuid", strings.ToUpper(rhBob)} {
		w := rhDo(f.handler, http.MethodGet, "/api/accounts/"+bad+"/network", "", admin)
		if w.Code != http.StatusNotFound {
			t.Errorf("%q: %d %s", bad, w.Code, w.Body.String())
			continue
		}
		if c := coded(t, w); c.Error != "There's no such account." {
			t.Errorf("%q: %q", bad, c.Error)
		}
	}
	// A literal ".." is cleaned by the mux, which redirects before any
	// handler runs; the escaped form above reaches the handler's 404.
	if w := rhDo(f.handler, http.MethodGet, "/api/accounts/../network", "", admin); w.Code == http.StatusOK {
		t.Errorf("a literal ..: %d", w.Code)
	}
	if len(reads.asked) != asked {
		t.Errorf("a malformed id reached the identity service: %v", reads.asked[asked:])
	}
	reads.err = errors.New("identity down at /admin/realms/rasputin/users/" + rhBob)
	w = rhDo(f.handler, http.MethodGet, "/api/accounts/"+rhBob+"/network", "", admin)
	if w.Code != http.StatusServiceUnavailable || coded(t, w).Error != msgRadiusUnread {
		t.Errorf("identity down: %d %s", w.Code, w.Body.String())
	}
	reads.err = nil
	for _, role := range []string{"viewer", "operator"} {
		if w := rhDo(f.handler, http.MethodGet, "/api/accounts/"+rhBob+"/network", "", f.authenticateAs(t, "sub-"+role, role, role)); w.Code != http.StatusForbidden {
			t.Errorf("%s: %d", role, w.Code)
		}
		if w := rhDo(f.handler, http.MethodGet, "/api/radius", "", f.authenticateAs(t, "sub-r-"+role, role, role)); w.Code != http.StatusForbidden {
			t.Errorf("%s on /api/radius: %d", role, w.Code)
		}
	}
}

// TC-1047-30 (the endpoint): one's own valid device id answers 202 with a
// revocation naming the caller's account; a malformed id is 400 with no
// job; Bob's device id sent by Alice names Alice's account and leaves
// Bob's records.
func TestRevokeMyCertificate_TC1047_30(t *testing.T) {
	f, _, reads := readsFixture(t)
	alice := f.authenticateAs(t, rhAlice, "alice")
	w := rhDo(f.handler, http.MethodDelete, "/api/me/network/certificates/alice-phone", "", alice)
	var j map[string]string
	if w.Code != http.StatusAccepted || json.Unmarshal(w.Body.Bytes(), &j) != nil || j["job"] == "" {
		t.Errorf("own: %d %s", w.Code, w.Body.String())
	}
	if len(reads.revoked) != 1 || reads.revoked[0] != (accounts.DeviceSpec{AccountID: rhAlice, DeviceID: "alice-phone"}) {
		t.Errorf("revoked %+v", reads.revoked)
	}
	for _, bad := range []string{"Bad_ID", "a%2Fb", strings.Repeat("a", 40)} {
		w := rhDo(f.handler, http.MethodDelete, "/api/me/network/certificates/"+bad, "", alice)
		if w.Code != http.StatusBadRequest || coded(t, w).Error != "That Wi-Fi certificate isn't on your account." {
			t.Errorf("%q: %d %s", bad, w.Code, w.Body.String())
		}
	}
	if len(reads.revoked) != 1 {
		t.Errorf("a malformed id submitted: %+v", reads.revoked)
	}
	probeRevokeMyCertificateIDOR(t)
	reads.submit = errors.New("radius: submit accounts.revoke_device_certificate: refused")
	if w := rhDo(f.handler, http.MethodDelete, "/api/me/network/certificates/alice-phone", "", alice); w.Code != http.StatusInternalServerError {
		t.Errorf("a refused submit: %d %s", w.Code, w.Body.String())
	}
}

// probeMyNetworkIDOR (TC-1047-32): GET /api/me/network as Alice, on the
// console mux and at the app door, never holds Bob's grants, devices or
// files, whatever the query or body names.
func probeMyNetworkIDOR(t *testing.T) {
	f, _, reads := readsFixture(t)
	alice := f.authenticateAs(t, rhAlice, "alice")
	bob := f.authenticateAs(t, rhBob, "bob")
	reads.dl.Put("job-bob", rhBob, sessionOf(t, f, bob), radius.DeviceFile{})
	h := accountMuxOn(t, f)
	acct := f.accountSession(t, rhAlice)
	for name, w := range map[string]*httptest.ResponseRecorder{
		"console":        rhDo(f.handler, http.MethodGet, "/api/me/network?sub="+rhBob+"&accountId="+rhBob, "", alice),
		"console, plain": rhDo(f.handler, http.MethodGet, "/api/me/network", "", alice),
		"door":           accountDo(h, http.MethodGet, "/api/me/network?sub="+rhBob, "", acct, nil),
	} {
		if w.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", name, w.Code, w.Body.String())
		}
		for _, b := range []string{"bob-phone", "bob-device-77", "job-bob", `"password":true`} {
			if strings.Contains(w.Body.String(), b) {
				t.Errorf("%s: Alice's view holds %q: %s", name, b, w.Body.String())
			}
		}
		if !strings.Contains(w.Body.String(), "alice-phone") {
			t.Errorf("%s: not Alice's own view: %s", name, w.Body.String())
		}
	}
}

// probeRevokeMyCertificateIDOR (TC-1047-32): Bob's device id sent by Alice,
// on the console mux and at the app door, names Alice's own account and
// leaves Bob's records.
func probeRevokeMyCertificateIDOR(t *testing.T) {
	f, _, reads := readsFixture(t)
	alice := f.authenticateAs(t, rhAlice, "alice")
	h := accountMuxOn(t, f)
	acct := f.accountSession(t, rhAlice)
	if w := rhDo(f.handler, http.MethodDelete, "/api/me/network/certificates/bob-phone?accountId="+rhBob, `{"accountId":"`+rhBob+`"}`, alice); w.Code != http.StatusAccepted {
		t.Errorf("console: %d %s", w.Code, w.Body.String())
	}
	if w := accountDo(h, http.MethodDelete, "/api/me/network/certificates/bob-phone", "", acct, nil); w.Code != http.StatusAccepted {
		t.Errorf("door: %d %s", w.Code, w.Body.String())
	}
	for _, s := range reads.revoked {
		if s.AccountID != rhAlice {
			t.Errorf("a revocation named %s", s.AccountID)
		}
	}
	if len(reads.revoked) != 2 || !slices.Equal(reads.records[rhBob], []string{"bob-phone"}) {
		t.Errorf("revoked %+v, Bob's records %v", reads.revoked, reads.records[rhBob])
	}
}

// TC-1047-32 at the app door: the password and certificate requests hold
// Alice's sub only, and Bob's file is not Alice's to fetch.
func TestNetworkRoutes_AppDoorIDOR_TC1047_32(t *testing.T) {
	probeMyNetworkIDOR(t)
	f, n, _ := readsFixture(t)
	h := accountMuxOn(t, f)
	acct := f.accountSession(t, rhAlice)
	bobAcct := f.accountSession(t, rhBob)
	if w := accountDo(h, http.MethodPost, "/api/me/network/password?sub="+rhBob, "", acct, nil); w.Code == http.StatusUnauthorized {
		t.Fatalf("password at the door: %d", w.Code)
	}
	body := func(method, path, b string, c *http.Cookie) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "https://"+accountHost+path, strings.NewReader(b))
		req.Host = accountHost
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(c)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w
	}
	body(http.MethodPost, "/api/me/network/password?sub="+rhBob, `{"password":"`+netPw+`"}`, acct)
	if n.sub != rhAlice {
		t.Errorf("the door's password request was checked for %q", n.sub)
	}
	n.sub = ""
	body(http.MethodPost, "/api/me/network/certificates?accountId="+rhBob, netCertBody, acct)
	if n.sub != rhAlice {
		t.Errorf("the door's certificate request was checked for %q", n.sub)
	}
	// Bob's file, held for Bob's account session.
	body(http.MethodPost, "/api/me/network/certificates", netCertBody, bobAcct)
	n.mu.Lock()
	bobSession := n.session
	n.mu.Unlock()
	n.dl.Put("job-bob", rhBob, bobSession, radius.DeviceFile{ContentType: radius.ContentTypePKCS12, Body: []byte("BOB")})
	if w := body(http.MethodPost, "/api/me/network/certificates/job-bob/download", "", acct); w.Code != http.StatusNotFound ||
		strings.Contains(w.Body.String(), "BOB") {
		t.Errorf("Alice fetched Bob's file at the door: %d", w.Code)
	}
	if w := body(http.MethodPost, "/api/me/network/certificates/job-bob/download", "", bobAcct); w.Code != http.StatusOK {
		t.Errorf("Bob's own fetch: %d", w.Code)
	}
}

// TC-1047-34: at the app door, under a real account session, a certificate
// request's file (Put with the session the request carried, as the issue
// action does) is listed, fetched once with no-store, and then gone.
func TestNetworkDownload_AppDoor_TC1047_34(t *testing.T) {
	f, n, reads := readsFixture(t)
	// One Downloads, as main wires one Credentials behind both interfaces.
	reads.dl = n.dl
	h := accountMuxOn(t, f)
	acct := f.accountSession(t, rhAlice)
	req := httptest.NewRequest(http.MethodPost, "https://"+accountHost+"/api/me/network/certificates", strings.NewReader(netCertBody))
	req.Host = accountHost
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(acct)
	h.ServeHTTP(httptest.NewRecorder(), req)
	n.mu.Lock()
	session, sub := n.session, n.sub
	n.mu.Unlock()
	if sub != rhAlice || session.Kind != auth.SessionAccount || session.SID == "" {
		t.Fatalf("the request carried %q %+v", sub, session)
	}
	n.dl.Put("job-1", sub, session, radius.DeviceFile{ContentType: radius.ContentTypePKCS12, FileName: "phone.p12", Body: []byte("P12")})
	list := func() []string {
		w := accountDo(h, http.MethodGet, "/api/me/network", "", acct, nil)
		var v radius.SelfView
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &v) != nil {
			t.Fatalf("list: %d %s", w.Code, w.Body.String())
		}
		return v.Files
	}
	if got := list(); !slices.Equal(got, []string{"job-1"}) {
		t.Fatalf("files %v", got)
	}
	w := accountDo(h, http.MethodPost, "/api/me/network/certificates/job-1/download", "", acct, nil)
	if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" || w.Body.String() != "P12" {
		t.Errorf("download: %d %q %q", w.Code, w.Header().Get("Cache-Control"), w.Body.String())
	}
	if w := accountDo(h, http.MethodPost, "/api/me/network/certificates/job-1/download", "", acct, nil); w.Code != http.StatusNotFound {
		t.Errorf("second fetch: %d", w.Code)
	}
	if got := list(); len(got) != 0 {
		t.Errorf("files after the fetch %v", got)
	}
}

// TC-1047-33: the door's account rows hold the five network routes with
// their methods, and a console cookie at the app door gets 401 on each.
func TestNetworkRoutes_DoorRows_TC1047_33(t *testing.T) {
	want := []string{"GET /api/me/network", "POST /api/me/network/password", "POST /api/me/network/certificates",
		"DELETE /api/me/network/certificates/{id}", "POST /api/me/network/certificates/{jobId}/download"}
	f, _, _ := readsFixture(t)
	h := accountMuxOn(t, f)
	console := f.authenticate(t)
	consoleAsAccount := &http.Cookie{Name: auth.AccountCookieName, Value: console.Value}
	for _, p := range want {
		if !slices.ContainsFunc(accountRoutes, func(r accountRoute) bool { return r.pattern == p && r.kind == accountSelf }) {
			t.Errorf("accountRoutes lacks %s", p)
		}
		method, path, _ := strings.Cut(p, " ")
		path = strings.NewReplacer("{id}", "alice-phone", "{jobId}", "job-1").Replace(path)
		for _, c := range []*http.Cookie{console, consoleAsAccount} {
			if w := accountDo(h, method, path, "", c, nil); w.Code != http.StatusUnauthorized {
				t.Errorf("%s with a console cookie: %d", p, w.Code)
			}
		}
	}
}

// TC-1047-40: unwired, every new route answers 503 identity_not_ready with
// the read's sentence and cause unwired; a store failure on GET
// /api/radius is 503 cause read with the error logged at ERROR; an identity
// failure is 503 cause read and logs no error or account path.
func TestRadiusRoutes_UnwiredAndFailing_TC1047_40(t *testing.T) {
	f := newAPIFixture(t)
	admin := f.authenticateAs(t, "sub-admin", "admin", "admin")
	alice := f.authenticateAs(t, rhAlice, "alice")
	for _, c := range []struct {
		method, path string
		cookie       *http.Cookie
	}{
		{http.MethodGet, "/api/radius", admin},
		{http.MethodGet, "/api/accounts/" + rhBob + "/network", admin},
		{http.MethodGet, "/api/me/network", alice},
		{http.MethodDelete, "/api/me/network/certificates/alice-phone", alice},
	} {
		w := rhDo(f.handler, c.method, c.path, "", c.cookie)
		e := coded(t, w)
		if w.Code != http.StatusServiceUnavailable || e.Code != codeIdentityNotReady || e.Error != "RADIUS can't be read right now. Try again." ||
			!rhLogged(f, e.CorrelationID, "cause", "unwired") {
			t.Errorf("%s %s: %d %+v", c.method, c.path, w.Code, e)
		}
	}
	f.srv.SetRadiusStatus(fakeStatus{err: errors.New("radius: read the state: database is locked")})
	w := rhDo(f.handler, http.MethodGet, "/api/radius", "", admin)
	e := coded(t, w)
	if w.Code != http.StatusServiceUnavailable || !rhLogged(f, e.CorrelationID, "cause", "read") ||
		!rhLoggedAt(f, e.CorrelationID, slog.LevelError, "err", "radius: read the state: database is locked") {
		t.Errorf("store failure: %d %+v", w.Code, e)
	}
	reads := newFakeReads()
	reads.err = errors.New("read /admin/realms/rasputin/users/" + rhBob + ": 500")
	f.srv.SetNetworkReads(reads)
	for _, c := range []struct {
		path   string
		cookie *http.Cookie
	}{{"/api/accounts/" + rhBob + "/network", admin}, {"/api/me/network", alice}} {
		w := rhDo(f.handler, http.MethodGet, c.path, "", c.cookie)
		e := coded(t, w)
		if w.Code != http.StatusServiceUnavailable || !rhLogged(f, e.CorrelationID, "cause", "read") {
			t.Errorf("%s: %d %+v", c.path, w.Code, e)
		}
		for _, r := range rhRecords(f, e.CorrelationID) {
			var leaked bool
			r.Attrs(func(a slog.Attr) bool {
				leaked = leaked || a.Key == "err" || strings.Contains(a.Value.String(), "/admin/realms")
				return true
			})
			if leaked {
				t.Errorf("%s: a record carries the identity error", c.path)
			}
		}
	}

	// A refused submit on DELETE goes through writeSubmitError: the runner's
	// refusal keeps its code and sentence, a check that could not finish is
	// job_check_failed, and anything else is the plain 500 (F-1047-25). The
	// request carries a body, and no record holds it.
	const bodyMark = "identitytest-request-body-1047"
	reads = newFakeReads()
	f.srv.SetNetworkReads(reads)
	reads.submit = fmt.Errorf("radius: submit %s: %w", accounts.KindRevokeDeviceCertificate,
		&authz.KindRefusal{Code: "not_permitted", Sentence: "You can't revoke that Wi-Fi certificate."})
	w = rhDo(f.handler, http.MethodDelete, "/api/me/network/certificates/alice-phone", `{"note":"`+bodyMark+`"}`, alice)
	wantRefused(t, "DELETE, the runner refused", w, "job_not_permitted")
	if e := coded(t, w); e.Error != "You can't revoke that Wi-Fi certificate." ||
		!rhLoggedAt(f, e.CorrelationID, slog.LevelWarn, "kind", accounts.KindRevokeDeviceCertificate) {
		t.Errorf("DELETE, the runner refused: %+v", e)
	}
	reads.submit = fmt.Errorf("radius: submit %s: %w", accounts.KindRevokeDeviceCertificate, authz.ErrCheckFailed)
	w = rhDo(f.handler, http.MethodDelete, "/api/me/network/certificates/alice-phone", `{"note":"`+bodyMark+`"}`, alice)
	if e := coded(t, w); w.Code != http.StatusInternalServerError || e.Code != codeJobCheckFailed ||
		e.Error != "The job couldn't be checked, so it wasn't started." || !rhLoggedAt(f, e.CorrelationID, slog.LevelError, "kind", accounts.KindRevokeDeviceCertificate) {
		t.Errorf("DELETE, the check failed: %d %+v", w.Code, e)
	}
	f.logs.mu.Lock()
	defer f.logs.mu.Unlock()
	for _, r := range f.logs.recs {
		leaked := strings.Contains(r.Message, bodyMark)
		r.Attrs(func(a slog.Attr) bool {
			leaked = leaked || strings.Contains(a.Value.String(), bodyMark)
			return true
		})
		if leaked {
			t.Errorf("a record logs the request body: %q", r.Message)
		}
	}
}

// rhRecords are the captured records with correlation_id id.
func rhRecords(f *apiFixture, id string) []slog.Record {
	f.logs.mu.Lock()
	defer f.logs.mu.Unlock()
	var out []slog.Record
	for _, r := range f.logs.recs {
		r.Attrs(func(a slog.Attr) bool {
			if a.Key == "correlation_id" && a.Value.String() == id {
				out = append(out, r)
				return false
			}
			return true
		})
	}
	return out
}

// rhLogged reports whether a record under id carries key=value.
func rhLogged(f *apiFixture, id, key, value string) bool {
	return rhLoggedAt(f, id, slog.LevelDebug, key, value)
}

// rhLoggedAt reports whether a record at level or above under id carries
// key=value.
func rhLoggedAt(f *apiFixture, id string, level slog.Level, key, value string) bool {
	for _, r := range rhRecords(f, id) {
		if r.Level < level {
			continue
		}
		found := false
		r.Attrs(func(a slog.Attr) bool {
			found = found || (a.Key == key && a.Value.String() == value)
			return !found
		})
		if found {
			return true
		}
	}
	return false
}
