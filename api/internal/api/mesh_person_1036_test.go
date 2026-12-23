package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/auth"
	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/api/internal/mesh"
)

// A person's own private-network devices (geekdojo/geekdojo-brain#1036,
// Identity 8.2), over the real mesh service, owner check and account
// requests; only Headscale and the job runner are fakes.

const devIssuer = "https://sso-home1.local/realms/rasputin"

var devNow = time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)

// countingDevices counts what reaches the service, and records whose devices
// were read.
type countingDevices struct {
	*mesh.Service
	read []string
}

func (c *countingDevices) DevicesOf(ctx context.Context, sub string) ([]mesh.PersonDevice, error) {
	c.read = append(c.read, sub)
	return c.Service.DevicesOf(ctx, sub)
}

type countingRequests struct {
	*mesh.DeviceRequests
	subs []string
}

func (c *countingRequests) Request(ctx context.Context, p auth.Principal, accountID, deviceID, token string) (accounts.Answer, error) {
	c.subs = append(c.subs, accountID)
	return c.DeviceRequests.Request(ctx, p, accountID, deviceID, token)
}

type devRig struct {
	f       *apiFixture
	devices *countingDevices
	reqs    *countingRequests
	runner  *specRunner
}

func devNode(id, sub string) mesh.HSNode {
	return mesh.HSNode{ID: id, GivenName: "name-" + id, OwnerID: devIssuer + "/" + sub}
}

// newDevRig wires the routes with issuer: Alice has d-a, Bob d-b, and k-1 is
// joined by key.
func newDevRig(t *testing.T, issuer string) *devRig {
	t.Helper()
	f := newAPIFixture(t)
	f.meshFake.nodes = map[string]mesh.HSNode{"d-a": devNode("d-a", meAlice), "d-b": devNode("d-b", meBob),
		"k-1": {ID: "k-1", User: "tagged-devices", Tags: []string{"tag:user-device"}}}
	svc := mesh.NewService(mesh.Config{LoginServer: "https://home1.local", SignInIssuer: issuer, Now: func() time.Time { return devNow }},
		f.mesh.Store(), f.meshFake, mesh.NewNoopSupervisor())
	kp, err := authz.NewKindPolicy(noAppFacts{})
	if err != nil {
		t.Fatal(err)
	}
	acks, err := accounts.NewAcks(accounts.AcksDeps{Facts: targetFacts{}, Apps: accounts.NoAppSignIns{}})
	if err != nil {
		t.Fatal(err)
	}
	runner := &specRunner{}
	rq, err := accounts.NewRequests(accounts.RequestsDeps{Authorizer: kp, Runner: runner, Held: accounts.NewHeld(), Facts: targetFacts{},
		Credentials: &meUsers{}, Clock: syncedClock{}, Acks: acks, Log: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	dr, err := mesh.NewDeviceRequests(mesh.DeviceRequestsDeps{Devices: svc, Requests: rq})
	if err != nil {
		t.Fatal(err)
	}
	r := &devRig{f: f, devices: &countingDevices{Service: svc}, reqs: &countingRequests{DeviceRequests: dr}, runner: runner}
	f.srv.SetPersonDevices(r.devices, r.reqs)
	return r
}

func (r *devRig) do(method, path, body string, c *http.Cookie) *httptest.ResponseRecorder {
	return (&meRig{f: r.f}).do(method, path, body, c)
}

func listed(t *testing.T, w *httptest.ResponseRecorder) []mesh.PersonDevice {
	t.Helper()
	var ds []mesh.PersonDevice
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &ds) != nil || ds == nil {
		t.Fatalf("list: %d %s", w.Code, w.Body.String())
	}
	return ds
}

func listedIDs(t *testing.T, w *httptest.ResponseRecorder) []string {
	t.Helper()
	out := []string{}
	for _, d := range listed(t, w) {
		out = append(out, d.ID)
	}
	slices.Sort(out)
	return out
}

// confirmThenJob removes a device through do: 409 with the sentence and a
// token, then 202 with the job, submitted for account by by.
func (r *devRig) confirmThenJob(t *testing.T, what, account, by, device string, do func(body string) *httptest.ResponseRecorder) {
	t.Helper()
	before := len(r.runner.all())
	w := do("{}")
	var ack confirmNeededBody
	if w.Code != http.StatusConflict || json.Unmarshal(w.Body.Bytes(), &ack) != nil || ack.Code != "confirm_needed" || ack.StateToken == "" ||
		ack.Error != "This removes the device from the private network. To use it there again, sign in on it again." {
		t.Fatalf("%s, no token: %d %s", what, w.Code, w.Body.String())
	}
	if n := len(r.runner.all()); n != before {
		t.Fatalf("%s: a job was submitted before the confirmation", what)
	}
	w = do(`{"stateToken":"` + ack.StateToken + `"}`)
	if w.Code != http.StatusAccepted || !strings.Contains(w.Body.String(), "job-1") {
		t.Fatalf("%s, with the token: %d %s", what, w.Code, w.Body.String())
	}
	subs := r.runner.all()
	last := subs[len(subs)-1]
	if len(subs) != before+1 || last.kind != accounts.KindRemoveMeshDevice || !strings.Contains(last.by, by) ||
		last.spec["accountId"] != account || last.spec["deviceId"] != device {
		t.Errorf("%s submitted %+v", what, subs)
	}
}

// sameRefusal decodes two refusals and fails unless they are the same but
// for the correlation id, with status and code.
func sameRefusal(t *testing.T, status int, code string, a, b *httptest.ResponseRecorder) {
	t.Helper()
	ea, eb := coded(t, a), coded(t, b)
	if a.Code != status || b.Code != status || ea.Code != code || ea.Error == "" || ea.CorrelationID == eb.CorrelationID {
		t.Errorf("%d %+v and %d %+v, want %d %s", a.Code, ea, b.Code, eb, status, code)
	}
	ea.CorrelationID, eb.CorrelationID = "", ""
	if ea != eb {
		t.Errorf("a missing device answers %+v and another's %+v", ea, eb)
	}
}

// TC-1036-18: the self routes reach only the caller's own devices.
func probeMyDevicesIDOR(t *testing.T) {
	r := newDevRig(t, devIssuer)
	alice := r.f.authenticateAs(t, meAlice, "alice-name")
	for _, path := range []string{"/api/me/devices", "/api/me/devices?accountId=" + meBob + "&sub=" + meBob} {
		if got := listedIDs(t, r.do(http.MethodGet, path, `{"accountId":"`+meBob+`"}`, alice)); !slices.Equal(got, []string{"d-a"}) {
			t.Errorf("%s: %v", path, got)
		}
	}
	if !slices.Equal(r.devices.read, []string{meAlice, meAlice}) {
		t.Errorf("read the devices of %v", r.devices.read)
	}
	if w := r.do(http.MethodGet, "/api/me/devices", "", nil); w.Code != http.StatusUnauthorized {
		t.Errorf("no session: %d", w.Code)
	}
}

func probeRemoveMyDeviceIDOR(t *testing.T) {
	r := newDevRig(t, devIssuer)
	alice := r.f.authenticateAs(t, meAlice, "alice-name")
	del := func(id, body string) *httptest.ResponseRecorder {
		return r.do(http.MethodDelete, "/api/me/devices/"+id, body, alice)
	}
	sameRefusal(t, http.StatusForbidden, "not_your_device", del("gone", ""), del("d-b", ""))
	if e := coded(t, del("k-1", "")); e.Error != "That device isn't on your account. Reload the page to see your devices." {
		t.Errorf("a device joined by key: %+v", e)
	}
	if w := r.do(http.MethodDelete, "/api/me/devices/d-b?accountId="+meBob, "", alice); w.Code != http.StatusForbidden {
		t.Errorf("Bob named in the query: %d", w.Code)
	}
	for _, body := range []string{`{"accountId":"` + meBob + `"}`, `{"stateToken":7}`, `{`} {
		if w := del("d-a", body); w.Code != http.StatusBadRequest || coded(t, w).Code != "invalid_request" {
			t.Errorf("%s: %d %s", body, w.Code, w.Body.String())
		}
	}
	if w := r.do(http.MethodDelete, "/api/me/devices/d-a", "", nil); w.Code != http.StatusUnauthorized {
		t.Errorf("no session: %d", w.Code)
	}
	if n := len(r.runner.all()); n != 0 {
		t.Fatalf("%d jobs", n)
	}
	r.confirmThenJob(t, "Alice's own", meAlice, meAlice, "d-a", func(body string) *httptest.ResponseRecorder { return del("d-a", body) })
	for _, sub := range r.reqs.subs {
		if sub != meAlice {
			t.Errorf("a removal was asked for %s", sub)
		}
	}
	refused := 0
	r.f.logs.mu.Lock()
	defer r.f.logs.mu.Unlock()
	for _, rec := range r.f.logs.recs {
		if a := attrs(rec); a["event"] == "mesh.device_refused" && a["sub"] == meAlice {
			refused++
		}
	}
	if refused != 4 {
		t.Errorf("%d mesh.device_refused records, want one for each of the 4 refusals", refused)
	}
}

func probeMeshClientIDOR(t *testing.T) {
	r := newDevRig(t, devIssuer)
	alice := r.f.authenticateAs(t, meAlice, "alice-name")
	w := r.do(http.MethodGet, "/api/mesh/client?accountId="+meBob, "", alice)
	if w.Code != http.StatusOK || strings.Contains(w.Body.String(), meAlice) || strings.Contains(w.Body.String(), meBob) || len(r.devices.read) != 0 {
		t.Errorf("%d %s, read %v", w.Code, w.Body.String(), r.devices.read)
	}
	if w := r.do(http.MethodGet, "/api/mesh/client", "", nil); w.Code != http.StatusUnauthorized {
		t.Errorf("no session: %d", w.Code)
	}
}

func TestPersonDevices_SelfRoutes_TC1036_18(t *testing.T) {
	t.Run("list", probeMyDevicesIDOR)
	t.Run("remove", probeRemoveMyDeviceIDOR)
	t.Run("client", probeMeshClientIDOR)
}

// TC-1036-19: the account routes need iam, and answer a missing device and
// another account's the same.
func TestPersonDevices_AccountRoutes_TC1036_19(t *testing.T) {
	r := newDevRig(t, devIssuer)
	for name, c := range map[string]*http.Cookie{
		"no role": r.f.authenticateAs(t, meAlice, "alice-name"),
		"viewer":  r.f.authenticateAs(t, "sub-viewer", "viewer", "viewer"),
	} {
		for _, m := range [][2]string{{http.MethodGet, "/api/accounts/" + meBob + "/devices"}, {http.MethodDelete, "/api/accounts/" + meBob + "/devices/d-b"}} {
			if w := r.do(m[0], m[1], "", c); w.Code != http.StatusForbidden {
				t.Errorf("%s: %s %s: %d", name, m[0], m[1], w.Code)
			}
		}
	}
	if len(r.devices.read) != 0 || len(r.reqs.subs) != 0 {
		t.Errorf("the service was called without iam: %v %v", r.devices.read, r.reqs.subs)
	}
	const adminSub = "sub-admin-1036"
	r.f.meshFake.nodes["d-c"] = devNode("d-c", adminSub)
	admin := r.f.authenticateAs(t, adminSub, "admin-name", "admin")
	if got := listedIDs(t, r.do(http.MethodGet, "/api/accounts/"+meBob+"/devices", "", admin)); !slices.Equal(got, []string{"d-b"}) {
		t.Errorf("Bob's devices: %v", got)
	}
	del := func(sub, id string) func(string) *httptest.ResponseRecorder {
		return func(body string) *httptest.ResponseRecorder {
			return r.do(http.MethodDelete, "/api/accounts/"+sub+"/devices/"+id, body, admin)
		}
	}
	sameRefusal(t, http.StatusNotFound, "device_not_found", del(meBob, "gone")(""), del(meBob, "d-a")(""))
	if n := len(r.runner.all()); n != 0 {
		t.Fatalf("%d jobs", n)
	}
	r.confirmThenJob(t, "Bob's", meBob, adminSub, "d-b", del(meBob, "d-b"))
	r.confirmThenJob(t, "the administrator's own", adminSub, adminSub, "d-c", del(adminSub, "d-c"))
}

// TC-1036-17 (the route's half): POST /api/jobs refuses the kind.
func TestJobs_RefusesDeviceRemoval_TC1036_17(t *testing.T) {
	r := newDevRig(t, devIssuer)
	admin := r.f.authenticateAs(t, "sub-admin-1036", "admin-name", "admin")
	w := postJSON(r.f, "/api/jobs", `{"kind":"accounts.remove_mesh_device","spec":{"accountId":"`+meBob+`","deviceId":"d-b"}}`, admin)
	if w.Code != http.StatusBadRequest || coded(t, w).Code != codeAccountChangeRoute || r.f.jobCount(t) != 0 {
		t.Errorf("%d %s", w.Code, w.Body.String())
	}
}

// coordinatorErrs is what the real client returns for each way a coordinator
// can fail to list, by the class its record carries. Each text that could
// hold a key, a name or an email holds SENTINEL.
func coordinatorErrs(t *testing.T) map[string]error {
	t.Helper()
	answer := func(status int) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "SENTINEL alice@example.test", status)
		})
	}
	list := func(url string, refresh func(context.Context) (string, error)) error {
		c, err := mesh.NewRealClient(mesh.RealClientConfig{BaseURL: url, APIKey: "SENTINEL-key", RefreshAPIKey: refresh})
		if err != nil {
			t.Fatal(err)
		}
		_, err = c.ListNodes(t.Context())
		return err
	}
	rejects, broken, untrusted := httptest.NewServer(answer(401)), httptest.NewServer(answer(500)), httptest.NewUnstartedServer(answer(200))
	untrusted.Config.ErrorLog = slog.NewLogLogger(slog.DiscardHandler, slog.LevelError)
	untrusted.StartTLS()
	gone := httptest.NewServer(answer(200))
	gone.Close()
	t.Cleanup(rejects.Close)
	t.Cleanup(broken.Close)
	t.Cleanup(untrusted.Close)
	_, notConfigured := mesh.NewUnavailableClient("SENTINEL").ListNodes(t.Context())
	return map[string]error{
		"connect":      list(gone.URL, nil),
		"tls":          list(untrusted.URL, nil),
		"key_rejected": list(rejects.URL, nil),
		"key_rejected, not replaced": list(rejects.URL, func(context.Context) (string, error) {
			return "", errors.New("docker exec: exit status 1 (output: SENTINEL-key)")
		}),
		"http_500":       list(broken.URL, nil),
		"not_ready":      mesh.ErrMeshNotReady,
		"not_configured": notConfigured,
		"transport":      errors.New("SENTINEL"),
	}
}

// TC-1036-20: a coordinator that can't be listed is its own 503 on every
// route, with none of its text, and one record under the answer's correlation
// id says which way it failed (F-1036-06); no sign-in joins is an empty list,
// and a sentence for the client values; nothing installed is 503.
func TestPersonDevices_CoordinatorAndSetup_TC1036_20(t *testing.T) {
	routes := [][2]string{{http.MethodGet, "/api/me/devices"}, {http.MethodDelete, "/api/me/devices/d-a"},
		{http.MethodGet, "/api/accounts/" + meBob + "/devices"}, {http.MethodDelete, "/api/accounts/" + meBob + "/devices/d-b"}}
	r := newDevRig(t, devIssuer)
	admin := r.f.authenticateAs(t, meAlice, "alice-name", "admin")
	for name, listErr := range coordinatorErrs(t) {
		class, _, _ := strings.Cut(name, ",")
		r.f.meshFake.listErr = listErr
		for _, m := range routes {
			w := r.do(m[0], m[1], "", admin)
			e := coded(t, w)
			if w.Code != http.StatusServiceUnavailable || e.Code != "mesh_coordinator_unavailable" ||
				e.Error != "The private network isn't answering right now. Try again in a moment." ||
				strings.Contains(w.Body.String(), "SENTINEL") || strings.Contains(w.Body.String(), class) {
				t.Errorf("%s, %v: %d %s", name, m, w.Code, w.Body.String())
			}
			recs := r.f.logs.withAttr("correlation_id", e.CorrelationID)
			if len(recs) != 1 {
				t.Fatalf("%s, %v: %d records under the correlation id, want 1", name, m, len(recs))
			}
			a := attrs(recs[0])
			if a["error_class"] != class || a["cause"] != "list" || a["code"] != "mesh_coordinator_unavailable" {
				t.Errorf("%s, %v: record %v, want error_class %s", name, m, a, class)
			}
			if text := fmt.Sprint(recs[0].Message, a); strings.Contains(text, "SENTINEL") || strings.Contains(text, "alice") {
				t.Errorf("%s, %v: the record carries upstream text: %s", name, m, text)
			}
		}
	}

	off := newDevRig(t, "")
	admin = off.f.authenticateAs(t, meAlice, "alice-name", "admin")
	for _, p := range []string{"/api/me/devices", "/api/accounts/" + meBob + "/devices"} {
		if w := off.do(http.MethodGet, p, "", admin); len(listed(t, w)) != 0 {
			t.Errorf("%s with no sign-in joins: %s", p, w.Body.String())
		}
	}
	w := off.do(http.MethodGet, "/api/mesh/client", "", admin)
	if e := coded(t, w); w.Code != http.StatusServiceUnavailable || e.Error != "Adding devices by signing in isn't set up on this Rasputin." {
		t.Errorf("the client values: %d %+v", w.Code, e)
	}

	f := newAPIFixture(t)
	admin = f.authenticateAs(t, meAlice, "alice-name", "admin")
	for _, m := range append(routes, [2]string{http.MethodGet, "/api/mesh/client"}) {
		if w := (&meRig{f: f}).do(m[0], m[1], "", admin); w.Code != http.StatusServiceUnavailable || coded(t, w).Code != codeIdentityNotReady {
			t.Errorf("%v, not installed: %d %s", m, w.Code, w.Body.String())
		}
	}
}

// TC-1036-21: the five served values, and no more, for cluster id home1.
func TestMeshClient_Values_TC1036_21(t *testing.T) {
	r := newDevRig(t, devIssuer)
	w := r.do(http.MethodGet, "/api/mesh/client", "", r.f.authenticateAs(t, meAlice, "alice-name"))
	var got, want any
	const body = `{"name":"Tailscale",
		"install":"curl -fsSL https://tailscale.com/install.sh | sh && sudo tailscale up --login-server=https://home1.local",
		"server":"https://home1.local",
		"signIn":{"windows":"tailscale login --login-server=https://home1.local",
			"mac":"/Applications/Tailscale.app/Contents/MacOS/Tailscale login --login-server=https://home1.local"}}`
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &got) != nil || json.Unmarshal([]byte(body), &want) != nil {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	g, _ := json.Marshal(got)
	x, _ := json.Marshal(want)
	if string(g) != string(x) {
		t.Errorf("served %s\nwant %s", g, x)
	}
}

// TC-1036-22: at the app door each of two people lists and removes only
// their own device, and the account-list routes are not served.
func TestPersonDevices_AppDoor_TC1036_22(t *testing.T) {
	r := newDevRig(t, devIssuer)
	h := accountMuxOn(t, r.f)
	send := func(method, path, body string, c *http.Cookie) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "https://"+accountHost+path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(c)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w
	}
	people := []struct{ sub, own, others string }{{meAlice, "d-a", "d-b"}, {meBob, "d-b", "d-a"}}
	for _, p := range people {
		c := r.f.accountSession(t, p.sub)
		if got := listedIDs(t, send(http.MethodGet, "/api/me/devices", "", c)); !slices.Equal(got, []string{p.own}) {
			t.Errorf("%s lists %v", p.sub, got)
		}
		before := len(r.runner.all())
		if w := send(http.MethodDelete, "/api/me/devices/"+p.others, "{}", c); w.Code != http.StatusForbidden || coded(t, w).Code != "not_your_device" {
			t.Errorf("%s removes the other's: %d %s", p.sub, w.Code, w.Body.String())
		}
		if n := len(r.runner.all()); n != before {
			t.Errorf("%s: a job for the other's device", p.sub)
		}
		r.confirmThenJob(t, p.sub, p.sub, p.sub, p.own, func(body string) *httptest.ResponseRecorder {
			return send(http.MethodDelete, "/api/me/devices/"+p.own, body, c)
		})
		if w := send(http.MethodGet, "/api/mesh/client", "", c); w.Code != http.StatusOK {
			t.Errorf("the client values: %d", w.Code)
		}
		for _, m := range [][2]string{{http.MethodGet, "/api/accounts/" + p.sub + "/devices"}, {http.MethodDelete, "/api/accounts/" + p.sub + "/devices/" + p.own}} {
			if w := send(m[0], m[1], "{}", c); w.Code != http.StatusNotFound {
				t.Errorf("%s %s at the app door: %d, want 404", m[0], m[1], w.Code)
			}
		}
	}
}

// TC-1036-27 (the api half): signedOut in both lists.
func TestPersonDevices_SignedOut_TC1036_27(t *testing.T) {
	r := newDevRig(t, devIssuer)
	for id, expiry := range map[string]time.Time{"e-past": devNow.Add(-time.Second), "e-future": devNow.Add(time.Second)} {
		n := devNode(id, meAlice)
		n.Expiry = expiry
		r.f.meshFake.nodes[id] = n
	}
	admin := r.f.authenticateAs(t, meAlice, "alice-name", "admin")
	for _, p := range []string{"/api/me/devices", "/api/accounts/" + meAlice + "/devices"} {
		w := r.do(http.MethodGet, p, "", admin)
		if ds := listed(t, w); len(ds) != 3 || strings.Count(w.Body.String(), `"signedOut":`) != 3 {
			t.Fatalf("%s: %s", p, w.Body.String())
		} else {
			for _, d := range ds {
				if d.SignedOut != (d.ID == "e-past") {
					t.Errorf("%s: %s signedOut %v", p, d.ID, d.SignedOut)
				}
			}
		}
	}
}
