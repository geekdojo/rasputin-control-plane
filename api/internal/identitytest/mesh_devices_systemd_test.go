package identitytest

// TC-1036-01 to -07 and -33 to -35 (geekdojo/geekdojo-brain#1036, Identity
// 8.2; TS-24 and IA-F5): a device joined by signing in belongs to the person
// who signed in, who sees and removes it, and loses it when their access
// ends, as does a join they had not confirmed yet. They run
// inside TestIdentitySystemd_MeshPortlessJoin, on its Headscale, its identity
// service and its clients.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/chromedp"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/auth"
	"github.com/geekdojo/rasputin-control-plane/api/internal/doors"
	idclient "github.com/geekdojo/rasputin-control-plane/api/internal/identity/client"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identitytest/signin"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/mesh"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

const (
	// meshSecondUser is the second person, who joins a device of their own.
	meshSecondUser = "mesh-signin-second"
	// owedExpiryAlert is the warning up while an ended access's devices are
	// not all signed out.
	owedExpiryAlert = "mesh-device-expiry-owed"
)

// hsDevice is one `headscale nodes list -o json` entry: its id, name,
// addresses and expiry.
type hsDevice struct {
	ID          uint64   `json:"id"`
	GivenName   string   `json:"given_name"`
	IPAddresses []string `json:"ip_addresses"`
	Expiry      *struct {
		Seconds int64 `json:"seconds"`
	} `json:"expiry"`
}

// hsDevices is the api's Headscale's nodes by given name.
func (p *portless) hsDevices() map[string]hsDevice {
	p.t.Helper()
	var ns []hsDevice
	if err := json.Unmarshal([]byte(p.mustDocker("exec", p.hs, "headscale", "nodes", "list", "-o", "json")), &ns); err != nil {
		p.t.Fatalf("nodes list: %v", err)
	}
	out := map[string]hsDevice{}
	for _, n := range ns {
		out[n.GivenName] = n
	}
	return out
}

// deviceID is the id, as the api names it, of the node named name.
func (p *portless) deviceID(name string) string {
	p.t.Helper()
	n, ok := p.hsDevices()[name]
	if !ok {
		p.t.Fatalf("Headscale lists no node named %s", name)
	}
	return strconv.FormatUint(n.ID, 10)
}

// awaitState waits on the fact that client c reports state.
func (p *portless) awaitState(ctx context.Context, s *consoleStack, what, c, state string) {
	p.t.Helper()
	p.await(ctx, s, what, func() (bool, string) {
		st := p.status(c).BackendState
		return st == state, st
	})
}

// started is when the coordinator's process last started, from docker.
func (p *portless) started() string {
	p.t.Helper()
	return p.mustDocker("inspect", "--type", "container", "--format", "{{.State.StartedAt}}", p.hs)
}

// expired reports whether n's registration has ended.
func (n hsDevice) expired() bool {
	return n.Expiry != nil && n.Expiry.Seconds > 0 && !time.Unix(n.Expiry.Seconds, 0).After(time.Now())
}

// removalJobs counts the device removal Jobs ever created.
func (p *portless) removalJobs(s *consoleStack) int {
	p.t.Helper()
	if p.db == nil {
		p.db = openRO(p.t, filepath.Join(s.dataDir, "rasputin.db"))
	}
	var n int
	if err := p.db.QueryRowContext(p.ctx, `SELECT COUNT(*) FROM jobs WHERE kind = ?`, accounts.KindRemoveMeshDevice).Scan(&n); err != nil {
		p.t.Fatal(err)
	}
	return n
}

// deviceRig is what TC-1036-01 to -07 and -33 to -35 run on.
type deviceRig struct {
	p     *portless
	s     *consoleStack
	ctx   context.Context
	admin consoleClient // an administrator's console session
	by    string        // that administrator's account id
	// a, b, d are the clients joined by key; c and h the first person's.
	a, b, c, d, h string
	first         string // the first person's account id
	firstPw       secret.Value
	users         *accounts.Users
	session       *idclient.Session // the identity service's Admin API
}

// accountClient signs name in at the app door from the loopback source from
// and returns a client holding the account session.
func (r *deviceRig) accountClient(door doors.Door, from, name string, pw secret.Value) consoleClient {
	t := r.p.t
	t.Helper()
	origin := "https://" + door.Host
	src := netip.MustParseAddr(from)
	jar, pages, err := signin.ConsoleSignIn(r.ctx, signin.Console{Origin: origin, Transport: r.s.clientFrom(src, nil).Transport,
		Logger: r.s.cfg.Logger, Landing: auth.AccountPath}, name, pw)
	if err != nil {
		t.Fatalf("%s's sign-in at the app door (pages %v): %v", name, pages, err)
	}
	return consoleClient{c: r.s.clientFrom(src, jar), base: origin + "/"}
}

// confirmed sends method path with body twice, the second time with the
// token the first's 409 gave, and returns the 202's Job id and the 409's
// sentence.
func (r *deviceRig) confirmed(what string, c consoleClient, method, path string, body map[string]any) (job, sentence string) {
	t := r.p.t
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	status, b := c.call(t, method, path, string(raw))
	t.Logf("%s: %s /%s = %d %s", what, method, path, status, b)
	var conf struct {
		Error      string `json:"error"`
		Code       string `json:"code"`
		StateToken string `json:"stateToken"`
	}
	if status != http.StatusConflict || json.Unmarshal(b, &conf) != nil || conf.Code != "confirm_needed" || conf.StateToken == "" {
		t.Fatalf("%s without a token: %d %s, want 409 confirm_needed", what, status, b)
	}
	body["stateToken"] = conf.StateToken
	if raw, err = json.Marshal(body); err != nil {
		t.Fatal(err)
	}
	status, b = c.call(t, method, path, string(raw))
	t.Logf("%s, confirmed: %d %s", what, status, b)
	var acc struct {
		Job string `json:"job"`
	}
	if status != http.StatusAccepted || json.Unmarshal(b, &acc) != nil || acc.Job == "" {
		t.Fatalf("%s with its token: %d %s, want 202 with a job", what, status, b)
	}
	return acc.Job, conf.Error
}

// succeeded waits for the Job id to succeed, and returns it and its steps by
// name.
func (r *deviceRig) succeeded(what, id string) (jobs.Job, map[string]jobs.JobStep) {
	t := r.p.t
	t.Helper()
	var j jobs.Job
	r.p.await(r.ctx, r.s, what+": the Job succeeded", func() (bool, string) {
		status, b := r.admin.call(t, http.MethodGet, "api/jobs/"+id, "")
		if status != http.StatusOK || json.Unmarshal(b, &j) != nil {
			return false, fmt.Sprintf("GET /api/jobs/%s = %d", id, status)
		}
		if j.Status == jobs.StatusFailed || j.Status == jobs.StatusCancelled {
			t.Fatalf("%s: the Job %s: %q", what, j.Status, j.Error)
		}
		return j.Status == jobs.StatusSucceeded, "the Job is " + string(j.Status)
	})
	status, b := r.admin.call(t, http.MethodGet, "api/jobs/"+id+"/steps", "")
	var list []jobs.JobStep
	if status != http.StatusOK || json.Unmarshal(b, &list) != nil {
		t.Fatalf("%s: the Job's steps: %d %s", what, status, b)
	}
	t.Logf("%s: the Job's steps: %s", what, b)
	steps := map[string]jobs.JobStep{}
	for _, st := range list {
		steps[st.Name] = st
	}
	return j, steps
}

// revoke submits the account change kind for sub as the administrator,
// confirms it, and returns the Job's id and its devices step's outcome once
// the Job succeeded, with every step in later run.
func (r *deviceRig) revoke(what, kind, sub string, later ...string) (string, accounts.Outcome) {
	t := r.p.t
	t.Helper()
	job, _ := r.confirmed(what, r.admin, http.MethodPost, "api/accounts/jobs",
		map[string]any{"kind": kind, "spec": map[string]string{"accountId": sub}})
	_, steps := r.succeeded(what, job)
	for _, name := range later {
		if st, ok := steps[name]; !ok || st.Status != jobs.StepSucceeded {
			t.Errorf("%s: the step %s after devices is %+v, want succeeded", what, name, st)
		}
	}
	var out accounts.Outcome
	if err := json.Unmarshal(steps[accounts.StepDevices].Result, &out); err != nil {
		t.Fatalf("%s: the devices step's result %s: %v", what, steps[accounts.StepDevices].Result, err)
	}
	return job, out
}

// revokeRestarting is revoke with the coordinator up: it restarts once
// within the Job, for the ended access, and nothing is left owed.
func (r *deviceRig) revokeRestarting(what, kind, sub string, later ...string) accounts.Outcome {
	t := r.p.t
	t.Helper()
	before := r.p.started()
	job, out := r.revoke(what, kind, sub, later...)
	after := r.p.started()
	t.Logf("%s: the coordinator started at %s before the Job and %s after", what, before, after)
	if after == before {
		t.Errorf("%s: the coordinator did not restart", what)
	}
	all := r.s.logLines("event=mesh.config_restart", "job_id="+job)
	if ended := r.s.logLines("event=mesh.config_restart", "job_id="+job, "an account's access ended"); len(all) != 1 || len(ended) != 1 {
		t.Errorf("%s: the Job's restarts are %q, want one, for the ended access", what, all)
	}
	if ids := alertIDs(t, r.admin); slices.Contains(ids, owedExpiryAlert) {
		t.Errorf("%s: the alerts are %v after the Job, want no %s", what, ids, owedExpiryAlert)
	}
	return out
}

// heldJoin is a client whose person has signed in and is at Headscale's
// confirmation page, with its button not pressed.
type heldJoin struct {
	name, c string
	tb      *tab
	path    string // the confirmation page's path, which its form posts to
	form    url.Values
	cookies []*http.Cookie
}

// hold signs the second person in on a new client named name and stops at
// the confirmation page, reading the token and the cookie its button sends.
func (r *deviceRig) hold(bctx context.Context, name string, pw secret.Value) heldJoin {
	p := r.p
	t := p.t
	t.Helper()
	h := heldJoin{name: name, c: p.client(name), form: url.Values{}}
	h.tb, _, _ = p.browserToConfirm(bctx, p.startJoin(r.ctx, r.s, h.c, "https://"+consoleCID+".local", name), meshSecondUser, pw)
	h.path = evalT[string](h.tb, `new URL(document.querySelector('form[method="POST"]').action).pathname`)
	for k, v := range evalT[map[string]string](h.tb, `Object.fromEntries(new FormData(document.querySelector('form[method="POST"]')))`) {
		h.form.Set(k, v)
	}
	cctx, cancel := context.WithTimeout(h.tb.ctx, stepTimeout)
	defer cancel()
	res, err := chromedp.Call(cctx, network.GetCookies, network.GetCookiesParams{URLs: []string{"https://" + consoleCID + ".local" + h.path}})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range res.Cookies {
		h.cookies = append(h.cookies, &http.Cookie{Name: c.Name, Value: c.Value})
	}
	if len(h.form) == 0 || len(h.cookies) == 0 {
		t.Fatalf("client %s's confirmation page holds %d form values and %d cookies, want its token in both", name, len(h.form), len(h.cookies))
	}
	return h
}

// checkGone confirms h at Headscale's own listener and then with the page's
// button: each answers 410, and no device joins.
func (r *deviceRig) checkGone(what string, h heldJoin) {
	p := r.p
	t := p.t
	t.Helper()
	req, err := http.NewRequestWithContext(r.ctx, http.MethodPost, "https://"+portlessListen+h.path, strings.NewReader(h.form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for _, c := range h.cookies {
		req.AddCookie(c)
	}
	resp, err := p.meshClient(r.s).Do(req)
	if err != nil {
		t.Fatalf("%s: confirm at Headscale's own listener: %v", what, err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusGone {
		t.Errorf("%s: confirming at Headscale's own listener answered %d, want 410", what, resp.StatusCode)
	}
	m := h.tb.mark()
	h.tb.submit(chromedp.Click(chromedp.CSS(confirmButton)), "press Confirm registration")
	var pressed int64
	reqs, _ := h.tb.since(m)
	for _, q := range reqs {
		if q.document && q.method == http.MethodPost {
			pressed = q.status
		}
	}
	if pressed != http.StatusGone {
		t.Errorf("%s: the page's button answered %d, want 410", what, pressed)
	}
	t.Logf("%s: confirming client %s answered %d at Headscale's own listener and %d at the console's address", what, h.name, resp.StatusCode, pressed)
	if n, there := p.hsDevices()[h.name]; there {
		t.Errorf("%s: Headscale lists client %s as %+v", what, h.name, n)
	}
	if st := p.status(h.c).BackendState; st == "Running" {
		t.Errorf("%s: client %s is Running", what, h.name)
	}
}

// devices is GET path's device ids, sorted.
func (r *deviceRig) devices(c consoleClient, path string) []string {
	t := r.p.t
	t.Helper()
	status, b := c.call(t, http.MethodGet, path, "")
	t.Logf("GET /%s = %d %s", path, status, b)
	var ds []mesh.PersonDevice
	if status != http.StatusOK || json.Unmarshal(b, &ds) != nil {
		t.Fatalf("GET /%s = %d %s, want 200", path, status, b)
	}
	ids := []string{}
	for _, d := range ds {
		ids = append(ids, d.ID)
	}
	slices.Sort(ids)
	return ids
}

// join joins a new client named name by signing in as the second person.
func (r *deviceRig) join(bctx context.Context, name string, pw secret.Value) string {
	r.p.t.Helper()
	c := r.p.client(name)
	r.p.browserJoin(r.ctx, r.s, bctx, r.p.startJoin(r.ctx, r.s, c, "https://"+consoleCID+".local", name), meshSecondUser, pw)
	r.p.awaitState(r.ctx, r.s, "client "+name+" is Running after its sign-in", c, "Running")
	return c
}

// personDevices runs TC-1036-01, -05, -06, -07, -04 with -33, -34, -35, -02
// and -03: the order their states need.
func (r *deviceRig) personDevices() {
	p, s, ctx := r.p, r.s, r.ctx
	t := p.t
	t.Helper()
	table, err := doors.New(consoleCID)
	if err != nil {
		t.Fatal(err)
	}
	s.awaitFiles(ctx, "the api minted the app door's leaf", filepath.Join(s.dataDir, "tls", doors.AppName, "leaf.pem"))
	keyed := map[string]string{"a": r.a, "b": r.b, "d": r.d}
	before := map[string]tsSelf{}
	hsBefore := p.hsDevices()
	for name, c := range keyed {
		before[name] = p.status(c).Self
	}

	second, secondPw := s.account(t, r.session, meshSecondUser, "")
	defer secondPw.Destroy()
	t.Cleanup(func() {
		// TC-1036-35 deletes the account, so it is usually gone by now.
		_, err := r.session.Admin(context.Background(), http.MethodDelete, "/admin/realms/"+baselineRealm+"/users/"+second, nil, nil)
		var ie *idclient.Error
		if err != nil && (!errors.As(err, &ie) || ie.Status != http.StatusNotFound) {
			t.Errorf("delete the fixture %s: %v", second, err)
		}
	})
	appRole(t, r.session, second, "user")
	if err := r.users.ConfirmEmail(ctx, second); err != nil {
		t.Fatalf("confirm the second person's email: %v", err)
	}
	// A browser of the second person's own.
	bctx := s.browser(ctx, table.App)
	i := r.join(bctx, "i", secondPw)

	// TC-1036-01: each person, at the app door, lists exactly their own.
	mine := r.accountClient(table.App, "127.0.0.21", meshSignInUser, r.firstPw)
	theirs := r.accountClient(table.App, "127.0.0.22", meshSecondUser, secondPw)
	idC, idH, idI := p.deviceID("c"), p.deviceID("h"), p.deviceID("i")
	want := []string{idC, idH}
	slices.Sort(want)
	if got := r.devices(mine, "api/me/devices"); !slices.Equal(got, want) {
		t.Errorf("TC-1036-01: the first person lists %v, want exactly c and h, %v", got, want)
	}
	if got := r.devices(theirs, "api/me/devices"); !slices.Equal(got, []string{idI}) {
		t.Errorf("TC-1036-01: the second person lists %v, want exactly i, %s", got, idI)
	}

	// TC-1036-05: a device joined by key and another person's are both
	// refused at the app door, with no Job.
	for name, id := range map[string]string{"a": p.deviceID("a"), "i": idI} {
		status, b := mine.call(t, http.MethodDelete, "api/me/devices/"+id, "{}")
		t.Logf("TC-1036-05: DELETE %s's id = %d %s", name, status, b)
		var e struct {
			Code string `json:"code"`
		}
		if status != http.StatusForbidden || json.Unmarshal(b, &e) != nil || e.Code != "not_your_device" {
			t.Errorf("TC-1036-05: DELETE of client %s's id answered %d %s, want 403 not_your_device", name, status, b)
		}
	}
	if n := p.removalJobs(s); n != 0 {
		t.Errorf("TC-1036-05: %d removal Jobs, want none", n)
	}
	for name, c := range map[string]string{"a": r.a, "i": i} {
		if st := p.status(c).BackendState; st != "Running" {
			t.Errorf("TC-1036-05: client %s is %s after the refusal, want Running", name, st)
		}
	}

	// TC-1036-06: the first person removes H.
	job, sentence := r.confirmed("TC-1036-06", mine, http.MethodDelete, "api/me/devices/"+idH, map[string]any{})
	if sentence != "This removes the device from the private network. To use it there again, sign in on it again." {
		t.Errorf("TC-1036-06: the confirmation reads %q", sentence)
	}
	r.succeeded("TC-1036-06", job)
	if _, there := p.hsDevices()["h"]; there {
		t.Error("TC-1036-06: Headscale still lists h")
	}
	if st := p.status(r.c).BackendState; st != "Running" {
		t.Errorf("TC-1036-06: client C is %s, want Running", st)
	}

	// TC-1036-07: the first person, with no iam, is refused on the
	// administrator's route; an administrator removes the device by the Job.
	path := "api/accounts/" + url.PathEscape(second) + "/devices/" + idI
	plain := s.consoleClient(s.signInGoAs(ctx, netip.MustParseAddr("127.0.0.23"), meshSignInUser, r.firstPw))
	if status, b := plain.call(t, http.MethodDelete, path, "{}"); status != http.StatusForbidden {
		t.Errorf("TC-1036-07: without iam the DELETE answered %d %s, want 403", status, b)
	}
	if _, there := p.hsDevices()["i"]; !there {
		t.Error("TC-1036-07: the refused DELETE removed the device")
	}
	job, _ = r.confirmed("TC-1036-07", r.admin, http.MethodDelete, path, map[string]any{})
	if j, _ := r.succeeded("TC-1036-07", job); j.Kind != accounts.KindRemoveMeshDevice || !strings.Contains(j.CreatedBy, r.by) {
		t.Errorf("TC-1036-07: the Job is %s by %s, want %s by %s", j.Kind, j.CreatedBy, accounts.KindRemoveMeshDevice, r.by)
	}
	if _, there := p.hsDevices()["i"]; there {
		t.Error("TC-1036-07: Headscale still lists i")
	}

	// TC-1036-04 and -33: the second person joins again, and is at the
	// confirmation page of one more join. Both end with their access, in the
	// same Job.
	j := r.join(bctx, "j", secondPw)
	idJ, jIP := p.deviceID("j"), p.status(j).Self.TailscaleIPs[0]
	p.awaitPeer(ctx, s, r.a, jIP)
	if out := p.cli(r.a, "ping", "--until-direct=false", "-c", "5", "--timeout=10s", jIP); !strings.Contains(out, "pong from j") {
		t.Errorf("TC-1036-04: tailscale ping from A to J before the change: %s", out)
	}
	k := r.hold(bctx, "k", secondPw)
	out := r.revokeRestarting("TC-1036-04", accounts.KindRevokeAccess, second, accounts.StepApps, accounts.StepNetwork, accounts.StepWithdraw)
	if !slices.Equal(out.Targets, []accounts.TargetResult{{Target: idJ, Result: accounts.Delivered}}) {
		t.Errorf("TC-1036-04: the devices step recorded %+v, want %s delivered", out, idJ)
	}
	p.awaitState(ctx, s, "TC-1036-04: client J needs a sign-in", j, "NeedsLogin")
	pong, err := p.docker("exec", r.a, "tailscale", "--socket="+tsSocket, "ping", "--until-direct=false", "-c", "2", "--timeout=5s", jIP)
	t.Logf("TC-1036-04: tailscale ping from A to J after the change: %v: %s", err, pong)
	if strings.Contains(pong, "pong from") {
		t.Errorf("TC-1036-04: client J still answers A: %s", pong)
	}

	r.checkGone("TC-1036-33", k)

	// TC-1036-34: the same for a disabled account, the coordinator up.
	if err := r.users.SetAppRole(ctx, second, accounts.AppUser); err != nil {
		t.Fatalf("give the second person access again: %v", err)
	}
	l := r.hold(bctx, "l", secondPw)
	r.revokeRestarting("TC-1036-34", accounts.KindDisable, second, accounts.StepApps, accounts.StepNetwork)
	r.checkGone("TC-1036-34", l)

	// TC-1036-35: the same for a deleted one, whose earlier device stays
	// listed, signed out.
	if err := r.users.SetEnabled(ctx, second, true); err != nil {
		t.Fatalf("enable the second person again: %v", err)
	}
	m := r.hold(bctx, "m", secondPw)
	r.revokeRestarting("TC-1036-35", accounts.KindDelete, second, accounts.StepApps, accounts.StepNetwork, accounts.StepWithdraw)
	r.checkGone("TC-1036-35", m)
	if n, ok := p.hsDevices()["j"]; !ok || !n.expired() {
		t.Errorf("TC-1036-35: J's node is %+v (listed %v), want it kept with an expiry in the past", n, ok)
	}

	// TC-1036-02: the first person is disabled while the coordinator is
	// down; a reconcile after it is back finishes the device's sign-out.
	if st := p.status(r.c).BackendState; st != "Running" {
		t.Fatalf("TC-1036-02: client C is %s before the outage, want Running", st)
	}
	p.mustDocker("stop", p.hs)
	_, out = r.revoke("TC-1036-02", accounts.KindDisable, r.first, accounts.StepApps, accounts.StepNetwork)
	if out.Outcome != "pending" || !slices.Equal(out.Targets, []accounts.TargetResult{{Target: "coordinator", Result: accounts.Unreachable}}) {
		t.Errorf("TC-1036-02: the devices step recorded %+v, want pending with the coordinator unreachable", out)
	}
	if up := p.mustDocker("inspect", "--type", "container", "--format", "{{.State.Running}}", p.hs); up != "false" {
		t.Errorf("TC-1036-02: the coordinator's running state is %s after the Job, want false", up)
	}
	if ids := alertIDs(t, r.admin); !slices.Contains(ids, owedExpiryAlert) {
		t.Errorf("TC-1036-02: the alerts are %v, want %s", ids, owedExpiryAlert)
	}
	p.mustDocker("start", p.hs)
	p.await(ctx, s, "TC-1036-02: the coordinator serves again", func() (bool, string) {
		code, err := p.callbackStatus(ctx, s, "https://"+portlessListen)
		return err == nil && code == http.StatusBadRequest, fmt.Sprintf("/oidc/callback %d %v", code, err)
	})
	startedAt := p.started()
	status, b := r.admin.call(t, http.MethodPost, "api/mesh/reconcile", "")
	var rec jobs.Job
	if status/100 != 2 || json.Unmarshal(b, &rec) != nil || rec.ID == "" {
		t.Fatalf("TC-1036-02: POST /api/mesh/reconcile = %d %s, want a Job", status, b)
	}
	r.succeeded("TC-1036-02", rec.ID)
	if now := p.started(); now != startedAt {
		t.Errorf("TC-1036-02: the coordinator started at %s before the reconcile and %s after, want no restart", startedAt, now)
	}
	p.awaitState(ctx, s, "TC-1036-02: client C needs a sign-in", r.c, "NeedsLogin")
	if ids := alertIDs(t, r.admin); slices.Contains(ids, owedExpiryAlert) {
		t.Errorf("TC-1036-02: the alerts are still %v after the reconcile", ids)
	}
	if n, ok := p.hsDevices()["c"]; !ok || !n.expired() {
		t.Errorf("TC-1036-02: C's node is %+v (listed %v), want it kept with an expiry in the past", n, ok)
	}

	// TC-1036-03: the clients joined by key are as they were.
	after := p.hsDevices()
	for name, c := range keyed {
		p.awaitState(ctx, s, "TC-1036-03: client "+name+" is Running", c, "Running")
		if self := p.status(c).Self; self.ID == "" || self.ID != before[name].ID || !slices.Equal(self.TailscaleIPs, before[name].TailscaleIPs) {
			t.Errorf("TC-1036-03: client %s is %+v, want %+v", name, self, before[name])
		}
		if n, was := after[name], hsBefore[name]; was.ID == 0 || n.ID != was.ID || !slices.Equal(n.IPAddresses, was.IPAddresses) {
			t.Errorf("TC-1036-03: Headscale holds %s as %+v, want %+v", name, n, was)
		}
	}
	aIP := before["a"].TailscaleIPs[0]
	p.awaitPeer(ctx, s, r.b, aIP)
	if out := p.cli(r.b, "ping", "--until-direct=false", "-c", "5", "--timeout=10s", aIP); !strings.Contains(out, "pong from a") {
		t.Errorf("TC-1036-03: tailscale ping from B to A: %s", out)
	}
}
