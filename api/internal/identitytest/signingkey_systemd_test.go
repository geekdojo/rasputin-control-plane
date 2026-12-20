package identitytest

// TC-1033-28, TC-1033-31 and TC-1033-32 (CI AS-8, geekdojo/geekdojo-brain#1033,
// Identity 7.9): on the console stack, the real rasputin-api built from this
// tree against the pinned identity service under the runner's systemd.
//
//   - TC-1033-28: after the api's own migrate and converge, keycloak.service
//     is stopped and started again; the converge the trigger runs on the new
//     readiness episode finds the same kid and the same descriptor bytes, and
//     raises no alert.
//   - TC-1033-31: with a fixture SAML client, the rotation route answers 409
//     with the device named, then 202 with the token; the job rotates the
//     key, and the alert holds across the next scheduler converge.
//   - TC-1033-32: deleting the fixture clears the alert on that fact alone:
//     the drain delivers the CLIENT DELETE, the Keeper's generation makes
//     converge due, and its Check clears it. No restart, no manual converge.
//
// Every wait is on a fact, bounded only by the test's deadline. It skips
// without the stack's prerequisites, and fails under
// RASPUTIN_IDENTITY_SYSTEMD_FUNCTIONAL=required.

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/converge"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/signingkey"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/looptls"
	"github.com/geekdojo/rasputin-control-plane/api/internal/proctest"
)

const (
	signingAdminName = "signing-key-admin"
	signingDevice    = "tc1033-saml-device"
	signingDeviceAs  = "TC-1033 device"
)

// signingStack is the console stack with an iam console session and
// direct reads of the identity service and rasputin.db.
type signingStack struct {
	*consoleStack
	t     *testing.T
	ctx   context.Context
	c     consoleClient
	kc    *http.Client
	kcURL string
	db    *sql.DB
}

func TestIdentitySystemd_SigningKey(t *testing.T) {
	s, ctx, admin := startConsoleStack(t, consoleStackOpts{})
	if s == nil {
		return
	}
	id, pw := s.account(t, admin, signingAdminName, "admin")
	defer pw.Destroy()
	t.Cleanup(func() {
		if _, err := admin.Admin(context.Background(), http.MethodDelete, "/admin/realms/"+baselineRealm+"/users/"+id, nil, nil); err != nil {
			t.Errorf("delete the fixture: %v", err)
		}
	})
	s.awaitGrantDrained(ctx, admin, id)
	ss := &signingStack{consoleStack: s, t: t, ctx: ctx,
		c: s.consoleClient(s.signInGoAs(ctx, netip.MustParseAddr("127.0.0.9"), signingAdminName, pw))}
	ss.kc, ss.kcURL = ss.identityHTTP()
	db, err := sql.Open("sqlite", "file:"+filepath.Join(s.dataDir, "rasputin.db")+"?mode=ro&_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ss.db = db

	// The api's own migrate and converge recorded the installed key.
	ss.await("the api recorded its signing key", func() (bool, string) {
		return ss.setting(signingkey.RecordKey) != "", "no record"
	})
	before := viewSigning(t, admin, ss.kc, ss.kcURL, baselineRealm)
	if len(before.kids) != 1 || !strings.HasPrefix(before.kids[0], signingkey.KidPrefix) || len(before.desc) != 1 {
		t.Fatalf("installed: kids %v, %d descriptor certificates; want one rasputin- key", before.kids, len(before.desc))
	}
	if ss.alerted() {
		t.Fatal("the signing-key alert is raised after install")
	}

	t.Run("TC-1033-28 the key survives a restart", func(t *testing.T) { ss.restart(t, admin, before) })
	t.Run("TC-1033-31 and TC-1033-32 the rotation, then the alert clears on its fact", func(t *testing.T) {
		ss.rotate(t, admin, before)
	})
}

// identityHTTP is a client of the identity service's own port with the
// api's identity client leaf, and that port's base URL.
func (ss *signingStack) identityHTTP() (*http.Client, string) {
	t := ss.t
	ca, err := os.ReadFile(filepath.Join(ss.dataDir, "trust", "identity-ca.pem"))
	if err != nil {
		t.Fatal(err)
	}
	leaf := filepath.Join(ss.dataDir, "tls", "identity-api-client")
	tlsCfg, err := looptls.NewClientTLS(ca, filepath.Join(leaf, "leaf.pem"), filepath.Join(leaf, "leaf.key"))
	if err != nil {
		t.Fatal(err)
	}
	c := &http.Client{Transport: &http.Transport{TLSClientConfig: tlsCfg}}
	t.Cleanup(c.CloseIdleConnections)
	return c, "https://127.0.0.1:" + strconv.Itoa(ss.kcHTTPS)
}

// await waits on cond, failing fast if the api exits.
func (ss *signingStack) await(fact string, cond func() (bool, string)) {
	ss.t.Helper()
	err := proctest.Await(ss.ctx, nil, func(context.Context) (bool, string, error) {
		if err := ss.apiAlive(); err != nil {
			return false, "", &proctest.Final{Err: err}
		}
		ok, last := cond()
		return ok, last, nil
	}, func(last string) { ss.cfg.Logger.Info("signing key: waiting", "fact", fact, "last", last) })
	if err != nil {
		ss.t.Fatal(errNamed(fact, err))
	}
}

// setting is one rasputin.db setting, "" when unset.
func (ss *signingStack) setting(key string) string {
	var v string
	err := ss.db.QueryRowContext(ss.ctx, `SELECT value FROM settings WHERE key = ?`, key).Scan(&v)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		ss.t.Fatalf("read the setting %s: %v", key, err)
	}
	return v
}

// reimport is the record's devices to update.
func (ss *signingStack) reimport() (kid string, devices []string) {
	var rec struct {
		Kid      string   `json:"kid"`
		Reimport []string `json:"reimport"`
	}
	if err := json.Unmarshal([]byte(ss.setting(signingkey.RecordKey)), &rec); err != nil {
		ss.t.Fatalf("the record: %v", err)
	}
	return rec.Kid, rec.Reimport
}

// alerted is whether GET /api/alerts lists the signing-key alert.
func (ss *signingStack) alerted() bool {
	ss.t.Helper()
	status, b := ss.c.call(ss.t, http.MethodGet, "api/alerts", "")
	var list []struct {
		ID       string `json:"id"`
		Severity string `json:"severity"`
	}
	if status != http.StatusOK || json.Unmarshal(b, &list) != nil {
		ss.t.Fatalf("GET /api/alerts = %d %s", status, b)
	}
	return slices.ContainsFunc(list, func(a struct {
		ID       string `json:"id"`
		Severity string `json:"severity"`
	}) bool {
		return a.ID == signingkey.AlertID
	})
}

// newestConverge is the id of the newest identity.converge job, "" for none.
// Job ids are ULIDs, so a later job's id sorts after an earlier one's.
func (ss *signingStack) newestConverge() string {
	j := ss.jobsOf(converge.ConvergeKind)
	if len(j) == 0 {
		return ""
	}
	return j[len(j)-1].ID
}

func (ss *signingStack) jobsOf(kind string) []jobs.Job {
	ss.t.Helper()
	status, b := ss.c.call(ss.t, http.MethodGet, "api/jobs?limit=200", "")
	var list []jobs.Job
	if status != http.StatusOK || json.Unmarshal(b, &list) != nil {
		ss.t.Fatalf("GET /api/jobs = %d %s", status, b)
	}
	var out []jobs.Job
	for _, j := range list {
		if j.Kind == kind {
			out = append(out, j)
		}
	}
	slices.SortFunc(out, func(a, b jobs.Job) int { return strings.Compare(a.ID, b.ID) })
	return out
}

// awaitConvergeAfter waits for an identity.converge job newer than after,
// submitted by the trigger, to end, and returns it. One that fails ends the
// wait with its error.
func (ss *signingStack) awaitConvergeAfter(fact, after string) jobs.Job {
	ss.t.Helper()
	var got jobs.Job
	ss.await(fact, func() (bool, string) {
		for _, j := range ss.jobsOf(converge.ConvergeKind) {
			if j.ID <= after {
				continue
			}
			switch j.Status {
			case jobs.StatusSucceeded:
				got = j
				return true, ""
			case jobs.StatusFailed, jobs.StatusCancelled:
				ss.t.Fatalf("%s: converge %s %s: %q", fact, j.ID, j.Status, j.Error)
			}
			return false, "converge " + j.ID + " is " + string(j.Status)
		}
		return false, "no converge after " + after
	})
	return got
}

// apiLogLines counts api.log's lines holding every one of subs.
func (ss *signingStack) apiLogLines(subs ...string) int {
	b, err := os.ReadFile(filepath.Join(ss.out, "api.log"))
	if err != nil {
		ss.t.Fatal(err)
	}
	n := 0
	for _, l := range strings.Split(string(b), "\n") {
		all := true
		for _, s := range subs {
			all = all && strings.Contains(l, s)
		}
		if all {
			n++
		}
	}
	return n
}

// restart is TC-1033-28. keycloak.service is stopped until converge's
// trigger has seen the service not ready (its once-per-outage WARN in
// api.log), so the start that follows is a readiness episode the trigger
// observes, whatever the scheduler's phase; then it is started again.
func (ss *signingStack) restart(t *testing.T, admin signingkey.Admin, before signingView) {
	last := ss.newestConverge()
	notReady := []string{"The identity service is not ready; its job is not checked.", "kind=" + converge.ConvergeKind}
	seen := ss.apiLogLines(notReady...)
	if out, err := ss.pair.run(ss.ctx, "systemctl", "stop", ss.pair.KCUnit); err != nil {
		t.Fatalf("stop %s: %v: %s", ss.pair.KCUnit, err, out)
	}
	ss.await("converge's trigger saw the identity service not ready", func() (bool, string) {
		return ss.apiLogLines(notReady...) > seen, "no not-ready WARN yet"
	})
	if out, err := ss.pair.run(ss.ctx, "systemctl", "start", ss.pair.KCUnit); err != nil {
		t.Fatalf("start %s: %v: %s", ss.pair.KCUnit, err, out)
	}
	ss.awaitConvergeAfter("TC-1033-28: the converge after the restart", last)
	after := viewSigning(t, admin, ss.kc, ss.kcURL, baselineRealm)
	if !slices.Equal(after.kids, before.kids) || len(after.desc) != 1 || !bytes.Equal(after.desc[0], before.desc[0]) {
		t.Errorf("after the restart: kids %v (before %v), descriptor certificates equal %v; want unchanged",
			after.kids, before.kids, len(after.desc) == 1 && bytes.Equal(after.desc[0], before.desc[0]))
	}
	if ss.alerted() {
		t.Error("the signing-key alert is raised after the restart")
	}
}

// keyProviderID is the id of the key provider that holds kid, from GET
// /keys: Keycloak reads back no kid in a component's config.
func keyProviderID(t *testing.T, admin signingkey.Admin, kid string) string {
	t.Helper()
	var keys struct {
		Keys []realmKey `json:"keys"`
	}
	if _, err := admin.Admin(t.Context(), http.MethodGet, "/admin/realms/"+baselineRealm+"/keys", nil, &keys); err != nil {
		t.Fatal(err)
	}
	for _, k := range keys.Keys {
		if k.Kid == kid {
			return k.ProviderID
		}
	}
	return ""
}

// keyComponent is the config of the key provider whose id is id.
func keyComponent(t *testing.T, admin signingkey.Admin, id string) map[string][]string {
	t.Helper()
	var comps []struct {
		ID     string              `json:"id"`
		Config map[string][]string `json:"config"`
	}
	if _, err := admin.Admin(t.Context(), http.MethodGet, "/admin/realms/"+baselineRealm+"/components?type="+
		url.QueryEscape(signingkey.KeyProviderType), nil, &comps); err != nil {
		t.Fatal(err)
	}
	for _, c := range comps {
		if id != "" && c.ID == id {
			return c.Config
		}
	}
	return nil
}

// rotate is TC-1033-31, then TC-1033-32.
func (ss *signingStack) rotate(t *testing.T, admin signingkey.Admin, before signingView) {
	if len(before.kids) != 1 {
		t.Fatalf("enabled RS256 kids %v before the rotation, want one", before.kids)
	}
	oldKid := before.kids[0]
	oldID := keyProviderID(t, admin, oldKid)
	if oldID == "" {
		t.Fatalf("no key provider holds %s before the rotation", oldKid)
	}
	resp, err := admin.Admin(ss.ctx, http.MethodPost, "/admin/realms/"+baselineRealm+"/clients", map[string]any{
		"clientId": signingDevice, "name": signingDeviceAs, "protocol": "saml", "enabled": true,
	}, nil)
	if err != nil {
		t.Fatalf("create the fixture SAML client: %v", err)
	}
	deviceID := resp.Location[strings.LastIndex(resp.Location, "/")+1:]

	// TC-1033-31: 409 with the device named, then 202 with its token.
	status, b := ss.c.call(t, http.MethodPost, "api/identity/signing-key/rotate", `{}`)
	var conf struct {
		Error      string `json:"error"`
		Code       string `json:"code"`
		StateToken string `json:"stateToken"`
	}
	if status != http.StatusConflict || json.Unmarshal(b, &conf) != nil || conf.Code != "confirm_needed" || conf.StateToken == "" ||
		!strings.HasSuffix(conf.Error, "1 device ("+signingDeviceAs+").") {
		t.Fatalf("the rotation without a token: %d %s, want 409 confirm_needed naming the device", status, b)
	}
	status, b = ss.c.call(t, http.MethodPost, "api/identity/signing-key/rotate", fmt.Sprintf(`{"stateToken":%q}`, conf.StateToken))
	var acc struct {
		Job string `json:"job"`
	}
	if status != http.StatusAccepted || json.Unmarshal(b, &acc) != nil || acc.Job == "" {
		t.Fatalf("the rotation with its token: %d %s, want 202 with a job", status, b)
	}
	ss.await("TC-1033-31: the rotation job succeeded", func() (bool, string) {
		status, b := ss.c.call(t, http.MethodGet, "api/jobs/"+acc.Job, "")
		var j jobs.Job
		if status != http.StatusOK || json.Unmarshal(b, &j) != nil {
			return false, fmt.Sprintf("GET /api/jobs/%s = %d", acc.Job, status)
		}
		if j.Status == jobs.StatusFailed || j.Status == jobs.StatusCancelled {
			t.Fatalf("the rotation job %s: %q", j.Status, j.Error)
		}
		return j.Status == jobs.StatusSucceeded, "the job is " + string(j.Status)
	})
	status, b = ss.c.call(t, http.MethodGet, "api/jobs/"+acc.Job+"/steps", "")
	var steps []jobs.JobStep
	if status != http.StatusOK || json.Unmarshal(b, &steps) != nil || len(steps) != 1 {
		t.Fatalf("the rotation's steps: %d %s", status, b)
	}
	var res signingkey.Result
	if err := json.Unmarshal(steps[0].Result, &res); err != nil {
		t.Fatalf("the rotation's result %s: %v", steps[0].Result, err)
	}
	if !strings.HasPrefix(res.Kid, signingkey.KidPrefix) || res.Kid == oldKid ||
		!slices.Equal(res.Reimport, []signingkey.Device{{ClientID: signingDevice, Name: signingDeviceAs}}) {
		t.Errorf("the rotation's result %+v", res)
	}
	after := viewSigning(t, admin, ss.kc, ss.kcURL, baselineRealm)
	if !slices.Equal(after.kids, []string{res.Kid}) {
		t.Errorf("enabled RS256 kids %v, want only %s", after.kids, res.Kid)
	}
	if after.jwkN(res.Kid) == "" || after.jwkN(oldKid) != "" {
		t.Errorf("the JWKS lists the new kid %v and the old %v; want the new only", after.jwkN(res.Kid) != "", after.jwkN(oldKid) != "")
	}
	if len(after.desc) != 1 || !bytes.Equal(after.desc[0], after.cert) || bytes.Equal(after.desc[0], before.desc[0]) {
		t.Errorf("the descriptor holds %d signing certificates; want exactly the new one", len(after.desc))
	}
	if old := keyComponent(t, admin, oldID); old == nil || len(old["enabled"]) != 1 || old["enabled"][0] != "false" {
		t.Errorf("the old key provider's config %v, want enabled false", old)
	}
	if kid, devices := ss.reimport(); kid != res.Kid || !slices.Equal(devices, []string{signingDevice}) {
		t.Errorf("the record %s %v, want %s and the fixture", kid, devices, res.Kid)
	}
	if !ss.alerted() {
		t.Error("the signing-key alert is not raised after the rotation")
	}
	// The rotation's end makes converge due once; it runs on the api's
	// own Admin session after the key changed, and the device holds the
	// alert.
	ss.awaitConvergeAfter("TC-1033-31: the converge after the rotation", acc.Job)
	if !ss.alerted() {
		t.Error("the alert cleared at the converge after the rotation, with the device still to update")
	}

	// TC-1033-32: the device is deleted outside the api. A request through
	// the home door marks the api's drain dirty (relay.go marks it after
	// every event-producing route), which delivers the CLIENT DELETE.
	last := ss.newestConverge()
	if _, err := admin.Admin(ss.ctx, http.MethodDelete, "/admin/realms/"+baselineRealm+"/clients/"+url.PathEscape(deviceID), nil, nil); err != nil {
		t.Fatalf("delete the fixture SAML client: %v", err)
	}
	ss.touchHomeDoor()
	// The test submits no converge: this one is the trigger's.
	cv := ss.awaitConvergeAfter("TC-1033-32: the converge the device's deletion made due", last)
	t.Logf("TC-1033-32: converge %s, created by %q", cv.ID, cv.CreatedBy)
	ss.await("TC-1033-32: the alert cleared", func() (bool, string) { return !ss.alerted(), "still raised" })
	if _, devices := ss.reimport(); len(devices) != 0 {
		t.Errorf("the record's devices %v, want none", devices)
	}
}

// touchHomeDoor GETs the console's sign-in launcher and the home door's
// authorization page it sends to: an event-producing route.
func (ss *signingStack) touchHomeDoor() {
	t := ss.t
	c := ss.client(nil)
	resp, err := c.Get("https://" + consoleCID + ".local/api/auth/signin")
	if err != nil {
		t.Fatalf("the console's sign-in launcher: %v", err)
	}
	_ = resp.Body.Close()
	loc, err := resp.Location()
	if err != nil {
		t.Fatalf("the console's sign-in launcher answered %d with no usable Location: %v", resp.StatusCode, err)
	}
	if resp, err = c.Get(loc.String()); err != nil {
		t.Fatalf("the home door's authorization page: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("the home door's authorization page answered %d, want 200", resp.StatusCode)
	}
}
