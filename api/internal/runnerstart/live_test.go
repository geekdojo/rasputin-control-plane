package runnerstart

// FT-D, TC-1219-42: Start against real GitHub, run by the verifier.
//
// It runs only with RASPUTIN_RUNNERSTART_LIVE=required, and then fails,
// never skips, when an input is missing. The inputs are the fixture App's
// Client ID in RASPUTIN_RUNNERSTART_LIVE_CLIENT_ID and its private key in
// the macOS keychain item rrp1219-live (account pem), which holds base64 of
// the PEM. The key is read from the security tool's stdout; no argument
// holds it, and nothing logs it or the tokens.
//
// Against geekdojo-runner-fixture/rasputin-runner-fixture in repository
// scope, it creates a scale set through the admin connection, then: Start
// on repo:<fixture id> delivers to a recording responder a registration
// whose .runner names the runner GitHub shows in that set, named
// rrp-<attempt>, ephemeral; a target key outside the scope is other_scope
// and GitHub's runner count does not move; DELETE on the minted runner and
// then again record GitHub's real statuses (204, then 404); and at the end
// GitHub lists no runner and no set. It logs every admin-connection status
// it saw, so a refused fresh registration token and its retry (F-1219-22)
// are on the record. What it does not prove: that a job runs (RPT-13).

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/geekdojo/rasputin-control-plane/api/internal/apps"
	"github.com/geekdojo/rasputin-control-plane/api/internal/bus"
	"github.com/geekdojo/rasputin-control-plane/api/internal/ghapp"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/geekdojo/rasputin-control-plane/secret"
	"github.com/nats-io/nats.go"
)

const (
	liveGateEnv         = "RASPUTIN_RUNNERSTART_LIVE"
	liveClientIDEnv     = "RASPUTIN_RUNNERSTART_LIVE_CLIENT_ID"
	liveKeychainService = "rrp1219-live"
	liveKeychainAccount = "pem"
	liveOwner           = "geekdojo-runner-fixture"
	liveRepo            = "rasputin-runner-fixture"
)

// liveInputs are what FT-D needs.
type liveInputs struct {
	clientID string
	key      *rsa.PrivateKey
}

// liveConfig reads the gate and the inputs. With the gate unset it says why
// the test skips; with it set to anything but required, or required with an
// input missing or unreadable, it returns an error. readKey is read only
// once the gate and the Client ID are in place.
func liveConfig(getenv func(string) string, readKey func() ([]byte, error)) (liveInputs, string, error) {
	switch getenv(liveGateEnv) {
	case "":
		return liveInputs{}, "set " + liveGateEnv + "=required to run Start against real GitHub (FT-D, TC-1219-42)", nil
	case "required":
	default:
		return liveInputs{}, "", fmt.Errorf("%s must be required or unset", liveGateEnv)
	}
	in := liveInputs{clientID: strings.TrimSpace(getenv(liveClientIDEnv))}
	if in.clientID == "" {
		return liveInputs{}, "", fmt.Errorf("%s=required, but %s is not set", liveGateEnv, liveClientIDEnv)
	}
	b, err := readKey()
	if err != nil {
		return liveInputs{}, "", fmt.Errorf("%s=required, but the App key is unreadable: %w", liveGateEnv, err)
	}
	defer clear(b)
	in.key, err = parseAppKey(b)
	if err != nil {
		return liveInputs{}, "", fmt.Errorf("%s=required, but the App key is not usable: %w", liveGateEnv, err)
	}
	return in, "", nil
}

// parseAppKey is a GitHub App private key: PKCS#1 as GitHub issues it, or
// PKCS#8.
func parseAppKey(b []byte) (*rsa.PrivateKey, error) {
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, errors.New("not PEM")
	}
	if k, err := x509.ParsePKCS1PrivateKey(blk.Bytes); err == nil {
		return k, nil
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, errors.New("not an RSA private key")
	}
	rk, ok := k.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("not an RSA private key")
	}
	return rk, nil
}

// keychainKey is the PEM from the keychain item, which holds its base64.
// The key reaches this process on the security tool's stdout only.
func keychainKey() ([]byte, error) {
	out, err := exec.Command("security", "find-generic-password", "-s", liveKeychainService, "-a", liveKeychainAccount, "-w").Output()
	if err != nil {
		return nil, fmt.Errorf("keychain item %s (account %s): %w", liveKeychainService, liveKeychainAccount, err)
	}
	defer clear(out)
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(out)))
	if err != nil {
		return nil, errors.New("the keychain item is not base64")
	}
	return b, nil
}

// TC-1219-42's gate: unset skips, and required fails on every missing or
// unusable input.
func TestLiveConfig(t *testing.T) {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	good := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)})
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	key := func(b []byte, err error) func() ([]byte, error) {
		return func() ([]byte, error) { return append([]byte(nil), b...), err }
	}
	noKey := func() ([]byte, error) { t.Error("the key was read"); return nil, errors.New("no") }
	if _, skip, err := liveConfig(env(nil), noKey); skip == "" || err != nil {
		t.Errorf("unset: skip %q, err %v", skip, err)
	}
	for name, c := range map[string]struct {
		env map[string]string
		key func() ([]byte, error)
	}{
		"another gate value": {map[string]string{liveGateEnv: "1", liveClientIDEnv: "Iv1.x"}, noKey},
		"no client ID":       {map[string]string{liveGateEnv: "required"}, noKey},
		"no keychain item":   {map[string]string{liveGateEnv: "required", liveClientIDEnv: "Iv1.x"}, key(nil, errors.New("exit status 44"))},
		"not PEM":            {map[string]string{liveGateEnv: "required", liveClientIDEnv: "Iv1.x"}, key([]byte("nope"), nil)},
	} {
		if _, skip, err := liveConfig(env(c.env), c.key); err == nil || skip != "" {
			t.Errorf("%s: skip %q, err %v, want a failure", name, skip, err)
		}
	}
	in, skip, err := liveConfig(env(map[string]string{liveGateEnv: "required", liveClientIDEnv: " Iv1.x "}), key(good, nil))
	if err != nil || skip != "" || in.clientID != "Iv1.x" || !in.key.Equal(k) {
		t.Errorf("complete inputs: %v %q %v", in.clientID, skip, err)
	}
}

// statusRecorder records each call's op and GitHub's status.
type statusRecorder struct {
	next http.RoundTripper
	mu   sync.Mutex
	seen []string
}

func (s *statusRecorder) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := s.next.RoundTrip(r)
	st := "error"
	if err == nil {
		st = strconv.Itoa(resp.StatusCode)
	}
	s.mu.Lock()
	s.seen = append(s.seen, opOf(r)+" "+r.Method+" "+st)
	s.mu.Unlock()
	return resp, err
}

func (s *statusRecorder) of(op string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for _, l := range s.seen {
		if strings.HasPrefix(l, op+" ") {
			out = append(out, l)
		}
	}
	return out
}

// liveTokens issues the fixture installation's token with the live scope.
type liveTokens struct {
	token string
	scope proto.GitHubScope
}

func (l liveTokens) Issue(context.Context, *apps.App) (ghapp.Issued, error) {
	b, err := json.Marshal(proto.GitHubToken{Token: l.token, Scope: l.scope})
	if err != nil {
		return ghapp.Issued{}, err
	}
	return ghapp.Issued{Reply: secret.New(b), Scope: l.scope}, nil
}

// liveEnv is what FT-D and FT-T share: the fixture installation's token,
// the repository scope and its one target, the api's real bus and ledger,
// a Service on them, and a fresh scale set through the admin connection
// that a cleanup deletes.
type liveEnv struct {
	ctx         context.Context
	rec         *statusRecorder
	web, apiURL *url.URL
	mint        ghapp.Minted
	scope       proto.GitHubScope
	target      proto.ScaleSetTarget
	nc          *nats.Conn
	svc         *Service
	logs        *logkittest.Recorder
	// admin and atok are the admin connection; refreshAdmin replaces
	// them under adminMu, because the admin token expires within a run
	// as long as TC-1220-37's dead path (F-1220-29).
	adminMu sync.Mutex
	admin   *url.URL
	atok    secret.Value
	set     scaleSet
	name    string
	// setGone is set once the test deleted the set itself.
	setGone bool
}

// newLiveEnv fails, never skips, once the gate is required. prefix names
// the scale set.
func newLiveEnv(t *testing.T, prefix string, timeout time.Duration) *liveEnv {
	t.Helper()
	in, skip, err := liveConfig(os.Getenv, keychainKey)
	if skip != "" {
		t.Skip(skip)
	}
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	t.Cleanup(cancel)
	e := &liveEnv{ctx: ctx}
	e.rec = &statusRecorder{next: http.DefaultTransport}
	client := &http.Client{Timeout: 30 * time.Second, Transport: e.rec}
	e.web, _ = url.Parse("https://github.com")
	e.apiURL = apiBase(e.web)

	// The installation token, as the App.
	gh, err := ghapp.NewGitHub(noFollow(client), e.apiURL)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	signed, err := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.RegisteredClaims{Issuer: in.clientID,
		IssuedAt: jwt.NewNumericDate(now.Add(-time.Minute)), ExpiresAt: jwt.NewNumericDate(now.Add(9 * time.Minute))}).SignedString(in.key)
	if err != nil {
		t.Fatal(err)
	}
	appJWT := secret.New([]byte(signed))
	defer appJWT.Destroy()
	insts, err := gh.ListInstallations(ctx, appJWT)
	if err != nil {
		t.Fatalf("list installations: %v", err)
	}
	var inst *ghapp.Installation
	for i := range insts {
		if insts[i].Account.Login == liveOwner {
			inst = &insts[i]
		}
	}
	if inst == nil {
		t.Fatalf("the App is not installed on %s", liveOwner)
	}
	mint, err := gh.CreateToken(ctx, appJWT, inst.ID, ghapp.MintBody{Permissions: map[string]string{"administration": "write", "metadata": "read"}})
	if err != nil {
		t.Fatalf("mint the installation token: %v", err)
	}
	e.mint = mint
	t.Cleanup(mint.Token.Destroy)
	repos, err := gh.InstallationRepositories(ctx, mint.Token)
	if err != nil {
		t.Fatal(err)
	}
	var repo *ghapp.Repository
	for i := range repos.Repositories {
		if repos.Repositories[i].FullName == liveOwner+"/"+liveRepo {
			repo = &repos.Repositories[i]
		}
	}
	if repo == nil {
		t.Fatalf("the installation does not reach %s/%s", liveOwner, liveRepo)
	}
	e.name = prefix + "-" + strconv.FormatInt(now.Unix(), 36)
	e.scope = proto.GitHubScope{Kind: proto.GitHubScopeRepository, ScaleSetName: e.name,
		Account:      proto.GitHubAccount{ID: inst.Account.ID, Login: inst.Account.Login, Type: inst.Account.Type},
		Repositories: []proto.GitHubRepository{{ID: repo.ID, FullName: repo.FullName, Private: repo.Private}}}
	targets, err := e.scope.Targets(e.web)
	if err != nil || len(targets) != 1 {
		t.Fatalf("targets %v, %v", targets, err)
	}
	e.target = targets[0]

	// The api's real bus and a real ledger; each test subscribes its own
	// responders.
	dir := t.TempDir()
	srv, err := bus.Start(ctx, bus.Config{Port: -1, StoreDir: filepath.Join(dir, "nats"), NoListen: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv.Stop)
	e.nc = srv.Conn()
	ledger, err := OpenLedger(ctx, filepath.Join(dir, "rasputin.db"), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ledger.Close() })
	log, logs := logkittest.New()
	e.logs = logs
	e.svc, err = New(Deps{Tokens: liveTokens{token: string(mint.Token.Reveal()), scope: e.scope}, Apps: fakeApps{}, GitHub: client,
		GitHubBase: e.web, Bus: e.nc, Explain: fakeExplain{}, Ledger: ledger, Now: time.Now, Sleep: SleepContext, Log: log})
	if err != nil {
		t.Fatal(err)
	}

	// The set, through the admin connection (with Start's own retry).
	if err := e.refreshAdmin(); err != nil {
		t.Fatal(err)
	}
	// F-1219-33: destroyed in a cleanup registered before every cleanup that
	// uses it, so it outlives them (cleanups run last-in, first-out, and a
	// deferred call would run before any of them). It destroys whichever
	// token refreshAdmin last stored.
	t.Cleanup(func() {
		e.adminMu.Lock()
		defer e.adminMu.Unlock()
		e.atok.Destroy()
	})
	setBody, _ := json.Marshal(map[string]any{"name": e.name, "runnerGroupId": 1, "labels": []map[string]string{{"name": e.name, "type": "System"}},
		"RunnerSetting": map[string]bool{"disableUpdate": true}})
	body, _, err := e.actionsCall("create_scale_set", http.MethodPost, setBody, []int{http.StatusOK}, "_apis", "runtime", "runnerscalesets")
	if err != nil {
		t.Fatalf("create the scale set: %v", err)
	}
	if err := json.Unmarshal(body, &e.set); err != nil || e.set.ID <= 0 || e.set.Name != e.name {
		t.Fatalf("the created set %+v, %v", e.set, err)
	}
	t.Cleanup(func() {
		if !e.setGone {
			_, st, err := e.actionsCall("delete_scale_set", http.MethodDelete, nil, []int{http.StatusNoContent, http.StatusNotFound},
				"_apis", "runtime", "runnerscalesets", strconv.FormatInt(int64(e.set.ID), 10))
			t.Logf("cleanup: DELETE the scale set: status %d, %v", st, err)
			if err != nil {
				t.Errorf("scale set %d (%s) is left behind: %v", e.set.ID, e.name, err)
			}
		}
	})
	return e
}

// refreshAdmin opens a new admin connection from a new registration token,
// as Start and each teardown call do, and replaces the stored one. It runs
// on a context that outlives the test's, so a cleanup can still use it; the
// http client bounds each call.
func (e *liveEnv) refreshAdmin() error {
	ctx := context.WithoutCancel(e.ctx)
	reg, err := e.svc.gh.registrationToken(ctx, e.web, e.target.ConfigURL, e.mint.Token)
	if err != nil {
		return fmt.Errorf("registration token: %w", err)
	}
	admin, tok, err := (&run{s: e.svc}).adminConnection(ctx, e.target.ConfigURL, reg)
	reg.Destroy()
	if err != nil {
		return fmt.Errorf("admin connection: %w", err)
	}
	e.adminMu.Lock()
	defer e.adminMu.Unlock()
	e.atok.Destroy()
	e.admin, e.atok = admin, tok
	return nil
}

// adminConn is the stored admin connection.
func (e *liveEnv) adminConn() (*url.URL, secret.Value) {
	e.adminMu.Lock()
	defer e.adminMu.Unlock()
	return e.admin, e.atok
}

// actionsCall is one Actions service call on the admin connection. On a 401
// (the admin token expired) it opens a new connection and sends the call
// once more.
func (e *liveEnv) actionsCall(op, method string, in []byte, want []int, path ...string) ([]byte, int, error) {
	body, st, err := e.actionsCallOnce(op, method, in, want, path...)
	if st != http.StatusUnauthorized {
		return body, st, err
	}
	if rerr := e.refreshAdmin(); rerr != nil {
		return nil, st, errors.Join(err, rerr)
	}
	return e.actionsCallOnce(op, method, in, want, path...)
}

func (e *liveEnv) actionsCallOnce(op, method string, in []byte, want []int, path ...string) ([]byte, int, error) {
	admin, tok := e.adminConn()
	u, err := actionsURL(admin, nil, path...)
	if err != nil {
		return nil, 0, err
	}
	return e.svc.gh.call(context.WithoutCancel(e.ctx), op, method, u, schemeBearer, tok, in, want...)
}

// repoRunners is GitHub's count of the fixture repository's runners. A
// failed read is an error, not a stop, so the checks after it still run
// (F-1220-29); it then answers -1, which no count check accepts.
func (e *liveEnv) repoRunners(t *testing.T) int {
	t.Helper()
	u, err := joinSegments(e.apiURL, "repos", liveOwner, liveRepo, "actions", "runners")
	if err != nil {
		t.Errorf("the runners URL: %v", err)
		return -1
	}
	b, _, err := e.svc.gh.call(context.WithoutCancel(e.ctx), "list_runners", http.MethodGet, u, schemeBearer, e.mint.Token, nil, http.StatusOK)
	if err != nil {
		t.Errorf("list the repository's runners: %v", err)
		return -1
	}
	var w struct {
		TotalCount int `json:"total_count"`
	}
	if err := json.Unmarshal(b, &w); err != nil {
		t.Errorf("the runner list: %v", err)
		return -1
	}
	return w.TotalCount
}

// deleteSet deletes the set and checks none is left by its name. A failure
// is an error, not a stop, so every later cleanup step and check still runs
// (F-1220-29), and the set's own cleanup tries the DELETE again.
func (e *liveEnv) deleteSet(t *testing.T) {
	t.Helper()
	_, status, err := e.actionsCall("delete_scale_set", http.MethodDelete, nil, []int{http.StatusNoContent},
		"_apis", "runtime", "runnerscalesets", strconv.FormatInt(int64(e.set.ID), 10))
	t.Logf("DELETE the scale set: status %d", status)
	if err != nil {
		t.Errorf("delete the scale set: %v", err)
		return
	}
	e.setGone = true
	admin, tok := e.adminConn()
	if sets, err := e.svc.gh.scaleSets(context.WithoutCancel(e.ctx), admin, tok, 1, e.name); err != nil || len(sets) != 0 {
		t.Errorf("sets named %s after the end: %v, %v", e.name, sets, err)
	}
}

func TestLiveStart(t *testing.T) {
	e := newLiveEnv(t, "rrp1219-live", 10*time.Minute)
	ctx, rec, svc, logs, nc, target, mint := e.ctx, e.rec, e.svc, e.logs, e.nc, e.target, e.mint
	var mu sync.Mutex
	var delivered []proto.RunnerWorkerStartCmd
	sub, err := nc.Subscribe(proto.RunnerWorkerStartSubject(tNode), func(m *nats.Msg) {
		var cmd proto.RunnerWorkerStartCmd
		_ = json.Unmarshal(m.Data, &cmd)
		mu.Lock()
		delivered = append(delivered, cmd)
		mu.Unlock()
		b, _ := json.Marshal(proto.RunnerWorkerStartAck{OK: true})
		_ = m.Respond(b)
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sub.Unsubscribe() })
	actionsCall, set := e.actionsCall, e.set
	repoRunners := func() int { return e.repoRunners(t) }
	before := repoRunners()

	// Start on the fixture's target.
	attempt := fmt.Sprintf("01HZ%022d", time.Now().UnixNano())
	req := testRequest(target.Key)
	req.AttemptID, req.Admission.Scope.AttemptID = attempt, attempt
	res, err := svc.Start(ctx, req)
	if res.RunnerID > 0 {
		t.Cleanup(func() {
			_, st, err := actionsCall(opRemoveRunner, http.MethodDelete, nil, []int{http.StatusNoContent, http.StatusNotFound},
				"_apis", "distributedtask", "pools", "0", "agents", strconv.FormatInt(res.RunnerID, 10))
			t.Logf("cleanup: DELETE runner %d: status %d, %v", res.RunnerID, st, err)
		})
	}
	t.Logf("admin-connection statuses during the set's creation and the start: %v", rec.of(opAdminConnection))
	if err != nil {
		t.Fatalf("Start: %v\n%s", err, logs.Text())
	}
	mu.Lock()
	got := append([]proto.RunnerWorkerStartCmd(nil), delivered...)
	mu.Unlock()
	if len(got) != 1 {
		t.Fatalf("%d deliveries, want 1", len(got))
	}
	st, err := decodeRunner(got[0].EncodedJITConfig)
	if err != nil || int64(st.AgentID) != res.RunnerID || !st.Ephemeral {
		t.Errorf("the delivered .runner: AgentId %d (want %d), Ephemeral %v, %v", st.AgentID, res.RunnerID, st.Ephemeral, err)
	}
	body, _, err := actionsCall("get_runner", http.MethodGet, nil, []int{http.StatusOK},
		"_apis", "distributedtask", "pools", "0", "agents", strconv.FormatInt(res.RunnerID, 10))
	if err != nil {
		t.Fatalf("GitHub's runner %d: %v", res.RunnerID, err)
	}
	var ref struct {
		ID               int64  `json:"id"`
		Name             string `json:"name"`
		RunnerScaleSetID int64  `json:"runnerScaleSetId"`
	}
	if err := json.Unmarshal(body, &ref); err != nil || ref.ID != res.RunnerID || ref.Name != runnerName(attempt) || ref.RunnerScaleSetID != int64(set.ID) {
		t.Errorf("GitHub shows %+v, want runner %d named %s in set %d (%v)", ref, res.RunnerID, runnerName(attempt), set.ID, err)
	}

	// A target key outside the scope: refused, and GitHub's count is unchanged.
	with := repoRunners()
	other := fmt.Sprintf("01HZ%022d", time.Now().UnixNano())
	oreq := testRequest("repo:1")
	oreq.AttemptID, oreq.Admission.Scope.AttemptID = other, other
	if _, err := svc.Start(ctx, oreq); err == nil || err.(*Refusal).Code != CodeOtherScope {
		t.Errorf("a target outside the scope: %v", err)
	}
	if n := repoRunners(); n != with {
		t.Errorf("runners %d after the refusal, %d before", n, with)
	}

	// GitHub's real DELETE statuses, then nothing left. The first DELETE
	// removes the runner: 204. GitHub's DELETE is idempotent, so the second
	// answers 204 or 404 (verifier r3 saw 204); the log records which.
	for i, want := range [][]int{{http.StatusNoContent}, {http.StatusNoContent, http.StatusNotFound}} {
		_, status, err := actionsCall(opRemoveRunner, http.MethodDelete, nil, []int{http.StatusNoContent, http.StatusNotFound},
			"_apis", "distributedtask", "pools", "0", "agents", strconv.FormatInt(res.RunnerID, 10))
		t.Logf("DELETE %d of the minted runner: status %d", i+1, status)
		if err != nil || !slices.Contains(want, status) {
			t.Errorf("DELETE %d: status %d, %v, want one of %v", i+1, status, err, want)
		}
	}
	e.deleteSet(t)
	if n := repoRunners(); n != 0 || before != 0 {
		t.Errorf("GitHub lists %d runners at the end (%d before the start)", n, before)
	}
	if strings.Contains(logs.Text(), string(mint.Token.Reveal())) {
		t.Error("the installation token is in the log")
	}
}
