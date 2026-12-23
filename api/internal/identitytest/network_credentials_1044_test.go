package identitytest

// Identity 9.3's CI cases (geekdojo/geekdojo-brain#1044): CI-R13, a
// person's network credentials through a fresh sign-in against the pinned
// Keycloak (TC-1044-26 to -29, on the accounts rig), and an issued
// certificate through the real FreeRADIUS (TC-1044-30 and -31, under
// CI-R4 on the bridge rig).
//
// The accounts rig has no api server, so CI-R13 calls the routes' service
// (radius.Credentials) and the sign-in's PrepareAction as the handlers do,
// as its account-change cases call accounts.Requests; the routes' own
// answers are TC-1044-06, -13 and -23's, in package api.

import (
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	pkcs12 "software.sslmate.com/src/go-pkcs12"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/auth"
	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	idclient "github.com/geekdojo/rasputin-control-plane/api/internal/identity/client"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/flows"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/pwpolicy"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/radius"
	"github.com/geekdojo/rasputin-control-plane/api/internal/tlsca"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

// netCredDeps are what the credentials are built over in a rig.
type netCredDeps struct {
	admin    *idclient.Session
	lock     sync.Locker
	store    *radius.Store
	trustDir string // holds the network-access CA
	cpCA     *tlsca.CA
	runner   *jobs.Runner
	rand     io.Reader
	now      func() time.Time
	log      *slog.Logger
	listDir  string // the deny list's directory
}

// netCredentials builds the credentials as main does, and registers their
// workflows on d.runner.
func netCredentials(d netCredDeps) (*radius.Credentials, *radius.Downloads, error) {
	reader, err := radius.NewKeycloakAccounts(d.admin, baselineRealm, d.rand)
	if err != nil {
		return nil, nil, err
	}
	users, err := accounts.NewUsers(accounts.UsersDeps{Admin: d.admin, Realm: baselineRealm, ConsoleClient: baselineConsole})
	if err != nil {
		return nil, nil, err
	}
	deny, err := pwpolicy.New(d.listDir, "passwordBlacklist("+flows.DenylistFile+")")
	if err != nil {
		return nil, nil, err
	}
	dl := radius.NewDownloads()
	signOff, err := storeDisconnector(d.store, reader, d.rand, d.log)
	if err != nil {
		return nil, nil, err
	}
	c, err := radius.NewCredentials(radius.CredentialDeps{Accounts: reader, Users: users, Lock: d.lock, State: d.store, Deny: deny,
		TrustDir: d.trustDir, CADeps: tlsca.Deps{Now: d.now, Rand: d.rand, Log: d.log}, ControlplaneCA: d.cpCA,
		ClusterID: "identitytest", Runner: d.runner, Fresh: accounts.NewFresh(), Downloads: dl, SignOff: signOff, Rand: d.rand, Now: d.now, Log: d.log})
	if err != nil {
		return nil, nil, err
	}
	for _, wf := range c.Workflows() {
		d.runner.Register(wf)
	}
	return c, dl, nil
}

// netAttrs is the account's network attributes as Keycloak holds them.
func netAttrs(ctx context.Context, admin *idclient.Session, id string) (verifier, devices []string, err error) {
	var rep struct {
		Attributes map[string][]string `json:"attributes"`
	}
	if _, err := admin.Admin(ctx, http.MethodGet, "/admin/realms/"+baselineRealm+"/users/"+url.PathEscape(id), nil, &rep); err != nil {
		return nil, nil, fmt.Errorf("identitytest: read account %s: %w", id, err)
	}
	return rep.Attributes[radius.AttrNetworkVerifier], rep.Attributes[radius.AttrNetworkDevices], nil
}

// jobRecord is the job, its steps and its events, marshalled, as the api
// serves them.
func jobRecord(ctx context.Context, ledger *jobs.Store, id string) (string, error) {
	j, err := ledger.GetJob(ctx, id)
	if err != nil {
		return "", err
	}
	steps, err := ledger.ListSteps(ctx, id)
	if err != nil {
		return "", err
	}
	events, err := ledger.ListEvents(ctx, id)
	if err != nil {
		return "", err
	}
	b, err := json.Marshal([]any{j, steps, events})
	return string(b), err
}

// netRadiusState is an enabled RADIUS state with its network-access CA,
// and the controlplane CA, under dir.
func netRadiusState(ctx context.Context, dir string, now func() time.Time, rand io.Reader, log *slog.Logger) (*radius.Store, string, *tlsca.CA, error) {
	store, err := radius.OpenStore(ctx, filepath.Join(dir, "rasputin.db"))
	if err != nil {
		return nil, "", nil, err
	}
	if err := store.SetEnabled(ctx, true); err != nil {
		return nil, "", nil, err
	}
	deps := tlsca.Deps{Now: now, Rand: rand, Log: log}
	trust := filepath.Join(dir, "trust")
	if _, err := tlsca.Ensure(tlsca.NetworkAccessConfig(), trust, "identitytest", deps); err != nil {
		return nil, "", nil, err
	}
	cp, err := tlsca.Ensure(tlsca.ControlplaneConfig(), filepath.Join(dir, "cp"), "identitytest", deps)
	return store, trust, cp, err
}

// CI-R13 (TC-1044-26 to -29).
func (r *accountsRig) tc1044(t *testing.T) {
	ctx := t.Context()
	cfg := r.env.h.cfg
	log := r.env.log
	store, trust, cp, err := netRadiusState(ctx, t.TempDir(), time.Now, cfg.Rand, log)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	lists := t.TempDir()
	if err := os.WriteFile(filepath.Join(lists, flows.DenylistFile), []byte("identitytest-listed-1044\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	creds, dl, err := netCredentials(netCredDeps{admin: r.session, lock: r.lock, store: store, trustDir: trust, cpCA: cp,
		runner: r.runner, rand: cfg.Rand, now: time.Now, log: log, listDir: lists})
	if err != nil {
		t.Fatal(err)
	}
	acts := creds.Actions()
	r.netPassword.set(acts[accounts.KindSetNetworkPassword])
	r.netIssue.set(acts[accounts.KindIssueDeviceCertificate])

	// person is a household fixture with a second step and grants, signed
	// in to the console, and its session as the gate resolves it.
	type person struct {
		id, name string
		pw       secret.Value
		otp      string
		p        auth.Principal
		cookie   secret.Value
	}
	newPerson := func(name string, grants ...string) person {
		id, pw := r.household(t, name)
		_, otp := r.enrol(t, id, name, pw, true)
		attrs := map[string][]string{flows.MarkerSecondStepHome: {"true"}, flows.MarkerSecondStepApp: {"true"},
			flows.MarkerSecondStepAny: {"true"}}
		if len(grants) > 0 {
			attrs[radius.AttrNetworkGrants] = grants
		}
		r.setAttrs(t, id, attrs)
		_, cookie := r.self(t, id, name, "sid-"+name)
		p, ok, err := r.sessions.Resolve(ctx, cookie)
		if err != nil || !ok {
			t.Fatalf("resolve %s: %v %v", name, ok, err)
		}
		return person{id: id, name: name, pw: pw, otp: otp, p: p, cookie: cookie}
	}
	// prepare holds payload through the fresh sign-in as the handler does,
	// returning the pending cookie.
	prepare := func(p auth.Principal, kind string, payload auth.ActionPayload) *http.Cookie {
		req := httptest.NewRequest(http.MethodPost, "https://"+ConsoleHost+"/api/me/network", nil)
		req = req.WithContext(auth.WithPrincipal(req.Context(), p))
		w := httptest.NewRecorder()
		next, err := r.authSvc.PrepareAction(w, req, kind, payload)
		if err != nil || next != "/api/auth/signin?action="+kind {
			t.Fatalf("PrepareAction %s: %q %v", kind, next, err)
		}
		for _, c := range w.Result().Cookies() {
			if c.Value != "" {
				return c
			}
		}
		t.Fatal("PrepareAction set no cookie")
		return nil
	}
	noNetwork := func(what string, p person) {
		v, d, err := netAttrs(ctx, r.session, p.id)
		if err != nil || len(v) != 0 || len(d) != 0 {
			t.Errorf("%s: verifier %d, devices %v, %v", what, len(v), d, err)
		}
	}
	jobsOf := func(kind string) int { return r.jobCount(t, kind) }
	const importPw = "identitytest-import-1044"

	// TC-1044-26: without join or a gear grant, both refused, nothing held,
	// no job, nothing on the account.
	none := newPerson("net-1044-none")
	_, err = creds.CheckIssue(ctx, none.p, radius.IssueRequest{Platform: radius.PlatformLinux, Name: "laptop",
		ImportPassword: secret.New([]byte(importPw))})
	var refused *radius.Refused
	if !errors.As(err, &refused) || refused.Code != radius.CodeNotPermitted {
		t.Errorf("TC-1044-26 certificate: %v, want not_permitted", err)
	}
	_, err = creds.CheckPassword(ctx, none.p, secret.New([]byte("identitytest-network-pw")))
	if !errors.As(err, &refused) || refused.Code != radius.CodeNotPermitted {
		t.Errorf("TC-1044-26 password: %v, want not_permitted", err)
	}
	if n := jobsOf(accounts.KindIssueDeviceCertificate) + jobsOf(accounts.KindSetNetworkPassword); n != 0 {
		t.Errorf("TC-1044-26: %d jobs", n)
	}
	noNetwork("TC-1044-26", none)

	// TC-1044-27: join; the request answers next and submits nothing; the
	// prompt=login round trip runs the job; the file is fetched once, from
	// the asking session, and is not in the job's record.
	joiner := newPerson("net-1044-join", string(radius.LevelJoin))
	pl, err := creds.CheckIssue(ctx, joiner.p, radius.IssueRequest{Platform: radius.PlatformLinux, Name: "ci laptop",
		ImportPassword: secret.New([]byte(importPw))})
	if err != nil {
		t.Fatalf("TC-1044-27 CheckIssue: %v", err)
	}
	pending := prepare(joiner.p, accounts.KindIssueDeviceCertificate, pl)
	if n := jobsOf(accounts.KindIssueDeviceCertificate); n != 0 {
		t.Fatalf("TC-1044-27: %d jobs before the fresh sign-in", n)
	}
	j := r.netFreshSignIn(t, joiner.cookie, pending, accounts.KindIssueDeviceCertificate, joiner.name, joiner.pw, joiner.otp)
	if j.Status != jobs.StatusSucceeded {
		t.Fatalf("TC-1044-27 job: %s %q", j.Status, j.Error)
	}
	_, devices, err := netAttrs(ctx, r.session, joiner.id)
	if err != nil || len(devices) != 1 {
		t.Fatalf("TC-1044-27 device records %v, %v", devices, err)
	}
	other := joiner.p
	other.Session.SID = "sid-another"
	if _, ok := dl.Take(j.ID, joiner.id, other.Session); ok {
		t.Error("TC-1044-27: another session took the file")
	}
	f, ok := dl.Take(j.ID, joiner.id, joiner.p.Session)
	if !ok {
		t.Fatal("TC-1044-27: the asking session got no file")
	}
	if _, leaf, _, err := pkcs12.DecodeChain(f.Body, importPw); err != nil ||
		!strings.HasPrefix(devices[0], strings.SplitN(leaf.Subject.CommonName, ".", 2)[1]+":") {
		t.Errorf("TC-1044-27 the file: %v (records %v)", err, devices)
	}
	if _, again := dl.Take(j.ID, joiner.id, joiner.p.Session); again {
		t.Error("TC-1044-27: fetched twice")
	}
	if rec, err := jobRecord(ctx, r.ledger, j.ID); err != nil || strings.Contains(rec, base64.StdEncoding.EncodeToString(f.Body[:48])) ||
		strings.Contains(rec, importPw) {
		t.Errorf("TC-1044-27: the job's record holds the file or the import password (%v)", err)
	}

	// TC-1044-28: POST /api/jobs for one's own account, with no fresh
	// sign-in: both fail with the fresh sentence, nothing new on the
	// account.
	for _, kind := range []string{accounts.KindIssueDeviceCertificate, accounts.KindSetNetworkPassword} {
		sj, err := r.runner.SubmitOperatorSpec(ctx, kind, json.RawMessage(`{"accountId":"`+joiner.id+`"}`), joiner.p.Submitter())
		if err != nil {
			t.Fatalf("TC-1044-28 %s: %v", kind, err)
		}
		if got := r.job(t, sj.ID); got.Status != jobs.StatusFailed ||
			got.Error != "This change needs a fresh sign-in. Start it again and sign in when asked." {
			t.Errorf("TC-1044-28 %s: %s %q", kind, got.Status, got.Error)
		}
	}
	if v, d, err := netAttrs(ctx, r.session, joiner.id); err != nil || len(v) != 0 || len(d) != 1 {
		t.Errorf("TC-1044-28: verifier %d, devices %v, %v", len(v), d, err)
	}

	// TC-1044-29: gear-read; the C16 limits refuse, and a valid password set
	// through the fresh sign-in leaves a verifier that matches it.
	gear := newPerson("net-1044-gear", string(radius.LevelGearRead))
	const long = "This network password is too long for network gear. Use at most 64 characters, or fewer if it has accented letters or symbols."
	for what, pw := range map[string]string{"65 characters": strings.Repeat("a", 65), "64 characters, 128 bytes": strings.Repeat("é", 64)} {
		_, err := creds.CheckPassword(ctx, gear.p, secret.New([]byte(pw)))
		if !errors.As(err, &refused) || refused.Code != radius.CodePasswordRefused || refused.Sentence != long {
			t.Errorf("TC-1044-29 %s: %v", what, err)
		}
	}
	const netPw = "identitytest-network-pw-1044"
	ppl, err := creds.CheckPassword(ctx, gear.p, secret.New([]byte(netPw)))
	if err != nil {
		t.Fatalf("TC-1044-29 CheckPassword: %v", err)
	}
	pending = prepare(gear.p, accounts.KindSetNetworkPassword, ppl)
	if j := r.netFreshSignIn(t, gear.cookie, pending, accounts.KindSetNetworkPassword, gear.name, gear.pw, gear.otp); j.Status != jobs.StatusSucceeded {
		t.Fatalf("TC-1044-29 job: %s %q", j.Status, j.Error)
	}
	v, _, err := netAttrs(ctx, r.session, gear.id)
	if err != nil || len(v) != 1 {
		t.Fatalf("TC-1044-29 verifier %d, %v", len(v), err)
	}
	pv, err := radius.ParseVerifier(secret.New([]byte(v[0])))
	if err != nil || !(radius.Argon2Checker{}).Check(pv, secret.New([]byte(netPw))) {
		t.Errorf("TC-1044-29: the verifier does not match the password (%v)", err)
	}
}

// netFreshSignIn follows a prepared network action through the fresh
// sign-in as the browser holding the console session cookie and pending
// would, wants it to land on Profile's NETWORK section
// (geekdojo/geekdojo-brain#1047), and returns the one job of kind the
// action submitted, finished. The landing names no job, so the job is the
// one the ledger gained during the sign-in.
func (r *accountsRig) netFreshSignIn(t *testing.T, cookie secret.Value, pending *http.Cookie, kind, name string, pw secret.Value, otpSecret string) *jobs.Job {
	t.Helper()
	ids := func() map[string]bool {
		js, err := r.ledger.ListJobsByKind(t.Context(), kind, 500)
		if err != nil {
			t.Fatal(err)
		}
		m := map[string]bool{}
		for _, j := range js {
			m[j.ID] = true
		}
		return m
	}
	before := ids()
	g := r.fresh(t)
	u, _ := url.Parse("https://" + ConsoleHost)
	g.jar.SetCookies(u, []*http.Cookie{{Name: auth.SessionCookieName, Value: string(cookie.Reveal()), Path: "/", Secure: true}, pending})
	a := g.follow("https://" + ConsoleHost + "/api/auth/signin?action=" + kind)
	if a.pageID() != "login-login" {
		t.Fatalf("the fresh sign-in reached %q (%d)", a.pageID(), a.status)
	}
	r.settle(t)
	a = g.submit(a, "kc-form-login", map[string]string{"username": name, "password": string(pw.Reveal())})
	if otpSecret != "" {
		if a.pageID() != pageOTP {
			t.Fatalf("the fresh sign-in's second step is %q", a.pageID())
		}
		r.settle(t)
		a = g.submit(a, "kc-otp-login-form", map[string]string{"otp": r.otpCode(t, otpSecret)})
	}
	if a.at == nil || a.at.Path != auth.ConsoleProfilePath || a.at.Fragment != "network" {
		t.Fatalf("the fresh sign-in ended at %v, want %s#network", a.at, auth.ConsoleProfilePath)
	}
	r.runner.Wait()
	var added []string
	for id := range ids() {
		if !before[id] {
			added = append(added, id)
		}
	}
	if len(added) != 1 {
		t.Fatalf("the fresh sign-in submitted %d %s jobs, want 1", len(added), kind)
	}
	return r.job(t, added[0])
}

// bridgeCredentials builds the credentials over the bridge rig's Keycloak,
// the rendered server's store and CAs, and a runner of their own.
func (b *bridgeRig) bridgeCredentials(ctx context.Context, s *RenderedServer) (*radius.Credentials, *radius.Downloads, *jobs.Runner, *jobs.Store, error) {
	dir, err := os.MkdirTemp(b.rig.root, "netcred-")
	if err != nil {
		return nil, nil, nil, nil, err
	}
	ledger, err := jobs.OpenStore(ctx, filepath.Join(dir, "jobs.db"))
	if err != nil {
		return nil, nil, nil, nil, err
	}
	kp, err := authz.NewKindPolicy(resetApps{})
	if err != nil {
		return nil, nil, nil, nil, err
	}
	runner, err := jobs.NewAuthorizedRunner(ledger, nil, kp)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	deps := tlsca.Deps{Now: b.rig.cfg.Now, Rand: b.rig.cfg.Rand, Log: b.rig.cfg.Logger}
	cp, err := tlsca.Load(tlsca.ControlplaneConfig(), b.rig.renderedCADir(), deps)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	c, dl, err := netCredentials(netCredDeps{admin: b.fixtures, lock: &sync.Mutex{}, store: s.Store(), trustDir: b.rig.renderedTrustDir(),
		cpCA: cp, runner: runner, rand: b.rig.cfg.Rand, now: b.rig.cfg.Now, log: b.log, listDir: dir})
	return c, dl, runner, ledger, err
}

// issueFor issues a Linux certificate to f through the real action and the
// issue job, and writes the file's leaf and key where eapol_test reads
// them.
func (b *bridgeRig) issueFor(ctx context.Context, c *radius.Credentials, dl *radius.Downloads, runner *jobs.Runner, ledger *jobs.Store,
	f fixture) (deviceCert, string, error) {
	p := auth.Principal{Sub: f.id, Name: f.name, Session: auth.SessionRef{Kind: auth.SessionConsole, SID: "sid-" + f.name, CreatedAt: time.Unix(1_800_000_000, 0)}}
	const importPw = "identitytest-import-1044"
	pl, err := c.CheckIssue(ctx, p, radius.IssueRequest{Platform: radius.PlatformLinux, Name: "ci laptop", ImportPassword: secret.New([]byte(importPw))})
	if err != nil {
		return deviceCert{}, "", fmt.Errorf("CheckIssue: %w", err)
	}
	next, err := c.Actions()[accounts.KindIssueDeviceCertificate].Run(ctx, p, pl)
	pl.Destroy()
	if err != nil {
		return deviceCert{}, "", fmt.Errorf("the issue action: %w", err)
	}
	if want := auth.ProfilePath(p.Session.Kind) + "#network"; next != want {
		return deviceCert{}, "", fmt.Errorf("the issue action answered %q, want %q", next, want)
	}
	runner.Wait()
	// The landing names no job: the job is the one whose file the asking
	// session is offered.
	ready := dl.Ready(f.id, p.Session)
	if len(ready) != 1 {
		return deviceCert{}, "", fmt.Errorf("%d files offered to the asking session, want 1", len(ready))
	}
	id := ready[0]
	j, err := ledger.GetJob(ctx, id)
	if err != nil || j.Status != jobs.StatusSucceeded {
		return deviceCert{}, "", fmt.Errorf("the issue job: %v %+v", err, j)
	}
	file, ok := dl.Take(id, f.id, p.Session)
	if !ok {
		return deviceCert{}, "", errors.New("no file for the issue job")
	}
	key, leaf, _, err := pkcs12.DecodeChain(file.Body, importPw)
	if err != nil {
		return deviceCert{}, "", err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key.(*ecdsa.PrivateKey))
	if err != nil {
		return deviceCert{}, "", err
	}
	dir, err := os.MkdirTemp(b.rig.root, "issued-")
	if err != nil {
		return deviceCert{}, "", err
	}
	cert := deviceCert{cert: filepath.Join(dir, "leaf.pem"), key: filepath.Join(dir, "leaf.key"), serial: leaf.SerialNumber}
	if err := os.WriteFile(cert.cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw}), 0o600); err != nil {
		return deviceCert{}, "", err
	}
	if err := os.WriteFile(cert.key, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		return deviceCert{}, "", err
	}
	return cert, strings.SplitN(leaf.Subject.CommonName, ".", 2)[1], nil
}

// rejected runs EAP-TLS with cert and wants an Access-Reject.
func rejected(ctx context.Context, s *RenderedServer, what string, cert deviceCert) error {
	out, err := eapolWant(ctx, s, EapolFailure, what, tlsConfFor(cert))
	if err == nil && !strings.Contains(out, "RADIUS message: code=3 ") {
		err = fmt.Errorf("%s: no Access-Reject in eapol_test's output: %s", what, tail([]byte(out), 30))
	}
	return err
}

// TC-1044-30 (CI-R4 with an issued certificate): the file's leaf and key
// join by EAP-TLS through the real FreeRADIUS; after the person's own
// revoke job the same certificate is rejected.
func tc1044_30(ctx context.Context, b *bridgeRig, s *RenderedServer) error {
	c, dl, runner, ledger, err := b.bridgeCredentials(ctx, s)
	if err != nil {
		return err
	}
	f, err := b.account(ctx, "r4-issued", fixtureSpec{grants: []radius.Level{radius.LevelJoin}})
	if err != nil {
		return err
	}
	cert, deviceID, err := b.issueFor(ctx, c, dl, runner, ledger, f)
	if err != nil {
		return err
	}
	out, err := eapolWant(ctx, s, EapolSuccess, "EAP-TLS with an issued certificate", tlsConfFor(cert))
	if err != nil {
		return err
	}
	if err := sessionAccept("EAP-TLS", out); err != nil {
		return err
	}
	p := auth.Principal{Sub: f.id, Name: f.name}
	j, err := runner.SubmitFor(ctx, p.Submitter(), accounts.KindRevokeDeviceCertificate,
		accounts.DeviceSpec{AccountID: f.id, DeviceID: deviceID}, nil)
	if err != nil {
		return err
	}
	runner.Wait()
	if got, err := ledger.GetJob(ctx, j.ID); err != nil || got.Status != jobs.StatusSucceeded {
		return fmt.Errorf("the revoke job: %v %+v", err, got)
	}
	return rejected(ctx, s, "the issued certificate after its revoke", cert)
}

// TC-1044-31: losing join deletes the device records, so a re-grant does
// not bring the certificate back. The grant change is set_network's write
// and its revoke's network step, the NetworkHook, as the job runs them.
func tc1044_31(ctx context.Context, b *bridgeRig, s *RenderedServer) error {
	c, dl, runner, ledger, err := b.bridgeCredentials(ctx, s)
	if err != nil {
		return err
	}
	f, err := b.account(ctx, "r4-regrant", fixtureSpec{grants: []radius.Level{radius.LevelJoin}})
	if err != nil {
		return err
	}
	cert, _, err := b.issueFor(ctx, c, dl, runner, ledger, f)
	if err != nil {
		return err
	}
	users, err := accounts.NewUsers(accounts.UsersDeps{Admin: b.fixtures, Realm: baselineRealm, ConsoleClient: baselineConsole})
	if err != nil {
		return err
	}
	reader, err := radius.NewKeycloakAccounts(b.fixtures, baselineRealm, b.rig.cfg.Rand)
	if err != nil {
		return err
	}
	signOff, err := storeDisconnector(s.Store(), reader, b.rig.cfg.Rand, b.log)
	if err != nil {
		return err
	}
	hook, err := radius.NewNetworkHook(reader, users, &sync.Mutex{}, signOff)
	if err != nil {
		return err
	}
	if err := users.SetNetwork(ctx, f.id, nil); err != nil {
		return err
	}
	if _, err := hook.Revoke(ctx, f.id, accounts.NetworkChange); err != nil {
		return err
	}
	if _, devices, err := netAttrs(ctx, b.fixtures, f.id); err != nil || len(devices) != 0 {
		return fmt.Errorf("after join was removed the account holds %v (%v)", devices, err)
	}
	if err := users.SetNetwork(ctx, f.id, []string{string(radius.LevelJoin)}); err != nil {
		return err
	}
	return rejected(ctx, s, "the old certificate after join was granted again", cert)
}
