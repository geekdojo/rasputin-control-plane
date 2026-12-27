package identitytest

// CI SO-8d (geekdojo/geekdojo-brain#1039, TC-1039-21 to -27): the private
// network's port-less address on the console stack. The real api from this
// tree runs the pinned Headscale through its own supervisor, relays the
// coordinator's sign-in and control paths at https://ci.local, and keeps
// Headscale's own listener at :18080 for nodes. Clients are the digest-pinned
// tailscale/tailscale image, run with docker on the host network.
//
// It needs root, the runner's systemd, the pinned identity service and the
// docker CLI and daemon. It refuses to run where /run/rasputin-mesh-version
// exists, since the api's coordinator data gate writes its record there, and
// it removes only the containers, files and run record it made.

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/chromedp"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/api"
	"github.com/geekdojo/rasputin-control-plane/api/internal/doors"
	"github.com/geekdojo/rasputin-control-plane/api/internal/functest"
	"github.com/geekdojo/rasputin-control-plane/api/internal/mesh"
	"github.com/geekdojo/rasputin-control-plane/api/internal/mesh/meshstable"
	"github.com/geekdojo/rasputin-control-plane/api/internal/proctest"
	"github.com/geekdojo/rasputin-control-plane/api/internal/tlsca"
)

const (
	// portlessListen is Headscale's own listener, the api's on an appliance.
	portlessListen = "127.0.0.1:18080"
	// portlessRunRecord is where the api's coordinator data gate records.
	portlessRunRecord = "/run/rasputin-mesh-version"
	// portlessAdmin is the account that mints client A's key.
	portlessAdmin = "mesh-portless-admin"
	// portlessUser is the coordinator user client B and D enrol under.
	portlessUser = "so8d"
	// c31Policy is C31, the policy the relay sets on every relayed answer
	// (signin-origin.md; api/internal/api/mesh_relay.go).
	c31Policy = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
	// tsSocket is tailscaled's socket inside each client container.
	tsSocket = "/tmp/tailscaled.sock"
	// hostsFile is where the runner's resolver reads host names first.
	hostsFile = "/etc/hosts"
	// portlessAwaitBound bounds each of SO-8d's waits on a fact. Every fact
	// here comes in seconds once its cause holds (a container re-created, a
	// grant drained, a key minted, a peer listed, an AuthURL printed), so a
	// wait still unmet after this fails the test in minutes instead of
	// running out the step's shared -test.timeout and starving every later
	// test of it. It ends a test, never a product state.
	portlessAwaitBound = 5 * time.Minute
)

// portless is the test's own docker state.
type portless struct {
	t      *testing.T
	ctx    context.Context
	prefix string
	hs     string // Headscale's container name, the api's too
	trust  string // the api's trust directory
	keys   string // the directory the clients read their keys from
	made   []string
	b      tsSelf
	ca     *tlsca.CA // the stack's controlplane CA
	db     *sql.DB   // rasputin.db, read-only, opened on first use
}

// tsSelf is one client's own node, from tailscale status --json.
type tsSelf struct {
	ID           string
	HostName     string
	TailscaleIPs []string
}

// tsPeer is one peer in tailscale status --json. InMagicSock says the
// client's connection layer holds it: tailscale ping fails with "unknown
// peer" until it does, though the peer is already in the netmap.
type tsPeer struct {
	tsSelf
	InMagicSock bool
}

// tsStatus is tailscale status --json, in part.
type tsStatus struct {
	BackendState string
	AuthURL      string
	Self         tsSelf
	Peer         map[string]tsPeer
}

func TestIdentitySystemd_MeshPortlessJoin(t *testing.T) {
	if uid := os.Geteuid(); uid != 0 {
		functest.SkipOrFail(t, systemdSwitchEnv, "the port-less join test needs root, and this is uid %d", uid)
		return
	}
	if out, err := exec.Command("docker", "info", "--format", "{{.ServerVersion}}").CombinedOutput(); err != nil {
		functest.SkipOrFail(t, systemdSwitchEnv, "the port-less join test needs the docker CLI and daemon: %v: %s", err, bytes.TrimSpace(out))
		return
	}
	if _, err := os.Lstat(portlessRunRecord); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("refusing to run: %s exists, so a coordinator data gate already records on this machine", portlessRunRecord)
	}
	var tag [5]byte
	if _, err := rand.Read(tag[:]); err != nil {
		t.Fatal(err)
	}
	p := &portless{t: t, prefix: "rasputin-1039-" + hex.EncodeToString(tag[:])}
	p.hs = p.prefix + "-hs"
	p.made = []string{p.hs}
	t.Cleanup(p.cleanup)
	p.mapConsoleHost()

	env := strings.Join([]string{os.Getenv(ConsoleAPIEnvEnv),
		"RASPUTIN_MESH_BACKEND=headscale",
		"RASPUTIN_HTTP_ADDR=127.0.0.1:80",
		"RASPUTIN_HEADSCALE_LISTEN_ADDR=" + portlessListen,
		"RASPUTIN_HEADSCALE_CONTAINER=" + p.hs}, "\n")
	t.Setenv(ConsoleAPIEnvEnv, env)

	start := time.Now()
	s, ctx, admin := startConsoleStack(t, consoleStackOpts{beforeAPI: p.layOutStable})
	if s == nil {
		return
	}
	p.ctx = ctx
	pin, ok := mesh.BakedImageRef("headscale")
	if !ok || mesh.ImageVersion(pin) != "0.29.9" {
		t.Fatalf("the Headscale pin is %q, want 0.29.9", pin)
	}
	cfgPath := filepath.Join(s.dataDir, "mesh", "headscale", "config", "config.yaml")
	p.await(ctx, s, "the api re-created Headscale on the 0.29.9 pin with the port-less address and the relay file", func() (bool, string) {
		img, err := p.docker("inspect", "--type", "container", "--format", "{{.Config.Image}}|{{.State.Running}}", p.hs)
		if err != nil || img != pin+"|true" {
			return false, "container " + img
		}
		b, err := os.ReadFile(cfgPath)
		if err != nil || !strings.Contains(string(b), "server_url: https://ci.local\n") {
			return false, "config.yaml has no port-less server_url"
		}
		if _, err := os.Stat(filepath.Join(s.dataDir, "mesh", "headscale", "config", "derp.yaml")); err != nil {
			return false, "no derp.yaml"
		}
		return true, ""
	})

	// TC-1035-27: the upgrade from the previous release. The re-create above
	// made the container without an oidc block (TC-1037-03 and -04 cover
	// the machinery); the first Job that writes the secret makes the one
	// in-place restart that reads it, and the provider is built.
	first := p.awaitLiveJob(ctx, s, start)
	if first.Output.Secret != "written" {
		t.Errorf("TC-1035-27: the first live %s Job's output is %+v, want secret written", mesh.SignInKind, first.Output)
	}
	if n := len(s.logLines("event=mesh.container_recreate")); n != 1 {
		t.Errorf("TC-1035-27: the api logged %d mesh.container_recreate records, want 1", n)
	}
	if all, job := s.logLines("event=mesh.config_restart"), s.logLines("event=mesh.config_restart", "job_id="+first.ID); len(all) != 1 || len(job) != 1 {
		t.Errorf("TC-1035-27: the config restarts so far are %q, want one, made by Job %s", all, first.ID)
	}
	if b, err := os.ReadFile(cfgPath); err != nil || !strings.Contains(string(b), "\noidc:\n") {
		t.Errorf("TC-1035-27: config.yaml holds no oidc block after the secret was written (%v)", err)
	}
	if code, err := p.callbackStatus(ctx, s, "https://"+portlessListen); err != nil || code != http.StatusBadRequest {
		t.Errorf("TC-1035-27: /oidc/callback answered %d (%v), want 400: the provider is built", code, err)
	}

	// TC-1039-21: client A joins at the port-less address with a key the
	// console minted.
	adminID, adminPw := s.account(t, admin, portlessAdmin, "admin")
	defer adminPw.Destroy()
	t.Cleanup(func() {
		if _, err := admin.Admin(context.Background(), http.MethodDelete, "/admin/realms/"+baselineRealm+"/users/"+adminID, nil, nil); err != nil {
			t.Errorf("delete the fixture %s: %v", adminID, err)
		}
	})
	gctx, gcancel := context.WithTimeout(ctx, portlessAwaitBound)
	s.awaitGrantDrained(gctx, admin, adminID)
	gcancel()
	cc := s.consoleClient(s.signInGoAs(ctx, netip.MustParseAddr("127.0.0.6"), portlessAdmin, adminPw))
	// TC-1035-28: a console sign-in makes no coordinator user.
	if u, ok := p.userNamed(p.hs, portlessAdmin); ok {
		t.Errorf("TC-1035-28: after the console sign-in Headscale lists the user %+v", u)
	}
	var key []byte
	p.await(ctx, s, "POST /api/mesh/keys answers 201 with a key", func() (bool, string) {
		status, body := cc.call(t, http.MethodPost, "api/mesh/keys", `{"name":"so8d client a","expiresIn":"1h"}`)
		if status != http.StatusCreated {
			return false, fmt.Sprintf("HTTP %d %.200s", status, body)
		}
		var created struct {
			HSValue string `json:"hsValue"`
		}
		if err := json.Unmarshal(body, &created); err != nil || created.HSValue == "" {
			t.Fatalf("POST /api/mesh/keys: 201 with no key (%v)", err)
		}
		key = []byte(created.HSValue)
		return true, ""
	})
	p.writeKey("a", key)
	clear(key)
	a := p.client("a")
	p.cli(a, "up", "--login-server=https://ci.local", "--auth-key=file:/keys/a", "--hostname=a", "--timeout=3m")
	aSt := p.status(a)
	if aSt.BackendState != "Running" {
		t.Fatalf("client A is %s, want Running", aSt.BackendState)
	}
	if got := p.controlURL(a); got != "https://ci.local" {
		t.Errorf("client A's ControlURL is %q, want https://ci.local", got)
	}
	logs := p.mustDocker("logs", a)
	port80 := regexp.MustCompile(`noise dial \(http://ci\.local:80/ts2021[^)]*\) = \(<nil>, unexpected HTTP response: 302 Found\)`)
	port443 := regexp.MustCompile(`noise dial \(https://ci\.local:443/ts2021[^)]*\) = \(&\{.*, <nil>\)`)
	if !port80.MatchString(logs) || !port443.MatchString(logs) {
		t.Errorf("client A's log lacks the port-80 302 and the port-443 connection:\n%s", grepLines(logs, "noise dial"))
	}
	ports := strings.Split(p.mustDocker("port", p.hs), "\n")
	slices.Sort(ports)
	if want := []string{"3478/udp -> 127.0.0.1:3478", "8080/tcp -> 127.0.0.1:18080"}; !slices.Equal(ports, want) {
		t.Errorf("Headscale publishes %q, want %q", ports, want)
	}
	if out, err := exec.Command("ss", "-Hltnp", "sport = :443").CombinedOutput(); err != nil ||
		!strings.Contains(string(out), "127.0.0.1:443") || !strings.Contains(string(out), "pid="+strconv.Itoa(s.api.Process.Pid)+",") {
		t.Errorf("the api (pid %d) does not hold 127.0.0.1:443: %v\n%s", s.api.Process.Pid, err, out)
	}
	if n := p.nodesNamed("a"); n != 1 {
		t.Errorf("Headscale holds %d nodes named a, want 1", n)
	}

	// TC-1039-22: the relay map stays on Headscale's own listener.
	var dm struct {
		Regions map[string]struct {
			RegionCode string
			Nodes      []struct {
				HostName string
				DERPPort int
				STUNPort int
			}
		}
	}
	if err := json.Unmarshal([]byte(p.cli(a, "debug", "derp-map")), &dm); err != nil {
		t.Fatalf("tailscale debug derp-map: %v", err)
	}
	r999, ok := dm.Regions["999"]
	if !ok || r999.RegionCode != "rasputin" || len(r999.Nodes) != 1 ||
		r999.Nodes[0].HostName != "ci.local" || r999.Nodes[0].DERPPort != 18080 || r999.Nodes[0].STUNPort != 3478 {
		t.Errorf("region 999 is %+v, want one node ci.local DERP 18080 STUN 3478", r999)
	}
	for id, r := range dm.Regions {
		for _, n := range r.Nodes {
			if n.DERPPort == 0 || n.DERPPort == 443 {
				t.Errorf("region %s node %s announces DERP on 443", id, n.HostName)
			}
		}
	}

	// TC-1039-23: B, enrolled under the stable, keeps its node and address.
	bc := p.prefix + "-b"
	bSt := p.status(bc)
	if bSt.BackendState != "Running" || bSt.Self.ID != p.b.ID || !slices.Equal(bSt.Self.TailscaleIPs, p.b.TailscaleIPs) {
		t.Errorf("client B is %s as %s %v, want Running as %s %v", bSt.BackendState, bSt.Self.ID, bSt.Self.TailscaleIPs, p.b.ID, p.b.TailscaleIPs)
	}
	if n := p.nodesNamed("b"); n != 1 {
		t.Errorf("Headscale holds %d nodes named b, want 1", n)
	}
	aIP := aSt.Self.TailscaleIPs[0]
	p.awaitPeer(ctx, s, bc, aIP)
	if out := p.cli(bc, "ping", "--until-direct=false", "-c", "5", "--timeout=10s", aIP); !strings.Contains(out, "pong from a") {
		t.Errorf("tailscale ping from B to A: %s", out)
	}

	// TC-1039-24: D enrols at Headscale's own listener, beside server_url.
	d := p.client("d")
	p.writeKey("d", p.stableKey())
	p.cli(d, "up", "--login-server=https://ci.local:18080", "--auth-key=file:/keys/d", "--hostname=d", "--timeout=3m")
	if st := p.status(d); st.BackendState != "Running" {
		t.Errorf("client D is %s, want Running", st.BackendState)
	}
	if got := p.controlURL(d); got != "https://ci.local:18080" {
		t.Errorf("client D's ControlURL is %q, want https://ci.local:18080", got)
	}
	p.awaitPeer(ctx, s, d, aIP)

	// TC-1035-23: a user-role fixture's device joins by signing in at the
	// home door, through the relay (H-PROXY, T335).
	userID, userPw := s.account(t, admin, meshSignInUser, "")
	defer userPw.Destroy()
	t.Cleanup(func() {
		if _, err := admin.Admin(context.Background(), http.MethodDelete, "/admin/realms/"+baselineRealm+"/users/"+userID, nil, nil); err != nil {
			t.Errorf("delete the fixture %s: %v", userID, err)
		}
	})
	appRole(t, admin, userID, "user")
	// TC-1035-24 needs the fixture's address to be one the identity service
	// hands a client: only the confirmed email leaves the realm
	// (flows.AttrConfirmedEmail; the email scope's one mapper,
	// migrations.ConfirmedEmailMapper). An administrator confirms it the
	// product's way.
	users, err := accounts.NewUsers(accounts.UsersDeps{Admin: admin, Realm: baselineRealm, ConsoleClient: baselineConsole})
	if err != nil {
		t.Fatal(err)
	}
	if err := users.ConfirmEmail(ctx, userID); err != nil {
		t.Fatalf("confirm the fixture's email: %v", err)
	}
	c := p.client("c")
	cURL := p.startJoin(ctx, s, c, "https://ci.local", "c")
	// TC-1035-33 (sign-in live): the registration page sends the browser
	// to the home door.
	if resp, err := s.client(nil).Get(cURL); err != nil {
		t.Errorf("GET %s: %v", cURL, err)
	} else {
		_ = resp.Body.Close()
		if loc, _ := resp.Location(); resp.StatusCode != http.StatusFound || loc == nil || loc.Host != "sso-"+consoleCID+".local" {
			t.Errorf("TC-1035-33: with sign-in live %s answered %d to %v, want 302 to the home door", cURL, resp.StatusCode, loc)
		}
	}
	bctx := s.browser(ctx)
	auth, csrf := p.browserJoin(ctx, s, bctx, cURL, meshSignInUser, userPw)
	checkAuthRequest(t, auth)
	checkLaxCookies(t, csrf)
	p.await(ctx, s, "client C is Running after its sign-in", func() (bool, string) {
		st := p.status(c).BackendState
		return st == "Running", st
	})

	// TC-1035-24: the node belongs to the person, by issuer and subject,
	// and carries the person's name and confirmed email. The realm's profile
	// has one name field, firstName (flows.ApplyProfile removes lastName), so
	// the fixture's full name is "Console".
	table, err := doors.New(consoleCID)
	if err != nil {
		t.Fatal(err)
	}
	wantID := table.Home.Issuer + "/" + userID
	var owner hsUser
	for _, u := range p.users(p.hs) {
		if u.ProviderID == wantID {
			owner = u
		}
	}
	if owner.Name != meshSignInUser || owner.Email != meshSignInUser+"@console.invalid" || owner.DisplayName != "Console" {
		t.Errorf("TC-1035-24: the user with provider id %s is %+v, want the fixture's sign-in name, confirmed email and name", wantID, owner)
	}
	for _, n := range p.nodes(p.hs) {
		if n.GivenName == "c" && n.User.ID != owner.ID {
			t.Errorf("TC-1035-24: client C's node belongs to %+v, want %+v", n.User, owner)
		}
	}

	// TC-1035-25: the realm gate refuses a join by someone with no app
	// access, and Headscale makes nothing.
	noneID, nonePw := s.account(t, admin, meshSignInNone, "")
	defer nonePw.Destroy()
	t.Cleanup(func() {
		if _, err := admin.Admin(context.Background(), http.MethodDelete, "/admin/realms/"+baselineRealm+"/users/"+noneID, nil, nil); err != nil {
			t.Errorf("delete the fixture %s: %v", noneID, err)
		}
	})
	usersBefore, nodesBefore := len(p.users(p.hs)), len(p.nodes(p.hs))
	e := p.client("e")
	checkNoAccess(t, p.refusedNoAccess(ctx, s, p.startJoin(ctx, s, e, "https://ci.local", "e"), meshSignInNone, nonePw))
	if u, n := len(p.users(p.hs)), len(p.nodes(p.hs)); u != usersBefore || n != nodesBefore {
		t.Errorf("TC-1035-25: Headscale holds %d users and %d nodes after the refused join, want %d and %d", u, n, usersBefore, nodesBefore)
	}

	// TC-1035-20: a harness coordinator rendered through SignInConfig with
	// the issuer required at start, so it is healthy only once it reached
	// and trusted the issuer from inside its container.
	sec := meshSecret(t, admin)
	he := s.harnessEnv("mesh-harness")
	hURL, _, err := he.HeadscaleWith(ctx, HeadscaleOpts{ServerURL: "https://" + consoleCID + ".local", ListenHost: harnessListenHost,
		MeshCA: p.ca, SignIn: harnessSignIn(t), Secret: sec})
	sec.Destroy()
	if err != nil {
		t.Fatalf("TC-1035-20: the harness coordinator with only_start_if_oidc_is_available: %v", err)
	}
	if code, err := p.callbackStatus(ctx, s, hURL); err != nil || code != http.StatusBadRequest {
		t.Errorf("TC-1035-20: the harness's /oidc/callback answered %d (%v), want 400", code, err)
	}

	// TC-1035-26: Headscale's own allowed_groups refuses a person the realm
	// gate passes, when the role is not listed.
	f := p.clientAt("f", harnessListenHost)
	hu, err := url.Parse(hURL)
	if err != nil {
		t.Fatal(err)
	}
	fURL := p.startJoin(ctx, s, f, "https://ci.local:"+hu.Port(), "f")
	if code := p.replayRefused(ctx, s, hURL, fURL, meshSignInUser, userPw); code != http.StatusUnauthorized {
		t.Errorf("TC-1035-26: the harness answered the replayed callback %d, want 401", code)
	}
	if logs, _ := p.docker("logs", he.HeadscaleContainer()); !strings.Contains(logs, "unauthorised group") {
		t.Errorf("TC-1035-26: the harness's Headscale logged no unauthorised group refusal:\n%s", grepLines(logs, "oidc"))
	}
	if u, n := p.users(he.HeadscaleContainer()), p.nodes(he.HeadscaleContainer()); len(u) != 0 || len(n) != 0 {
		t.Errorf("TC-1035-26: the harness holds users %+v and nodes %+v, want none", u, n)
	}

	// TC-1035-21: the coordinator starts with the identity service down.
	// It serves, without a sign-in provider, and the api warns.
	if out, err := s.cfg.Run(ctx, "systemctl", "stop", s.pair.KCUnit); err != nil {
		t.Fatalf("systemctl stop %s: %v: %s", s.pair.KCUnit, err, out)
	}
	p.mustDocker("restart", p.hs)
	p.await(ctx, s, "the api's Headscale is healthy without its provider and the api warns", func() (bool, string) {
		code, err := p.callbackStatus(ctx, s, "https://"+portlessListen)
		if err != nil || code != http.StatusNotFound {
			return false, fmt.Sprintf("/oidc/callback %d %v", code, err)
		}
		ids := alertIDs(t, cc)
		return slices.Contains(ids, meshPausedAlert), fmt.Sprintf("alerts %v", ids)
	})
	p.await(ctx, s, "client A is Running after the coordinator's restart", func() (bool, string) {
		st := p.status(a).BackendState
		return st == "Running", st
	})

	// TC-1035-33 (TC-1039-25 re-homed): with no provider, Headscale serves
	// the command-line registration page, port-less, under C31.
	g := p.client("g")
	authURL := p.startJoin(ctx, s, g, "https://ci.local", "g")
	if !regexp.MustCompile(`^https://ci\.local/register/[^/:?]+$`).MatchString(authURL) {
		t.Errorf("client G's AuthURL is %q, want https://ci.local/register/<id>", authURL)
	}
	p.checkRegisterPage(s, authURL)
	tb := newTab(t, bctx, "https://"+consoleCID+".local")
	m := tb.mark()
	tb.step(chromedp.Navigate(authURL), "open "+authURL)
	reqs, _ := tb.since(m)
	var doc *request
	for i, r := range reqs {
		if r.document && r.url == authURL {
			doc = &reqs[i]
		}
		// Chromium records a load C31 refuses, then fails it with reason
		// csp: every subresource must have been refused that way.
		if !r.document && !strings.HasSuffix(r.url, "/favicon.ico") &&
			(r.status != 0 || !strings.HasSuffix(r.failed, " "+string(network.BlockedReasonCsp))) {
			t.Errorf("the registration page requested %s %s (status %d, failed %q), want it blocked by the browser with reason csp", r.method, r.url, r.status, r.failed)
		}
	}
	if doc == nil || doc.status != http.StatusOK {
		t.Errorf("Chromium's load of %s: %+v, want 200", authURL, doc)
	}

	// TC-1035-22: the identity service comes back; once the api's door probe
	// reads the real home door (CI's loopback :443) as answering, it restarts
	// the coordinator once, with no manual step, and the warning clears. A
	// Job waiting on the home door may come first.
	back := time.Now()
	if out, err := s.cfg.Run(ctx, "systemctl", "start", s.pair.KCUnit); err != nil {
		t.Fatalf("systemctl start %s: %v: %s", s.pair.KCUnit, err, out)
	}
	p.awaitLiveJob(ctx, s, back)
	if code, err := p.callbackStatus(ctx, s, "https://"+portlessListen); err != nil || code != http.StatusBadRequest {
		t.Errorf("TC-1035-22: /oidc/callback answered %d (%v) after the recovery, want 400", code, err)
	}
	p.await(ctx, s, "the paused warning is gone", func() (bool, string) {
		ids := alertIDs(t, cc)
		return !slices.Contains(ids, meshPausedAlert), fmt.Sprintf("alerts %v", ids)
	})
	hc := p.client("h")
	p.browserJoin(ctx, s, bctx, p.startJoin(ctx, s, hc, "https://ci.local", "h"), meshSignInUser, userPw)
	p.await(ctx, s, "client H is Running after its sign-in", func() (bool, string) {
		st := p.status(hc).BackendState
		return st == "Running", st
	})
	var restartedJobs []signInJob
	for _, j := range p.signInJobs(s, back) {
		switch {
		case j.Output.Restarted:
			restartedJobs = append(restartedJobs, j)
		case len(restartedJobs) == 0 && j.Output.Waiting != "" && j.Output.Waiting != "the home door":
			t.Errorf("TC-1035-22: Job %s waits on %q, want the home door", j.ID, j.Output.Waiting)
		}
	}
	if len(restartedJobs) != 1 || !restartedJobs[0].Output.Live {
		t.Errorf("TC-1035-22: Jobs with restarted:true since the identity service's start: %+v, want exactly one, live", restartedJobs)
	}
	if st := p.status(a).BackendState; st != "Running" {
		t.Errorf("TC-1035-22: client A is %s after the restart, want Running", st)
	}
	p.awaitPeer(ctx, s, bc, aIP)
	if out := p.cli(bc, "ping", "--until-direct=false", "-c", "5", "--timeout=10s", aIP); !strings.Contains(out, "pong from a") {
		t.Errorf("TC-1035-22: tailscale ping from B to A after the restart: %s", out)
	}

	// TC-1036-01 to -07 and -33 to -35: whose a joined device is, its
	// removal, and its loss with its person's access, as of a join not
	// confirmed yet (geekdojo/geekdojo-brain#1036).
	(&deviceRig{p: p, s: s, ctx: ctx, admin: cc, by: adminID, a: a, b: bc, c: c, d: d, h: hc,
		first: userID, firstPw: userPw, users: users, session: admin}).personDevices()

	// TC-1039-26: no other Headscale path on :443, and :80 never upgrades.
	https := s.client(nil)
	for _, pr := range [][2]string{
		{"GET", "/api/v1/apikey"}, {"GET", "/swagger"}, {"GET", "/swagger/v1/openapiv2.json"}, {"GET", "/apple"},
		{"GET", "/apple/ios"}, {"GET", "/windows"}, {"POST", "/verify"}, {"GET", "/health"}, {"GET", "/version"},
		{"GET", "/robots.txt"}, {"GET", "/derp"}, {"GET", "/derp/probe"}, {"GET", "/bootstrap-dns"},
		{"GET", "/machine/ping-response"}, {"POST", "/machine/ping-response"}, {"GET", "/ts2021"}, {"POST", "/key"},
		{"PUT", "/register/x"}, {"HEAD", "/key"}, {"HEAD", "/register/x"},
	} {
		req, _ := http.NewRequestWithContext(ctx, pr[0], "https://"+consoleCID+".local"+pr[1], nil)
		resp, err := https.Do(req)
		if err != nil {
			t.Errorf("%s %s: %v", pr[0], pr[1], err)
			continue
		}
		_ = resp.Body.Close()
		if csp := resp.Header.Get("Content-Security-Policy"); csp == "" || csp == c31Policy {
			t.Errorf("%s %s on :443 answered %d with policy %q: relayed, or no policy", pr[0], pr[1], resp.StatusCode, csp)
		}
	}
	plain := &http.Client{Transport: &http.Transport{Proxy: nil}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "http://127.0.0.1:80/ts2021", nil)
	req.Host = consoleCID + ".local"
	req.Header.Set("Upgrade", "tailscale-control-protocol")
	req.Header.Set("Connection", "upgrade")
	if resp, err := plain.Do(req); err != nil {
		t.Errorf("POST /ts2021 on :80: %v", err)
	} else {
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusFound {
			t.Errorf("POST /ts2021 with the upgrade on :80 answered %d, want 302", resp.StatusCode)
		}
	}

	// TC-1039-27: no exported UI file falls under a relayed pattern.
	checkUIOutsideRelay(t, os.Getenv(UIDirEnv))
}

// layOutStable lays out Headscale as v2026.12.0 left it, in the api's own
// Headscale state directory, and enrols client B at Headscale's own listener
// (TC-1039-23).
func (p *portless) layOutStable(t *testing.T, dataDir string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute) // bounds the lay-out's docker calls only
	defer cancel()
	p.ctx = ctx
	p.trust = filepath.Join(dataDir, "trust")
	ca, err := tlsca.Ensure(tlsca.ControlplaneConfig().ForCluster(consoleCID), p.trust, "rasputin",
		tlsca.Deps{Now: time.Now, Rand: rand.Reader, Log: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	p.ca = ca
	state := filepath.Join(dataDir, "mesh", "headscale")
	conf, data, certs := filepath.Join(state, "config"), filepath.Join(state, "data"), filepath.Join(state, "certs")
	for _, d := range []string{conf, data, certs} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	sup, err := mesh.NewDockerSupervisor(mesh.DockerSupervisorConfig{StateDir: state, ContainerName: p.hs, ListenAddr: portlessListen,
		ServerURL: "https://" + consoleCID + ".local", ClusterID: consoleCID, MeshCA: ca, DataGate: noGate{}, Log: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	spec, err := sup.LeafConsumer().Spec()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ca.MintLeafToDisk(certs, spec); err != nil {
		t.Fatal(err)
	}
	p.bridgeForward(net.JoinHostPort("127.0.0.1", cmpOr(os.Getenv(ConsolePortEnv), "443")))
	if err := os.WriteFile(filepath.Join(conf, "config.yaml"), meshstable.Config("https://ci.local:18080", true), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(conf, "extra_records.json"), []byte("[]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	p.mustDocker("pull", meshstable.Ref028)
	p.mustDocker(meshstable.RunArgs(p.hs, portlessListen, conf, data, certs, meshstable.Ref028, true)...)
	pool := x509.NewCertPool()
	pool.AddCert(ca.Cert)
	hc := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: nil, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool}}}
	err = proctest.Await(ctx, nil, func(context.Context) (bool, string, error) {
		resp, err := hc.Get("https://" + portlessListen + "/health")
		if err != nil {
			return false, err.Error(), nil
		}
		_ = resp.Body.Close()
		return resp.StatusCode == http.StatusOK, "HTTP " + resp.Status, nil
	}, nil)
	if err != nil {
		t.Fatal(errNamed("the stable's Headscale answers /health", err))
	}
	p.mustDocker("exec", p.hs, "headscale", "users", "create", portlessUser)
	p.keys = filepath.Join(dataDir, "..", "mesh-portless-keys")
	if err := os.MkdirAll(p.keys, 0o700); err != nil {
		t.Fatal(err)
	}
	p.writeKey("b", p.stableKey())
	b := p.client("b")
	p.cli(b, "up", "--login-server=https://ci.local:18080", "--auth-key=file:/keys/b", "--hostname=b", "--timeout=3m")
	st := p.status(b)
	if st.BackendState != "Running" || st.Self.ID == "" || len(st.Self.TailscaleIPs) == 0 {
		t.Fatalf("client B under the stable is %s as %q %v", st.BackendState, st.Self.ID, st.Self.TailscaleIPs)
	}
	p.b = st.Self
}

// noGate is the lay-out's data gate: its supervisor is never started, only
// asked for the leaf's specification.
type noGate struct{}

func (noGate) BeforeStart(context.Context, string) error { return nil }

// stableKey is a pre-auth key for portlessUser, made by headscale in the
// container.
func (p *portless) stableKey() []byte {
	p.t.Helper()
	var users []map[string]any
	if err := json.Unmarshal([]byte(p.mustDocker("exec", p.hs, "headscale", "users", "list", "-o", "json")), &users); err != nil {
		p.t.Fatalf("users list: %v", err)
	}
	var id string
	for _, u := range users {
		if u["name"] == portlessUser {
			id = fmt.Sprint(u["id"])
		}
	}
	var k struct {
		Key string `json:"key"`
	}
	out := p.mustDocker("exec", p.hs, "headscale", "preauthkeys", "create", "-u", id, "-e", "1h", "-o", "json")
	if err := json.Unmarshal([]byte(out), &k); err != nil || k.Key == "" {
		p.t.Fatalf("preauthkeys create gave no key (%v)", err)
	}
	return []byte(k.Key)
}

// writeKey writes a client's key where its container reads it, owner-only.
func (p *portless) writeKey(name string, key []byte) {
	p.t.Helper()
	if err := os.WriteFile(filepath.Join(p.keys, name), key, 0o600); err != nil {
		p.t.Fatal(err)
	}
}

// client starts tailscaled for name on the host network, with ci.local at
// 127.0.0.1 and only the controlplane CA trusted, and returns its container.
func (p *portless) client(name string) string {
	p.t.Helper()
	return p.clientAt(name, "127.0.0.1")
}

// clientAt is client with ci.local at ip: the harness coordinator listens
// on its own loopback address (geekdojo/geekdojo-brain#1035).
func (p *portless) clientAt(name, ip string) string {
	p.t.Helper()
	c := p.prefix + "-" + name
	p.made = append(p.made, c)
	p.mustDocker("run", "-d", "--name", c, "--network", "host", "--add-host", "ci.local:"+ip,
		"-e", "SSL_CERT_FILE=/certs/ca.pem", "-e", "TS_DEBUG_NOISE_DIAL=1",
		"-v", filepath.Join(p.trust, "mesh-ca.pem")+":/certs/ca.pem:ro", "-v", p.keys+":/keys:ro",
		"--entrypoint", "tailscaled", TailscaleImage,
		"--tun=userspace-networking", "--statedir=/var/lib/tailscale", "--socket="+tsSocket, "--port=0", "--no-logs-no-support")
	return c
}

// cli runs the tailscale CLI in container c.
func (p *portless) cli(c string, args ...string) string {
	p.t.Helper()
	return p.mustDocker(append([]string{"exec", c, "tailscale", "--socket=" + tsSocket}, args...)...)
}

func (p *portless) status(c string) tsStatus {
	p.t.Helper()
	var st tsStatus
	if err := json.Unmarshal([]byte(p.cli(c, "status", "--json")), &st); err != nil {
		p.t.Fatalf("%s status: %v", c, err)
	}
	return st
}

func (p *portless) controlURL(c string) string {
	p.t.Helper()
	var prefs struct{ ControlURL string }
	if err := json.Unmarshal([]byte(p.cli(c, "debug", "prefs")), &prefs); err != nil {
		p.t.Fatalf("%s prefs: %v", c, err)
	}
	return prefs.ControlURL
}

// awaitPeer waits on the fact that c can reach the peer at ip: the peer is
// listed and in c's connection layer (InMagicSock), which is what tailscale
// ping needs. Listed alone is not enough: the netmap can carry the peer before
// the connection layer takes it.
func (p *portless) awaitPeer(ctx context.Context, s *consoleStack, c, ip string) {
	p.t.Helper()
	p.await(ctx, s, c+" holds the peer at "+ip, func() (bool, string) {
		for _, peer := range p.status(c).Peer {
			if slices.Contains(peer.TailscaleIPs, ip) {
				if peer.InMagicSock {
					return true, ""
				}
				return false, "listed, not yet in magicsock"
			}
		}
		return false, "not yet a peer"
	})
}

// nodesNamed counts Headscale's nodes whose name is name.
func (p *portless) nodesNamed(name string) int {
	p.t.Helper()
	var nodes []map[string]any
	if err := json.Unmarshal([]byte(p.mustDocker("exec", p.hs, "headscale", "nodes", "list", "-o", "json")), &nodes); err != nil {
		p.t.Fatalf("nodes list: %v", err)
	}
	n := 0
	for _, node := range nodes {
		if node["name"] == name || node["given_name"] == name {
			n++
		}
	}
	return n
}

// checkRegisterPage fetches the registration page through :443 and checks
// the api's leaf answered and the answer carries exactly C31.
func (p *portless) checkRegisterPage(s *consoleStack, authURL string) {
	t := p.t
	t.Helper()
	resp, err := s.client(nil).Get(authURL)
	if err != nil {
		t.Fatalf("GET %s: %v", authURL, err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("GET %s answered %d, want 200", authURL, resp.StatusCode)
	}
	if v := resp.Header.Values("Content-Security-Policy"); len(v) != 1 || v[0] != c31Policy {
		t.Errorf("GET %s carries policy %q, want exactly C31", authURL, v)
	}
	b, err := os.ReadFile(filepath.Join(s.dataDir, "tls", "api", "leaf.pem"))
	if err != nil {
		t.Fatal(err)
	}
	blk, _ := pem.Decode(b)
	if blk == nil || resp.TLS == nil || len(resp.TLS.PeerCertificates) == 0 || !bytes.Equal(resp.TLS.PeerCertificates[0].Raw, blk.Bytes) {
		t.Errorf("GET %s was not answered with the api's leaf", authURL)
	}
}

// checkUIOutsideRelay walks the UI export and fails on any file the relay
// would take, by GET or HEAD, at its own path or the path it is served at.
func checkUIOutsideRelay(t *testing.T, uiDir string) {
	t.Helper()
	relay, err := api.NewMeshRelay(api.MeshRelayConfig{Upstream: &url.URL{Scheme: "https", Host: portlessListen}, Transport: http.DefaultTransport,
		Log: slog.New(slog.DiscardHandler), IDs: func() string { return "so8d" }})
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	err = filepath.WalkDir(uiDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, _ := filepath.Rel(uiDir, path)
		paths := []string{"/" + filepath.ToSlash(rel)}
		if strings.HasSuffix(rel, ".html") {
			paths = append(paths, strings.TrimSuffix(paths[0], ".html"), strings.TrimSuffix(paths[0], "index.html"))
		}
		for _, up := range paths {
			for _, method := range []string{http.MethodGet, http.MethodHead} {
				n++
				req := &http.Request{Method: method, URL: &url.URL{Path: up}, Host: consoleCID + ".local", Header: http.Header{}}
				if relay.Match(req) {
					t.Errorf("the UI's %s %s falls under a relayed pattern", method, up)
				}
			}
		}
		return nil
	})
	if err != nil || n == 0 {
		t.Fatalf("walk %s: %d paths checked, %v", uiDir, n, err)
	}
}

// mapConsoleHost maps ci.local to 127.0.0.1 in the runner's /etc/hosts for
// the test's lifetime. The api's own Headscale admin calls dial
// https://<cid>.local:18080 (NodeURL), as they dialled ServerURL's
// https://<cid>.local:18080 before this change. On an appliance that name
// resolves on the controlplane itself: its hostname is the cluster id and
// systemd-resolved answers <cid>.local over mDNS (rasputin-os
// rasputin-hostname.sh, resolved.conf.d/10-rasputin-mdns.conf). The runner
// answers no ci.local, so without this line every admin call fails at the
// lookup. An existing ci.local line is kept if it names 127.0.0.1 and
// refused otherwise; the test adds one marked line and removes only that.
func (p *portless) mapConsoleHost() {
	t := p.t
	t.Helper()
	host := consoleCID + ".local"
	b, err := os.ReadFile(hostsFile)
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(b), "\n") {
		line, _, _ = strings.Cut(line, "#")
		f := strings.Fields(line)
		if len(f) < 2 || !slices.Contains(f[1:], host) {
			continue
		}
		if f[0] != "127.0.0.1" {
			t.Fatalf("refusing to run: %s maps %s to %s, not 127.0.0.1", hostsFile, host, f[0])
		}
		return
	}
	entry := "127.0.0.1 " + host + " # " + p.prefix
	if len(b) > 0 && !bytes.HasSuffix(b, []byte("\n")) {
		entry = "\n" + entry
	}
	f, err := os.OpenFile(hostsFile, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.WriteString(entry + "\n")
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		t.Fatalf("map %s in %s: %v", host, hostsFile, err)
	}
	t.Cleanup(func() { p.unmapConsoleHost(strings.TrimPrefix(entry, "\n")) })
}

// unmapConsoleHost removes the line mapConsoleHost added, in place (the
// file may be a bind mount, which a rename would not replace).
func (p *portless) unmapConsoleHost(entry string) {
	b, err := os.ReadFile(hostsFile)
	if err != nil {
		p.t.Errorf("unmap %s: %v", entry, err)
		return
	}
	var keep []string
	for _, line := range strings.SplitAfter(string(b), "\n") {
		if strings.TrimSuffix(line, "\n") != entry {
			keep = append(keep, line)
		}
	}
	if err := os.WriteFile(hostsFile, []byte(strings.Join(keep, "")), 0); err != nil {
		p.t.Errorf("unmap %s: %v", entry, err)
	}
}

// await waits on check's fact, and on the api staying up, for at most
// portlessAwaitBound.
func (p *portless) await(ctx context.Context, s *consoleStack, fact string, check func() (bool, string)) {
	p.t.Helper()
	ctx, cancel := context.WithTimeout(ctx, portlessAwaitBound)
	defer cancel()
	err := proctest.Await(ctx, nil, func(context.Context) (bool, string, error) {
		if err := s.apiAlive(); err != nil {
			return false, "", &proctest.Final{Err: err}
		}
		ok, last := check()
		return ok, last, nil
	}, func(last string) { s.cfg.Logger.Info("mesh portless: waiting", "fact", fact, "last", last) })
	if err != nil {
		p.t.Fatal(errNamed(fact, err))
	}
}

func (p *portless) docker(args ...string) (string, error) {
	out, err := exec.CommandContext(p.ctx, "docker", args...).CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func (p *portless) mustDocker(args ...string) string {
	p.t.Helper()
	out, err := p.docker(args...)
	if err != nil {
		p.t.Fatalf("docker %s: %v: %s", strings.Join(args, " "), err, out)
	}
	return out
}

// cleanup removes the containers and the run record this test made, and logs
// their tails on a failure.
func (p *portless) cleanup() {
	for _, c := range p.made {
		if p.t.Failed() {
			out, _ := exec.Command("docker", "logs", "--tail", "60", c).CombinedOutput()
			p.t.Logf("--- %s log (tail) ---\n%s", c, out)
		}
		_ = exec.Command("docker", "rm", "-f", c).Run()
	}
	if p.keys != "" {
		if err := os.RemoveAll(p.keys); err != nil {
			p.t.Errorf("remove %s: %v", p.keys, err)
		}
	}
	if err := os.RemoveAll(portlessRunRecord); err != nil {
		p.t.Errorf("remove %s: %v", portlessRunRecord, err)
	}
}

// grepLines is the lines of s holding sub.
func grepLines(s, sub string) string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if strings.Contains(l, sub) {
			out = append(out, l)
		}
	}
	return strings.Join(out, "\n")
}
