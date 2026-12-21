package identitytest

// The console stack test (geekdojo/geekdojo-brain#989, TC-989-40; F-989-01):
// the real rasputin-api, built from this tree, in keycloak mode with the
// doors on and serving the UI export, against the pinned Keycloak and
// PostgreSQL run as keycloak.service and keycloak-db.service under the
// runner's real systemd, with the api's own identity CA, leaves and realm
// baseline. A synthetic fixture account, made through the Admin API with the
// api's rasputin-admin leaf, signs in through the launcher's route:
//
//   - in CI, in the pinned Chrome, from https://ci.local/login, and the
//     console's / is screenshotted;
//   - in hold mode (RASPUTIN_CONSOLE_RIG=hold, scripts/identity-on-mac.sh),
//     with the Go headless client, and the run then holds the stack up until
//     a stop file appears or a component dies, for the recipe's screenshots.
//
// Both assert /api/auth/me 200 with the fixture's subject and role, and
// write session.cookie (0600), me.json, api-spki and ready to the output
// directory.
//
// It needs root, systemd as init, docker, the installed identity service,
// RASPUTIN_IDENTITY_THEME, RASPUTIN_UI_DIR and RASPUTIN_API_BIN. Without them
// it skips, and under RASPUTIN_IDENTITY_SYSTEMD_FUNCTIONAL=required it fails.
// It refuses to run where /usr/share/rasputin, /var/lib/rasputin or a
// keycloak.service unit exists, so a real appliance is never touched.

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/chromedp"

	"github.com/geekdojo/rasputin-control-plane/api/internal/atrest"
	"github.com/geekdojo/rasputin-control-plane/api/internal/auth"
	"github.com/geekdojo/rasputin-control-plane/api/internal/doors"
	"github.com/geekdojo/rasputin-control-plane/api/internal/functest"
	idclient "github.com/geekdojo/rasputin-control-plane/api/internal/identity/client"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/events"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/flows"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identitytest/signin"
	"github.com/geekdojo/rasputin-control-plane/api/internal/lanaddr"
	"github.com/geekdojo/rasputin-control-plane/api/internal/looptls"
	"github.com/geekdojo/rasputin-control-plane/api/internal/proctest"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

// The console stack test's settings.
const (
	// ConsoleRigEnv set to "hold" signs in with the Go client and holds the
	// stack up until the stop file appears (the Mac recipe).
	ConsoleRigEnv = "RASPUTIN_CONSOLE_RIG"
	// ConsoleOutEnv is the output directory; a temporary one when unset.
	ConsoleOutEnv = "RASPUTIN_CONSOLE_OUT"
	// ConsoleWorkEnv is the stack's working directory (the api's data, the
	// pair's PostgreSQL data, Keycloak's home); <out>/work when unset. The
	// Mac recipe points it off the host bind mount, where root cannot
	// create what PostgreSQL and the installs need.
	ConsoleWorkEnv = "RASPUTIN_CONSOLE_WORK"
	// ConsolePortEnv is the api's https port; 443 when unset, where the
	// identity service's back-channel logout reaches it.
	ConsolePortEnv = "RASPUTIN_CONSOLE_PORT"
	// ConsoleAPIEnvEnv is extra settings for the api, one K=V per line.
	ConsoleAPIEnvEnv = "RASPUTIN_CONSOLE_API_ENV"
	// ConsoleKCPlatformEnv, when set (linux/amd64), runs keycloak.service's
	// Keycloak in a container of that platform beside this one: on Apple
	// silicon the x64 JRE has no loader in the arm64 container.
	ConsoleKCPlatformEnv = "RASPUTIN_CONSOLE_KC_PLATFORM"
	// UIDirEnv and APIBinEnv are the UI export and the api binary.
	UIDirEnv  = "RASPUTIN_UI_DIR"
	APIBinEnv = "RASPUTIN_API_BIN"
)

// The appliance paths the api reads, and the units it reads by name.
var applianceDirs = []string{"/usr/share/rasputin", "/var/lib/rasputin"}

var applianceUnits = []string{
	"/etc/systemd/system/keycloak.service", "/run/systemd/system/keycloak.service",
	"/usr/lib/systemd/system/keycloak.service", "/lib/systemd/system/keycloak.service",
}

const (
	consoleFixture = "console-stack-fixture"
	consoleCID     = "ci"
)

// consoleStack is the running stack.
type consoleStack struct {
	t       *testing.T
	cfg     Config
	out     string
	work    string
	dataDir string
	port    string
	kcHTTPS int
	kcMgmt  int
	api     *exec.Cmd
	apiDone chan struct{}
	pair    *systemdPair
	// fixturePassword is the synthetic fixture's password.
	fixturePassword secret.Value
	// firstMade is whether the stack's first account exists (account).
	firstMade bool
	// httpsHost is the address the api's https listener binds: 127.0.0.1,
	// or the runner's primary LAN address on a lanAddr stack.
	httpsHost string
	// lanAddr is consoleStackOpts.lanAddr: client dials httpsHost from
	// 127.0.0.1, and repair-code's printed address must be httpsHost.
	lanAddr bool
	// apiBin is the api binary under test.
	apiBin string
	// kcHome is Keycloak's home, which startKeycloak builds.
	kcHome string
	// clusterHost is consoleStackOpts.clusterHost.
	clusterHost bool
}

func TestIdentitySystemd_ConsoleSignIn(t *testing.T) {
	s, ctx, admin := startConsoleStack(t, consoleStackOpts{})
	if s == nil {
		return
	}
	hold := os.Getenv(ConsoleRigEnv) == "hold"
	sub := s.fixture(t, admin)
	s.awaitGrantDrained(ctx, admin, sub)
	pw := s.fixturePassword
	defer pw.Destroy()

	var cookie string
	if hold {
		cookie = s.signInGo(ctx, pw)
	} else {
		cookie = s.signInBrowser(ctx, pw)
	}
	s.checkMe(cookie, sub)
	s.checkJobRefusals(cookie)
	s.writeOutputs(cookie)
	if hold {
		s.hold(ctx)
	}
}

// consoleStackOpts are a console stack's settings.
type consoleStackOpts struct {
	// lanAddr serves the api's https listener on the runner's primary LAN
	// address, the break-glass LAN origin (geekdojo/geekdojo-brain#321,
	// F-321-03), chosen as the api chooses it. Not every address: some CI
	// runners keep a listener of their own on 127.0.0.2:443, beside which a
	// wildcard :443 bind fails (geekdojo/geekdojo-brain#1020, F-1020-39).
	// ci.local then maps to that address, dialed from 127.0.0.1.
	lanAddr bool
	// clockSynced puts systemd-timesyncd's synchronized marker in place
	// before the api starts, so the clock-sync fact holds and converge
	// enables the authenticator app (geekdojo/geekdojo-brain#987). The
	// runner has no timesyncd, so without it CONFIGURE_TOTP is disabled.
	clockSynced bool
	// seedDB, when set, writes the api's rasputin.db at dbPath before the api
	// first starts: the pre-update operators the identity move imports
	// (geekdojo/geekdojo-brain#321, C9).
	seedDB func(t *testing.T, dbPath string)
	// beforeAPI, when set, runs once the api's data directory exists and
	// before the api first starts: state an earlier release left there
	// (geekdojo/geekdojo-brain#1039, TC-1039-23).
	beforeAPI func(t *testing.T, dataDir string)
	// clusterHost starts the api in its own UTS namespace whose hostname is
	// consoleCID, as rasputin-hostname.service names a controlplane after
	// its cluster (rasputin-os). The api's leaf carries <hostname>.local, so
	// only then does it hold ci.local for a client that checks the name
	// (geekdojo/geekdojo-brain#1039, TC-1039-21).
	clusterHost bool
}

// startConsoleStack starts the api built from this tree and the pinned
// identity service under the runner's systemd, and waits until the api is
// ready to sign in. It returns a nil stack when a prerequisite is missing,
// having skipped, or failed under RASPUTIN_IDENTITY_SYSTEMD_FUNCTIONAL=required.
func startConsoleStack(t *testing.T, opts consoleStackOpts) (*consoleStack, context.Context, *idclient.Session) {
	t.Helper()
	cfg, ok := systemdPreflight(t)
	if !ok {
		return nil, nil, nil
	}
	theme, uiDir, apiBin := os.Getenv(ThemeEnv), os.Getenv(UIDirEnv), os.Getenv(APIBinEnv)
	switch {
	case theme == "" || checkThemeDir(theme) != nil:
		functest.SkipOrFail(t, systemdSwitchEnv, "the console stack test needs the built sign-in theme in %s (node ui/identity-theme/build.mjs)", ThemeEnv)
		return nil, nil, nil
	case uiDir == "":
		functest.SkipOrFail(t, systemdSwitchEnv, "the console stack test needs the UI export in %s (npm run build in ui/)", UIDirEnv)
		return nil, nil, nil
	case apiBin == "" || !executable(apiBin):
		functest.SkipOrFail(t, systemdSwitchEnv, "the console stack test needs a rasputin-api binary in %s (go build ./api/cmd/rasputin-api)", APIBinEnv)
		return nil, nil, nil
	}
	if _, err := os.Stat(filepath.Join(uiDir, "index.html")); err != nil {
		functest.SkipOrFail(t, systemdSwitchEnv, "%s holds no UI export: %v", UIDirEnv, err)
		return nil, nil, nil
	}
	for _, p := range append(append([]string(nil), applianceDirs...), applianceUnits...) {
		if _, err := os.Lstat(p); err == nil {
			t.Fatalf("refusing to run: %s exists, so this may be an appliance", p)
		}
	}
	cfg.ThemeDir = theme
	s := &consoleStack{t: t, cfg: cfg, port: cmpOr(os.Getenv(ConsolePortEnv), "443"), out: cmpOr(os.Getenv(ConsoleOutEnv), t.TempDir()),
		httpsHost: "127.0.0.1", apiBin: apiBin, lanAddr: opts.lanAddr, clusterHost: opts.clusterHost}
	if opts.lanAddr {
		s.httpsHost = primaryLANIP(t)
	}
	s.work = cmpOr(os.Getenv(ConsoleWorkEnv), filepath.Join(s.out, "work"))
	if err := atrest.EnsureSecretDir(s.work); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(s.work); err != nil {
			t.Errorf("remove %s: %v", s.work, err)
		}
	})
	s.dataDir = filepath.Join(s.work, "api-data")
	ctx := waitCtx(t)

	s.layOut(uiDir, theme)
	var err error
	if s.kcHTTPS, err = proctest.FreePort(); err != nil {
		t.Fatal(err)
	}
	if s.kcMgmt, err = proctest.FreePort(); err != nil {
		t.Fatal(err)
	}
	if opts.clockSynced {
		markClockSynced(t)
	}
	if opts.seedDB != nil {
		if err := atrest.EnsureSecretDir(s.dataDir); err != nil {
			t.Fatal(err)
		}
		opts.seedDB(t, filepath.Join(s.dataDir, "rasputin.db"))
	}
	if opts.beforeAPI != nil {
		if err := atrest.EnsureSecretDir(s.dataDir); err != nil {
			t.Fatal(err)
		}
		opts.beforeAPI(t, s.dataDir)
	}
	holdRunnerListener443(t)
	s.startAPI(apiBin)
	s.awaitFiles(ctx, "the api minted the identity CA and its leaves",
		filepath.Join(s.dataDir, "trust", "identity-ca.pem"), filepath.Join(s.dataDir, "trust", "mesh-ca.pem"),
		filepath.Join(s.dataDir, "tls", "identity-server", "leaf.pem"), filepath.Join(s.dataDir, "tls", "identity-api-client", "leaf.pem"),
		filepath.Join(s.dataDir, "tls", "api", "leaf.pem"), filepath.Join(s.dataDir, "tls", "signin-home", "leaf.pem"))

	s.pair = newConsolePair(t, cfg, s.work, os.Getenv(ConsoleKCPlatformEnv) != "")
	if err := s.pair.StartDB(ctx, 1024, 0); err != nil {
		t.Fatal(err)
	}
	if err := s.startKeycloak(ctx); err != nil {
		t.Fatalf("%v\n%s", err, s.pair.KCOutput())
	}

	admin := s.adminSession(t)
	s.awaitReady(ctx, admin)
	s.checkListening()
	return s, ctx, admin
}

// primaryLANIP is the runner's primary LAN address, chosen the api's way
// (cmd/rasputin-api's lanWatch: lanaddr.Select over the system's addresses).
// A List error or no primary address is fatal.
func primaryLANIP(t *testing.T) string {
	t.Helper()
	addrs, err := lanaddr.SystemSource().List()
	if err != nil {
		t.Fatalf("list the runner's addresses for the api's LAN listener: %v", err)
	}
	ip := lanaddr.Select(addrs).PrimaryIP()
	if ip == nil {
		t.Fatalf("the runner has no primary LAN address for the api's LAN listener: %v", addrs)
	}
	return ip.String()
}

// httpsAddr is the address the api's https listener binds.
func (s *consoleStack) httpsAddr() string {
	return net.JoinHostPort(s.httpsHost, s.port)
}

// checkListening logs the api's https listen line from api.log, and fails
// unless it names httpsAddr.
func (s *consoleStack) checkListening() {
	t := s.t
	t.Helper()
	b, err := os.ReadFile(filepath.Join(s.out, "api.log"))
	if err != nil {
		t.Fatal(err)
	}
	const prefix = "https listening on "
	for _, l := range strings.Split(string(b), "\n") {
		if i := strings.Index(l, prefix); i >= 0 {
			t.Logf("api.log: %s", l[i:])
			if !strings.HasPrefix(l[i+len(prefix):], s.httpsAddr()+" ") {
				t.Fatalf("api.log reads %q, want the https listener on %s", l[i:], s.httpsAddr())
			}
			return
		}
	}
	t.Fatalf("api.log has no %q line", prefix)
}

// runnerListener443 stands in for a listener some CI runners keep on
// 127.0.0.2:443 (geekdojo/geekdojo-brain#1020, F-1020-39). While a socket
// listens on any specific address at port 443, a wildcard bind of :443 fails
// with EADDRINUSE. No other test uses the address.
const runnerListener443 = "127.83.1.1:443"

// holdRunnerListener443 listens on runnerListener443 until the test ends, so
// every console stack runs beside the runner's port-443 condition: an api
// that binds :443 fails on every run, not on one runner in 25.
func holdRunnerListener443(t *testing.T) {
	t.Helper()
	ln, err := net.Listen("tcp", runnerListener443)
	if err != nil {
		t.Fatalf("hold %s (the stand-in for the runner's own port-443 listener): %v", runnerListener443, err)
	}
	t.Cleanup(func() { _ = ln.Close() })
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// layOut writes the appliance paths the api reads, and removes them, with
// proof, at cleanup.
func (s *consoleStack) layOut(uiDir, theme string) {
	t := s.t
	t.Cleanup(func() {
		var errs []error
		for _, p := range append(append([]string(nil), applianceDirs...), "/run/rasputin-identity-exits", "/run/rasputin-identity-start-hold") {
			if err := os.RemoveAll(p); err != nil {
				errs = append(errs, err)
			}
			if _, err := os.Lstat(p); err == nil {
				errs = append(errs, fmt.Errorf("cleanup left %s behind", p))
			}
		}
		if err := errors.Join(errs...); err != nil {
			t.Errorf("appliance paths: %v", err)
		}
	})
	share := "/usr/share/rasputin/identity"
	// The password deny list, at the place the api tarball installs it
	// (rasputin-os package/rasputin-api/rasputin-api.mk copies identity/,
	// password-blacklists/ included, to /usr/share/rasputin/identity), which
	// is where the api's password check reads it (identityDenylists).
	denylists := filepath.Join(share, "password-blacklists")
	for _, d := range []string{share, denylists, "/var/lib/rasputin/identity", "/run/rasputin-identity-exits", "/run/rasputin-identity-start-hold"} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{"realm-baseline.json", "keycloak-build.conf"} {
		if err := copyFile(filepath.Join("..", "..", "..", "identity", f), filepath.Join(share, f)); err != nil {
			t.Fatal(err)
		}
	}
	if err := copyFile(filepath.Join(s.cfg.DenylistDir, flows.DenylistFile), filepath.Join(denylists, flows.DenylistFile)); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(theme, filepath.Join(share, "theme")); err != nil {
		t.Fatal(err)
	}
	_ = uiDir // the api is pointed at it with RASPUTIN_UI_DIR
}

// startAPI starts the api binary under test, logging to <out>/api.log, and
// stops it at cleanup.
func (s *consoleStack) startAPI(bin string) {
	t := s.t
	logf, err := os.OpenFile(filepath.Join(s.out, "api.log"), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	dead := "http://127.0.0.1:1"
	env := []string{
		"PATH=" + os.Getenv("PATH"), "HOME=" + s.work,
		"RASPUTIN_DATA_DIR=" + s.dataDir,
		"RASPUTIN_CLUSTER_ID=" + consoleCID,
		"RASPUTIN_HTTP_ADDR=127.0.0.1:0",
		"RASPUTIN_HTTPS_ADDR=" + s.httpsAddr(),
		"RASPUTIN_NATS_HOST=127.0.0.1", "RASPUTIN_NATS_PORT=-1",
		"RASPUTIN_OBS_INGEST_ADDR=127.0.0.1:0",
		"RASPUTIN_MESH_BACKEND=mock", "RASPUTIN_DNS=off",
		"RASPUTIN_IDENTITY_BACKEND=keycloak",
		"RASPUTIN_IDENTITY_ADDR=https://127.0.0.1:" + strconv.Itoa(s.kcHTTPS),
		"RASPUTIN_IDENTITY_MGMT_ADDR=https://127.0.0.1:" + strconv.Itoa(s.kcMgmt),
		"RASPUTIN_UI_DIR=" + os.Getenv(UIDirEnv),
		"RASPUTIN_CP_AUTHORIZED_KEYS=" + filepath.Join(s.work, "no-authorized-keys"),
		"RASPUTIN_RELEASE_API_BASE=" + dead, "RASPUTIN_RELEASE_DOWNLOAD_BASE=" + dead, "RASPUTIN_CATALOG_API_BASE=" + dead,
	}
	for _, line := range strings.Split(os.Getenv(ConsoleAPIEnvEnv), "\n") {
		if line = strings.TrimSpace(line); line != "" {
			env = append(env, line)
		}
	}
	cmd := exec.Command(bin) // G204: the binary the recipe or CI built from this tree
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if s.clusterHost {
		// The shell names its new UTS namespace and execs the api in place,
		// so the api keeps the pid the test records and signals.
		cmd = exec.Command("/bin/sh", "-c", `printf '%s\n' "$1" > /proc/sys/kernel/hostname && exec "$0"`, bin, consoleCID) // #nosec G204 -- the binary under test and a constant
		cmd.SysProcAttr = newUTSAttr()
	}
	cmd.Env = env
	cmd.Stdout, cmd.Stderr = logf, logf
	if err := cmd.Start(); err != nil {
		t.Fatalf("start the api: %v", err)
	}
	s.api, s.apiDone = cmd, make(chan struct{})
	go func() { _ = cmd.Wait(); close(s.apiDone) }()
	t.Cleanup(func() {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM)
		select {
		case <-s.apiDone:
		case <-time.After(30 * time.Second): // bounds the stop only
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			<-s.apiDone
		}
		_ = logf.Close()
		if t.Failed() {
			b, _ := os.ReadFile(filepath.Join(s.out, "api.log"))
			t.Logf("--- api log (tail) ---\n%s", tail(b, 60))
		}
	})
}

// apiAlive is nil while the api runs.
func (s *consoleStack) apiAlive() error {
	select {
	case <-s.apiDone:
		return fmt.Errorf("the api exited: %v", s.api.ProcessState)
	default:
		return nil
	}
}

// awaitFiles waits on the fact that every path exists, and on the api
// staying up.
func (s *consoleStack) awaitFiles(ctx context.Context, fact string, paths ...string) {
	s.t.Helper()
	err := proctest.Await(ctx, nil, func(context.Context) (bool, string, error) {
		if err := s.apiAlive(); err != nil {
			return false, "", &proctest.Final{Err: err}
		}
		for _, p := range paths {
			if _, err := os.Stat(p); err != nil {
				return false, "no " + p, nil
			}
		}
		return true, "", nil
	}, func(last string) { s.cfg.Logger.Info("console stack: waiting", "fact", fact, "last", last) })
	if err != nil {
		s.t.Fatal(errNamed(fact, err))
	}
}

// newConsolePair is the pair under the product's unit names, rooted in
// work, so the units' files live where a sibling container sees them.
func newConsolePair(t *testing.T, cfg Config, work string, container bool) *systemdPair {
	t.Helper()
	tag, err := randomHex(cfg.Rand, 6)
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(work, "pair")
	if err := atrest.EnsureSecretDir(root); err != nil {
		t.Fatal(err)
	}
	p := &systemdPair{
		t: t, cfg: cfg, d: docker{bin: cfg.DockerBin, run: cfg.Run}, run: cfg.Run, tag: tag, root: root,
		DBUnit: identityDBUnitName, KCUnit: identityUnitName, Target: "rasputin-console-idst-" + tag + ".target",
		noTmpfs: container,
	}
	p.PGData = filepath.Join(root, "pgdata")
	p.Exits = filepath.Join(root, "exits")
	t.Cleanup(p.cleanup)
	return p
}

// The product's unit names, which the api reads.
const (
	identityDBUnitName = "keycloak-db.service"
	identityUnitName   = "keycloak.service"
)

// startKeycloak builds Keycloak's home and config on the api's PKI,
// imports the repo's realm baseline, and starts keycloak.service.
func (s *consoleStack) startKeycloak(ctx context.Context) error {
	p := s.pair
	h, err := New(s.cfg)
	if err != nil {
		return err
	}
	e := &Env{h: h, log: s.cfg.Logger, docker: p.d, root: filepath.Join(s.work, "kc-env"), ports: &reportedPorts{}}
	p.KC = e
	if err := atrest.EnsureSecretDir(e.root); err != nil {
		return err
	}
	e.ports.https, e.ports.mgmt = s.kcHTTPS, s.kcMgmt
	home, err := e.makeKeycloakHome()
	if err != nil {
		return err
	}
	for _, d := range []string{filepath.Join(e.root, "vault"), filepath.Join(home, "data")} {
		if err := atrest.EnsureSecretDir(d); err != nil {
			return err
		}
	}
	trust := filepath.Join(s.dataDir, "trust")
	conf := s.kcConf()
	body := renderKeycloakConf(kcPaths{
		CertFile:      filepath.Join(s.dataDir, "tls", "identity-server", "leaf.pem"),
		KeyFile:       filepath.Join(s.dataDir, "tls", "identity-server", "leaf.key"),
		TrustFile:     filepath.Join(trust, "identity-ca.pem"),
		OutboundTrust: filepath.Join(trust, "identity-ca.pem") + "," + filepath.Join(trust, "mesh-ca.pem"),
		VaultDir:      filepath.Join(e.root, "vault"),
	}, kcPorts{HTTPS: s.kcHTTPS, Mgmt: s.kcMgmt, DB: p.DBPort}, "", p.dbPassword)
	err = atrest.WriteSecretFile(conf, body)
	clear(body)
	if err != nil {
		return err
	}
	if err := copyFile(filepath.Join("..", "..", "..", "identity", "realm-baseline.json"), s.baselinePath()); err != nil {
		return err
	}
	s.kcHome = home
	if err := s.importBaseline(ctx); err != nil {
		return err
	}
	start, startEnv, err := s.kcExec(e, home, conf, "start", "--optimized")
	if err != nil {
		return err
	}
	var u strings.Builder
	u.WriteString("[Unit]\nDescription=identitytest console stack identity service\nRequires=" + p.DBUnit + "\nAfter=" + p.DBUnit + "\n")
	u.WriteString("\n[Service]\nRestart=no\nSuccessExitStatus=143\nWorkingDirectory=" + home + "\n")
	for _, kv := range startEnv {
		u.WriteString("Environment=\"" + kv + "\"\n")
	}
	u.WriteString("StandardOutput=append:" + filepath.Join(p.root, "kc.out") + "\nStandardError=append:" + filepath.Join(p.root, "kc.out") + "\n")
	u.WriteString("ExecStart=" + strings.Join(start, " ") + "\n")
	if err := p.writeUnit(ctx, p.KCUnit, u.String()); err != nil {
		return err
	}
	target := "[Unit]\nDescription=identitytest console stack\nWants=" + p.KCUnit + " " + p.DBUnit + "\n"
	if err := p.writeUnit(ctx, p.Target, target); err != nil {
		return err
	}
	if out, err := p.run(ctx, "systemctl", "start", p.Target); err != nil {
		return fmt.Errorf("start the console stack's target: %w: %s", err, out)
	}
	return nil
}

// kcConf and baselinePath are Keycloak's config and the realm baseline's
// copy, in the identity service's Env root.
func (s *consoleStack) kcConf() string { return filepath.Join(s.pair.KC.root, "keycloak.conf") }
func (s *consoleStack) baselinePath() string {
	return filepath.Join(s.pair.KC.root, "rasputin-realm.json")
}

// importBaseline imports the repo's realm baseline into the identity
// service's database, which must be up and Keycloak's unit stopped.
func (s *consoleStack) importBaseline(ctx context.Context) error {
	importCmd, importEnv, err := s.kcExec(s.pair.KC, s.kcHome, s.kcConf(), "import", "--optimized", "--file", s.baselinePath())
	if err != nil {
		return err
	}
	if out, err := s.cfg.Run(ctx, "/usr/bin/env", append(append([]string{"-i"}, importEnv...), importCmd...)...); err != nil {
		return fmt.Errorf("import the realm baseline: %w\n%s", err, tail(out, 40))
	}
	return nil
}

// identityArmedMarker is identity.arm's marker, where the api creates it
// (cmd/rasputin-api's identityArmedMarker).
const identityArmedMarker = "/var/lib/rasputin/identity/armed"

// wipeIdentityData is a lost identity data directory
// (geekdojo/geekdojo-brain#1010, TC-1010-25): it stops both units, empties
// PostgreSQL's data, removes the armed marker, imports the realm baseline
// again, so the realm comes back with a newly generated id and no accounts,
// and starts the units. It returns once keycloak.service has been started;
// what the api reads of it is the caller's to wait on.
func (s *consoleStack) wipeIdentityData(ctx context.Context) error {
	p := s.pair
	for _, u := range []string{p.KCUnit, p.DBUnit} {
		if out, err := p.run(ctx, "systemctl", "stop", u); err != nil {
			return fmt.Errorf("stop %s: %w: %s", u, err, out)
		}
	}
	// The database container is run with --rm: once it is gone, so is a
	// container's own data (the container-platform case, noTmpfs).
	err := proctest.Await(ctx, nil, func(ctx context.Context) (bool, string, error) {
		ids, err := p.DBContainer(ctx)
		return err == nil && ids == "", "containers: " + ids, err
	}, func(last string) {
		s.cfg.Logger.Info("console stack: waiting for the database container to go", "last", last)
	})
	if err != nil {
		return errNamed("the stopped database unit's container is gone", err)
	}
	if !p.noTmpfs {
		entries, err := os.ReadDir(p.PGData)
		if err != nil {
			return fmt.Errorf("read %s: %w", p.PGData, err)
		}
		for _, e := range entries {
			if err := os.RemoveAll(filepath.Join(p.PGData, e.Name())); err != nil {
				return fmt.Errorf("empty %s: %w", p.PGData, err)
			}
		}
	}
	if err := os.Remove(identityArmedMarker); err != nil {
		return fmt.Errorf("remove the armed marker: %w", err)
	}
	if out, err := p.run(ctx, "systemctl", "start", p.DBUnit); err != nil {
		return fmt.Errorf("start %s: %w: %s", p.DBUnit, err, out)
	}
	if err := p.AwaitDBReady(ctx); err != nil {
		return err
	}
	if err := s.importBaseline(ctx); err != nil {
		return err
	}
	if out, err := p.run(ctx, "systemctl", "start", p.KCUnit); err != nil {
		return fmt.Errorf("start %s: %w: %s", p.KCUnit, err, out)
	}
	return nil
}

// kcExec is the command that runs kc.sh with args, and the environment it
// needs set around it: directly, with the unit's JVM environment, or, with a
// platform set, in a container of that platform on the pinned PostgreSQL
// image as its glibc base, with every path it reads mounted at the same
// place and the JVM environment in an env file (its values hold spaces, which
// neither a unit's ExecStart nor an argv word can carry).
func (s *consoleStack) kcExec(e *Env, home, conf string, args ...string) (cmd, env []string, err error) {
	kc := append([]string{filepath.Join(home, "bin", "kc.sh"), "--config-file=" + conf}, args...)
	platform := os.Getenv(ConsoleKCPlatformEnv)
	if platform == "" {
		return kc, e.kcEnv(), nil
	}
	var lines []string
	for _, kv := range e.kcEnv() {
		if !strings.HasPrefix(kv, "PATH=") {
			lines = append(lines, kv)
		}
	}
	envFile := filepath.Join(e.root, "kc.env")
	if err := os.WriteFile(envFile, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		return nil, nil, err
	}
	cmd = []string{s.cfg.DockerBin, "run", "--rm", "--label", s.pair.label(), "--platform", platform, "--network", "host",
		"--env-file", envFile, "--entrypoint", kc[0], "-w", home}
	seen := map[string]bool{}
	for _, dir := range []string{s.work, s.cfg.KeycloakHome, s.cfg.JavaHome, s.cfg.ThemeDir} {
		if dir != "" && !seen[dir] {
			seen[dir] = true
			cmd = append(cmd, "-v", dir+":"+dir)
		}
	}
	return append(append(cmd, PostgresImage), kc[1:]...), []string{"PATH=/usr/bin:/bin"}, nil
}

// adminSession is the Admin API as rasputin-admin over the api's own
// identity client leaf.
func (s *consoleStack) adminSession(t *testing.T) *idclient.Session {
	t.Helper()
	ca, err := os.ReadFile(filepath.Join(s.dataDir, "trust", "identity-ca.pem"))
	if err != nil {
		t.Fatal(err)
	}
	leaf := filepath.Join(s.dataDir, "tls", "identity-api-client")
	tlsCfg, err := looptls.NewClientTLS(ca, filepath.Join(leaf, "leaf.pem"), filepath.Join(leaf, "leaf.key"))
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse("https://127.0.0.1:" + strconv.Itoa(s.kcHTTPS))
	m, _ := url.Parse("https://127.0.0.1:" + strconv.Itoa(s.kcMgmt))
	c, err := idclient.New(idclient.Config{Addr: u, MgmtAddr: m, TLS: tlsCfg, CallTimeout: time.Minute, Logger: s.cfg.Logger})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.CloseIdleConnections)
	sess, err := idclient.NewSession(idclient.SessionConfig{Login: c, Admin: c, Realm: baselineRealm, ClientID: baselineAdminClient, Log: s.cfg.Logger})
	if err != nil {
		t.Fatal(err)
	}
	return sess
}

// client reaches the api's https listener as ci.local and sso-ci.local,
// trusting only the api's controlplane CA. Names are not checked: the
// leaves are the api's own, and the CA is this run's. On a lanAddr stack it
// dials the LAN address from 127.0.0.1, so its requests keep the loopback
// source the per-source checks see on every other stack.
func (s *consoleStack) client(jar http.CookieJar) *http.Client {
	if s.lanAddr {
		return s.dialing(s.httpsAddr(), netip.MustParseAddr("127.0.0.1"), jar)
	}
	return s.clientAt(s.httpsAddr(), jar)
}

// clientFrom is client dialing from the loopback source address local, so
// each sign-in can post from its own source: the door admits one credential
// post per source at a time, until a drain pass that started after the
// identity service answered it has ended (policy.Throttle.Admit).
func (s *consoleStack) clientFrom(local netip.Addr, jar http.CookieJar) *http.Client {
	return s.dialing(s.httpsAddr(), local, jar)
}

// clientAt is client dialing addr for every name.
func (s *consoleStack) clientAt(addr string, jar http.CookieJar) *http.Client {
	return s.dialing(addr, netip.Addr{}, jar)
}

// dialing is client dialing addr for every name, from local when it is
// valid and from the kernel's choice otherwise.
func (s *consoleStack) dialing(addr string, local netip.Addr, jar http.CookieJar) *http.Client {
	pool := x509.NewCertPool()
	if b, err := os.ReadFile(filepath.Join(s.dataDir, "trust", "mesh-ca.pem")); err == nil {
		pool.AppendCertsFromPEM(b)
	}
	verify := func(cs tls.ConnectionState) error {
		if len(cs.PeerCertificates) == 0 {
			return errors.New("no certificate")
		}
		inter := x509.NewCertPool()
		for _, c := range cs.PeerCertificates[1:] {
			inter.AddCert(c)
		}
		_, err := cs.PeerCertificates[0].Verify(x509.VerifyOptions{Roots: pool, Intermediates: inter})
		return err
	}
	dialer := &net.Dialer{Timeout: 30 * time.Second}
	if local.IsValid() {
		dialer.LocalAddr = &net.TCPAddr{IP: local.AsSlice()}
	}
	tr := &http.Transport{
		Proxy: nil,
		// Every request dials addr, whatever its URL's host: ci.local and
		// sso-ci.local don't resolve on the runner.
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, addr)
		},
		// The chain is checked against this run's CA by VerifyConnection.
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: true, VerifyConnection: verify}, // #nosec G402 -- verified against the run's CA
	}
	return &http.Client{Transport: tr, Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// awaitReady waits on the facts that /api/auth/status says ready and that
// converge has written the console's redirect URI.
func (s *consoleStack) awaitReady(ctx context.Context, admin *idclient.Session) {
	s.t.Helper()
	c := s.client(nil)
	want := "https://" + consoleCID + ".local/api/auth/callback"
	err := proctest.Await(ctx, nil, func(ctx context.Context) (bool, string, error) {
		if err := s.apiAlive(); err != nil {
			return false, "", &proctest.Final{Err: err}
		}
		if st, err := unitState(ctx, s.pair.run, s.pair.KCUnit); err == nil && strings.HasPrefix(st, "failed/") {
			return false, "", &proctest.Final{Err: fmt.Errorf("keycloak.service is %s:\n%s", st, s.pair.KCOutput())}
		}
		resp, err := c.Get("https://" + consoleCID + ".local/api/auth/status")
		if err != nil {
			return false, err.Error(), nil
		}
		var st struct {
			Ready bool `json:"ready"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&st)
		_ = resp.Body.Close()
		if !st.Ready {
			return false, "status ready:false", nil
		}
		var clients []struct {
			RedirectURIs []string `json:"redirectUris"`
		}
		if _, err := admin.Admin(ctx, http.MethodGet, "/admin/realms/"+baselineRealm+"/clients?clientId="+baselineConsole, nil, &clients); err != nil {
			return false, err.Error(), nil
		}
		if len(clients) != 1 || !slices.Contains(clients[0].RedirectURIs, want) {
			return false, "converge has not written the console's redirect URI", nil
		}
		return true, "", nil
	}, func(last string) { s.cfg.Logger.Info("console stack: waiting for ready", "last", last) })
	if err != nil {
		s.t.Fatal(errNamed("the api is ready to sign in and converge wrote the console's redirect URI", err))
	}
}

// fixture makes the synthetic fixture account with a password and the
// console's viewer role, and returns its subject. Not admin or operator:
// checkJobRefusals needs a viewer.
func (s *consoleStack) fixture(t *testing.T, admin *idclient.Session) string {
	t.Helper()
	id, pw := s.account(t, admin, consoleFixture, "viewer")
	s.fixturePassword = pw
	return id
}

// account makes a synthetic account name with a password and, unless role
// is "", that console role, and returns its subject and password
// (geekdojo/geekdojo-brain#1022: a stack holds more than one). The stack is
// at first run, and the first sign-in's callback gives administrator to the
// realm's earliest-created account (geekdojo/geekdojo-brain#1167,
// TC-1167-06), so before the stack's first account an account that never
// signs in is created strictly earlier and takes the claim, once per stack.
func (s *consoleStack) account(t *testing.T, admin *idclient.Session, name, role string) (string, secret.Value) {
	t.Helper()
	pw, err := randomSecret(s.cfg.Rand)
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	if !s.firstMade {
		s.firstAccount(t, admin)
		s.firstMade = true
	}
	resp, err := admin.Admin(ctx, http.MethodPost, "/admin/realms/"+baselineRealm+"/users", map[string]any{
		"username": name, "enabled": true, "email": name + "@console.invalid", "emailVerified": true,
		"firstName": "Console", "lastName": "Fixture",
		"credentials": []map[string]any{{"type": "password", "value": string(pw.Reveal()), "temporary": false}},
	}, nil)
	if err != nil {
		t.Fatalf("create %s: %v", name, err)
	}
	id := resp.Location[strings.LastIndex(resp.Location, "/")+1:]
	// The stack is at first run, so the identity service gives every new
	// account the recovery codes' default action (T133, Identity 4.8) and
	// a create does not remove a default action its body leaves out. The
	// fixture is no first-run sign-up: clear its required actions so the
	// sign-in ends at the console.
	userPath := "/admin/realms/" + baselineRealm + "/users/" + id
	var rep map[string]any
	if _, err := admin.Admin(ctx, http.MethodGet, userPath, nil, &rep); err != nil {
		t.Fatalf("read %s: %v", name, err)
	}
	rep["requiredActions"] = []string{}
	if _, err := admin.Admin(ctx, http.MethodPut, userPath, rep, nil); err != nil {
		t.Fatalf("clear %s's required actions: %v", name, err)
	}
	var after struct {
		RequiredActions []string `json:"requiredActions"`
	}
	if _, err := admin.Admin(ctx, http.MethodGet, userPath, nil, &after); err != nil || len(after.RequiredActions) != 0 {
		t.Fatalf("%s's required actions are %v (%v), want none", name, after.RequiredActions, err)
	}
	if role == "" {
		return id, pw
	}
	var clients []struct {
		ID string `json:"id"`
	}
	if _, err := admin.Admin(ctx, http.MethodGet, "/admin/realms/"+baselineRealm+"/clients?clientId="+baselineConsole, nil, &clients); err != nil || len(clients) != 1 {
		t.Fatalf("the console client: %v", err)
	}
	var rr map[string]any
	if _, err := admin.Admin(ctx, http.MethodGet, "/admin/realms/"+baselineRealm+"/clients/"+clients[0].ID+"/roles/"+role, nil, &rr); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Admin(ctx, http.MethodPost, "/admin/realms/"+baselineRealm+"/users/"+id+"/role-mappings/clients/"+clients[0].ID, []any{rr}, nil); err != nil {
		t.Fatal(err)
	}
	return id, pw
}

// firstAccountName is the account the stack creates before the fixture, so
// that the first-run claim names it and not the fixture. It never signs in.
const firstAccountName = "console-stack-first"

// firstAccount creates firstAccountName and returns once the clock has
// passed its createdTimestamp, so the fixture, created next, is strictly
// later (a tie would go to the lower id, accounts.FirstAccount.Earliest).
// The identity service runs on this host, on this clock.
func (s *consoleStack) firstAccount(t *testing.T, admin *idclient.Session) {
	t.Helper()
	ctx := t.Context()
	resp, err := admin.Admin(ctx, http.MethodPost, "/admin/realms/"+baselineRealm+"/users", map[string]any{
		"username": firstAccountName, "enabled": true, "email": firstAccountName + "@console.invalid", "emailVerified": true,
		"firstName": "Console", "lastName": "First",
	}, nil)
	if err != nil {
		t.Fatalf("create the first account: %v", err)
	}
	var u struct {
		Created int64 `json:"createdTimestamp"`
	}
	if _, err := admin.Admin(ctx, http.MethodGet, "/admin/realms/"+baselineRealm+"/users/"+resp.Location[strings.LastIndex(resp.Location, "/")+1:], nil, &u); err != nil || u.Created == 0 {
		t.Fatalf("read the first account's createdTimestamp: %d (%v)", u.Created, err)
	}
	for time.Now().UnixMilli() <= u.Created {
		if ctx.Err() != nil {
			t.Fatalf("the clock never passed the first account's createdTimestamp %d", u.Created)
		}
		runtime.Gosched()
	}
}

// grantEvent is the part of an admin event the drain wait reads.
type grantEvent struct {
	ID           string `json:"id"`
	Time         int64  `json:"time"`
	ResourcePath string `json:"resourcePath"`
}

// awaitGrantDrained waits on the fact that the api's sign-in history drain
// has delivered the fixture's role-grant admin event, so that event cannot
// end the session the sign-in is about to make (F-989-19; the product
// behaviour is F-989-18, an accepted gap). The grant went straight to the
// identity service, past the api's Admin API session, so nothing in the api
// marked its drain dirty: one GET of the console's authorization page
// through the home door does (relay.go marks the drain dirty after every
// event-producing route). The fact is the api's stored admin mark
// (events.AdminMarkKey in rasputin.db, read-only) covering the event: a
// floor past its time, or its id among the floor's delivered ids. The mark
// is stored after the pass has delivered the event to every admin sink.
// The test's deadline bounds the wait.
func (s *consoleStack) awaitGrantDrained(ctx context.Context, admin *idclient.Session, sub string) {
	t := s.t
	t.Helper()
	var evs []grantEvent
	if _, err := admin.Admin(ctx, http.MethodGet, "/admin/realms/"+baselineRealm+"/admin-events?resourceTypes=CLIENT_ROLE_MAPPING&max=1000", nil, &evs); err != nil {
		t.Fatalf("read the role-grant admin event: %v", err)
	}
	i := slices.IndexFunc(evs, func(e grantEvent) bool {
		return strings.HasPrefix(e.ResourcePath, "users/"+sub+"/role-mappings/")
	})
	if i < 0 || evs[i].ID == "" {
		t.Fatalf("no CLIENT_ROLE_MAPPING admin event with an id for users/%s/role-mappings/ among %d", sub, len(evs))
	}
	grant := evs[i]

	c := s.client(nil)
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

	db, err := sql.Open("sqlite", "file:"+filepath.Join(s.dataDir, "rasputin.db")+"?mode=ro&_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	err = proctest.Await(ctx, nil, func(ctx context.Context) (bool, string, error) {
		if err := s.apiAlive(); err != nil {
			return false, "", &proctest.Final{Err: err}
		}
		var raw string
		switch err := db.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = ?`, events.AdminMarkKey).Scan(&raw); {
		case errors.Is(err, sql.ErrNoRows):
			return false, "no admin mark stored", nil
		case err != nil:
			return false, err.Error(), nil
		}
		var m struct {
			Time int64    `json:"time"`
			IDs  []string `json:"ids"`
		}
		if err := json.Unmarshal([]byte(raw), &m); err != nil {
			return false, "", &proctest.Final{Err: fmt.Errorf("the admin mark %q: %w", raw, err)}
		}
		if m.Time > grant.Time || slices.Contains(m.IDs, grant.ID) {
			return true, "", nil
		}
		return false, fmt.Sprintf("admin mark at %d, the grant at %d", m.Time, grant.Time), nil
	}, func(last string) {
		s.cfg.Logger.Info("console stack: waiting for the drain to deliver the role grant", "last", last)
	})
	if err != nil {
		t.Fatal(errNamed("the api's drain delivered the fixture's role-grant admin event", err))
	}
	s.cfg.Logger.Info("console stack: the drain delivered the role grant", "event", grant.ID)
}

// signInGo signs the fixture in with the Go client through the launcher's
// route and returns the session cookie's value.
func (s *consoleStack) signInGo(ctx context.Context, pw secret.Value) string {
	s.t.Helper()
	return s.signInGoAs(ctx, netip.MustParseAddr("127.0.0.1"), consoleFixture, pw)
}

// signInGoAs is signInGo for the account name, posting from the loopback
// source address from. Two sign-ins in one test post from two sources: one
// source's next credential post is refused 429 busy until a drain pass has
// read the previous one's answer, which a sequential client can outrun.
func (s *consoleStack) signInGoAs(ctx context.Context, from netip.Addr, name string, pw secret.Value) string {
	s.t.Helper()
	c := s.clientFrom(from, nil)
	jar, pages, err := signin.ConsoleSignIn(ctx, signin.Console{Origin: "https://" + consoleCID + ".local", Transport: c.Transport, Logger: s.cfg.Logger},
		name, pw)
	if err != nil {
		s.t.Fatalf("the console sign-in (pages %v): %v", pages, err)
	}
	u, _ := url.Parse("https://" + consoleCID + ".local/")
	for _, ck := range jar.Cookies(u) {
		if ck.Name == auth.SessionCookieName {
			return ck.Value
		}
	}
	s.t.Fatal("the sign-in left no console session")
	return ""
}

// browser starts a harness Env holding only the browser, with the cluster's
// names mapped to the api's listener and its leaves trusted by SPKI. Each of
// extra (the app door, say) has its host mapped too and its leaf trusted.
func (s *consoleStack) browser(ctx context.Context, extra ...doors.Door) context.Context {
	t := s.t
	h, err := New(s.cfg)
	if err != nil {
		t.Fatal(err)
	}
	root := "browser"
	for _, d := range extra {
		root += "-" + d.Name
	}
	e := &Env{h: h, log: s.cfg.Logger, root: filepath.Join(s.work, root)}
	e.ctx, e.cancel = context.WithCancel(context.Background())
	if err := atrest.EnsureSecretDir(e.root); err != nil {
		t.Fatal(err)
	}
	e.frontLeaf.CertPath = filepath.Join(s.dataDir, "tls", "api", "leaf.pem")
	leaves := []string{doors.HomeName}
	hosts := []string{consoleCID + ".local", "sso-" + consoleCID + ".local"}
	for _, d := range extra {
		leaves = append(leaves, d.Name)
		hosts = append(hosts, d.Host)
	}
	for _, leaf := range leaves {
		spki, err := spkiHash(filepath.Join(s.dataDir, "tls", leaf, "leaf.pem"))
		if err != nil {
			t.Fatal(err)
		}
		e.browserSPKI = append(e.browserSPKI, spki)
	}
	var rules []string
	for _, host := range hosts {
		rules = append(rules, "MAP "+host+":443 "+s.httpsAddr())
	}
	e.browserRules = strings.Join(rules, ",")
	t.Cleanup(func() {
		if err := e.Close(context.Background()); err != nil {
			t.Errorf("the browser's teardown: %v", err)
		}
	})
	bctx, _, err := e.Browser(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return bctx
}

// signInBrowser signs the fixture in in the pinned Chrome from the UI's
// launcher, screenshots the console's /, and returns the session cookie.
func (s *consoleStack) signInBrowser(ctx context.Context, pw secret.Value) string {
	t := s.t
	s.awaitNameUp(ctx)
	s.checkWrongHostByIP()
	tb := newTab(t, s.browser(ctx), "https://"+consoleCID+".local")
	tb.navigate("https://" + consoleCID + ".local/login")
	tb.step(chromedp.WaitVisible(chromedp.CSS(`a[href="/api/auth/signin"]`)), "wait for the launcher's SIGN IN")
	browserStatusFields(tb)
	firstRunLogin(tb)
	if got := tb.submit(chromedp.Click(chromedp.CSS(`a[href="/api/auth/signin"]`)), "press SIGN IN"); got != "login-login" {
		t.Fatalf("SIGN IN led to %q", got)
	}
	signIn(tb, consoleFixture, pw)
	if status := fetchStatus(tb, "/api/auth/me"); status != http.StatusOK {
		t.Fatalf("/api/auth/me in the browser answered %v after the sign-in, on %s", status, evalT[string](tb, `location.host + location.pathname`))
	}
	tb.navigate("https://" + consoleCID + ".local/")
	if path := evalT[string](tb, `location.pathname`); path == "/login" {
		t.Fatal("the console's / sent the signed-in browser to /login")
	}
	sctx, cancel := context.WithTimeout(tb.ctx, stepTimeout)
	defer cancel()
	png, err := chromedp.Run(sctx, chromedp.FullScreenshot(90))
	if err != nil {
		t.Fatalf("screenshot: %v", err)
	}
	shot := filepath.Join(s.out, "shots", "root.png")
	if err := os.MkdirAll(filepath.Dir(shot), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(shot, png, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Logf("screenshot of the signed-in console's /: %s (%d bytes)", shot, len(png))
	// The session cookie is HttpOnly: it is read over CDP.
	cctx, ccancel := context.WithTimeout(tb.ctx, stepTimeout)
	defer ccancel()
	res, err := chromedp.Call(cctx, network.GetCookies, network.GetCookiesParams{URLs: []string{"https://" + consoleCID + ".local/"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range res.Cookies {
		if c.Name == auth.SessionCookieName {
			return c.Value
		}
	}
	t.Fatal("the browser holds no console session")
	return ""
}

// consoleStatus is /api/auth/status's facts TC-1023-22 reads.
type consoleStatus struct {
	WrongHost    *bool   `json:"wrongHost"`
	SignInAt     *string `json:"signInAt"`
	SignInNameUp *bool   `json:"signInNameUp"`
}

// awaitNameUp is TC-1023-22 (1): it waits on the fact that the status, read
// as ci.local, says the sign-in name is published (the responder probes
// before it announces). If the wait ends unmet, the failure names the last
// status body and the api log's signinname lines.
func (s *consoleStack) awaitNameUp(ctx context.Context) {
	s.t.Helper()
	c := s.client(nil)
	err := proctest.Await(ctx, nil, func(ctx context.Context) (bool, string, error) {
		if err := s.apiAlive(); err != nil {
			return false, "", &proctest.Final{Err: err}
		}
		resp, err := c.Get("https://" + consoleCID + ".local/api/auth/status")
		if err != nil {
			return false, err.Error(), nil
		}
		body, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil {
			return false, err.Error(), nil
		}
		var st consoleStatus
		if err := json.Unmarshal(body, &st); err != nil || st.SignInNameUp == nil || !*st.SignInNameUp {
			return false, "status " + string(body), nil
		}
		return true, "", nil
	}, func(last string) { s.cfg.Logger.Info("console stack: waiting for the sign-in name", "last", last) })
	if err != nil {
		b, _ := os.ReadFile(filepath.Join(s.out, "api.log"))
		var lines []string
		for _, l := range strings.Split(string(b), "\n") {
			if strings.Contains(l, "signinname") {
				lines = append(lines, l)
			}
		}
		s.t.Fatalf("%v\nthe api log's signinname lines:\n%s", errNamed("status says signInNameUp:true", err), strings.Join(lines, "\n"))
	}
}

// checkWrongHostByIP is TC-1023-22 (5): the status read with Host
// 127.0.0.1 says wrongHost:true, the api's own predicate.
func (s *consoleStack) checkWrongHostByIP() {
	s.t.Helper()
	resp, err := s.client(nil).Get("https://127.0.0.1/api/auth/status")
	if err != nil {
		s.t.Fatalf("status at 127.0.0.1: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	var st consoleStatus
	if err := json.NewDecoder(resp.Body).Decode(&st); err != nil || resp.StatusCode != http.StatusOK {
		s.t.Fatalf("status at 127.0.0.1: %d, %v", resp.StatusCode, err)
	}
	if st.WrongHost == nil || !*st.WrongHost {
		s.t.Errorf("status at 127.0.0.1: wrongHost = %v, want true", st.WrongHost)
	}
}

// browserStatusFields is TC-1023-22 (2): in the browser at ci.local the
// status says wrongHost:false, signInAt https://ci.local and
// signInNameUp:true.
func browserStatusFields(tb *tab) {
	tb.t.Helper()
	ctx, cancel := context.WithTimeout(tb.ctx, stepTimeout)
	defer cancel()
	raw, err := chromedp.Run(ctx, chromedp.Evaluate[string](`fetch('/api/auth/status', {credentials: 'same-origin'}).then((r) => r.text())`,
		chromedp.EvalAwaitPromise))
	if err != nil {
		tb.t.Fatalf("fetch /api/auth/status in the page: %v", err)
	}
	var st consoleStatus
	if err := json.Unmarshal([]byte(raw), &st); err != nil {
		tb.t.Fatalf("status in the browser: %v: %q", err, raw)
	}
	if st.WrongHost == nil || *st.WrongHost || st.SignInAt == nil || *st.SignInAt != "https://"+consoleCID+".local" ||
		st.SignInNameUp == nil || !*st.SignInNameUp {
		tb.t.Errorf("status in the browser = %s, want wrongHost:false, signInAt https://%s.local, signInNameUp:true", raw, consoleCID)
	}
}

// firstRunLogin is TC-1023-22's /login at first run (F-1023-01): the stack
// has no first administrator yet, so the launcher shows the first-run
// sentence beside SIGN IN, CREATE THE FIRST ACCOUNT and RESTORE FROM BACKUP.
func firstRunLogin(tb *tab) {
	tb.t.Helper()
	if text := evalT[string](tb, `document.body.innerText`); !strings.Contains(text, "The first account becomes the administrator.") {
		tb.t.Errorf("/login at first run shows no first-run sentence: %q", text)
	}
	for href, label := range map[string]string{
		"/api/auth/signin": "SIGN IN",
		"/api/auth/signup": "CREATE THE FIRST ACCOUNT",
		"/restore":         "RESTORE FROM BACKUP",
	} {
		got := evalT[[]string](tb, `Array.from(document.querySelectorAll('a[href="`+href+`"]')).map((a) => a.textContent.trim())`)
		if len(got) != 1 || !strings.HasPrefix(got[0], label) {
			tb.t.Errorf("/login at first run: links to %s read %q, want one %s", href, got, label)
		}
	}
}

// checkMe asserts /api/auth/me answers 200 with the fixture's subject and
// role for cookie.
func (s *consoleStack) checkMe(cookie, sub string) {
	t := s.t
	jar, _ := cookiejar.New(nil)
	u, _ := url.Parse("https://" + consoleCID + ".local/")
	jar.SetCookies(u, []*http.Cookie{{Name: auth.SessionCookieName, Value: cookie, Path: "/", Secure: true}})
	resp, err := s.client(jar).Get(u.String() + "api/auth/me")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	var me struct {
		Sub   string   `json:"sub"`
		Name  string   `json:"name"`
		Roles []string `json:"roles"`
	}
	if resp.StatusCode != http.StatusOK || json.Unmarshal(b, &me) != nil || me.Sub != sub || !slices.Contains(me.Roles, "viewer") {
		t.Fatalf("/api/auth/me = %d %s, want 200 with the fixture's subject %s and role viewer", resp.StatusCode, b, sub)
	}
	if err := os.WriteFile(filepath.Join(s.out, "me.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Logf("/api/auth/me: %s", b)
}

// checkJobRefusals asserts the api main.go built decides routes and jobs on
// the roles a real ID token carried (geekdojo/geekdojo-brain#1001,
// TC-1001-23; #1002, TC-1002-22): the signed-in viewer reads GET /api/nodes,
// is refused GET /api/mesh/keys (403 route_not_permitted) and the power cycle
// (403 job_not_permitted), both by the router's route classes, and a forged
// os.identity_rollback is 403 job_not_submittable, which only the runner's
// wired kind policy answers, since POST /api/jobs passes the router on Self.
// GET /api/jobs lists neither kind.
func (s *consoleStack) checkJobRefusals(cookie string) {
	t := s.t
	jar, _ := cookiejar.New(nil)
	u, _ := url.Parse("https://" + consoleCID + ".local/")
	jar.SetCookies(u, []*http.Cookie{{Name: auth.SessionCookieName, Value: cookie, Path: "/", Secure: true}})
	c := s.client(jar)
	call := func(method, path, body string) (int, []byte) {
		t.Helper()
		req, err := http.NewRequest(method, u.String()+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := c.Do(req)
		if err != nil {
			t.Fatalf("%s /%s: %v", method, path, err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, b
	}
	if status, b := call(http.MethodGet, "api/nodes", ""); status != http.StatusOK {
		t.Errorf("GET /api/nodes = %d %s, want 200 for a viewer", status, b)
	}
	for _, tc := range []struct{ method, path, body, code string }{
		{http.MethodGet, "api/mesh/keys", "", "route_not_permitted"},
		{http.MethodPost, "api/bmc/ci-node/power/cycle", "", "job_not_permitted"},
		{http.MethodPost, "api/jobs", `{"kind":"os.identity_rollback"}`, "job_not_submittable"},
	} {
		status, b := call(tc.method, tc.path, tc.body)
		var e struct {
			Code string `json:"code"`
		}
		if status != http.StatusForbidden || json.Unmarshal(b, &e) != nil || e.Code != tc.code {
			t.Errorf("%s /%s = %d %s, want 403 %s", tc.method, tc.path, status, b, tc.code)
		}
	}
	status, b := call(http.MethodGet, "api/jobs?limit=200", "")
	var listed []struct {
		Kind string `json:"kind"`
	}
	if status != http.StatusOK || json.Unmarshal(b, &listed) != nil {
		t.Fatalf("GET /api/jobs = %d %s, want 200 and a list", status, b)
	}
	for _, j := range listed {
		if j.Kind == "bmc.power" || j.Kind == "os.identity_rollback" {
			t.Errorf("GET /api/jobs lists a %s job after the refusals", j.Kind)
		}
	}
}

// writeOutputs writes session.cookie (0600), the api leaf's SPKI hash, and
// the ready marker last.
func (s *consoleStack) writeOutputs(cookie string) {
	t := s.t
	if err := atrest.WriteSecretFile(filepath.Join(s.out, "session.cookie"), []byte(cookie+"\n")); err != nil {
		t.Fatal(err)
	}
	spki, err := spkiHash(filepath.Join(s.dataDir, "tls", "api", "leaf.pem"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(s.out, "api-spki"), []byte(spki+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(s.out, "ready"), []byte(s.port+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

// hold waits on two facts: the stop file appearing, which ends the run
// cleanly, or a component dying, which fails it. The binary's
// -test.timeout, which the recipe sets, bounds it.
func (s *consoleStack) hold(ctx context.Context) {
	stop := filepath.Join(s.out, "stop")
	err := proctest.Await(ctx, nil, func(ctx context.Context) (bool, string, error) {
		if _, err := os.Stat(stop); err == nil {
			return true, "", nil
		}
		if err := s.apiAlive(); err != nil {
			return false, "", &proctest.Final{Err: err}
		}
		for _, u := range []string{s.pair.KCUnit, s.pair.DBUnit} {
			st, err := unitState(ctx, s.pair.run, u)
			if err != nil {
				return false, "", err
			}
			if st != "active/running" {
				return false, "", &proctest.Final{Err: fmt.Errorf("%s is %s", u, st)}
			}
		}
		return false, "holding", nil
	}, func(string) {})
	if err != nil {
		s.t.Fatal(errNamed("the stop file appears while the stack runs", err))
	}
	s.cfg.Logger.Info("console stack: stop file seen; tearing down", "file", stop)
}
