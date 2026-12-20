package identitytest

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/execrun"
	"github.com/geekdojo/rasputin-control-plane/api/internal/functest"
)

// SwitchEnv set to functest.Required turns every missing dependency's skip
// into a failure, which is how CI makes the identity tests an enforced gate.
const SwitchEnv = "RASPUTIN_IDENTITY_FUNCTIONAL"

// HomeEnv is the install directory scripts/install-identity.sh fills:
// keycloak/, jre/ and chrome-linux64/chrome; scripts/install-radius.sh adds
// eapol_test/eapol_test.
const HomeEnv = "RASPUTIN_IDENTITY_HOME"

// ThemeEnv is the built login theme, `npm run identity-theme:build -- <dir>`
// in ui/ (geekdojo/geekdojo-brain#988). Unset, Keycloak runs without it and
// a test that renders the theme skips, or fails under SwitchEnv=required.
const ThemeEnv = "RASPUTIN_IDENTITY_THEME"

// TB is the slice of testing.TB the Package uses, declared by its consumer so
// a unit test can pass a recorder. *testing.T satisfies it.
type TB interface {
	functest.TB
	Context() context.Context
}

// M is the slice of *testing.M Package.Run uses.
type M interface{ Run() int }

// Package holds one Env per test package: the first test that asks for it
// starts it, every later test shares it, and TestMain's Run tears it down
// with proof.
type Package struct {
	config func() (Config, error)
	stderr io.Writer

	cfgOnce sync.Once
	cfg     Config
	cfgErr  error

	once     sync.Once
	env      *Env
	startErr error
	starts   int // how many times a start was attempted; for tests

	radiusOnce   sync.Once
	radius       *RadiusRig // set even when its start failed, so Run tears down what it made
	radiusErr    error
	radiusStarts int // how many times a RADIUS start was attempted; for tests
}

// NewPackage returns a Package whose Config comes from config, called once,
// on first use. A test package passes ConfigFromEnv, or a function that
// wraps it.
func NewPackage(config func() (Config, error)) *Package {
	return &Package{config: config, stderr: os.Stderr}
}

func (p *Package) loadConfig() (Config, error) {
	p.cfgOnce.Do(func() { p.cfg, p.cfgErr = p.config() })
	return p.cfg, p.cfgErr
}

// Env returns the package's running Env, starting it on first call. A
// missing dependency skips tb, or fails it when SwitchEnv is required. A
// dependency that is present but broken always fails it, and so does every
// later call: the start is attempted once. With a recorder tb whose Fatalf
// returns, Env returns nil.
func (p *Package) Env(tb TB) *Env {
	tb.Helper()
	cfg, err := p.loadConfig()
	if err != nil {
		functest.SkipOrFail(tb, SwitchEnv, "%v", err)
		return nil
	}
	if !p.preflight(tb, cfg) {
		return nil
	}
	p.once.Do(func() {
		p.starts++
		h, err := New(cfg)
		if err != nil {
			p.startErr = err
			return
		}
		p.env, p.startErr = h.Start(tb.Context())
	})
	if p.startErr != nil {
		tb.Fatalf("identitytest: the identity environment did not start: %v", p.startErr)
		return nil
	}
	return p.env
}

// Headscale starts the package's mesh coordinator on first call and returns
// its URL and a pool holding only its CA. docker is checked first, as for
// Env.
func (p *Package) Headscale(tb TB) (string, *Env) {
	tb.Helper()
	cfg, err := p.loadConfig()
	if err != nil {
		functest.SkipOrFail(tb, SwitchEnv, "%v", err)
		return "", nil
	}
	if !p.preflightDocker(tb, cfg, "Headscale") {
		return "", nil
	}
	env := p.Env(tb)
	if env == nil {
		return "", nil
	}
	url, _, err := env.Headscale(tb.Context())
	if err != nil {
		tb.Fatalf("%v", err)
		return "", nil
	}
	return url, env
}

// Browser starts the package's browser on first call and returns a chromedp
// context for it. The pinned Chrome is checked first.
func (p *Package) Browser(tb TB) (context.Context, *Env) {
	tb.Helper()
	cfg, err := p.loadConfig()
	if err != nil {
		functest.SkipOrFail(tb, SwitchEnv, "%v", err)
		return nil, nil
	}
	if !executable(cfg.ChromePath) {
		functest.SkipOrFail(tb, SwitchEnv, "the browser (Chrome for Testing) is not installed: no executable %s (scripts/install-identity.sh)", cfg.ChromePath)
		return nil, nil
	}
	env := p.Env(tb)
	if env == nil {
		return nil, nil
	}
	ctx, _, err := env.Browser(tb.Context())
	if err != nil {
		tb.Fatalf("%v", err)
		return nil, nil
	}
	return ctx, env
}

// Radius starts the package's RADIUS rig on first call (radius.go): the
// pinned FreeRADIUS server in its stock state, with radclient and eapol_test
// to probe it. It starts no Keycloak. docker, the pinned image and
// eapol_test are checked first, and a missing one skips tb, or fails it when
// SwitchEnv is required, naming it and scripts/install-radius.sh. A rig that
// is present but broken always fails tb, and so does every later call: the
// start is attempted once. With a recorder tb whose Fatalf returns, Radius
// returns nil.
func (p *Package) Radius(tb TB) *RadiusRig {
	tb.Helper()
	cfg, err := p.loadConfig()
	if err != nil {
		functest.SkipOrFail(tb, SwitchEnv, "%v", err)
		return nil
	}
	if !p.preflightDocker(tb, cfg, "the RADIUS server") {
		return nil
	}
	if out, err := cfg.Run(tb.Context(), cfg.DockerBin, "image", "inspect", "--format", "{{.Id}}", FreeRADIUSImage); err != nil {
		functest.SkipOrFail(tb, SwitchEnv, "the RADIUS server image %s is not installed: docker image inspect: %v: %s (scripts/install-radius.sh)",
			FreeRADIUSImage, err, strings.TrimSpace(string(out)))
		return nil
	}
	if !executable(cfg.EapolTestPath) {
		functest.SkipOrFail(tb, SwitchEnv, "eapol_test is not installed: no executable %s (scripts/install-radius.sh)", cfg.EapolTestPath)
		return nil
	}
	p.radiusOnce.Do(func() {
		p.radiusStarts++
		p.radius, p.radiusErr = startRadiusRig(tb.Context(), cfg)
	})
	if p.radiusErr != nil {
		tb.Fatalf("identitytest: the RADIUS server did not start: %v", p.radiusErr)
		return nil
	}
	return p.radius
}

// preflight checks Keycloak, the JRE and docker before anything starts, and
// reports the first one missing through SkipOrFail, naming it and the path
// or command it looked for.
func (p *Package) preflight(tb TB, cfg Config) bool {
	tb.Helper()
	if kcsh := filepath.Join(cfg.KeycloakHome, "bin", "kc.sh"); !executable(kcsh) {
		functest.SkipOrFail(tb, SwitchEnv, "the identity service (Keycloak) is not installed: no executable %s (scripts/install-identity.sh)", kcsh)
		return false
	}
	if java := filepath.Join(cfg.JavaHome, "bin", "java"); !executable(java) {
		functest.SkipOrFail(tb, SwitchEnv, "the JRE is not installed: no executable %s (scripts/install-identity.sh)", java)
		return false
	}
	return p.preflightDocker(tb, cfg, "PostgreSQL")
}

// preflightDocker checks for the docker CLI and a daemon that answers.
func (p *Package) preflightDocker(tb TB, cfg Config, forWhat string) bool {
	tb.Helper()
	if _, err := exec.LookPath(cfg.DockerBin); err != nil {
		functest.SkipOrFail(tb, SwitchEnv, "%s needs docker, and there is no docker CLI: %q: %v", forWhat, cfg.DockerBin, err)
		return false
	}
	d := docker{bin: cfg.DockerBin, run: cfg.Run}
	if err := d.info(tb.Context()); err != nil {
		functest.SkipOrFail(tb, SwitchEnv, "%s needs docker, and %s info found no daemon: %v", forWhat, cfg.DockerBin, err)
		return false
	}
	return true
}

func executable(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir() && info.Mode().Perm()&0o111 != 0
}

// Run runs the package's tests, then closes the RADIUS rig and the Env,
// each if it started (the rig even with no Env), with proof. A failed proof
// is written to stderr and turns the package red: Run returns 1. Otherwise
// it returns m.Run()'s code.
//
// Close gets a ctx that never ends, so Keycloak is SIGKILLed only if it never
// honours SIGTERM, and that hangs the job until its own bound (F-966-03, an
// accepted gap).
func (p *Package) Run(m M) int {
	code := m.Run()
	failed := false
	if p.radius != nil {
		if err := p.radius.Close(context.Background()); err != nil {
			_, _ = fmt.Fprintf(p.stderr, "identitytest: teardown proof failed: %v\n", err)
			failed = true
		}
	}
	if p.env != nil {
		if err := p.env.Close(context.Background()); err != nil {
			_, _ = fmt.Fprintf(p.stderr, "identitytest: teardown proof failed: %v\n", err)
			failed = true
		}
	}
	if failed {
		return 1
	}
	return code
}

// ConfigFromEnv is the identity tests' composition root: the only place the
// environment is read. It reads HomeEnv (layout keycloak/, jre/,
// chrome-linux64/chrome, password-blacklists/, eapol_test/eapol_test) and
// ThemeEnv, and builds the
// logger (text to
// stderr, at the level -test.v would want: INFO), the clock, crypto/rand,
// execrun's runner and the /proc scan. An unset HomeEnv is a missing
// dependency.
func ConfigFromEnv() (Config, error) {
	home := os.Getenv(HomeEnv)
	if home == "" {
		return Config{}, errors.New(HomeEnv + " is not set, so there is no installed identity service, JRE or browser (scripts/install-identity.sh)")
	}
	docker, err := exec.LookPath("docker")
	if err != nil {
		docker = "docker" // the preflight names it
	}
	return Config{
		KeycloakHome:  filepath.Join(home, "keycloak"),
		JavaHome:      filepath.Join(home, "jre"),
		ChromePath:    filepath.Join(home, "chrome-linux64", "chrome"),
		EapolTestPath: filepath.Join(home, "eapol_test", "eapol_test"),
		DenylistDir:   filepath.Join(home, "password-blacklists"),
		DockerBin:     docker,
		TempParent:    os.TempDir(), // each Env and RadiusRig makes, and removes, its own root here
		Logger:        slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo})),
		Now:           time.Now,
		Rand:          rand.Reader,
		Run:           CmdRunner(execrun.CombinedOutput),
		Procs:         ScanProc,
		ThemeDir:      os.Getenv(ThemeEnv),
	}, nil
}

// RequireTheme reports a Package Config with no ThemeDir as a missing
// dependency, naming ThemeEnv: it skips tb, or fails it when SwitchEnv is
// required. It returns whether the theme is configured. A configured but
// broken theme is refused by New, which always fails.
func (p *Package) RequireTheme(tb TB) bool {
	tb.Helper()
	cfg, err := p.loadConfig()
	if err != nil {
		functest.SkipOrFail(tb, SwitchEnv, "%v", err)
		return false
	}
	if cfg.ThemeDir == "" {
		functest.SkipOrFail(tb, SwitchEnv, "%s is not set, so there is no built login theme to render (npm run identity-theme:build in ui/)", ThemeEnv)
		return false
	}
	return true
}
