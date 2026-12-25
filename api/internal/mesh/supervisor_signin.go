package mesh

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/geekdojo/rasputin-control-plane/api/internal/atrest"
	"github.com/geekdojo/rasputin-control-plane/api/internal/tlsca"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

// Adding a device by signing in at the home door (geekdojo/geekdojo-brain#1035,
// Identity 8.1). Headscale 0.29.9 is an OIDC client of the home door: the
// realm's rasputin-mesh client, its secret read from a file, PKCE S256 and
// prompt=login. The container reaches the door's and the console's names
// through host-gateway and trusts the controlplane CA through a copy of it.
// The oidc block is rendered only once the secret file exists, so a cluster
// whose sign-in has never been set up keeps today's config exactly.

// SignInConfig is the sign-in a DockerSupervisor renders. The composition root
// builds it; NewDockerSupervisor refuses an incomplete one.
type SignInConfig struct {
	// Issuer is the home door's issuer, https://sso-<cid>.local/realms/rasputin.
	Issuer string
	// ClientID is the realm's client Headscale signs people in through.
	ClientID string
	// Hosts are the names the container maps to the host's gateway: the
	// console's and the home door's.
	Hosts []string
	// AllowedGroups are the groups claim values Headscale admits. An empty
	// list would admit everyone (hscontrol/oidc.go:624 at v0.29.9), so it is
	// refused.
	AllowedGroups []string
	// RequireIssuerAtStart renders only_start_if_oidc_is_available: true.
	// Test-only: the identitytest harness sets it to prove the container
	// reaches and trusts the issuer. The composition root never sets it.
	RequireIssuerAtStart bool
}

// check is NewDockerSupervisor's refusal of an incomplete SignIn. A nil one
// is accepted: sign-in is off.
func (c *SignInConfig) check(ca *tlsca.CA) error {
	if c == nil {
		return nil
	}
	missing := ""
	switch {
	case ca == nil:
		missing = "MeshCA"
	case c.Issuer == "":
		missing = "SignIn.Issuer"
	case c.ClientID == "":
		missing = "SignIn.ClientID"
	case len(c.Hosts) == 0:
		missing = "SignIn.Hosts"
	case len(c.AllowedGroups) == 0:
		missing = "SignIn.AllowedGroups"
	}
	if missing != "" {
		return fmt.Errorf("mesh supervisor: sign-in needs %s", missing)
	}
	return nil
}

// The sign-in's files: a host directory mounted read-only in the container.
const (
	signInDir           = "oidc"
	signInMount         = "/etc/headscale-oidc"
	signInSecretName    = "client_secret"
	signInTrustName     = "controlplane-ca.pem"
	restartReasonSignIn = "sign-in not live"
)

func (s *DockerSupervisor) signInHostDir() string { return filepath.Join(s.cfg.StateDir, signInDir) }
func (s *DockerSupervisor) signInSecretPath() string {
	return filepath.Join(s.signInHostDir(), signInSecretName)
}
func (s *DockerSupervisor) signInTrustPath() string {
	return filepath.Join(s.signInHostDir(), signInTrustName)
}

// signInRunArgs are the run arguments sign-in adds, none when it is off:
// each host mapped to the host's gateway, the sign-in directory mounted
// read-only, and Go's trust pointed at the CA copy. They enter the
// specification, so turning sign-in on re-creates the container once.
func (s *DockerSupervisor) signInRunArgs() []string {
	if s.cfg.SignIn == nil {
		return nil
	}
	var args []string
	for _, h := range s.cfg.SignIn.Hosts {
		args = append(args, "--add-host", h+":host-gateway")
	}
	return append(args,
		"-v", s.signInHostDir()+":"+signInMount+":ro",
		"-e", "SSL_CERT_FILE="+signInMount+"/"+signInTrustName)
}

// writeTrustFile copies the controlplane CA to the sign-in directory, 0644,
// writing only when the bytes differ. A copy, not a mount of the trust
// directory's file: a file mount pins its inode, so a replaced CA would not
// reach the container.
func (s *DockerSupervisor) writeTrustFile() (rewrote bool, err error) {
	if s.cfg.SignIn == nil {
		return false, nil
	}
	return writeIfChanged(s.signInTrustPath(), s.cfg.MeshCA.CertPEM, atrest.WritePublicFile)
}

// secretPresent is whether the client secret file exists. Any error other
// than its absence is returned.
func (s *DockerSupervisor) secretPresent() (bool, error) {
	_, err := os.Stat(s.signInSecretPath())
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, fs.ErrNotExist):
		return false, nil
	default:
		return false, fmt.Errorf("mesh supervisor: stat %s: %w", s.signInSecretPath(), err)
	}
}

// renderOIDC is config.yaml's oidc block, "" while sign-in is off or the
// secret file is absent: the closed state, in which a device joins only by
// pre-auth key or Headscale's command-line registration page. The block names
// the secret's path, never its value.
func (s *DockerSupervisor) renderOIDC() (string, error) {
	if s.cfg.SignIn == nil {
		return "", nil
	}
	present, err := s.secretPresent()
	if err != nil || !present {
		return "", err
	}
	c := s.cfg.SignIn
	var b strings.Builder
	line := func(format string, a ...any) { fmt.Fprintf(&b, format+"\n", a...) }
	line("")
	line("# Sign-in at the home door (geekdojo/geekdojo-brain#1035). The provider is")
	line("# built once, when the process starts; only_start_if_oidc_is_available is")
	line("# written because 0.29.9 defaults it to true.")
	line("oidc:")
	line("  only_start_if_oidc_is_available: %t", c.RequireIssuerAtStart)
	line("  issuer: %s", yamlString(c.Issuer))
	line("  client_id: %s", yamlString(c.ClientID))
	line("  client_secret_path: %s", yamlString(signInMount+"/"+signInSecretName))
	line(`  scope: ["openid", "profile", "email"]`)
	line("  extra_params:")
	line("    prompt: login")
	line("  allowed_groups:")
	for _, g := range c.AllowedGroups {
		line("    - %s", yamlString(g))
	}
	line("  email_verified_required: false")
	line("  pkce:")
	line("    enabled: true")
	line("    method: S256")
	return b.String(), nil
}

// yamlString is v as a YAML double-quoted scalar: JSON's string syntax is a
// subset of it.
func yamlString(v string) string {
	b, _ := json.Marshal(v) // a string always marshals
	return string(b)
}

// SetSignInSecret writes the client secret to its file, 0600, only when the
// bytes differ, and then applies the configuration under lifeMu as
// ReconcileConfig does. written says whether it wrote, restarted whether
// that restarted the container. An empty value is refused and nothing is
// written. The value is never in an error or a log record; a failed write
// is a *SecretWriteError.
func (s *DockerSupervisor) SetSignInSecret(ctx context.Context, v secret.Value) (written, restarted bool, err error) {
	if s.cfg.SignIn == nil {
		return false, false, errors.New("mesh supervisor: sign-in is not configured")
	}
	if v.Len() == 0 {
		return false, false, errors.New("mesh supervisor: the sign-in client secret is empty")
	}
	s.lifeMu.Lock()
	defer s.lifeMu.Unlock()
	if err := s.prepareHostDirs(); err != nil {
		return false, false, err
	}
	path := s.signInSecretPath()
	have, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return false, false, &SecretWriteError{Path: path, Err: err}
	}
	same := err == nil && bytes.Equal(have, v.Reveal())
	clear(have)
	if !same {
		if err := atrest.WriteSecretFile(path, v.Reveal()); err != nil {
			return false, false, &SecretWriteError{Path: path, Err: err}
		}
	}
	restarted, err = s.reconcileAndRestart(ctx)
	return !same, restarted, err
}

// RestartForSignIn restarts the running container once, through
// restartInPlace, so Headscale builds its sign-in provider again: it builds
// it only when its process starts (app.go:194-213 at v0.29.9).
func (s *DockerSupervisor) RestartForSignIn(ctx context.Context) error {
	s.lifeMu.Lock()
	defer s.lifeMu.Unlock()
	_, startedAt, err := s.ContainerStarted(ctx)
	if err != nil {
		return err
	}
	_, err = s.restartFrom(ctx, restartReasonSignIn, startedAt)
	return err
}

// DropPendingJoins restarts the running container once, through
// restartInPlace: Headscale keeps signed-in joins and unfinished sign-ins
// only in its process's memory (T368), so they end with the process. A
// container that is not running holds none. One that reads as running and is
// not restarted is an error: its joins may still be there.
func (s *DockerSupervisor) DropPendingJoins(ctx context.Context) (dropped bool, err error) {
	s.lifeMu.Lock()
	defer s.lifeMu.Unlock()
	running, startedAt, err := s.ContainerStarted(ctx)
	if err != nil {
		return false, err
	}
	if !running {
		return true, nil
	}
	restarted, err := s.restartFrom(ctx, restartReasonAccessEnded, startedAt)
	if err == nil && !restarted {
		err = fmt.Errorf("mesh supervisor: %s was running and was not restarted", s.cfg.ContainerName)
	}
	return restarted, err
}

// restartFrom is restartInPlace for reason, with the start inputs as they
// are on disk now, recording the start time it replaces. The caller holds
// lifeMu.
func (s *DockerSupervisor) restartFrom(ctx context.Context, reason, startedAt string) (restarted bool, err error) {
	digest, err := s.inputsDigest()
	if err != nil {
		return false, err
	}
	return s.restartInPlace(ctx, reason, digest, slog.String("started_at", startedAt))
}

// Provider is Headscale's sign-in provider as its callback route answers.
type Provider int

const (
	// ProviderUnknown is no reading.
	ProviderUnknown Provider = iota
	// ProviderBuilt is a 400 on /oidc/callback with no parameters: the route
	// exists only for a built provider (app.go:577-581, oidc.go:505-506).
	ProviderBuilt
	// ProviderNotBuilt is a 404: Headscale started without its provider.
	ProviderNotBuilt
)

func (p Provider) String() string {
	switch p {
	case ProviderBuilt:
		return "built"
	case ProviderNotBuilt:
		return "not built"
	default:
		return "unknown"
	}
}

// SignInFact is one reading of the coordinator's sign-in.
type SignInFact struct {
	// Running and StartedAt are the container's, from docker inspect.
	Running   bool
	StartedAt string
	// Rendered is whether the client secret file is present, so the
	// configuration carries the oidc block.
	Rendered bool
	// Healthy is /health answering pass; read only while running.
	Healthy bool
	// Provider is read only while running and healthy.
	Provider Provider
}

// SignInFact reads the container's state, the secret file, /health and the
// callback route. An inspect failure, and a route answer other than 400 or
// 404, are errors: an unknown reading, which nothing acts on.
func (s *DockerSupervisor) SignInFact(ctx context.Context) (SignInFact, error) {
	running, startedAt, err := s.ContainerStarted(ctx)
	if err != nil {
		return SignInFact{}, err
	}
	f := SignInFact{Running: running, StartedAt: startedAt}
	if f.Rendered, err = s.SignInRendered(); err != nil {
		return SignInFact{}, err
	}
	if !running {
		return f, nil
	}
	f.Healthy, f.Provider, err = s.SignInProbe(ctx)
	if err != nil {
		return SignInFact{}, err
	}
	return f, nil
}

// SignInRendered is whether the client secret file is present.
func (s *DockerSupervisor) SignInRendered() (bool, error) { return s.secretPresent() }

// ContainerStarted is one docker inspect of the container's running state
// and start time. A container Docker says does not exist is not running; any
// other inspect failure, a missing Docker socket included, is an error.
func (s *DockerSupervisor) ContainerStarted(ctx context.Context) (running bool, startedAt string, err error) {
	out, err := s.runner(ctx, s.cfg.DockerBin, "inspect", "--type", "container",
		"--format", "{{.State.Running}}|{{.State.StartedAt}}", s.cfg.ContainerName)
	if err != nil {
		said := strings.ToLower(string(out) + err.Error())
		if strings.Contains(said, "no such object") || strings.Contains(said, "no such container") {
			return false, "", nil
		}
		return false, "", fmt.Errorf("docker inspect %s: %w", s.cfg.ContainerName, err)
	}
	run, at, ok := strings.Cut(strings.TrimSpace(string(out)), "|")
	if !ok || (run != "true" && run != "false") {
		return false, "", fmt.Errorf("docker inspect %s: an unreadable state %q", s.cfg.ContainerName, strings.TrimSpace(string(out)))
	}
	return run == "true", at, nil
}

// SignInProbe asks /health once and, when it passes, /oidc/callback once,
// each bounded by healthProbeBound. Unhealthy is a reading with the provider
// unknown; a route answer other than 400 or 404, a redirect included, and a
// transport error are errors.
func (s *DockerSupervisor) SignInProbe(ctx context.Context) (healthy bool, p Provider, err error) {
	if s.probe(ctx) != nil {
		return false, ProviderUnknown, nil
	}
	pctx, cancel := context.WithTimeout(ctx, healthProbeBound)
	defer cancel()
	req, err := http.NewRequestWithContext(pctx, http.MethodGet, s.LoopbackURL()+"/oidc/callback", nil)
	if err != nil {
		return true, ProviderUnknown, err
	}
	resp, err := s.routeClient.Do(req)
	if err != nil {
		return true, ProviderUnknown, fmt.Errorf("mesh supervisor: the sign-in route: %w", err)
	}
	_ = resp.Body.Close() // the status is the reading; the body is not read
	switch resp.StatusCode {
	case http.StatusBadRequest:
		return true, ProviderBuilt, nil
	case http.StatusNotFound:
		return true, ProviderNotBuilt, nil
	default:
		return true, ProviderUnknown, fmt.Errorf("mesh supervisor: the sign-in route answered %d, neither 400 nor 404", resp.StatusCode)
	}
}
