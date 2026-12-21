package docker

import (
	"context"
	"os/exec"
	"strings"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/geekdojo/rasputin-control-plane/proto/tlstest"
	"github.com/geekdojo/rasputin-control-plane/tileschema"
)

// The functional half of geekdojo/geekdojo-brain#1026 (AS-1): the real
// ComposeBackend against real Docker Compose, with an app's platform values
// merged into the deploy's env and its CA mounted through
// `configs.environment`. The unit tests in platformenv_test.go pin which
// calls get the values and what the override and the record hold; only a
// real Compose shows that the CA reaches the container byte for byte, that a
// new CA or issuer recreates it, that the value-less pull and volume check
// still pass, and that a stop and a start on a fresh backend keep the CA.
//
// It shares requireCompose with secretenv_functional_test.go, so it skips
// without Docker and fails under RASPUTIN_APPSECRET_FUNCTIONAL=required, which
// the required CI step "test (remaining modules)" sets. See
// docs/testing-appsecret-compose.md.

// platformFunctionalCompose mounts the CA at /etc/rasputin/ca.pem and puts
// the issuer in the service's environment.
const platformFunctionalCompose = `services:
  app:
    image: ` + functionalImage + `
    command: ["sleep", "3600"]
    environment:
      ISSUER: ${RASPUTIN_PLATFORM_ISSUER}
    configs:
      - source: rasputin_ca
        target: /etc/rasputin/ca.pem
configs:
  rasputin_ca:
    environment: RASPUTIN_PLATFORM_CA_PEM
`

func platformFunctionalEnv(appID string, pem []byte, issuer string) proto.AppSecretEnv {
	return proto.AppSecretEnv{
		tileschema.PlatformIssuerKey:       issuer,
		tileschema.PlatformDiscoveryURLKey: issuer + "/.well-known/openid-configuration",
		tileschema.PlatformClientIDKey:     "app-" + appID,
		tileschema.PlatformAppURLKey:       "https://vault.c1.internal",
		tileschema.PlatformSSOEnabledKey:   "true",
		tileschema.PlatformLocalLoginKey:   "false",
		tileschema.PlatformCAPEMKey:        string(pem),
	}
}

func containerFile(t *testing.T, id, path string) string {
	t.Helper()
	out, err := exec.Command("docker", "exec", id, "cat", path).Output()
	if err != nil {
		t.Fatalf("docker exec cat %s: %v", path, err)
	}
	return string(out)
}

func containerEnv(t *testing.T, id, key string) string {
	t.Helper()
	out, err := exec.Command("docker", "inspect", "--format", "{{range .Config.Env}}{{println .}}{{end}}", id).Output()
	if err != nil {
		t.Fatalf("docker inspect: %v", err)
	}
	for _, line := range strings.Split(string(out), "\n") {
		if v, ok := strings.CutPrefix(line, key+"="); ok {
			return v
		}
	}
	return ""
}

func containerRunning(t *testing.T, id string) bool {
	t.Helper()
	out, err := exec.Command("docker", "inspect", "--format", "{{.State.Running}}", id).Output()
	if err != nil {
		t.Fatalf("docker inspect: %v", err)
	}
	return strings.TrimSpace(string(out)) == "true"
}

// TC-1026-26 to TC-1026-30.
func TestPlatformEnvFunctional(t *testing.T) {
	requireCompose(t)
	ctx := context.Background()
	appID := functionalAppID(t)
	c := functionalBackend(t, appID)
	ca1, ca2 := tlstest.NewCA(t, "cp-1").PEM, tlstest.NewCA(t, "cp-2").PEM
	const issuer1, issuer2 = "https://signin.c1.internal/realms/rasputin", "https://signin.c2.internal/realms/rasputin"

	deploy := func(pem []byte, issuer string) {
		t.Helper()
		status, detail, err := c.Deploy(ctx, appID, "vault", platformFunctionalCompose, platformFunctionalEnv(appID, pem, issuer), "")
		if err != nil || status != proto.AppStatusRunning {
			t.Fatalf("Deploy = %s, %q, %v", status, detail, err)
		}
	}

	// TC-1026-26: the CA arrives byte-exact, and Status reads current.
	deploy(ca1, issuer1)
	first := oneContainer(t, appID)
	if got := containerFile(t, first, "/etc/rasputin/ca.pem"); got != string(ca1) {
		t.Fatalf("/etc/rasputin/ca.pem is not the CA byte for byte:\n%q\nwant\n%q", got, ca1)
	}
	assertRunningCurrent(t, c, appID)

	// TC-1026-27: pull and the volume gate pass with the values unset.
	if detail, err := c.Pull(ctx, appID, platformFunctionalCompose); err != nil {
		t.Fatalf("Pull without platform values: %v (%s)", err, detail)
	}
	if _, _, err := c.CheckVolumes(ctx, appID, platformFunctionalCompose); err != nil {
		t.Fatalf("config --volumes without platform values: %v", err)
	}

	// TC-1026-28: a CA change recreates the container, which holds the new CA.
	deploy(ca2, issuer1)
	second := oneContainer(t, appID)
	if second == first {
		t.Fatal("a new CA did not recreate the container that mounts it")
	}
	if got := containerFile(t, second, "/etc/rasputin/ca.pem"); got != string(ca2) {
		t.Fatalf("after the CA change the file holds %q, want the new CA", got)
	}
	assertRunningCurrent(t, c, appID)

	// TC-1026-29: a stop, then a start on a new backend over the same state
	// directory (the watchdog's agent-restart case), keeps the CA.
	if err := c.StopApp(ctx, appID, 1); err != nil {
		t.Fatalf("StopApp: %v", err)
	}
	if containerRunning(t, second) {
		t.Fatal("the container is still running after StopApp")
	}
	restarted, err := NewComposeBackend(c.dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := restarted.StartApp(ctx, appID); err != nil {
		t.Fatalf("StartApp on a new backend: %v", err)
	}
	if !containerRunning(t, second) {
		t.Fatal("the container is not running after StartApp")
	}
	if got := containerFile(t, second, "/etc/rasputin/ca.pem"); got != string(ca2) {
		t.Fatalf("after stop and start the file holds %q, want the CA", got)
	}

	// TC-1026-30: an issuer change alone recreates the container.
	deploy(ca2, issuer2)
	third := oneContainer(t, appID)
	if third == second {
		t.Fatal("a new issuer did not recreate the container")
	}
	if got := containerEnv(t, third, "ISSUER"); got != issuer2 {
		t.Fatalf("ISSUER = %q, want %q", got, issuer2)
	}
	assertRunningCurrent(t, c, appID)
}
