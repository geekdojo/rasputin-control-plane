//go:build linux

// Functional test for the Headscale lines in the shipped log
// (geekdojo/geekdojo-brain#1052) against the real, pinned Alloy and Loki
// images, under the supervisor's own compose. It proves what the unit tests
// cannot: that the pinned Alloy applies the rendered stages, so a Headscale
// line reaches Loki without its fields, a line in another shape does not
// reach it at all, and another container's line is left alone.
//
// Headscale is played by a container of its name that prints the unit tests'
// fixture lines, so this does not prove the real Headscale's line shape.
//
// Opt-in: runs only when RASPUTIN_MESHLOG_FUNCTIONAL is set, with docker.
// "required" turns every skip into a failure, which is what the
// grafana-obs-socket CI job sets. It must never run beside another stack: the
// compose template pins container names.
//
// Every wait is on a fact (a line in Loki, a counter in VictoriaMetrics),
// each bounded by a deadline whose failure names that fact.

package obs

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/functest"
)

const (
	meshlogFuncEnv     = "RASPUTIN_MESHLOG_FUNCTIONAL"
	meshlogFuncProject = "rasputin-obs-meshlogfunc"
	meshlogFuncNodeID  = "fn1052-cp"
	// Ports none of the other functional tests use.
	meshlogFuncVMAddr   = "127.0.0.1:19337"
	meshlogFuncLokiAddr = "127.0.0.1:19338"
	meshlogFuncControl  = "rasputin-fn1052-control"
)

// meshPrinter prints its first argument, then, once /go exists, the rest, one
// per line on stderr as Headscale does, and stays up.
const meshPrinter = `printf '%s\n' "$1" >&2; shift
until [ -e /go ]; do sleep 0.2; done
printf '%s\n' "$@" >&2
exec tail -f /dev/null`

func requireMeshlogHost(t *testing.T) {
	t.Helper()
	if os.Getenv(meshlogFuncEnv) == "" {
		t.Skip("set " + meshlogFuncEnv + "=1 to run (docker; see file comment)")
	}
	if _, err := exec.LookPath("docker"); err != nil {
		functest.SkipOrFail(t, meshlogFuncEnv, "docker not on PATH: %v", err)
	}
	if out, err := exec.Command("docker", "info", "--format", "{{.ServerVersion}}").CombinedOutput(); err != nil {
		functest.SkipOrFail(t, meshlogFuncEnv, "docker daemon unreachable: %v (%s)", err, strings.TrimSpace(string(out)))
	}
}

// rasputinContainers lists every rasputin-* container, running or not.
func rasputinContainers(t *testing.T) []string {
	t.Helper()
	out, err := exec.Command("docker", "ps", "-a", "--filter", "name=rasputin-", "--format", "{{.Names}}").CombinedOutput()
	if err != nil {
		t.Fatalf("docker ps -a: %v (%s)", err, out)
	}
	return strings.Fields(string(out))
}

// startPrinter runs meshPrinter over lines in a container called name, from
// the pinned Alloy image, and removes that container when the test ends.
func startPrinter(t *testing.T, name string, lines ...string) {
	t.Helper()
	args := append([]string{"run", "-d", "--name", name, "--entrypoint", "sh", defaultAlloyImage, "-c", meshPrinter, "sh"}, lines...)
	if out, err := exec.Command("docker", args...).CombinedOutput(); err != nil {
		t.Fatalf("docker run %s: %v (%s)", name, err, out)
	}
	t.Cleanup(func() {
		if out, err := exec.Command("docker", "rm", "-f", name).CombinedOutput(); err != nil {
			t.Errorf("docker rm -f %s: %v (%s)", name, err, out)
		}
	})
}

// TC-1052-33.
func TestMeshLogPipe_AgainstRealAlloyAndLoki(t *testing.T) {
	requireMeshlogHost(t)

	stateDir, err := os.MkdirTemp("/tmp", "rmlf")
	if err != nil {
		t.Fatalf("tempdir: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(stateDir) })
	composeDown := func() {
		if out, err := exec.Command("docker", "compose", "-p", meshlogFuncProject, "down", "-v",
			"--remove-orphans").CombinedOutput(); err != nil {
			t.Logf("compose down: %v (%s)", err, out)
		}
	}
	composeDown()
	before := rasputinContainers(t)
	// Registered before the printers' own cleanups, so it runs after them.
	t.Cleanup(func() {
		composeDown()
		for _, name := range rasputinContainers(t) {
			if !slices.Contains(before, name) {
				t.Errorf("the run left container %s behind", name)
			}
		}
	})

	tokBytes := make([]byte, 6)
	if _, err := rand.Read(tokBytes); err != nil {
		t.Fatal(err)
	}
	token := "fn1052" + hex.EncodeToString(tokBytes)
	needles := meshNeedles{email: token + "@example.test", display: "Jane " + token + " Roe", host: token + "-iphone"}

	ready := meshTimeUTC + " INF ready " + token
	final := meshTimeUTC + " INF cases printed"
	lines, want := []string{ready}, []string{ready}
	for _, l := range append(meshFieldLines(needles), meshEdgeLines(needles)...) {
		lines, want = append(lines, l.line), append(want, l.want)
	}
	unshaped := meshUnshapedLines(needles)
	for i, l := range unshaped {
		if l != "" { // the empty line stays empty
			l = fmt.Sprintf("%s unshaped-%s-%d", l, token, i)
		}
		lines = append(lines, l)
	}
	lines = append(lines, final+" user.name="+needles.email)
	want = append(want, final+meshFieldsWithheld)

	// cAdvisor stays on: the compose template mounts the Docker socket, which
	// the docker log source reads, only with it.
	off := false
	sup, err := NewDockerComposeSupervisor(DockerComposeSupervisorConfig{
		Log:                discardLog,
		StateDir:           stateDir,
		ProjectName:        meshlogFuncProject,
		ControlPlaneNodeID: meshlogFuncNodeID,
		VMListenAddr:       meshlogFuncVMAddr,
		LokiListenAddr:     meshlogFuncLokiAddr,
		EnableGrafana:      &off,
		EnableVMAlert:      &off,
		HealthTimeout:      150 * time.Second,
		PullTimeout:        5 * time.Minute,
	})
	if err != nil {
		t.Fatalf("constructor: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	since := time.Now()
	if err := sup.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	base := sup.LokiBaseURL()

	meshStream := `{container="` + meshContainerName + `"}`
	controlStream := `{container="` + meshlogFuncControl + `"}`
	controlLine := "INF control user.name=someone probe=" + token
	startPrinter(t, meshContainerName, lines...)
	startPrinter(t, meshlogFuncControl, controlLine)
	waitLoki(t, base, meshStream, ready, "the ready line", since)
	waitLoki(t, base, controlStream, controlLine, "the control container's line, unchanged", since)

	released := time.Now()
	if out, err := exec.Command("docker", "exec", meshContainerName, "touch", "/go").CombinedOutput(); err != nil {
		t.Fatalf("release the cases: %v (%s)", err, out)
	}
	waitLoki(t, base, meshStream, final+meshFieldsWithheld, "the final line", since)

	// The stream is exactly the expected lines, once each: every shaped case
	// as its expected text, and no unshaped line.
	var got []string
	for _, s := range lokiQuery(t, base, meshStream, since) {
		for _, v := range s.Values {
			got = append(got, v[1])
		}
	}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("Headscale's lines in Loki:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	} else {
		t.Logf("Headscale's lines in Loki, once each:\n%s", strings.Join(got, "\n"))
	}

	// Every stream this Alloy writes carries node_id, so this is every
	// stream there is, Alloy's own container's included.
	for _, needle := range append(needles.all(), "unshaped-"+token) {
		if s := lokiQuery(t, base, `{node_id="`+meshlogFuncNodeID+`"} |= "`+needle+`"`, since); len(s) != 0 {
			t.Errorf("%q is in Loki: %v; want it in no stream", needle, s)
		} else {
			t.Logf("%q is in no stream", needle)
		}
	}

	// Alloy counts each line it dropped: as many as the container printed
	// out of shape.
	out, err := exec.Command("docker", "logs", meshContainerName).CombinedOutput()
	if err != nil {
		t.Fatalf("docker logs: %v (%s)", err, out)
	}
	shape := regexp.MustCompile(meshLineShape)
	dropped := 0
	for _, l := range strings.Split(strings.TrimSuffix(string(out), "\n"), "\n") {
		if !shape.MatchString(l) {
			dropped++
		}
	}
	if dropped != len(unshaped) {
		t.Fatalf("docker logs shows %d unshaped lines, want the %d the test printed:\n%s", dropped, len(unshaped), out)
	}
	waitVM(t, sup.VMBaseURL(), `loki_process_dropped_lines_total{reason="mesh_line_unshaped"}`,
		fmt.Sprintf("Alloy counting %d dropped lines", dropped), released,
		func(v float64) bool { return v == float64(dropped) })
	t.Logf("Alloy counted %d dropped lines, as many as docker logs shows", dropped)
	assertNoUnhealthy(t, "TC-1052-33", sup.VMBaseURL())
}
