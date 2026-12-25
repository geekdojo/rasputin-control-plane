//go:build docker

// Live functional test for ComposeBackend against a real `docker compose`.
// Excluded from the default `go test` run by the `docker` build tag — invoke
// with:
//
//	GOTOOLCHAIN="$(scripts/go-toolchain.sh)" go test -tags=docker -run TestComposeBackendLive \
//	  -count=1 -v -timeout=5m ./agent/internal/docker/...
//
// Requires:
//   - A working `docker` CLI + compose v2+ on PATH (Docker Desktop, Rancher
//     Desktop, OrbStack and Colima all work).
//   - Network access to pull busybox:latest, once. Nothing else is pulled and
//     no port is bound, so this is safe to run on a developer laptop.
//
// Why this test has to exist at all: the one-shot bug was never a bug in our
// logic in the abstract — it was a bug about what real compose emits. A unit
// test can only assert against the JSON shape we BELIEVE compose produces, and
// the belief was the broken part. Two facts here are only checkable against a
// live daemon, and both are load-bearing:
//
//  1. `compose ps --format json --all` reports ExitCode for every container,
//     including live ones, where it reads 0. Exit code alone therefore proves
//     nothing; it is only meaningful alongside State.
//  2. A one-shot that exits 0 remains listed by `--all` after `up` returns, in
//     state "exited" — so Deploy sees it, every time, and has to have an
//     opinion about it.
//
// Verified against compose v5.0.1 / engine 29.1.3 (2026-08-24), the same
// compose the appliance ships.
//
// Side effects: creates and removes compose projects named rasp_<appid>. Every
// run mints its own app ids (liveAppID), so concurrent runs — two sessions on
// one laptop — never share a project, and cleanup removes, by exact name, only
// what the run itself created. Cleanup runs via t.Cleanup even on failure.

package docker

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/proto"
)

// oneShotCompose is the shape that failed 100% of the time on e3bench: a
// long-running service gated on an init container that does a job and exits.
// `service_completed_successfully` is compose's own name for the thing the
// agent used to call a failure.
const oneShotCompose = `services:
  seed:
    image: busybox:latest
    command: ["sh", "-c", "echo seeded > /tmp/seeded; exit 0"]
  app:
    image: busybox:latest
    command: ["sh", "-c", "while true; do sleep 5; done"]
    depends_on:
      seed:
        condition: service_completed_successfully
`

// crasherCompose is the regression guard. Nothing about the fix may make a
// genuinely broken stack look healthy.
const crasherCompose = `services:
  app:
    image: busybox:latest
    command: ["sh", "-c", "while true; do sleep 5; done"]
  broken:
    image: busybox:latest
    command: ["sh", "-c", "exit 3"]
`

func requireDocker(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker CLI not on PATH")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if out, err := exec.CommandContext(ctx, "docker", "compose", "version").CombinedOutput(); err != nil {
		t.Skipf("docker compose unavailable: %v — %s", err, out)
	}
}

// --- Ownership --------------------------------------------------------------
//
// Docker on a developer machine is shared, and more than one session may run
// these tests at once. So no test uses a fixed app id: each mints one no other
// run can have, which makes its compose project, rasp_<id>, its own. What that
// project holds is recorded as exact names — full container and network ids,
// volume names — and cleanup removes those names and nothing else, never by
// pattern. A volume is owned only if it carries the run's project label or one
// of the run's own containers mounted it; nothing is claimed by its shape.

// liveAppID is a fresh app id: "01", a tag that says which test made it, and
// random Crockford base32 for the rest. The tag must itself be Crockford (no
// I, L, O or U — spell them 1, 1, 0 and V) and short enough to leave at least
// ten random characters.
func liveAppID(t *testing.T, tag string) string {
	t.Helper()
	const alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
	id := []byte("01" + tag)
	if len(id) > appIDLen-10 {
		t.Fatalf("app id tag %q is too long", tag)
	}
	b := make([]byte, appIDLen-len(id))
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	for _, x := range b {
		id = append(id, alphabet[int(x)%len(alphabet)])
	}
	if !proto.ValidAppID(string(id)) {
		t.Fatalf("minted id %q is not an app id", id)
	}
	return string(id)
}

// appIDLen is the length of an app id, a ULID.
const appIDLen = 26

// liveOwned is the exact set of docker objects one test created.
type liveOwned struct {
	t          *testing.T
	project    string
	containers map[string]bool
	networks   map[string]bool
	volumes    map[string]bool
	// anonymousOK is false for a test that creates no anonymous volume, so
	// one appearing fails it.
	anonymousOK bool
}

func newLiveOwned(t *testing.T, appID string) *liveOwned {
	return &liveOwned{t: t, project: projectName(appID), containers: map[string]bool{}, networks: map[string]bool{}, volumes: map[string]bool{}}
}

// record adds what the test's own project holds right now, and fails the test
// if docker cannot be asked.
func (o *liveOwned) record() {
	o.t.Helper()
	if err := o.snapshot(); err != nil {
		o.t.Fatal(err)
	}
}

// snapshot adds what the test's own project holds right now. The project name
// is unique to this run, so a label filter on it matches only what this run
// created; the exact names are kept and cleanup never filters again. Anonymous
// volumes carry no project label, so they are taken from the mounts of the
// run's own containers.
func (o *liveOwned) snapshot() error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	list := func(args ...string) ([]string, error) {
		out, err := exec.CommandContext(ctx, "docker", args...).Output()
		if err != nil {
			return nil, fmt.Errorf("docker %s: %w", strings.Join(args, " "), err)
		}
		return strings.Fields(string(out)), nil
	}
	label := "label=com.docker.compose.project=" + o.project
	ids, err := list("ps", "-aq", "--no-trunc", "--filter", label)
	if err != nil {
		return err
	}
	vols, err := list("volume", "ls", "-q", "--filter", label)
	if err != nil {
		return err
	}
	for _, id := range ids {
		o.containers[id] = true
		mounted, err := list("inspect", "--format", `{{range .Mounts}}{{if eq .Type "volume"}}{{.Name}} {{end}}{{end}}`, "--", id)
		if err != nil {
			return err
		}
		vols = append(vols, mounted...)
	}
	nets, err := list("network", "ls", "-q", "--no-trunc", "--filter", label)
	if err != nil {
		return err
	}
	for _, n := range nets {
		o.networks[n] = true
	}
	for _, v := range vols {
		if proto.IsAnonymousVolumeName(v) && !o.anonymousOK {
			return fmt.Errorf("an anonymous volume %s appeared; this test creates none", v)
		}
		o.volumes[v] = true
	}
	return nil
}

func (o *liveOwned) cleanup() {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	for id := range o.containers {
		_ = exec.CommandContext(ctx, "docker", "rm", "-f", "--", id).Run()
	}
	for n := range o.networks {
		_ = exec.CommandContext(ctx, "docker", "network", "rm", "--", n).Run()
	}
	for v := range o.volumes {
		_ = exec.CommandContext(ctx, "docker", "volume", "rm", "--", v).Run()
	}
	o.t.Logf("cleanup targeted exactly these, by name (one the test already removed is simply gone): containers %v, networks %v, volumes %v", keys(o.containers), keys(o.networks), keys(o.volumes))
}

func keys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// newLiveBackend builds a ComposeBackend over a throwaway state dir for an app
// id minted from tag, and registers the teardown, so a failing assertion can
// never leave containers, networks or volumes behind on a developer's machine.
// The teardown records what the project holds, lets `compose down` run, then
// removes whatever is left — the volumes `down` keeps — by exact name.
func newLiveBackend(t *testing.T, tag string) (*ComposeBackend, string) {
	t.Helper()
	appID := liveAppID(t, tag)
	c, err := NewComposeBackend(t.TempDir())
	if err != nil {
		t.Fatalf("NewComposeBackend: %v", err)
	}
	owned := newLiveOwned(t, appID)
	owned.anonymousOK = true
	t.Logf("app id %s, compose project %s", appID, owned.project)
	t.Cleanup(func() {
		if err := owned.snapshot(); err != nil {
			t.Errorf("cleanup: %v", err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		if _, _, err := c.Stop(ctx, appID, false); err != nil {
			t.Logf("cleanup: stop %s: %v", appID, err)
		}
		owned.cleanup()
	})
	return c, appID
}

// deployLive brings the stack up, guarantees teardown, and returns Deploy's
// verdict.
func deployLive(t *testing.T, tag, yaml string) (proto.AppStatus, string, []proto.AppServiceStatus) {
	t.Helper()
	c, appID := newLiveBackend(t, tag)

	// Generous: the first run pulls busybox.
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	status, detail, err := c.Deploy(ctx, appID, appID, yaml, nil, "")
	if err != nil {
		t.Fatalf("Deploy: %v (status=%s detail=%s)", err, status, detail)
	}
	_, services, err := c.Status(ctx, appID)
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	return status, detail, services
}

func TestComposeBackendLiveOneShotDeploysClean(t *testing.T) {
	requireDocker(t)
	status, detail, services := deployLive(t, "0NESH0T", oneShotCompose)

	if status != proto.AppStatusRunning {
		t.Fatalf("status = %q, want %q (detail: %s; services: %+v)", status, proto.AppStatusRunning, detail, services)
	}
	if detail != "" {
		t.Errorf("a clean deploy must carry no failure detail, got %q", detail)
	}

	// The premise of the whole fix: compose really did list the exited
	// one-shot, and really did tell us it exited 0. If either stops being
	// true, the fix rests on nothing and this is where we find out.
	var sawCompletedSeed, sawRunningApp bool
	for _, s := range services {
		if s.ExitCode == nil {
			t.Errorf("service %q (%s): compose reported no ExitCode — the parser or the compose contract changed", s.Name, s.State)
			continue
		}
		switch s.Name {
		case "seed":
			if !strings.EqualFold(s.State, "exited") || *s.ExitCode != 0 {
				t.Errorf("seed: state=%q exit=%d, want exited/0", s.State, *s.ExitCode)
				continue
			}
			sawCompletedSeed = true
		case "app":
			if !strings.EqualFold(s.State, "running") {
				t.Errorf("app: state=%q, want running", s.State)
				continue
			}
			// The trap, straight from the daemon: a container that is UP
			// reports ExitCode 0 too. Anything reading the exit code without
			// the state would call this finished.
			if *s.ExitCode != 0 {
				t.Logf("note: running container reported ExitCode %d (was 0 on compose v5.0.1)", *s.ExitCode)
			}
			sawRunningApp = true
		}
	}
	if !sawCompletedSeed {
		t.Error("compose ps --all did not list the completed one-shot — the bug's premise no longer holds")
	}
	if !sawRunningApp {
		t.Error("compose ps --all did not list the running app")
	}
}

// TestComposeBackendLiveCrashStillFails is the regression guard: nothing about
// excusing clean exits may excuse a crash.
//
// It asserts against Status rather than Deploy's return value on purpose.
// `up -d` returns once containers are STARTED, not once they have settled, so
// a container that crashes a moment later can still be "running" when Deploy
// takes its reading — observed here: Deploy reported running while `broken`
// was mid-flight, and the same container read `exited` a second later. That
// race predates this change (the old code was equally blind to a crash that
// had not happened yet) and is what the api's reconcile sweep exists to
// correct, so it is out of scope here — but it makes Deploy's instantaneous
// verdict the wrong thing to pin a crash test to.
func TestComposeBackendLiveCrashStillFails(t *testing.T) {
	requireDocker(t)
	c, appID := newLiveBackend(t, "CRASHER")

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	if _, detail, err := c.Deploy(ctx, appID, appID, crasherCompose, nil, ""); err != nil {
		t.Fatalf("Deploy: %v (detail: %s)", err, detail)
	}

	// Wait for the crash to actually land, then assert on what compose reports.
	// Hard deadline: a wait that can hang forever is a broken test.
	var (
		status   proto.AppStatus
		services []proto.AppServiceStatus
	)
	deadline := time.Now().Add(60 * time.Second)
	for {
		var err error
		status, services, err = c.Status(ctx, appID)
		if err != nil {
			t.Fatalf("Status: %v", err)
		}
		if crashed(services) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("`broken` never exited within 60s — services: %+v", services)
		}
		time.Sleep(500 * time.Millisecond)
	}

	if status != proto.AppStatusFailed {
		t.Fatalf("status = %q, want %q (services: %+v)", status, proto.AppStatusFailed, services)
	}
	// The second bug: a failed deploy that says nothing is a failed deploy the
	// operator cannot act on.
	detail := deployDetail(status, services)
	if detail == "" {
		t.Fatal("failed status produced an empty detail")
	}
	if !strings.Contains(detail, "broken") {
		t.Errorf("detail %q does not name the offending service", detail)
	}
	if !strings.Contains(detail, "3") {
		t.Errorf("detail %q does not carry the exit code", detail)
	}
	t.Logf("detail: %s", detail)
}

// crashed reports whether the `broken` service has finished dying.
func crashed(services []proto.AppServiceStatus) bool {
	for _, s := range services {
		if s.Name == "broken" && strings.EqualFold(s.State, "exited") {
			return true
		}
	}
	return false
}

// runningCompose is the app as it runs before an owner changes its compose.
const runningCompose = `services:
  app:
    image: busybox:latest
    command: ["sh", "-c", "while true; do sleep 5; done"]
`

// badDigestCompose is the change whose pull fails: a digest no registry has.
// Nothing is pulled — the registry answers "not found" for the manifest.
const badDigestCompose = `services:
  app:
    image: busybox@sha256:0000000000000000000000000000000000000000000000000000000000000000
    command: ["sh", "-c", "while true; do sleep 5; done"]
`

// containerIdentity is what "the running app was not touched" means: the same
// container, started at the same instant, still running.
func containerIdentity(t *testing.T, appID string) (id, startedAt string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "docker", "ps", "--quiet", "--no-trunc",
		"--filter", "label=com.docker.compose.project="+projectName(appID),
		"--filter", "label=com.docker.compose.service=app").Output()
	if err != nil {
		t.Fatalf("docker ps: %v", err)
	}
	ids := strings.Fields(string(out))
	if len(ids) != 1 {
		t.Fatalf("want exactly one running app container, got %v", ids)
	}
	started, err := exec.CommandContext(ctx, "docker", "inspect", "--format", "{{.State.StartedAt}}", ids[0]).Output()
	if err != nil {
		t.Fatalf("docker inspect: %v", err)
	}
	return ids[0], strings.TrimSpace(string(started))
}

// geekdojo/geekdojo-brain#411, against a real daemon: a pull of a compose whose
// image digest does not exist fails, and leaves the running container (same
// id, same StartedAt) and the app's live compose file exactly as they were.
// This is measured case 7 of app-catalog.md §8a.2, pinned through the agent's
// own verb rather than a hand-typed `compose up`.
func TestComposeBackendLiveBadDigestPullChangesNothing(t *testing.T) {
	requireDocker(t)
	c, appID := newLiveBackend(t, "BADPV11")

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	if status, detail, err := c.Deploy(ctx, appID, appID, runningCompose, nil, ""); err != nil || status != proto.AppStatusRunning {
		t.Fatalf("Deploy: %v (status=%s detail=%s)", err, status, detail)
	}
	idBefore, startedBefore := containerIdentity(t, appID)
	liveBefore, err := os.ReadFile(c.composePath(appID))
	if err != nil {
		t.Fatal(err)
	}
	statBefore, _ := os.Stat(c.composePath(appID))

	detail, err := c.Pull(ctx, appID, badDigestCompose)
	if err == nil {
		t.Fatalf("a pull of a nonexistent digest succeeded (detail: %s)", detail)
	}
	if !strings.Contains(detail, "docker compose pull") || !strings.Contains(detail, "0000000000") {
		t.Errorf("detail %q does not carry compose's reason naming the image", detail)
	}
	t.Logf("pull detail: %s", detail)

	idAfter, startedAfter := containerIdentity(t, appID)
	if idAfter != idBefore || startedAfter != startedBefore {
		t.Errorf("the running container changed: %s@%s → %s@%s", idBefore, startedBefore, idAfter, startedAfter)
	}
	liveAfter, err := os.ReadFile(c.composePath(appID))
	if err != nil {
		t.Fatalf("live compose after the pull: %v", err)
	}
	statAfter, _ := os.Stat(c.composePath(appID))
	if !bytes.Equal(liveAfter, liveBefore) || !statAfter.ModTime().Equal(statBefore.ModTime()) {
		t.Errorf("the live compose file was rewritten by a pull")
	}
	if leftovers, _ := filepath.Glob(filepath.Join(c.appDir(appID), ".pull-*")); len(leftovers) != 0 {
		t.Errorf("staged compose left behind: %v", leftovers)
	}
	if status, services, err := c.Status(ctx, appID); err != nil || status != proto.AppStatusRunning {
		t.Errorf("status after the failed pull = %s %+v %v, want running", status, services, err)
	} else if services[0].Outdated {
		t.Errorf("the untouched container reads as outdated: %+v", services)
	}

	// And a pull of the compose that is running succeeds without the
	// registry: its image is already on the node (--policy missing).
	if detail, err := c.Pull(ctx, appID, runningCompose); err != nil {
		t.Errorf("pull of the running compose: %v (%s)", err, detail)
	}
}

// networkConflictCompose changes the service AND declares two networks with
// the same subnet, so `up` fails creating the second network — before it ever
// reaches the service. No port is bound; the subnets are private and only ever
// exist for the life of this test.
const networkConflictCompose = `services:
  app:
    image: busybox:latest
    command: ["sh", "-c", "while true; do sleep 7; done"]
    networks: [n1, n2]
networks:
  n1:
    ipam:
      config: [{subnet: 10.231.77.0/24}]
  n2:
    ipam:
      config: [{subnet: 10.231.77.0/24}]
`

// The after-pull failure branch of #411: an `up` that fails before converging
// a service leaves that service's OLD container running under the NEW compose
// file. Status must still say running — it is — and flag the container
// outdated, which is what keeps the api's reconcile from reading a failed
// upgrade as recovered. Re-applying the running compose clears the flag.
func TestComposeBackendLiveFailedUpLeavesAnOutdatedContainer(t *testing.T) {
	requireDocker(t)
	c, appID := newLiveBackend(t, "0VTDATED")
	// `down` runs against whatever compose is live at cleanup, which no longer
	// declares the networks the failed up created, so they are removed by name.
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		for _, n := range []string{"n1", "n2"} {
			_ = exec.CommandContext(ctx, "docker", "network", "rm", projectName(appID)+"_"+n).Run()
		}
	})

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	if status, detail, err := c.Deploy(ctx, appID, appID, runningCompose, nil, ""); err != nil || status != proto.AppStatusRunning {
		t.Fatalf("Deploy: %v (status=%s detail=%s)", err, status, detail)
	}
	idBefore, startedBefore := containerIdentity(t, appID)

	if _, detail, err := c.Deploy(ctx, appID, appID, networkConflictCompose, nil, ""); err == nil {
		t.Fatalf("up with two networks on one subnet succeeded (detail: %s) — the fixture no longer fails before the service", detail)
	} else {
		t.Logf("up detail: %s", detail)
	}
	if idAfter, startedAfter := containerIdentity(t, appID); idAfter != idBefore || startedAfter != startedBefore {
		t.Fatalf("the fixture's failed up touched the container (%s@%s → %s@%s); it no longer exercises an outdated survivor",
			idBefore, startedBefore, idAfter, startedAfter)
	}
	status, services, err := c.Status(ctx, appID)
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if status != proto.AppStatusRunning || len(services) != 1 || !services[0].Outdated {
		t.Fatalf("status = %s %+v, want running with the surviving container outdated", status, services)
	}

	if status, detail, err := c.Deploy(ctx, appID, appID, runningCompose, nil, ""); err != nil || status != proto.AppStatusRunning {
		t.Fatalf("re-apply: %v (status=%s detail=%s)", err, status, detail)
	}
	if _, services, err := c.Status(ctx, appID); err != nil || len(services) != 1 || services[0].Outdated {
		t.Errorf("after re-applying the running compose: %+v %v, want one current container", services, err)
	}
}

// --- #413: every volume an app ever had ---------------------------------------
//
// geekdojo/geekdojo-brain#413, against a real daemon. Measured case 8 of
// app-catalog.md §8a.2 is the premise: `down -v` removes only the volumes the
// current compose declares. Each test below builds one leak class through the
// agent's own verbs and asserts the delete-with-data leaves nothing, or that a
// keep-data delete leaves everything and every kept volume is reclaimable.
//
// The app ids are real ULIDs (liveAppID), because the orphan listing trusts
// only a ULID-named state directory as an anonymous volume's owner.

const liveLoop = `["sh", "-c", "while true; do sleep 5; done"]`

// v1Compose is an app with a named volume, an anonymous volume (an unnamed
// mount — the same thing immich's valkey gets from its image's VOLUME) and a
// second service with a named volume of its own.
const v1Compose = `services:
  app:
    image: busybox:latest
    command: ` + liveLoop + `
    volumes:
      - data:/data
      - /anon
  worker:
    image: busybox:latest
    command: ` + liveLoop + `
    volumes:
      - cache:/cache
volumes:
  data: {}
  cache: {}
`

// v2Compose renames the `data` key and drops the worker service.
const v2Compose = `services:
  app:
    image: busybox:latest
    command: ` + liveLoop + `
    volumes:
      - data2:/data
      - /anon
volumes:
  data2: {}
`

// liveVolumeApp is one app under test and everything it must clean up.
type liveVolumeApp struct {
	t     *testing.T
	c     *ComposeBackend
	appID string
	owned *liveOwned
	// seen is every volume the test has observed belonging to the app, so
	// cleanup removes them even when the code under test did not. It is
	// owned.volumes.
	seen map[string]bool
}

func newLiveVolumeApp(t *testing.T, tag string) *liveVolumeApp {
	t.Helper()
	requireDocker(t)
	appID := liveAppID(t, tag)
	c, err := NewComposeBackend(t.TempDir())
	if err != nil {
		t.Fatalf("NewComposeBackend: %v", err)
	}
	owned := newLiveOwned(t, appID)
	owned.anonymousOK = true
	t.Logf("app id %s, compose project %s", appID, owned.project)
	a := &liveVolumeApp{t: t, c: c, appID: appID, owned: owned, seen: owned.volumes}
	t.Cleanup(a.cleanup)
	return a
}

func (a *liveVolumeApp) docker(args ...string) string {
	a.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "docker", args...).CombinedOutput()
	if err != nil {
		a.t.Fatalf("docker %s: %v — %s", strings.Join(args, " "), err, out)
	}
	return string(out)
}

// observe adds every container, network and volume the app's project holds
// right now to what the test owns.
func (a *liveVolumeApp) observe() {
	a.t.Helper()
	a.owned.record()
}

func (a *liveVolumeApp) deploy(yaml string) {
	a.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	if status, detail, err := a.c.Deploy(ctx, a.appID, a.appID, yaml, nil, ""); err != nil || status != proto.AppStatusRunning {
		a.t.Fatalf("Deploy: %v (status=%s detail=%s)", err, status, detail)
	}
	a.observe()
}

func (a *liveVolumeApp) stop(deleteVolumes bool) string {
	a.t.Helper()
	a.observe()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	status, detail, err := a.c.Stop(ctx, a.appID, deleteVolumes)
	if err != nil || status != proto.AppStatusStopped {
		a.t.Fatalf("Stop(deleteVolumes=%v): %v (status=%s detail=%s)", deleteVolumes, err, status, detail)
	}
	return detail
}

// existing returns the volumes in seen that docker still has.
func (a *liveVolumeApp) existing() []string {
	a.t.Helper()
	have := map[string]bool{}
	for _, n := range strings.Fields(a.docker("volume", "ls", "-q")) {
		have[n] = true
	}
	var out []string
	for n := range a.seen {
		if have[n] {
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out
}

func (a *liveVolumeApp) anonymousSeen() []string {
	var out []string
	for n := range a.seen {
		if proto.IsAnonymousVolumeName(n) {
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out
}

func (a *liveVolumeApp) cleanup() {
	if err := a.owned.snapshot(); err != nil {
		a.t.Errorf("cleanup: %v", err)
	}
	a.owned.cleanup()
}

func (a *liveVolumeApp) assertAllGone(what string) {
	a.t.Helper()
	if left := a.existing(); len(left) != 0 {
		a.t.Fatalf("%s: volumes the app had are still on the node: %v", what, left)
	}
	if _, err := os.Stat(a.c.appDir(a.appID)); !errors.Is(err, os.ErrNotExist) {
		a.t.Errorf("%s: the app's agent state directory survived (stat err %v)", what, err)
	}
}

// Case 1: a named volume.
func TestComposeBackendLiveDeleteWithDataNamedVolume(t *testing.T) {
	a := newLiveVolumeApp(t, "NAMED")
	a.deploy(v1Compose)
	if !a.seen[proto.AppVolumeName(a.appID, "data")] {
		t.Fatalf("fixture: no named data volume in %v", a.seen)
	}
	a.stop(true)
	a.assertAllGone("delete with data")
}

// Case 2: a volume key renamed across an upgrade — `down -v` sees only data2.
func TestComposeBackendLiveDeleteWithDataRenamedKey(t *testing.T) {
	a := newLiveVolumeApp(t, "RENAMED")
	a.deploy(v1Compose)
	a.deploy(v2Compose)
	for _, key := range []string{"data", "data2"} {
		if !a.seen[proto.AppVolumeName(a.appID, key)] {
			t.Fatalf("fixture: no %s volume in %v", key, a.seen)
		}
	}
	detail := a.stop(true)
	if !strings.Contains(detail, proto.AppVolumeName(a.appID, "data")) {
		t.Errorf("detail %q does not name the renamed-away volume", detail)
	}
	a.assertAllGone("delete with data after a key rename")
}

// Case 3: a service dropped across an upgrade — its volume survives `up
// --remove-orphans` and `down -v` alike.
func TestComposeBackendLiveDeleteWithDataDroppedService(t *testing.T) {
	a := newLiveVolumeApp(t, "DR0PPED")
	a.deploy(v1Compose)
	a.deploy(v2Compose)
	cache := proto.AppVolumeName(a.appID, "cache")
	if got := strings.TrimSpace(a.docker("volume", "ls", "-q", "--filter", "name="+cache)); got != cache {
		t.Fatalf("fixture: the dropped worker's volume is not on the node after the upgrade (%q)", got)
	}
	a.stop(true)
	a.assertAllGone("delete with data after a service was dropped")
}

// Case 4: an anonymous volume, which carries no project label.
func TestComposeBackendLiveDeleteWithDataAnonymousVolume(t *testing.T) {
	a := newLiveVolumeApp(t, "AN0NYM")
	a.deploy(v1Compose)
	anon := a.anonymousSeen()
	if len(anon) != 1 {
		t.Fatalf("fixture: want one anonymous volume, saw %v", a.seen)
	}
	labels := a.docker("volume", "inspect", "--format", "{{json .Labels}}", anon[0])
	if strings.Contains(labels, "com.docker.compose.project") || !strings.Contains(labels, labelAnonymousVolume) {
		t.Fatalf("premise: the anonymous volume's labels are %s — measured case 8 said no project label, and docker's anonymous label", labels)
	}
	a.stop(true)
	a.assertAllGone("delete with data")
}

// Case 5: stop, THEN delete with data. The stop's `down` removes the only
// container that named the anonymous volume; the volume must still go.
func TestComposeBackendLiveStopThenDeleteWithData(t *testing.T) {
	a := newLiveVolumeApp(t, "ST0PDE1ETE")
	a.deploy(v1Compose)
	a.deploy(v2Compose)
	anon := a.anonymousSeen()
	if len(anon) == 0 {
		t.Fatalf("fixture: no anonymous volume in %v", a.seen)
	}
	a.stop(false)
	// The premise the recording point was chosen for: after the stop nothing
	// on the node links the anonymous volume to the app.
	if ids := strings.TrimSpace(a.docker("ps", "-aq", "--filter", "volume="+anon[0])); ids != "" {
		t.Fatalf("premise: a container still references %s after stop: %s", anon[0], ids)
	}
	if strings.Contains(a.docker("volume", "inspect", "--format", "{{json .Labels}}", anon[0]), projectName(a.appID)) {
		t.Fatal("premise: the anonymous volume names the project after all")
	}
	a.stop(true)
	a.assertAllGone("stop, then delete with data")
}

// Case 6: delete KEEPING data. Nothing is removed — not the current volumes,
// not the renamed-away or dropped ones, not the anonymous one — and every kept
// volume is in the orphan listing with an owner, and reclaimable through the
// reaper's gates once the app is no longer in the ledger.
func TestComposeBackendLiveDeleteKeepingDataIsListedAndReclaimable(t *testing.T) {
	a := newLiveVolumeApp(t, "KEEPDATA")
	a.deploy(v1Compose)
	a.deploy(v2Compose)
	a.observe()
	before := a.existing()
	wantKinds := map[string]bool{
		proto.AppVolumeName(a.appID, "data"):  false,
		proto.AppVolumeName(a.appID, "data2"): false,
		proto.AppVolumeName(a.appID, "cache"): false,
	}
	for k := range wantKinds {
		if !a.seen[k] {
			t.Fatalf("fixture: %s missing from %v", k, a.seen)
		}
	}
	if len(a.anonymousSeen()) == 0 {
		t.Fatalf("fixture: no anonymous volume in %v", a.seen)
	}

	a.stop(false)
	if after := a.existing(); strings.Join(after, ",") != strings.Join(before, ",") {
		t.Fatalf("a keep-data delete removed volumes: before %v, after %v", before, after)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	vols, err := a.c.ListProjectVolumes(ctx, proto.AppVolumesListCmd{})
	if err != nil {
		t.Fatalf("ListProjectVolumes: %v", err)
	}
	listed := map[string]proto.AppVolumeInfo{}
	var names []string
	for _, v := range vols {
		if v.AppID == strings.ToUpper(a.appID) {
			listed[v.Name] = v
			names = append(names, v.Name)
		}
	}
	for _, kept := range before {
		v, ok := listed[kept]
		if !ok {
			t.Errorf("kept volume %s is not in the orphan listing", kept)
			continue
		}
		if proto.IsAnonymousVolumeName(kept) && (!v.Anonymous || v.Service != "app" || v.Path != "/anon") {
			t.Errorf("anonymous listing: %+v", v)
		}
	}
	if len(names) != len(before) {
		t.Errorf("listing for the app = %v, want exactly %v", names, before)
	}

	// While the app is still in the ledger, the reaper refuses every one.
	ack := a.c.RemoveProjectVolumes(ctx, proto.AppVolumesRemoveCmd{Names: names, LiveAppIDs: []string{a.appID}})
	if len(ack.Removed) != 0 || len(a.existing()) != len(before) {
		t.Fatalf("the reaper removed a live app's volume: %+v", ack)
	}
	// Once it is not, it removes every one.
	ack = a.c.RemoveProjectVolumes(ctx, proto.AppVolumesRemoveCmd{Names: names})
	if !ack.OK || len(ack.Refused) != 0 || len(ack.Removed) != len(names) {
		t.Fatalf("reclaim: %+v", ack)
	}
	if left := a.existing(); len(left) != 0 {
		t.Fatalf("reclaim left %v", left)
	}
	if _, err := os.Stat(a.c.recordPath(a.appID)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the record still names reclaimed volumes (stat err %v)", err)
	}
}

// --- geekdojo/geekdojo-brain#412: the dropped-volume gate, live -------------
//
// Ownership (see liveOwned): this test records the exact name of every
// container, network and volume its project gets as it creates them. No
// anonymous volume is created, and busybox:latest is used from the local cache
// when present and never removed.

// gateLiveV1 is the app as installed: one named volume.
const gateLiveV1 = `services:
  app:
    image: busybox:latest
    command: ` + liveLoop + `
    volumes:
      - data:/data
volumes:
  data: {}
`

// gateLiveRenamed renames the key — measured case 3: `up` would exit 0 and
// mount an empty data2. The unset variable makes compose print a warning into
// the merged output, which must not read as a key.
const gateLiveRenamed = `services:
  app:
    image: busybox:${RASP412_UNSET_TAG:-latest}
    command: ` + liveLoop + `
    volumes:
      - data2:/data
volumes:
  data2: {}
  declared-but-unmounted: {}
`

// gateLiveDropped drops the service that mounted the volume.
const gateLiveDropped = `services:
  other:
    image: busybox:latest
    command: ` + liveLoop + `
`

func volumeExists(t *testing.T, name string) bool {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, "docker", "volume", "inspect", "--", name).Run() == nil
}

// Compose's own `config --volumes` over the staged compose lists what the
// compose declares, and a renamed key or a dropped service is reported as
// dropped BEFORE any `up` — the live compose untouched, no staged file left,
// and the renamed-to volume not created. After the owner's `up`, drop removes
// exactly the volume named, and refuses one the compose still declares.
func TestComposeBackendLiveVolumeGate(t *testing.T) {
	requireDocker(t)
	appID := liveAppID(t, "GATE")
	c, err := NewComposeBackend(t.TempDir())
	if err != nil {
		t.Fatalf("NewComposeBackend: %v", err)
	}
	owned := newLiveOwned(t, appID)
	t.Cleanup(owned.cleanup)
	t.Logf("app id %s, compose project %s", appID, owned.project)
	data, data2 := proto.AppVolumeName(appID, "data"), proto.AppVolumeName(appID, "data2")

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	status, detail, err := c.Deploy(ctx, appID, appID, gateLiveV1, nil, "")
	owned.record()
	if err != nil || status != proto.AppStatusRunning {
		t.Fatalf("Deploy v1: %v (status=%s detail=%s)", err, status, detail)
	}
	if !owned.volumes[data] {
		t.Fatalf("fixture: %s not created (owned volumes %v)", data, keys(owned.volumes))
	}
	liveBefore, err := os.ReadFile(c.composePath(appID))
	if err != nil {
		t.Fatal(err)
	}

	declared, dropped, err := c.CheckVolumes(ctx, appID, gateLiveV1)
	if err != nil || strings.Join(declared, ",") != "data" || len(dropped) != 0 {
		t.Fatalf("check of the installed compose: declared %v dropped %v err %v", declared, dropped, err)
	}

	declared, dropped, err = c.CheckVolumes(ctx, appID, gateLiveRenamed)
	if err != nil {
		t.Fatalf("check renamed: %v", err)
	}
	if strings.Join(declared, ",") != "data2" {
		t.Errorf("declared = %v, want only data2: an unmounted top-level volume is not created by up, and a warning is not a key", declared)
	}
	if len(dropped) != 1 || dropped[0].Name != data || dropped[0].Volume != "data" {
		t.Errorf("dropped = %+v, want %s", dropped, data)
	}

	declared, dropped, err = c.CheckVolumes(ctx, appID, gateLiveDropped)
	if err != nil || len(declared) != 0 || len(dropped) != 1 || dropped[0].Name != data {
		t.Errorf("check dropped service: declared %v dropped %+v err %v", declared, dropped, err)
	}

	if _, _, err := c.CheckVolumes(ctx, appID, "services:\n  app:\n    image: busybox:latest\n    volumes:\n      - nope:/x\n"); err == nil {
		t.Error("a compose naming an undeclared volume was read as an answer")
	}

	// Nothing the checks did reached the node's state.
	if after, _ := os.ReadFile(c.composePath(appID)); string(after) != string(liveBefore) {
		t.Error("a check wrote the live compose")
	}
	entries, _ := os.ReadDir(c.appDir(appID))
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".volumes-") {
			t.Errorf("staged compose left behind: %s", e.Name())
		}
	}
	if volumeExists(t, data2) {
		owned.volumes[data2] = true
		t.Fatalf("a check created %s", data2)
	}

	// The owner applies the rename, naming data for deletion.
	status, detail, err = c.Deploy(ctx, appID, appID, gateLiveRenamed, nil, "")
	owned.record()
	if err != nil || status != proto.AppStatusRunning {
		t.Fatalf("Deploy renamed: %v (status=%s detail=%s)", err, status, detail)
	}
	if !volumeExists(t, data) {
		t.Fatal("premise (case 3): up removed the renamed-away volume itself")
	}

	ack := c.DropAppVolumes(ctx, proto.AppVolumesDropCmd{AppID: appID, Names: []string{data2}})
	if len(ack.Removed) != 0 || len(ack.Refused) != 1 || !strings.Contains(ack.Refused[0].Reason, "still declares") || !volumeExists(t, data2) {
		t.Fatalf("drop of a declared volume: %+v", ack)
	}
	ack = c.DropAppVolumes(ctx, proto.AppVolumesDropCmd{AppID: appID, Names: []string{data}})
	if !ack.OK || len(ack.Refused) != 0 || strings.Join(ack.Removed, ",") != data {
		t.Fatalf("drop of the renamed-away volume: %+v", ack)
	}
	if volumeExists(t, data) || !volumeExists(t, data2) {
		t.Errorf("after drop: %s exists=%v, %s exists=%v", data, volumeExists(t, data), data2, volumeExists(t, data2))
	}
}
