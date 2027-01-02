package runnerworker

import (
	"fmt"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/agent/internal/docker"
	"github.com/geekdojo/rasputin-control-plane/proto"
)

// TC-1230-30 (geekdojo/geekdojo-brain#1230): under a board-level
// out-of-memory, the job is killed first. The "board" is a Docker 28.5.2
// fixture daemon whose own container is bounded to 1 GiB, far below the
// memory total it reports (the host's), so the worker's own limit is never
// what runs out: the fixture's is. Beside an app container at the default
// OOM score, writing a heartbeat, an admitted and started worker at 900:
//   - anonymous run: a hog in the worker raises itself to 1000, as the
//     runner raises a step, and allocates past the fixture's limit. The hog
//     is the victim; the app and the worker's PID 1 live on, and the
//     worker's cgroup counts the kill (oom_kill ≥ 1) without having reached
//     its own limit (oom 0), with memory.oom.group 0;
//   - _work tmpfs run: a fresh worker fills its _work tmpfs past the
//     fixture's limit. The app lives on with no kill of its own, and the
//     worker's cgroup counts one or more.
//
// It does not prove the order on Rasputin OS under systemd (the bench), or
// the runner's own raise of its steps (TC-1230-35, TC-1230-36).
func TestRunnerWorkerOOMFunctional(t *testing.T) {
	requireDocker(t)
	// --oom-score-adj -500: the fixture's dockerd and containerd run at the
	// score a board's docker.service gives dockerd (OOMScoreAdjust=-500), not
	// at the 0 a bare container gets. At 0 the fixture's dockerd, the largest
	// process at the app's score, is the one killed while a filled tmpfs
	// still pins the fixture's memory, and the fixture dies with it.
	startDind(t, "--memory=1g", "--memory-swap=1g", "--oom-score-adj=-500")
	prev := fnImage
	t.Cleanup(func() { fnImage = prev })
	// buildWorkerImage commits from busybox on the fixture, as the main
	// functional test's preload leaves it.
	dind(t, "pull", "--quiet", fnRepo+"@"+fnDigests[runtime.GOARCH])
	fnImage = buildWorkerImage(t)
	ncpu := 0
	if _, err := fmt.Sscan(dind(t, "info", "--format", "{{.NCPU}}"), &ncpu); err != nil || ncpu < 1 {
		t.Fatalf("NCPU %d, %v", ncpu, err)
	}
	cb, err := docker.NewComposeBackend(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	logs := &lockedBuffer{}
	e := &fnEnv{repo: fnImage.Repository, storeDir: filepath.Join(t.TempDir(), "runner-worker"), tmpDir: t.TempDir(),
		policy: &nonePolicy{}, puller: cb, ncpu: ncpu, log: logs}
	svc := e.service(t)

	app := dind(t, "run", "-d", "--label", "com.docker.compose.project=rasp_01hzzzzzzzzzzzzzzzzzzzzzzz",
		fnRepo+"@"+fnDigests[runtime.GOARCH], "sh", "-c", "i=0; while :; do i=$((i+1)); echo $i > /tmp/hb; sleep 0.2; done")
	heartbeat := func(t *testing.T) int {
		t.Helper()
		n, err := strconv.Atoi(dind(t, "exec", app, "cat", "/tmp/hb"))
		if err != nil {
			t.Fatalf("the app's heartbeat: %v", err)
		}
		return n
	}
	appAlive := func(t *testing.T, when string) {
		t.Helper()
		if run := dind(t, "inspect", "-f", "{{.State.Running}} {{.State.OOMKilled}}", "--", app); run != "true false" {
			t.Fatalf("%s: the app is %q, want running and not OOM-killed", when, run)
		}
		before := heartbeat(t)
		time.Sleep(time.Second)
		if after := heartbeat(t); after <= before {
			t.Fatalf("%s: the app's heartbeat stopped at %d", when, before)
		}
	}
	appKills := func(t *testing.T) int {
		t.Helper()
		return eventCount(t, dind(t, "exec", app, "cat", "/sys/fs/cgroup/memory.events"), "oom_kill")
	}
	appAlive(t, "before")
	if adj := dind(t, "exec", app, "cat", "/proc/1/oom_score_adj"); adj != "0" {
		t.Fatalf("the app's oom_score_adj is %s, want the default 0", adj)
	}

	gen := uint64(0)
	startWorker := func(t *testing.T) string {
		t.Helper()
		gen++
		cmd := fnCmd(gen, tAttempt)
		if ack := admitCmd(t, svc, cmd); !ack.OK {
			t.Fatalf("admit %+v\n%s", ack, logs.String())
		}
		jit, _ := ftRegistration(newMarker(t), "")
		if ack := startBytes(t, svc, logs, proto.RunnerWorkerStartCmd{Version: 1, Admission: cmd, EncodedJITConfig: jit}, time.Minute); !ack.OK {
			t.Fatalf("start %+v\n%s", ack, logs.String())
		}
		name := workerName(cmd.Scope)
		if adj := dind(t, "inspect", "-f", "{{.HostConfig.OomScoreAdj}}", "--", name); adj != "900" {
			t.Fatalf("the worker's OomScoreAdj is %s, want 900", adj)
		}
		return name
	}
	workerEvents := func(t *testing.T, name string) string {
		t.Helper()
		return dind(t, "exec", name, "cat", "/sys/fs/cgroup/memory.events")
	}

	t.Run("anonymous run", func(t *testing.T) {
		name := startWorker(t)
		defer fnRemove(t, svc, fnCmd(gen, tAttempt).Scope)
		// The string doubles until the fixture runs out.
		out, _ := dk(t, "exec", name, "sh", "-c", `echo 1000 > /proc/self/oom_score_adj && exec sh -c 'x=a; while :; do x="$x$x"; done'`)
		code := dind(t, "inspect", "-f", "{{.State.Running}}", "--", name)
		if code != "true" {
			t.Fatalf("the worker's PID 1 did not survive the hog: running %s; hog said %q", code, out)
		}
		appAlive(t, "after the hog")
		ev := workerEvents(t, name)
		if eventCount(t, ev, "oom_kill") < 1 || eventCount(t, ev, "oom") != 0 {
			t.Errorf("the worker's memory.events:\n%s\nwant oom_kill ≥ 1 and oom 0", ev)
		}
		if g := dind(t, "exec", name, "cat", "/sys/fs/cgroup/memory.oom.group"); g != "0" {
			t.Errorf("memory.oom.group is %s, want 0", g)
		}
		if n := appKills(t); n != 0 {
			t.Errorf("the app's cgroup counts %d kills", n)
		}
	})

	t.Run("_work tmpfs run", func(t *testing.T) {
		name := startWorker(t)
		scope := fnCmd(gen, tAttempt).Scope
		out, _ := dk(t, "exec", name, "dd", "if=/dev/zero", "of=/opt/runner/_work/fill", "bs=1048576", "count=4096")
		// Killing a process frees no tmpfs page, so the fixture stays at its
		// limit, and any new process in it races the OOM killer, until the
		// worker's mount namespace goes. The worker's count is therefore read
		// from Docker's record of it (State.OOMKilled, which the daemon sets
		// from this cgroup's oom_kill events), the worker is removed, and only
		// then is the app read.
		killed := dind(t, "inspect", "-f", "{{.State.OOMKilled}}", "--", name)
		dind(t, "rm", "-f", "--", name)
		fnRemove(t, svc, scope)
		appAlive(t, "after the fill")
		if n := appKills(t); n != 0 {
			t.Errorf("the app's cgroup counts %d kills", n)
		}
		if killed != "true" {
			t.Errorf("the worker's cgroup counts no OOM kill (OOMKilled %s); dd said %q", killed, out)
		}
	})
}

// eventCount is the value of key in a memory.events body; a missing key
// fails the test.
func eventCount(t *testing.T, events, key string) int {
	t.Helper()
	for _, l := range strings.Split(events, "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(l), " "); ok && k == key {
			n, err := strconv.Atoi(v)
			if err != nil {
				t.Fatalf("memory.events %s = %q", key, v)
			}
			return n
		}
	}
	t.Fatalf("memory.events has no %s:\n%s", key, events)
	return 0
}
