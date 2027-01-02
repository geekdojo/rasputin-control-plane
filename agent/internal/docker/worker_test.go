package docker

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"
)

// recordingExec answers each docker call from a script and records the argv.
type recordingExec struct {
	calls   [][]string
	answers []execAnswer
}

type execAnswer struct {
	out string
	err error
}

func (r *recordingExec) run(_ context.Context, args ...string) ([]byte, error) {
	r.calls = append(r.calls, args)
	if len(r.answers) == 0 {
		return nil, errors.New("unexpected docker call")
	}
	a := r.answers[0]
	r.answers = r.answers[1:]
	return []byte(a.out), a.err
}

func fixture(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func testWorkerSpec() WorkerSpec {
	return WorkerSpec{
		Name:  "rasputin-runner-01arz3ndektsv4rrffq69g5fav-5",
		Image: "ghcr.io/geekdojo/rasputin-runner-pool-runner@sha256:" + strings.Repeat("a", 64),
		User:  "1001:1001",
		Labels: map[string]string{
			"io.rasputin.runner.worker": "v1", "io.rasputin.runner.pool": "P",
			"io.rasputin.runner.generation": "5", "io.rasputin.runner.attempt": "A", "io.rasputin.runner.node": "n1",
		},
		Networks:    []string{"n1"},
		MemoryBytes: 536870912,
		NanoCPUs:    1500000000,
		PidsLimit:   256,
		Tmpfs: []WorkerTmpfs{
			{"/home/runner", "exec,size=67108864,uid=1001"},
			{"/opt/runner/_work", "exec,size=134217728"},
			{"/tmp", "exec,size=67108864"},
			{"/opt/runner/_diag", "noexec,size=16777216"},
			{"/rrp/cred", "noexec,size=1048576,mode=0700,uid=1001"},
		},
		Sysctl:     "net.ipv6.conf.all.disable_ipv6=1",
		Ulimit:     WorkerUlimit{Name: "core", Soft: 0, Hard: 0},
		LogMaxSize: "10m",
	}
}

// TC-1217-16: the exact create argv, and nothing arbitrary in it.
// TC-1230-26: it carries --oom-score-adj from WorkerOOMScoreAdj (900),
// beside --memory.
func TestWorkerCreateArgv(t *testing.T) {
	id := strings.Repeat("c", 64)
	r := &recordingExec{answers: []execAnswer{{out: "WARNING: something\n" + id + "\n"}}}
	w := &WorkerRuntime{exec: r.run}
	got, err := w.Create(context.Background(), testWorkerSpec())
	if err != nil || got != id {
		t.Fatalf("Create = %q, %v", got, err)
	}
	want := strings.Fields("create -i --user 1001:1001 --read-only --cap-drop ALL --security-opt no-new-privileges " +
		"--pids-limit 256 --cpus 1.5 --memory 536870912 --memory-swap 536870912 --oom-score-adj 900 --ulimit core=0 " +
		"--sysctl net.ipv6.conf.all.disable_ipv6=1 --restart no --log-opt max-size=10m " +
		"--tmpfs /home/runner:exec,size=67108864,uid=1001 --tmpfs /opt/runner/_work:exec,size=134217728 " +
		"--tmpfs /tmp:exec,size=67108864 --tmpfs /opt/runner/_diag:noexec,size=16777216 " +
		"--tmpfs /rrp/cred:noexec,size=1048576,mode=0700,uid=1001 " +
		"--label io.rasputin.runner.attempt=A --label io.rasputin.runner.generation=5 --label io.rasputin.runner.node=n1 " +
		"--label io.rasputin.runner.pool=P --label io.rasputin.runner.worker=v1 " +
		"--name rasputin-runner-01arz3ndektsv4rrffq69g5fav-5 --network n1 -- " + testWorkerSpec().Image)
	if !reflect.DeepEqual(r.calls[0], want) {
		t.Fatalf("argv\n got %q\nwant %q", r.calls[0], want)
	}
	if WorkerOOMScoreAdj != 900 {
		t.Fatalf("WorkerOOMScoreAdj is %d, want 900", WorkerOOMScoreAdj)
	}
	for _, bad := range []string{"-v", "--volume", "--mount", "--device", "-p", "--publish", "--privileged", "--pid",
		"--ipc", "--uts", "--userns", "--cgroupns", "-e", "--env", "--entrypoint", "--cap-add"} {
		for _, a := range r.calls[0] {
			if a == bad {
				t.Errorf("argv carries %s", bad)
			}
		}
	}
}

func TestWorkerCreateFailures(t *testing.T) {
	for name, a := range map[string]execAnswer{
		"exit error":   {out: "Error response from daemon: Conflict", err: errors.New("exit status 1")},
		"no id output": {out: "something else\n"},
	} {
		t.Run(name, func(t *testing.T) {
			w := &WorkerRuntime{exec: (&recordingExec{answers: []execAnswer{a}}).run}
			if _, err := w.Create(context.Background(), testWorkerSpec()); err == nil {
				t.Fatal("Create succeeded")
			}
		})
	}
}

func TestFormatCPUs(t *testing.T) {
	for nano, want := range map[uint64]string{3e9: "3", 1.5e9: "1.5", 1e6: "0.001", 2_250_000_000: "2.25"} {
		if got := formatCPUs(nano); got != want {
			t.Errorf("formatCPUs(%d) = %q, want %q", nano, got, want)
		}
	}
}

// TC-1217-23: Containers, ImagePresent, Inspect and Remove parse and build
// what Docker 28.5.2 prints.
func TestWorkerContainers(t *testing.T) {
	r := &recordingExec{answers: []execAnswer{{out: "\n"}}}
	cs, err := (&WorkerRuntime{exec: r.run}).Containers(context.Background())
	if err != nil || cs != nil || len(r.calls) != 1 {
		t.Fatalf("empty ps: %v, %v, %d calls", cs, err, len(r.calls))
	}
	if want := []string{"ps", "--all", "--quiet", "--no-trunc"}; !reflect.DeepEqual(r.calls[0], want) {
		t.Errorf("ps argv %q", r.calls[0])
	}

	r = &recordingExec{answers: []execAnswer{
		{out: "id1\nid2\n"},
		{out: `{"Id":"id1","Name":"/one","Config":{"Labels":{"a":"1"}}}` + "\n" + `{"Id":"id2","Name":"/two","Config":{"Labels":null}}` + "\n"},
	}}
	cs, err = (&WorkerRuntime{exec: r.run}).Containers(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"container", "inspect", "--format", "{{json .}}", "--", "id1", "id2"}; !reflect.DeepEqual(r.calls[1], want) {
		t.Errorf("inspect argv %q", r.calls[1])
	}
	want := []WorkerContainer{{ID: "id1", Name: "one", Labels: map[string]string{"a": "1"}}, {ID: "id2", Name: "two"}}
	if !reflect.DeepEqual(cs, want) {
		t.Errorf("containers %+v", cs)
	}

	for name, answers := range map[string][]execAnswer{
		"ps error":            {{out: "Cannot connect", err: errors.New("exit status 1")}},
		"inspect of vanished": {{out: "id1\nid2\n"}, {out: "Error: No such container: id2", err: errors.New("exit status 1")}},
		"short inspect":       {{out: "id1\nid2\n"}, {out: `{"Id":"id1"}`}},
		"garbled inspect":     {{out: "id1\n"}, {out: `{`}},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := (&WorkerRuntime{exec: (&recordingExec{answers: answers}).run}).Containers(context.Background()); err == nil {
				t.Fatal("Containers succeeded")
			}
		})
	}
}

func TestWorkerImagePresent(t *testing.T) {
	ref := "busybox@sha256:bd44eb136a95dcc8dc58995e43abc40a413f2e8e3d4a2aae6bccbe94686acb05"
	r := &recordingExec{answers: []execAnswer{{out: fixture(t, "worker-image-inspect-28.5.2.json")}}}
	present, arch, osName, err := (&WorkerRuntime{exec: r.run}).ImagePresent(context.Background(), ref)
	if err != nil || !present || arch != "arm64" || osName != "linux" {
		t.Fatalf("ImagePresent = %v %q %q %v", present, arch, osName, err)
	}
	if want := []string{"image", "inspect", "--format", "{{json .}}", "--", ref}; !reflect.DeepEqual(r.calls[0], want) || len(r.calls) != 1 {
		t.Errorf("argv %q (%d calls)", r.calls, len(r.calls))
	}

	r = &recordingExec{answers: []execAnswer{{out: "\nError response from daemon: No such image: " + ref, err: errors.New("exit status 1")}}}
	present, _, _, err = (&WorkerRuntime{exec: r.run}).ImagePresent(context.Background(), ref)
	if err != nil || present {
		t.Fatalf("absent image: %v, %v", present, err)
	}
	for name, a := range map[string]execAnswer{
		"daemon error": {out: "Cannot connect to the Docker daemon", err: errors.New("exit status 1")},
		"garbled":      {out: "{"},
	} {
		r = &recordingExec{answers: []execAnswer{a}}
		if _, _, _, err := (&WorkerRuntime{exec: r.run}).ImagePresent(context.Background(), ref); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

// TC-1230-26: the 28.5.2 inspect fixture's HostConfig.OomScoreAdj is read
// back (0 there), with every other field.
func TestWorkerInspectFixture(t *testing.T) {
	id := "327536a808ad13654161f5e13b8a6e1fba6596a8f0adbeaaf4174754f7d4fadd"
	r := &recordingExec{answers: []execAnswer{{out: fixture(t, "worker-container-inspect-28.5.2.json")}}}
	o, err := (&WorkerRuntime{exec: r.run}).Inspect(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"container", "inspect", "--format", "{{json .}}", "--", id}; !reflect.DeepEqual(r.calls[0], want) {
		t.Errorf("argv %q", r.calls[0])
	}
	pids := int64(256)
	want := ObservedWorker{
		ID: id, Name: "rasputin-runner-probe-5", State: WorkerState{Status: "created"},
		Image:     "busybox@sha256:bd44eb136a95dcc8dc58995e43abc40a413f2e8e3d4a2aae6bccbe94686acb05",
		User:      "1001:1001",
		Labels:    map[string]string{"io.rasputin.runner.pool": "01ARZ3NDEKTSV4RRFFQ69G5FAV", "io.rasputin.runner.worker": "v1"},
		OpenStdin: true, ReadonlyRootfs: true,
		CapDrop: []string{"ALL"}, SecurityOpt: []string{"no-new-privileges"}, PidsLimit: &pids,
		NanoCPUs: 1500000000, Memory: 536870912, MemorySwap: 536870912,
		Tmpfs: map[string]string{
			"/home/runner": "exec,size=67108864,uid=1001", "/opt/runner/_diag": "noexec,size=16777216",
			"/opt/runner/_work": "exec,size=134217728", "/rrp/cred": "noexec,size=1048576,mode=0700,uid=1001",
			"/tmp": "exec,size=67108864",
		},
		Ulimits:       []WorkerUlimit{{Name: "core"}},
		Sysctls:       map[string]string{"net.ipv6.conf.all.disable_ipv6": "1"},
		RestartPolicy: "no", LogConfig: map[string]string{"max-size": "10m"}, NetworkMode: "none",
		Devices: []json.RawMessage{}, Mounts: []json.RawMessage{}, PortBindings: map[string]json.RawMessage{},
		IpcMode: "private", CgroupnsMode: "private",
		Networks: []string{"none"}, Env: []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"},
	}
	if !reflect.DeepEqual(o, want) {
		t.Errorf("observed\n got %+v\nwant %+v", o, want)
	}
	r = &recordingExec{answers: []execAnswer{{out: "Error: No such container", err: errors.New("exit status 1")}}}
	if _, err := (&WorkerRuntime{exec: r.run}).Inspect(context.Background(), id); err == nil {
		t.Error("Inspect of a missing container succeeded")
	}
	if _, err := parseObservedWorker([]byte("{")); err == nil {
		t.Error("garbled inspect parsed")
	}
	raised := strings.Replace(fixture(t, "worker-container-inspect-28.5.2.json"), `"OomScoreAdj":0`, `"OomScoreAdj":900`, 1)
	if o, err := parseObservedWorker([]byte(raised)); err != nil || o.OOMScoreAdj != 900 {
		t.Errorf("OomScoreAdj 900 read back as %d, %v", o.OOMScoreAdj, err)
	}
}

func TestWorkerInfoFixture(t *testing.T) {
	r := &recordingExec{answers: []execAnswer{{out: fixture(t, "worker-info-28.5.2.json")}}}
	info, err := (&WorkerRuntime{exec: r.run}).Info(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := WorkerInfo{NCPU: 2, MemTotal: 6210420736, DockerRootDir: "/var/lib/docker", CgroupVersion: "2",
		SecurityOptions: []string{"name=seccomp,profile=builtin", "name=cgroupns"}}
	if !reflect.DeepEqual(info, want) || !reflect.DeepEqual(r.calls[0], []string{"info", "--format", "{{json .}}"}) {
		t.Errorf("Info = %+v, argv %q", info, r.calls[0])
	}
	for name, a := range map[string]execAnswer{"error": {out: "x", err: errors.New("exit 1")}, "garbled": {out: "{"}} {
		if _, err := (&WorkerRuntime{exec: (&recordingExec{answers: []execAnswer{a}}).run}).Info(context.Background()); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestWorkerRemove(t *testing.T) {
	r := &recordingExec{answers: []execAnswer{{}}}
	if err := (&WorkerRuntime{exec: r.run}).Remove(context.Background(), "rasputin-runner-p-5"); err != nil {
		t.Fatal(err)
	}
	if want := []string{"rm", "-f", "--", "rasputin-runner-p-5"}; !reflect.DeepEqual(r.calls[0], want) {
		t.Errorf("argv %q", r.calls[0])
	}
	r = &recordingExec{answers: []execAnswer{{out: "Error response from daemon: No such container: x", err: errors.New("exit status 1")}}}
	if err := (&WorkerRuntime{exec: r.run}).Remove(context.Background(), "x"); err != nil {
		t.Errorf("absent container: %v", err)
	}
	r = &recordingExec{answers: []execAnswer{{out: "Error response from daemon: busy", err: errors.New("exit status 1")}}}
	if err := (&WorkerRuntime{exec: r.run}).Remove(context.Background(), "x"); err == nil {
		t.Error("a failed remove succeeded")
	}
}

func TestNewWorkerRuntimeUsesTheCLI(t *testing.T) {
	if w := NewWorkerRuntime(); w.exec == nil || w.attach == nil {
		t.Fatal("no exec")
	}
}

// TC-1220-21: Logs and Wait's argv, the log cap, no CLI output in a Logs
// error, Wait's exit code and its no-such-container answer, and the State
// the inspect fixture parses into.
func TestWorkerLogsWaitState(t *testing.T) {
	id := strings.Repeat("d", 64)
	r := &recordingExec{answers: []execAnswer{{out: "a\nb\n"}}}
	w := &WorkerRuntime{exec: r.run}
	got, err := w.Logs(context.Background(), id, 64)
	if err != nil || string(got) != "a\nb\n" {
		t.Fatalf("Logs = %q, %v", got, err)
	}
	if want := []string{"logs", "--tail", "64", "--", id}; !reflect.DeepEqual(r.calls[0], want) {
		t.Errorf("logs argv %q", r.calls[0])
	}
	big := strings.Repeat("x", MaxWorkerLog+100) + "END"
	r = &recordingExec{answers: []execAnswer{{out: big}}}
	if got, err := (&WorkerRuntime{exec: r.run}).Logs(context.Background(), id, 64); err != nil || len(got) != MaxWorkerLog || !strings.HasSuffix(string(got), "END") {
		t.Errorf("Logs over the cap: %d bytes, %v", len(got), err)
	}
	const secret = "WORKER-OUTPUT-MARKER"
	r = &recordingExec{answers: []execAnswer{{out: secret, err: errors.New("exit status 1")}}}
	if _, err := (&WorkerRuntime{exec: r.run}).Logs(context.Background(), id, 64); err == nil || strings.Contains(err.Error(), secret) {
		t.Errorf("a failed Logs: %v", err)
	}

	r = &recordingExec{answers: []execAnswer{{out: "137\n"}}}
	code, err := (&WorkerRuntime{exec: r.run}).Wait(context.Background(), id)
	if err != nil || code != 137 {
		t.Errorf("Wait = %d, %v", code, err)
	}
	if want := []string{"wait", "--", id}; !reflect.DeepEqual(r.calls[0], want) {
		t.Errorf("wait argv %q", r.calls[0])
	}
	r = &recordingExec{answers: []execAnswer{{out: "Error response from daemon: No such container: " + id, err: errors.New("exit status 1")}}}
	if _, err := (&WorkerRuntime{exec: r.run}).Wait(context.Background(), id); !errors.Is(err, ErrNoSuchContainer) {
		t.Errorf("Wait of a missing container: %v", err)
	}
	for name, a := range map[string]execAnswer{"error": {out: "boom", err: errors.New("exit status 1")}, "garbled": {out: "x"}} {
		if _, err := (&WorkerRuntime{exec: (&recordingExec{answers: []execAnswer{a}}).run}).Wait(context.Background(), id); err == nil || errors.Is(err, ErrNoSuchContainer) {
			t.Errorf("Wait %s: %v", name, err)
		}
	}

	r = &recordingExec{answers: []execAnswer{{out: fixture(t, "worker-container-inspect-28.5.2.json")}}}
	o, err := (&WorkerRuntime{exec: r.run}).Inspect(context.Background(), id)
	if err != nil || o.State != (WorkerState{Status: "created"}) {
		t.Errorf("fixture State %+v, %v", o.State, err)
	}
	exited := `{"Id":"` + id + `","State":{"Status":"exited","Running":false,"ExitCode":137,"OOMKilled":true}}`
	if o, err := parseObservedWorker([]byte(exited)); err != nil || o.State != (WorkerState{Status: "exited", ExitCode: 137, OOMKilled: true}) {
		t.Errorf("exited State %+v, %v", o.State, err)
	}
}
