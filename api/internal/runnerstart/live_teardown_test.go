package runnerstart

// FT-T live, TC-1220-37: Retire and RemoveRegistration against real GitHub,
// run by the verifier at the reviewed SHA.
//
// It is gated like FT-D (RASPUTIN_RUNNERSTART_LIVE=required, the same
// Client ID and keychain item), and then fails, never skips, when an input
// is missing. It also needs an authenticated gh CLI, which writes and
// dispatches the synthetic workflow and reads the runs. It runs on
// geekdojo-runner-fixture/rasputin-runner-fixture only, in a fresh scale
// set, with three self-hosted runners it starts here from the official
// actions/runner release (checked against the release's published hash),
// each minted through Start and in its own process group. The node side is
// a recording responder on the api's real bus.
//
// What it proves, on GitHub's live answers:
//   - idle: Retire removes the registration (204) and then sends the node
//     remove with StopRunning=true;
//   - busy: Retire is CodeConflict, no node request is sent, and the job
//     still finishes success;
//   - dead (the runner's process group killed by PID): RemoveRegistration
//     reads RegistrationBusy until the listener reads JobCompleted
//     result=failed; one DELETE is sent on that message and its answer
//     logged (F-1220-16); after that RegistrationRemoved.
//
// Limits: DELETE goes only to the runner ids this test minted; no setting
// is changed; the key is read from the security tool's stdout; registrations
// reach the runner in its environment, never its argv; no token or JIT
// config is logged; process checks are PID-only (pgrep -g, which prints
// PIDs); the cleanup ends at 0 scale sets, 0 repository and organization
// runners and 0 runs of the test workflow, and the test fails otherwise.
// What it does not prove: a real node's removal (TC-1220-32, -38), or how
// long GitHub takes to fail a dead runner's job on another day.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/nats-io/nats.go"
)

const (
	liveRunnerVersion = "2.339.1"
	liveWorkflow      = "rrp1220-live-teardown.yml"
	liveWorkflowBody  = `name: rrp1220-live-teardown
on:
  workflow_dispatch:
    inputs:
      label: {required: true}
      marker: {required: true}
      seconds: {required: true}
jobs:
  sleep:
    runs-on: ${{ inputs.label }}
    steps:
      - run: echo "RRP1220-SYNTHETIC-MARKER ${{ inputs.marker }}"; sleep ${{ inputs.seconds }}
`
)

// liveRunnerSHA is the release notes' sha256 for each platform's tarball.
var liveRunnerSHA = map[string]string{
	"osx-arm64":   "7858ee3f0b31047857e4d2a5ab1858ac57dc585152033cc3c806434376826962",
	"osx-x64":     "f959dbe3ace5e5a606cddbdd3ea71f0fedaffcb9b65e1d1e12732a4282287c35",
	"linux-x64":   "54f810059f43463d2caf9d57fec2fc04fab8f57fd207c6d77be57ff7f07ba11f",
	"linux-arm64": "e281e58381a03c67a5f4387b0323ac57c879e24872a46e14570b1ef0690f49d0",
}

// secretPattern is what must never reach the test's record.
var secretPattern = regexp.MustCompile(`ghs_|ghp_|gho_|github_pat_|eyJ[A-Za-z0-9_-]{10,}|encodedJITConfig|[A-Za-z0-9+/=]{300,}`)

// liveLog is the test's record: every line goes to t.Log and to a buffer the
// end scans.
type liveLog struct {
	t  *testing.T
	mu sync.Mutex
	b  strings.Builder
}

func (l *liveLog) say(format string, a ...any) {
	l.t.Helper()
	line := time.Now().UTC().Format("15:04:05.000Z ") + fmt.Sprintf(format, a...)
	l.mu.Lock()
	l.b.WriteString(line + "\n")
	l.mu.Unlock()
	l.t.Log(line)
}

// gh runs the gh CLI with stdin, for the workflow's file, dispatch and runs.
func gh(ctx context.Context, stdin []byte, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "gh", args...)
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("gh %s: %w", args[0]+" "+args[len(args)-1], err)
	}
	return out, nil
}

// liveRunner is one runner process group.
type liveRunner struct {
	id   int64
	pgid int
	cmd  *exec.Cmd
	done chan struct{}
}

// pids is the count of processes left in the group: pgrep -g prints PIDs
// only.
func (r *liveRunner) pids(ctx context.Context) int {
	out, _ := exec.CommandContext(ctx, "pgrep", "-g", strconv.Itoa(r.pgid)).Output()
	return len(strings.Fields(string(out)))
}

func (r *liveRunner) signal(sig syscall.Signal) { _ = syscall.Kill(-r.pgid, sig) }

// listener is the scale set's message session: it reads every message,
// deletes it, and hands on the job messages. It acquires nothing.
type listener struct {
	queue     *url.URL
	token     string // the message queue's; never logged
	sessionID string
	msgs      chan jobMessage
}

type jobMessage struct {
	MessageType   string `json:"messageType"`
	RunnerID      int64  `json:"runnerId"`
	Result        string `json:"result"`
	WorkflowRunID int64  `json:"workflowRunId"`
}

func TestLiveTeardown(t *testing.T) {
	e := newLiveEnv(t, "rrp1220-live", 40*time.Minute)
	ctx := e.ctx
	rec := &liveLog{t: t}
	if _, err := exec.LookPath("gh"); err != nil {
		t.Fatal("the gh CLI is required")
	}
	plat := map[string]string{"darwin": "osx", "linux": "linux"}[runtime.GOOS] + "-" + map[string]string{"arm64": "arm64", "amd64": "x64"}[runtime.GOARCH]
	sum, ok := liveRunnerSHA[plat]
	if !ok {
		t.Fatalf("no runner release for %s", plat)
	}
	before := e.repoRunners(t)
	rec.say("baseline: %d repository runners", before)

	// The runner release, checked against its published hash.
	dir := t.TempDir()
	tarball := filepath.Join(dir, "runner.tar.gz")
	{
		url := fmt.Sprintf("https://github.com/actions/runner/releases/download/v%s/actions-runner-%s-%s.tar.gz", liveRunnerVersion, plat, liveRunnerVersion)
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		f, err := os.Create(tarball)
		if err != nil {
			t.Fatal(err)
		}
		h := sha256.New()
		_, err = io.Copy(io.MultiWriter(f, h), resp.Body)
		resp.Body.Close()
		f.Close()
		if err != nil || resp.StatusCode != http.StatusOK || hex.EncodeToString(h.Sum(nil)) != sum {
			t.Fatalf("the runner release: status %d, %v, sha256 %x", resp.StatusCode, err, h.Sum(nil))
		}
	}

	// The synthetic workflow, removed at the end with its runs.
	repoPath := "repos/" + liveOwner + "/" + liveRepo
	branch, err := gh(ctx, nil, "api", repoPath, "--jq", ".default_branch")
	if err != nil {
		t.Fatal(err)
	}
	ref := strings.TrimSpace(string(branch))
	put, _ := json.Marshal(map[string]string{"message": "FT-T live: the synthetic workflow", "branch": ref,
		"content": base64.StdEncoding.EncodeToString([]byte(liveWorkflowBody))})
	out, err := gh(ctx, put, "api", "-X", "PUT", "--input", "-", repoPath+"/contents/.github/workflows/"+liveWorkflow)
	if err != nil {
		t.Fatal(err)
	}
	var created struct {
		Content struct {
			SHA string `json:"sha"`
		} `json:"content"`
	}
	_ = json.Unmarshal(out, &created)
	var runsMu sync.Mutex
	runs := map[int64]bool{}
	deleteRuns := func() {
		runsMu.Lock()
		defer runsMu.Unlock()
		for id := range runs {
			_, err := gh(context.WithoutCancel(ctx), nil, "api", "-X", "DELETE", fmt.Sprintf("%s/actions/runs/%d", repoPath, id))
			rec.say("delete run %d: %v", id, err)
			if err == nil {
				delete(runs, id)
			}
		}
	}
	t.Cleanup(func() {
		deleteRuns()
		cctx := context.WithoutCancel(ctx)
		del, _ := json.Marshal(map[string]string{"message": "FT-T live: remove the synthetic workflow", "branch": ref, "sha": created.Content.SHA})
		_, err := gh(cctx, del, "api", "-X", "DELETE", "--input", "-", repoPath+"/contents/.github/workflows/"+liveWorkflow)
		rec.say("cleanup: remove the workflow file: %v", err)
	})
	dispatch := func(seconds int) {
		t.Helper()
		in, _ := json.Marshal(map[string]any{"ref": ref, "inputs": map[string]string{"label": e.name, "marker": e.name, "seconds": strconv.Itoa(seconds)}})
		if _, err := gh(ctx, in, "api", "-X", "POST", "--input", "-", repoPath+"/actions/workflows/"+liveWorkflow+"/dispatches"); err != nil {
			t.Fatalf("dispatch: %v", err)
		}
		rec.say("dispatched the workflow, sleep %d s", seconds)
	}

	// The node: a recording remove responder that answers OK.
	var nodeMu sync.Mutex
	var removes []proto.RunnerWorkerRemoveCmd
	rsub, err := e.nc.Subscribe(proto.RunnerWorkerRemoveSubject(tNode), func(m *nats.Msg) {
		var cmd proto.RunnerWorkerRemoveCmd
		_ = json.Unmarshal(m.Data, &cmd)
		nodeMu.Lock()
		removes = append(removes, cmd)
		nodeMu.Unlock()
		b, _ := json.Marshal(proto.RunnerWorkerRemoveAck{OK: true, CorrelationID: cmd.CorrelationID})
		_ = m.Respond(b)
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rsub.Unsubscribe() })
	nodeRemoves := func() []proto.RunnerWorkerRemoveCmd {
		nodeMu.Lock()
		defer nodeMu.Unlock()
		return append([]proto.RunnerWorkerRemoveCmd(nil), removes...)
	}

	// The start responder starts a runner with the delivered registration,
	// in its environment.
	var runnersMu sync.Mutex
	var runners []*liveRunner
	startRunner := func(jit proto.RunnerJIT, n int) (*liveRunner, error) {
		rdir := filepath.Join(dir, "runner-"+strconv.Itoa(n))
		if err := os.MkdirAll(rdir, 0o700); err != nil {
			return nil, err
		}
		if out, err := exec.CommandContext(ctx, "tar", "-xzf", tarball, "-C", rdir).CombinedOutput(); err != nil {
			return nil, fmt.Errorf("untar: %v: %s", err, out)
		}
		logf, err := os.Create(filepath.Join(rdir, "runner.log"))
		if err != nil {
			return nil, err
		}
		cmd := exec.Command(filepath.Join(rdir, "run.sh"))
		cmd.Dir = rdir
		cmd.Env = append(os.Environ(), "ACTIONS_RUNNER_INPUT_JITCONFIG="+string(jit))
		cmd.Stdout, cmd.Stderr = logf, logf
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		if err := cmd.Start(); err != nil {
			return nil, err
		}
		r := &liveRunner{pgid: cmd.Process.Pid, cmd: cmd, done: make(chan struct{})}
		go func() { _ = cmd.Wait(); logf.Close(); close(r.done) }()
		runnersMu.Lock()
		runners = append(runners, r)
		runnersMu.Unlock()
		return r, nil
	}
	t.Cleanup(func() {
		runnersMu.Lock()
		defer runnersMu.Unlock()
		for _, r := range runners {
			r.signal(syscall.SIGKILL)
			<-r.done
			rec.say("cleanup: runner %d's process group: %d processes left", r.id, r.pids(context.Background()))
		}
	})
	started := make(chan *liveRunner, 1)
	n := 0
	ssub, err := e.nc.Subscribe(proto.RunnerWorkerStartSubject(tNode), func(m *nats.Msg) {
		var cmd proto.RunnerWorkerStartCmd
		_ = json.Unmarshal(m.Data, &cmd)
		n++
		r, err := startRunner(cmd.EncodedJITConfig, n)
		clear(m.Data)
		ack := proto.RunnerWorkerStartAck{OK: err == nil}
		if err != nil {
			ack.Refusal = proto.RunnerWorkerStartFailed
		}
		b, _ := json.Marshal(ack)
		_ = m.Respond(b)
		started <- r
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ssub.Unsubscribe() })

	minted := map[int64]bool{}
	start := func(label string) (*liveRunner, TeardownRequest) {
		t.Helper()
		attempt := fmt.Sprintf("01HZ%022d", time.Now().UnixNano())
		req := testRequest(e.target.Key)
		req.AttemptID, req.Admission.Scope.AttemptID = attempt, attempt
		res, err := e.svc.Start(ctx, req)
		if res.RunnerID > 0 {
			minted[res.RunnerID] = true
			id := res.RunnerID
			t.Cleanup(func() {
				_, st, err := e.actionsCall(opRemoveRunner, http.MethodDelete, nil, []int{http.StatusNoContent, http.StatusNotFound},
					"_apis", "distributedtask", "pools", "0", "agents", strconv.FormatInt(id, 10))
				rec.say("cleanup: DELETE runner %d: status %d, %v", id, st, err)
				if err != nil {
					t.Errorf("runner %d may be left behind: %v", id, err)
				}
			})
		}
		if err != nil {
			t.Fatalf("%s: Start: %v", label, err)
		}
		r := <-started
		if r == nil {
			t.Fatalf("%s: the runner did not start", label)
		}
		r.id = res.RunnerID
		rec.say("%s: runner %d minted and started", label, r.id)
		return r, TeardownRequest{AppID: tApp, PoolID: tPool, NodeID: tNode, AttemptID: attempt, TargetKey: e.target.Key,
			CorrelationID: "ft-t-" + label, Generation: 5, RunnerID: res.RunnerID}
	}
	// agent is GitHub's view of a runner: its status, or "gone" on 404. A
	// failed read is a status no check accepts, never a stop, so the
	// cleanup's later steps and checks still run (F-1220-29).
	agent := func(id int64) (string, int) {
		body, st, err := e.actionsCall("get_runner", http.MethodGet, nil, []int{http.StatusOK},
			"_apis", "distributedtask", "pools", "0", "agents", strconv.FormatInt(id, 10))
		if st == http.StatusNotFound {
			return "gone", 0
		}
		if err != nil {
			return fmt.Sprintf("unreadable (%v)", err), 0
		}
		var a struct {
			Status             string `json:"status"`
			CurrentParallelism int    `json:"currentParallelism"`
		}
		_ = json.Unmarshal(body, &a)
		return a.Status, a.CurrentParallelism
	}
	// until polls cond every 5 s until it holds, failing at deadline with
	// what never happened.
	until := func(what string, deadline time.Duration, cond func() bool) {
		t.Helper()
		end := time.Now().Add(deadline)
		for !cond() {
			if time.Now().After(end) {
				t.Fatalf("%s did not happen within %s", what, deadline)
			}
			select {
			case <-ctx.Done():
				t.Fatalf("%s: %v", what, ctx.Err())
			case <-time.After(5 * time.Second):
			}
		}
	}
	deleteStatus := func() string {
		st := e.rec.of(opRemoveRunner)
		if len(st) == 0 {
			return "none"
		}
		return st[len(st)-1]
	}

	// The listener, before any job is dispatched.
	l := openListener(t, e, rec)
	next := func(what string, runner int64, types ...string) jobMessage {
		t.Helper()
		for {
			select {
			case m := <-l.msgs:
				if m.WorkflowRunID > 0 {
					runsMu.Lock()
					runs[m.WorkflowRunID] = true
					runsMu.Unlock()
				}
				rec.say("listener: %s runner %d result %q run %d", m.MessageType, m.RunnerID, m.Result, m.WorkflowRunID)
				for _, ty := range types {
					if m.MessageType == ty && (runner == 0 || m.RunnerID == runner) {
						return m
					}
				}
			case <-ctx.Done():
				t.Fatalf("%s never came: %v", what, ctx.Err())
			}
		}
	}

	// Idle: 204, then the node remove with StopRunning=true.
	t.Run("idle", func(t *testing.T) {
		r, req := start("idle")
		until("runner "+strconv.FormatInt(r.id, 10)+" online", 3*time.Minute, func() bool { s, _ := agent(r.id); return s == "online" })
		res, err := e.svc.Retire(ctx, req)
		rec.say("idle: Retire: %+v, %v; DELETE %s", res, err, deleteStatus())
		rm := nodeRemoves()
		if err != nil || !res.RegistrationRemoved || !res.NodeClean || len(rm) != 1 || !rm[0].StopRunning {
			t.Errorf("Retire %+v, %v, node removes %+v", res, err, rm)
		}
		if s, _ := agent(r.id); s != "gone" {
			t.Errorf("runner %d after the removal: %s", r.id, s)
		}
		rec.say("idle: runner process group holds %d processes after the 204", r.pids(ctx))
		r.signal(syscall.SIGTERM)
		<-r.done
	})

	// Busy: conflict, no node request, and the job succeeds.
	t.Run("busy", func(t *testing.T) {
		r, req := start("busy")
		dispatch(150)
		next("the busy job's start", r.id, "JobStarted")
		sent := len(nodeRemoves())
		res, err := e.svc.Retire(ctx, req)
		rec.say("busy: Retire: %+v, %v; DELETE %s", res, err, deleteStatus())
		if ref, ok := err.(*Refusal); !ok || ref.Code != CodeConflict || len(nodeRemoves()) != sent || res.NodeClean || res.RegistrationRemoved {
			t.Errorf("Retire %+v, %v", res, err)
		}
		done := next("the busy job's completion", r.id, "JobCompleted")
		if done.Result != "succeeded" {
			t.Errorf("the busy job's result %q", done.Result)
		}
		// JobCompleted comes before GitHub completes the run, so the
		// conclusion is read once the run's status is completed (F-1220-28).
		// The bound is this test's only: it names what never happened.
		var state string
		for end := time.Now().Add(2 * time.Minute); ; {
			out, err := gh(ctx, nil, "api", fmt.Sprintf("%s/actions/runs/%d", repoPath, done.WorkflowRunID), "--jq", `.status + " " + (.conclusion // "")`)
			state = strings.TrimSpace(string(out))
			if err == nil && strings.HasPrefix(state, "completed ") {
				break
			}
			if time.Now().After(end) || ctx.Err() != nil {
				t.Errorf("the busy run %d was not completed within 2m: %q, %v", done.WorkflowRunID, state, err)
				break
			}
			time.Sleep(5 * time.Second)
		}
		rec.say("busy: the run's status and conclusion: %q", state)
		if state != "completed success" {
			t.Errorf("the busy run's status and conclusion %q, want \"completed success\"", state)
		}
		<-r.done
	})

	// Dead: busy until JobCompleted result=failed, one DELETE on it, then
	// removed.
	t.Run("dead", func(t *testing.T) {
		r, req := start("dead")
		dispatch(900)
		next("the dead job's start", r.id, "JobStarted")
		r.signal(syscall.SIGKILL)
		<-r.done
		killed := time.Now().UTC()
		rec.say("dead: SIGKILL to process group %d; %d processes left", r.pgid, r.pids(ctx))
		res, err := e.svc.RemoveRegistration(ctx, req)
		rec.say("dead: RemoveRegistration after the kill: %+v, %v; DELETE %s", res, err, deleteStatus())
		if err != nil || !res.RegistrationBusy {
			t.Errorf("after the kill: %+v, %v", res, err)
		}
		done := next("the dead job's failure", r.id, "JobCompleted")
		res, err = e.svc.RemoveRegistration(ctx, req)
		rec.say("dead: JobCompleted result %q %s after the kill; the DELETE on it: %+v, %v; DELETE %s",
			done.Result, time.Since(killed).Round(time.Second), res, err, deleteStatus())
		if done.Result != "failed" || err != nil {
			t.Errorf("JobCompleted %q, removal %v", done.Result, err)
		}
		if !res.RegistrationRemoved {
			until("runner "+strconv.FormatInt(r.id, 10)+" gone from GitHub", 5*time.Minute, func() bool { s, _ := agent(r.id); return s == "gone" })
			res, err = e.svc.RemoveRegistration(ctx, req)
			rec.say("dead: RemoveRegistration once the runner is gone: %+v, %v; DELETE %s", res, err, deleteStatus())
		}
		if err != nil || !res.RegistrationRemoved || res.RegistrationBusy {
			t.Errorf("the final removal %+v, %v", res, err)
		}
	})

	// Cleanup to zero, then the scan, on a fresh admin connection: the one
	// opened at the start has expired by now (F-1220-29). Every step reports
	// with t.Errorf, so each one and the checks after it run before the test
	// fails.
	if err := e.refreshAdmin(); err != nil {
		t.Errorf("a fresh admin connection for the cleanup: %v", err)
	}
	l.close(t, e, rec)
	e.deleteSet(t)
	if n := e.repoRunners(t); n != 0 {
		t.Errorf("GitHub lists %d repository runners at the end (%d before)", n, before)
	}
	if out, err := gh(context.WithoutCancel(ctx), nil, "api", "orgs/"+liveOwner+"/actions/runners", "--jq", ".total_count"); err != nil || strings.TrimSpace(string(out)) != "0" {
		t.Errorf("organization runners %q, %v", out, err)
	}
	for id := range minted {
		if s, _ := agent(id); s != "gone" {
			t.Errorf("minted runner %d is %s", id, s)
		}
	}
	deleteRuns()
	if out, err := gh(context.WithoutCancel(ctx), nil, "api", repoPath+"/actions/workflows/"+liveWorkflow+"/runs", "--jq", ".total_count"); err != nil || strings.TrimSpace(string(out)) != "0" {
		t.Errorf("runs of the test workflow left: %q, %v", out, err)
	}
	rec.say("the DELETE statuses: %v", e.rec.of(opRemoveRunner))
	for _, s := range []string{rec.b.String(), e.logs.Text()} {
		if loc := secretPattern.FindStringIndex(s); loc != nil || strings.Contains(s, string(e.mint.Token.Reveal())) {
			t.Error("a secret pattern is in the test's record")
		}
	}
}

// openListener opens the scale set's message session and starts reading.
func openListener(t *testing.T, e *liveEnv, rec *liveLog) *listener {
	t.Helper()
	in, _ := json.Marshal(map[string]string{"ownerName": "rrp1220-ft-t"})
	body, st, err := e.actionsCall("create_session", http.MethodPost, in, []int{http.StatusOK},
		"_apis", "runtime", "runnerscalesets", strconv.FormatInt(int64(e.set.ID), 10), "sessions")
	if err != nil {
		t.Fatalf("create the message session: status %d, %v", st, err)
	}
	var s struct {
		SessionID string `json:"sessionId"`
		QueueURL  string `json:"messageQueueUrl"`
		Token     string `json:"messageQueueAccessToken"`
	}
	if err := json.Unmarshal(body, &s); err != nil || s.QueueURL == "" {
		t.Fatalf("the session: %v", err)
	}
	q, err := url.Parse(s.QueueURL)
	if err != nil {
		t.Fatal(err)
	}
	l := &listener{queue: q, token: s.Token, sessionID: s.SessionID, msgs: make(chan jobMessage, 64)}
	rec.say("listener: session open")
	go l.poll(e.ctx, rec)
	return l
}

func (l *listener) poll(ctx context.Context, rec *liveLog) {
	last := 0
	for ctx.Err() == nil {
		u := *l.queue
		qv := u.Query()
		if last > 0 {
			qv.Set("lastMessageId", strconv.Itoa(last))
		}
		u.RawQuery = qv.Encode()
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		req.Header.Set("Accept", "application/json; api-version=6.0-preview")
		req.Header.Set("Authorization", "Bearer "+l.token)
		req.Header.Set("X-ScaleSetMaxCapacity", "3")
		resp, err := (&http.Client{Timeout: 70 * time.Second}).Do(req)
		if err != nil {
			continue // a long poll's timeout; the next poll is the retry
		}
		var m struct {
			MessageID   int    `json:"messageId"`
			MessageType string `json:"messageType"`
			Body        string `json:"body"`
		}
		if resp.StatusCode == http.StatusOK {
			_ = json.NewDecoder(bufio.NewReader(resp.Body)).Decode(&m)
		} else if resp.StatusCode != http.StatusAccepted {
			rec.say("listener: poll status %d", resp.StatusCode)
		}
		resp.Body.Close()
		if m.MessageID == 0 {
			continue
		}
		last = m.MessageID
		var batch []jobMessage
		_ = json.Unmarshal([]byte(m.Body), &batch)
		for _, j := range batch {
			l.msgs <- j
		}
		du := *l.queue
		du.Path += "/" + strconv.Itoa(m.MessageID)
		dreq, _ := http.NewRequestWithContext(ctx, http.MethodDelete, du.String(), nil)
		dreq.Header.Set("Authorization", "Bearer "+l.token)
		if dresp, err := http.DefaultClient.Do(dreq); err == nil {
			dresp.Body.Close()
		}
	}
}

// close deletes the session; deleting the set would remove it too.
func (l *listener) close(t *testing.T, e *liveEnv, rec *liveLog) {
	t.Helper()
	_, st, err := e.actionsCall("delete_session", http.MethodDelete, nil, []int{http.StatusNoContent, http.StatusOK},
		"_apis", "runtime", "runnerscalesets", strconv.FormatInt(int64(e.set.ID), 10), "sessions", l.sessionID)
	rec.say("listener: DELETE the session: status %d, %v", st, errors.Unwrap(err) != nil)
}
