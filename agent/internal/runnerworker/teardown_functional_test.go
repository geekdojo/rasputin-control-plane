package runnerworker

// FT-T, TC-1220-32 to -35: the remove and list verbs on the dind fixture
// (Docker 28.5.2), through the real Service, WorkerRuntime (Logs, Wait,
// Inspect's State, Remove) and FileGenerationStore, with fnShim standing in
// for rrp-shim. What it proves: repeated removal takes only the attempt's
// state, for six ways a worker ends, while a foreign container and a
// look-alike live on; the next attempt finds a clean workspace; a look-alike
// carrying the scope's labels quarantines the node with a correlated,
// remedial error that a later remove clears after an agent restart; and an
// exited worker and an entry saved before Create both survive a restart and
// are listed and removed. What it does not prove: the real runnernet
// teardown (the policy here is nonePolicy, which keeps no /run state, so
// there is none to delete), the real runner image (TC-1220-36, in
// runnerpool/test/functional.sh), or a real power loss (TC-1220-38, the
// bench).

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/proto"
)

// fnRemove removes scope's attempt through the handler, stopping a running
// worker, and fails unless the node verified it removed.
func fnRemove(t *testing.T, svc *Service, scope proto.RunnerWorkerScope) proto.RunnerWorkerRemoveAck {
	t.Helper()
	ack := removeCmd(t, svc, proto.RunnerWorkerRemoveCmd{Version: 1, CorrelationID: "fn-remove", NodeID: tNode, Scope: scope, StopRunning: true})
	if !ack.OK {
		t.Fatalf("remove %+v: %+v", scope, ack)
	}
	return ack
}

func removeCmd(t *testing.T, svc *Service, cmd proto.RunnerWorkerRemoveCmd) proto.RunnerWorkerRemoveAck {
	t.Helper()
	b, err := json.Marshal(cmd)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), proto.RunnerWorkerRemoveWork)
	defer cancel()
	return handleRemove(ctx, tNode, svc, slog.New(slog.DiscardHandler), b)
}

func listOwned(t *testing.T, svc *Service) []proto.RunnerWorkerOwned {
	t.Helper()
	b, _ := json.Marshal(proto.RunnerWorkerListCmd{Version: 1, CorrelationID: "fn-list", NodeID: tNode})
	ack := handleList(context.Background(), tNode, svc, slog.New(slog.DiscardHandler), b)
	if !ack.OK {
		t.Fatalf("list %+v", ack)
	}
	return ack.Owned
}

// gone reports whether no container on the fixture is named name.
func gone(t *testing.T, name string) bool {
	t.Helper()
	return dind(t, "ps", "-aq", "--filter", "name=^/"+name+"$") == ""
}

func teardownFT(t *testing.T, fx *fixture, e *fnEnv) {
	logs := &lockedBuffer{}
	e.log = logs
	svc := e.service(t)
	// The agent's context: TC-1220-35 ends it to take this agent down.
	runCtx, stopAgent := context.WithCancel(context.Background())
	t.Cleanup(stopAgent)
	svc.Run(runCtx)
	// FT-A's last attempt is still owned.
	for _, o := range listOwned(t, svc) {
		fnRemove(t, svc, o.Scope)
	}
	ref := fnRepo + "@" + fnDigests[runtime.GOARCH]
	gen := uint64(200)
	admit := func(t *testing.T) proto.RunnerWorkerAdmitCmd {
		t.Helper()
		gen++
		cmd := fnCmd(gen, tAttempt)
		cmd.CorrelationID = fmt.Sprintf("fn-t-%d", gen)
		if ack := admitCmd(t, svc, cmd); !ack.OK {
			t.Fatalf("admit %+v\n%s", ack, logs.String())
		}
		return cmd
	}
	start := func(t *testing.T, cmd proto.RunnerWorkerAdmitCmd, jit proto.RunnerJIT) proto.RunnerWorkerStartAck {
		t.Helper()
		return startBytes(t, svc, logs, proto.RunnerWorkerStartCmd{Version: 1, Admission: cmd, EncodedJITConfig: jit}, time.Minute)
	}
	// The foreign workload is a platform container, which an admission
	// allows beside a worker.
	foreign := dind(t, "run", "-d", "--label", "com.docker.compose.project=rasp_obs-collector", ref, "sleep", "86400")
	t.Cleanup(func() { _, _ = dk(t, "rm", "-f", "--", foreign) }) // test residue only
	running := func(t *testing.T, id string) bool {
		t.Helper()
		return dind(t, "inspect", "-f", "{{.State.Running}}", "--", id) == "true"
	}

	// TC-1220-32: six ends, each removed twice, and only the attempt's
	// state goes.
	t.Run("TC-1220-32 repeated teardown", func(t *testing.T) {
		for _, c := range []struct {
			name string
			// end ends the worker, after its markers are written; it is nil
			// for the cases that never start or whose start fails.
			end      func(t *testing.T, name string)
			start    bool
			badStart bool
			wantCode int
		}{
			{"exit 2", func(t *testing.T, n string) { dind(t, "exec", n, "sh", "-c", "echo 2 > /rrp/cred/ctl") }, true, false, 2},
			{"exit 1", func(t *testing.T, n string) { dind(t, "exec", n, "sh", "-c", "echo 1 > /rrp/cred/ctl") }, true, false, 1},
			{"docker stop", func(t *testing.T, n string) { dind(t, "stop", "-t", "1", "--", n) }, true, false, 137},
			{"admitted, never started", nil, false, false, 0},
			{"start failed", nil, false, true, 6},
			{"kill", func(t *testing.T, n string) { dind(t, "kill", "--", n) }, true, false, 137},
		} {
			t.Run(c.name, func(t *testing.T) {
				cmd := admit(t)
				name := workerName(cmd.Scope)
				marker := newMarker(t)
				ns := needles(marker)
				switch {
				case c.start:
					jit, _ := ftRegistration(marker, "")
					if ack := start(t, cmd, jit); !ack.OK {
						t.Fatalf("start %+v\n%s", ack, logs.String())
					}
					dind(t, "exec", name, "sh", "-c", `m="$(cat /rrp/cred/.runner)"; for d in /opt/runner/_work /home/runner /tmp; do printf '%s' "$m" > "$d/m"; done; printf '%s\n' "$m" > /proc/1/fd/1`)
					// Positive control: the stdout marker is in the
					// daemon's json log before the removal.
					if fx.grepIn(t, ns, "/var/lib/docker/containers") == "" {
						t.Fatal("positive control: the marker is not in the worker's log")
					}
					c.end(t, name)
					dind(t, "wait", "--", name)
				case c.badStart:
					jit := proto.RunnerJIT(base64.StdEncoding.EncodeToString([]byte(`{"` + marker + `":"1"}`)))
					if ack := start(t, cmd, jit); ack.Refusal != proto.RunnerWorkerStartFailed {
						t.Fatalf("start %+v", ack)
					}
				}
				// A look-alike: a worker-labelled container of another
				// attempt, under a name next to this worker's, started once
				// the start's checks are done (it would block them).
				other := proto.RunnerWorkerScope{PoolID: tPool, Generation: 9000 + gen, AttemptID: tOther}
				args := []string{"run", "-d", "--name", name + "-lookalike"}
				for k, v := range workerLabels(tNode, other) {
					args = append(args, "--label", k+"="+v)
				}
				look := dind(t, append(args, ref, "sleep", "86400")...)
				defer dind(t, "rm", "-f", "--", look)
				first := removeCmd(t, svc, proto.RunnerWorkerRemoveCmd{Version: 1, CorrelationID: "fn-rm-1", NodeID: tNode, Scope: cmd.Scope})
				if !first.OK {
					t.Fatalf("remove %+v\n%s", first, logs.String())
				}
				if c.start || c.badStart {
					if first.Exit == nil || first.Exit.ExitCode != c.wantCode || first.Exit.RefusalReason != "" {
						t.Errorf("facts %+v, want exit %d and no refusal", first.Exit, c.wantCode)
					}
				}
				if again := removeCmd(t, svc, proto.RunnerWorkerRemoveCmd{Version: 1, CorrelationID: "fn-rm-2", NodeID: tNode, Scope: cmd.Scope}); !again.OK {
					t.Fatalf("second remove %+v", again)
				}
				if !gone(t, name) {
					t.Errorf("%s is still on the node", name)
				}
				if hit := fx.grepIn(t, ns, "/var/lib/docker", "/var/lib/containerd"); hit != "" {
					t.Errorf("a marker is under the daemon's root: %s", hit)
				}
				if hit := hostGrep(e.storeDir, ns); hit != "" {
					t.Errorf("a marker is in the agent's state directory: %s", hit)
				}
				if !running(t, foreign) || !running(t, look) {
					t.Error("the foreign container or the look-alike stopped")
				}
			})
		}
	})

	// TC-1220-33: the next attempt on the node starts in a clean workspace.
	t.Run("TC-1220-33 clean workspace reuse", func(t *testing.T) {
		cmd := admit(t)
		jit, _ := ftRegistration(newMarker(t), "")
		if ack := start(t, cmd, jit); !ack.OK {
			t.Fatalf("start %+v", ack)
		}
		for _, d := range []string{"/opt/runner/_work", "/home/runner", "/tmp"} {
			if ls := dind(t, "exec", workerName(cmd.Scope), "ls", "-A", d); ls != "" {
				t.Errorf("the new worker's %s is not empty: %s", d, ls)
			}
		}
		fnRemove(t, svc, cmd.Scope)
	})

	// TC-1220-34: a look-alike with the scope's labels quarantines the node,
	// correlated and remedial, and a later remove after a restart clears it.
	t.Run("TC-1220-34 unresolved cleanup and its clearing", func(t *testing.T) {
		cmd := admit(t)
		args := []string{"run", "-d", "--name", workerName(cmd.Scope) + "-twin"}
		for k, v := range workerLabels(tNode, cmd.Scope) {
			args = append(args, "--label", k+"="+v)
		}
		twin := dind(t, append(args, ref, "sleep", "86400")...)
		corr := "fn-unresolved-34"
		ack := removeCmd(t, svc, proto.RunnerWorkerRemoveCmd{Version: 1, CorrelationID: corr, NodeID: tNode, Scope: cmd.Scope})
		if ack.OK || ack.Refusal != proto.RunnerWorkerCleanupUnresolved || ack.CorrelationID != corr || ack.Message != proto.RunnerWorkerCleanupUnresolvedMessage {
			t.Fatalf("remove %+v", ack)
		}
		if b, _ := json.Marshal(ack); strings.Contains(string(b), twin[:12]) {
			t.Errorf("the ack names a container: %s", b)
		}
		if !strings.Contains(logs.String(), "correlation_id="+corr) || !strings.Contains(logs.String(), "runnerworker.cleanup_unresolved") {
			t.Errorf("the agent log does not carry the correlation id:\n%s", logs.String())
		}
		next := fnCmd(gen+1, tAttempt)
		if a := admitCmd(t, svc, next); a.Refusal != proto.RunnerWorkerCleanupUnresolved {
			t.Fatalf("admission while quarantined %+v", a)
		}
		dind(t, "rm", "-f", "--", twin)
		restarted := e.service(t)
		restarted.Run(context.Background())
		if ok := removeCmd(t, restarted, proto.RunnerWorkerRemoveCmd{Version: 1, CorrelationID: "fn-34-again", NodeID: tNode, Scope: cmd.Scope}); !ok.OK {
			t.Fatalf("remove after the restart %+v", ok)
		}
		gen += 2
		if a := admitCmd(t, restarted, fnCmd(gen, tAttempt)); !a.OK {
			t.Fatalf("admission after clearing %+v", a)
		}
		fnRemove(t, restarted, fnCmd(gen, tAttempt).Scope)
	})

	// TC-1220-35: an exited worker and an entry saved before Create are
	// listed and removed by a Service built after a restart.
	t.Run("TC-1220-35 restart and power-loss reconcile", func(t *testing.T) {
		cmd := admit(t)
		jit, _ := ftRegistration(newMarker(t), "")
		if ack := start(t, cmd, jit); !ack.OK {
			t.Fatalf("start %+v", ack)
		}
		// The agent goes down; the worker exits while it is down.
		stopAgent()
		dind(t, "exec", workerName(cmd.Scope), "sh", "-c", "echo 3 > /rrp/cred/ctl")
		dind(t, "wait", "--", workerName(cmd.Scope))
		// Power lost after the owned entry was saved and before Create.
		store := NewFileGenerationStore(e.storeDir)
		rec, err := store.Load()
		if err != nil {
			t.Fatal(err)
		}
		pending := proto.RunnerWorkerScope{PoolID: tPool, Generation: gen + 1, AttemptID: tOther}
		rec.Owned = append(rec.Owned, OwnedAttempt{Scope: pending, CorrelationID: "fn-35-pending"})
		if err := store.Save(rec); err != nil {
			t.Fatal(err)
		}
		restarted := e.service(t)
		before := e.publisher().count()
		restarted.Run(context.Background())
		if e.publisher().count() != before+1 {
			t.Errorf("Run published %d exit events, want 1", e.publisher().count()-before)
		}
		states := map[proto.RunnerWorkerScope]proto.RunnerWorkerOwned{}
		for _, o := range listOwned(t, restarted) {
			states[o.Scope] = o
		}
		if o := states[cmd.Scope]; o.State != proto.RunnerWorkerOwnedExited || o.Exit == nil || o.Exit.ExitCode != 3 {
			t.Errorf("the exited worker is listed as %+v", o)
		}
		if o := states[pending]; o.State != proto.RunnerWorkerOwnedCreated || o.Started {
			t.Errorf("the entry saved before Create is listed as %+v", o)
		}
		fnRemove(t, restarted, cmd.Scope)
		fnRemove(t, restarted, pending)
		gen += 2
		if a := admitCmd(t, restarted, fnCmd(gen, tAttempt)); !a.OK {
			t.Fatalf("admission after the reconcile %+v", a)
		}
		fnRemove(t, restarted, fnCmd(gen, tAttempt).Scope)
		if owned := listOwned(t, restarted); len(owned) != 0 {
			t.Errorf("still owned: %+v", owned)
		}
	})
}
