package mesh

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
)

// restartRecords are the rig's mesh.config_restart records.
func (r *rcRig) restartRecords() []map[string]string {
	r.logs.mu.Lock()
	defer r.logs.mu.Unlock()
	var out []map[string]string
	for _, rec := range r.logs.recs {
		if rec["event"] == "mesh.config_restart" {
			out = append(out, rec)
		}
	}
	return out
}

// TC-1036-37: the unfinished joins are dropped once the process that held
// them has ended, which a restart or a container that isn't running shows,
// and never on an answer that leaves it unknown.
func TestDropPendingJoins_TC1036_37(t *testing.T) {
	refuse := func(verb, text string) func(*rcRig) {
		return func(r *rcRig) { r.fd.errOnCmd[verb] = errors.New(text) }
	}
	for _, tc := range []struct {
		what     string
		set      func(*rcRig)
		dropped  bool
		wantErr  bool
		restarts int // docker restart calls
	}{
		{"running", func(*rcRig) {}, true, false, 1},
		{"stopped", func(r *rcRig) { r.fd.containerState = "exited" }, true, false, 0},
		{"no such object", func(r *rcRig) { r.fd.containerExists = false }, true, false, 0},
		{"no such container", refuse("inspect", "Error response from daemon: No such container: rasputin-headscale"), true, false, 0},
		{"the daemon is down", refuse("inspect", "Cannot connect to the Docker daemon at unix:///var/run/docker.sock"), false, true, 0},
		{"the socket is missing", refuse("inspect", "failed to connect to the docker API at unix:///var/run/docker.sock: dial unix /var/run/docker.sock: connect: no such file or directory"), false, true, 0},
		{"the restart fails", refuse("restart", "exit status 1"), false, true, 1},
		{"running, then not restarted", func(r *rcRig) {
			// The restart's own check of the state finds it changed.
			r.fd.beforeCmd = func(args []string) {
				if slices.Contains(args, "{{.State.Status}}") {
					r.fd.containerState = "paused"
				}
			}
		}, false, true, 0},
		{"restarted, slow to turn healthy", func(r *rcRig) {
			r.s.cfg.HealthTimeout, r.s.probe = 10*time.Millisecond, alwaysUnhealthy()
		}, true, true, 1},
	} {
		t.Run(tc.what, func(t *testing.T) {
			r := newRCRig(t)
			tc.set(r)
			r.reset()
			dropped, err := r.s.DropPendingJoins(jobs.ContextWithJobID(t.Context(), "job-1036"))
			if dropped != tc.dropped || (r.keep(err) != nil) != tc.wantErr {
				t.Errorf("dropped %t, %v; want %t, an error %t", dropped, err, tc.dropped, tc.wantErr)
			}
			if n := r.count("restart"); n != tc.restarts || r.count("stop")+r.count("rm")+r.count("run")+r.count("start") != 0 {
				t.Errorf("docker calls %v, want %d restart and no other change", r.fd.cmdNames(), tc.restarts)
			}
			recs := r.restartRecords()
			if len(recs) != tc.restarts {
				t.Fatalf("%d restart records, want %d: %v", len(recs), tc.restarts, recs)
			}
			for _, rec := range recs {
				if rec["msg"] != "restarting the private network's coordinator to drop its unfinished joins" ||
					rec["reason"] != "an account's access ended" || rec["job_id"] != "job-1036" || rec["component"] != "mesh" {
					t.Errorf("the restart record is %v", rec)
				}
			}
		})
	}
	t.Run("the sign-in's restart logs as before", func(t *testing.T) {
		r := newRCRig(t)
		if err := r.s.RestartForSignIn(t.Context()); err != nil {
			t.Fatal(err)
		}
		recs := r.restartRecords()
		if len(recs) != 1 || recs[0]["reason"] != "sign-in not live" || recs[0]["started_at"] == "" ||
			recs[0]["msg"] != "restarting the private network's coordinator to read its changed configuration" {
			t.Errorf("records %v", recs)
		}
	})
	t.Run("not managed here", func(t *testing.T) {
		if dropped, err := NewNoopSupervisor().DropPendingJoins(context.Background()); dropped || err == nil {
			t.Errorf("dropped %t, %v; want false and an error", dropped, err)
		}
	})
}
