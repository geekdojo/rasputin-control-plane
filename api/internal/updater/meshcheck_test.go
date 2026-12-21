package updater

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode"

	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
	"github.com/geekdojo/rasputin-control-plane/proto"
)

// The copy_mesh step and the private network's commit check
// (geekdojo/geekdojo-brain#1037).

// TC-1037-12: copy_mesh after copy_identity and before install, 20 min,
// never retried, not irreversible.
func TestUpdateWorkflow_TC1037_12_CopyMeshAfterCopyIdentity(t *testing.T) {
	wf := UpdateWorkflow(nil, nil, nil, Config{})
	var names []string
	for _, s := range wf.Steps {
		names = append(names, s.Name)
		if s.Name == "copy_mesh" && (s.Retries != 0 || s.Irreversible || s.Timeout != 20*time.Minute) {
			t.Errorf("copy_mesh = %+v, want Retries 0, not Irreversible, 20m", s)
		}
	}
	want := []string{"validate", "precheck", "download", "copy_store", "copy_identity", "copy_mesh", "install", "reboot",
		"wait_online_and_verify_slot", "health_check_and_commit"}
	if !reflect.DeepEqual(names, want) {
		t.Fatalf("steps %v, want %v", names, want)
	}
}

// TC-1037-12: copy_mesh's branches: no copier skips with a reason, the self
// node is copied, another control plane is refused with a sentence, a
// non-control-plane node skips.
func TestCopyMesh_TC1037_12_Branches(t *testing.T) {
	t.Run("no copier skips", func(t *testing.T) {
		r := newSagaRig(t, map[string]proto.NodeRole{sagaSelf: proto.RoleControlPlane}, Config{SelfNodeID: sagaSelf})
		j := r.run(t, sagaSelf)
		if got := r.stepResultMap(t, j.ID, "copy_mesh"); !reflect.DeepEqual(got, map[string]any{"copied": false, "reason": "no self-hosted private network"}) {
			t.Errorf("copy_mesh result %v", got)
		}
		if r.installs.Load() != 1 {
			t.Errorf("installs %d, want 1", r.installs.Load())
		}
	})
	t.Run("self is copied once", func(t *testing.T) {
		cp := &fakeCopier{result: json.RawMessage(`{"copied":true,"files":3}`)}
		r := newSagaRig(t, map[string]proto.NodeRole{sagaSelf: proto.RoleControlPlane}, Config{SelfNodeID: sagaSelf, MeshCopy: cp})
		j := r.run(t, sagaSelf)
		if got := cp.calls(); !reflect.DeepEqual(got, []string{j.ID}) {
			t.Errorf("copier calls %v, want [%s]", got, j.ID)
		}
		if got := r.stepResultMap(t, j.ID, "copy_mesh"); got["copied"] != true {
			t.Errorf("copy_mesh result %v", got)
		}
	})
	t.Run("another control plane refuses", func(t *testing.T) {
		cp := &fakeCopier{}
		r := newSagaRig(t, map[string]proto.NodeRole{sagaSelf: proto.RoleControlPlane, "cp2": proto.RoleControlPlane},
			Config{SelfNodeID: sagaSelf, MeshCopy: cp})
		j := r.run(t, "cp2")
		if j.Error != errMeshHostUnknown.Error() || r.installs.Load() != 0 || len(cp.calls()) != 0 {
			t.Fatalf("job %q, installs %d, copier %v", j.Error, r.installs.Load(), cp.calls())
		}
		checkUpdaterSentence(t, errMeshHostUnknown.Error())
	})
	t.Run("compute skips", func(t *testing.T) {
		cp := &fakeCopier{}
		r := newSagaRig(t, map[string]proto.NodeRole{sagaSelf: proto.RoleControlPlane, "n1": proto.RoleCompute}, Config{SelfNodeID: sagaSelf, MeshCopy: cp})
		j := r.run(t, "n1")
		if got := r.stepResultMap(t, j.ID, "copy_mesh"); !reflect.DeepEqual(got, map[string]any{"copied": false, "reason": "not the private network host"}) {
			t.Errorf("copy_mesh result %v", got)
		}
		if len(cp.calls()) != 0 {
			t.Errorf("copier calls %v", cp.calls())
		}
	})
}

// fakeStart is a MeshStarted whose fact a test sets; set closes changed.
type fakeStart struct {
	mu      sync.Mutex
	started bool
	refusal string
	changed chan struct{}
}

func newFakeStart() *fakeStart { return &fakeStart{changed: make(chan struct{})} }

func (f *fakeStart) StartState() (bool, string, <-chan struct{}) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.started, f.refusal, f.changed
}

func (f *fakeStart) set(started bool, refusal string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.started, f.refusal = started, refusal
	close(f.changed)
	f.changed = make(chan struct{})
}

func newMeshCheck(t *testing.T, m MeshStarted) (*SelfMeshCheck, *recordingRetirer) {
	t.Helper()
	ret := &recordingRetirer{}
	log, _ := logkittest.New()
	c, err := NewSelfMeshCheck(m, ret, log)
	if err != nil {
		t.Fatal(err)
	}
	return c, ret
}

func checkUpdaterSentence(t *testing.T, s string) {
	t.Helper()
	if s == "" || !unicode.IsUpper([]rune(s)[0]) || !strings.HasSuffix(s, ".") {
		t.Errorf("%q does not start with a capital and end with a full stop", s)
	}
	for _, bad := range []string{"headscale", "docker", "/"} {
		if strings.Contains(strings.ToLower(s), bad) {
			t.Errorf("%q names %q", s, bad)
		}
	}
}

// TC-1037-13: the private network's commit check.
func TestSelfMeshCheck_TC1037_13(t *testing.T) {
	bg := context.Background()
	t.Run("started passes and Committed retires", func(t *testing.T) {
		f := newFakeStart()
		f.started = true
		c, ret := newMeshCheck(t, f)
		ok, s, err := c.Pass(bg, bg, "cp", "j1", nil)
		if !ok || s != "" || err != nil {
			t.Fatalf("Pass = %v %q %v", ok, s, err)
		}
		c.Committed(bg, "j1")
		if jobs, _ := ret.calls(); !reflect.DeepEqual(jobs, []string{"j1"}) {
			t.Errorf("retirer calls %v", jobs)
		}
	})
	t.Run("gate refused is false at once with its sentence", func(t *testing.T) {
		f := newFakeStart()
		f.refusal = "The private network's data was last used by a newer coordinator version."
		c, _ := newMeshCheck(t, f)
		window, cancel := context.WithTimeout(bg, time.Hour)
		defer cancel()
		start := time.Now()
		ok, s, err := c.Pass(bg, window, "cp", "j1", nil)
		if ok || s != f.refusal || err != nil || time.Since(start) > time.Second {
			t.Fatalf("Pass = %v %q %v after %s", ok, s, err, time.Since(start))
		}
	})
	t.Run("no start before the window ends", func(t *testing.T) {
		c, _ := newMeshCheck(t, newFakeStart())
		window, cancel := context.WithTimeout(bg, 50*time.Millisecond)
		defer cancel()
		ok, s, err := c.Pass(bg, window, "cp", "j1", nil)
		if ok || s != selfMeshNotStarted || err != nil {
			t.Fatalf("Pass = %v %q %v", ok, s, err)
		}
		checkUpdaterSentence(t, s)
	})
	t.Run("started with the window already expired passes", func(t *testing.T) {
		f := newFakeStart()
		f.started = true
		c, _ := newMeshCheck(t, f)
		window, cancel := context.WithCancel(bg)
		cancel()
		if ok, _, err := c.Pass(bg, window, "cp", "j1", nil); !ok || err != nil {
			t.Fatalf("Pass = %v %v", ok, err)
		}
	})
	t.Run("a start mid-wait wakes Pass", func(t *testing.T) {
		f := newFakeStart()
		c, _ := newMeshCheck(t, f)
		window, cancel := context.WithTimeout(bg, time.Minute)
		defer cancel()
		go func() {
			time.Sleep(30 * time.Millisecond)
			f.set(false, "") // an outcome that is no verdict: Pass waits on
			time.Sleep(30 * time.Millisecond)
			f.set(true, "")
		}()
		start := time.Now()
		ok, _, err := c.Pass(bg, window, "cp", "j1", nil)
		if !ok || err != nil || time.Since(start) > 10*time.Second {
			t.Fatalf("Pass = %v %v after %s", ok, err, time.Since(start))
		}
	})
	t.Run("cancelled ctx with the window derived from it is no verdict", func(t *testing.T) {
		for i := 0; i < 200; i++ {
			ctx, cancel := context.WithCancel(bg)
			window, wcancel := context.WithTimeout(ctx, time.Hour)
			c, _ := newMeshCheck(t, newFakeStart())
			cancel()
			ok, s, err := c.Pass(ctx, window, "cp", "j1", nil)
			wcancel()
			if err == nil || ok || s != "" {
				t.Fatalf("iteration %d: Pass = %v %q %v; want an error and no verdict", i, ok, s, err)
			}
		}
	})
	t.Run("cancelled mid-wait is no verdict", func(t *testing.T) {
		for i := 0; i < 100; i++ {
			ctx, cancel := context.WithCancel(bg)
			window, wcancel := context.WithTimeout(ctx, time.Hour)
			c, _ := newMeshCheck(t, newFakeStart())
			go cancel()
			ok, s, err := c.Pass(ctx, window, "cp", "j1", nil)
			wcancel()
			if err == nil || ok || s != "" {
				t.Fatalf("iteration %d: Pass = %v %q %v; want an error and no verdict", i, ok, s, err)
			}
		}
	})
	t.Run("constructor refuses nil", func(t *testing.T) {
		log, _ := logkittest.New()
		if _, err := NewSelfMeshCheck(nil, &recordingRetirer{}, log); err == nil {
			t.Error("nil mesh accepted")
		}
		if _, err := NewSelfMeshCheck(newFakeStart(), nil, log); err == nil {
			t.Error("nil retirer accepted")
		}
		if _, err := NewSelfMeshCheck(newFakeStart(), &recordingRetirer{}, nil); err == nil {
			t.Error("nil logger accepted")
		}
	})
}

// cancelAfterRead is a ctx whose first Err returns the error read and then
// cancels it: a cancel that lands just after Pass reads ctx.Err.
type cancelAfterRead struct {
	context.Context
	cancel context.CancelFunc
	once   sync.Once
}

func (c *cancelAfterRead) Err() error {
	err := c.Context.Err()
	c.once.Do(c.cancel)
	return err
}

// A cancel between Pass's reads of ctx and the window derived from it is
// ctx's error and no verdict, not the not-started sentence (the race behind
// TestSelfMeshCheck_TC1037_13's cancelled mid-wait case, CI run 50910169623).
func TestSelfMeshCheck_CancelBetweenReadsIsNoVerdict(t *testing.T) {
	inner, cancel := context.WithCancel(context.Background())
	defer cancel()
	ctx := &cancelAfterRead{Context: inner, cancel: cancel}
	window, wcancel := context.WithTimeout(inner, time.Hour)
	defer wcancel()
	c, _ := newMeshCheck(t, newFakeStart())
	ok, s, err := c.Pass(ctx, window, "cp", "j1", nil)
	if !errors.Is(err, context.Canceled) || ok || s != "" {
		t.Fatalf("Pass = %v %q %v; want context.Canceled and no verdict", ok, s, err)
	}
}
