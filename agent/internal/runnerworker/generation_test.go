package runnerworker

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/proto"
)

// TC-1217-22: the store round-trips, survives a fresh instance, refuses a
// corrupt record, and keeps it owner-only.
func TestFileGenerationStore(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "runner-worker")
	s := NewFileGenerationStore(dir)
	if r, err := s.Load(); err != nil || !reflect.DeepEqual(r, Reservation{}) {
		t.Fatalf("empty Load = %+v, %v", r, err)
	}
	want := Reservation{PoolID: tPool, Generation: 7, AttemptID: tAttempt, Owned: []OwnedAttempt{{
		Scope: proto.RunnerWorkerScope{PoolID: tPool, Generation: 6, AttemptID: tOther}, CorrelationID: "c", ContainerID: tWorker,
		Started: true, Exit: &proto.RunnerWorkerExit{ExitCode: 2}, Quarantined: true}}}
	if err := s.Save(want); err != nil {
		t.Fatal(err)
	}
	if r, err := s.Load(); err != nil || !reflect.DeepEqual(r, want) {
		t.Fatalf("Load = %+v, %v", r, err)
	}
	if r, err := NewFileGenerationStore(dir).Load(); err != nil || !reflect.DeepEqual(r, want) {
		t.Fatalf("fresh instance Load = %+v, %v", r, err)
	}
	fi, err := os.Stat(filepath.Join(dir, reservationFile))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("file mode %v, %v", fi.Mode(), err)
	}
	di, err := os.Stat(dir)
	if err != nil || di.Mode().Perm() != 0o700 {
		t.Fatalf("dir mode %v, %v", di.Mode(), err)
	}
	if err := os.WriteFile(filepath.Join(dir, reservationFile), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if r, err := s.Load(); err == nil {
		t.Fatalf("corrupt Load = %+v, want an error", r)
	}
}

func TestFileGenerationStoreFailures(t *testing.T) {
	// A record that is a directory cannot be read.
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, reservationFile), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := NewFileGenerationStore(dir).Load(); err == nil {
		t.Error("Load of a directory succeeded")
	}
	if err := NewFileGenerationStore(dir).Save(Reservation{Generation: 1}); err == nil {
		t.Error("Save over a directory succeeded")
	}
	// A store dir under a file cannot be made.
	f := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(f, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := NewFileGenerationStore(filepath.Join(f, "sub")).Save(Reservation{Generation: 1}); err == nil {
		t.Error("Save under a file succeeded")
	}
}
