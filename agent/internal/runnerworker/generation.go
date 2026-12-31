package runnerworker

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/geekdojo/rasputin-control-plane/agent/internal/atrest"
	"github.com/geekdojo/rasputin-control-plane/proto"
)

// Reservation is the highest reservation this node has seen: the
// generation, the pool and attempt it was issued for, and whether its worker
// was started (geekdojo/geekdojo-brain#1219). The zero value is a node that
// has seen none. A record from the release before Started existed reads as
// not started, and the previous release reads a record that has it: its
// decode ignores the field.
type Reservation struct {
	PoolID     string `json:"poolId"`
	Generation uint64 `json:"generation"`
	AttemptID  string `json:"attemptId"`
	Started    bool   `json:"started,omitempty"`
}

// holds reports whether the record is s's reservation.
func (r Reservation) holds(s proto.RunnerWorkerScope) bool {
	return r.Generation == s.Generation && r.PoolID == s.PoolID && r.AttemptID == s.AttemptID
}

// reservationFile is the record's name in the store's directory.
const reservationFile = "reservation.json"

// FileGenerationStore keeps the Reservation in one file under dir, written
// through atrest (0600 in a 0700 directory). It is the model layer: it reads
// and writes, and decides nothing. The composition root puts dir under the
// agent's persistent state directory, so the fence survives a reboot.
type FileGenerationStore struct {
	dir string
}

// NewFileGenerationStore is the store in dir.
func NewFileGenerationStore(dir string) *FileGenerationStore {
	return &FileGenerationStore{dir: dir}
}

// Load reads the record. No file is the zero Reservation; a file that cannot
// be read or parsed is an error, never zero, so a damaged record cannot
// reopen the fence.
func (s *FileGenerationStore) Load() (Reservation, error) {
	b, err := os.ReadFile(filepath.Join(s.dir, reservationFile))
	if errors.Is(err, fs.ErrNotExist) {
		return Reservation{}, nil
	}
	if err != nil {
		return Reservation{}, fmt.Errorf("runnerworker: read reservation record: %w", err)
	}
	var r Reservation
	if err := json.Unmarshal(b, &r); err != nil {
		return Reservation{}, fmt.Errorf("runnerworker: parse reservation record: %w", err)
	}
	return r, nil
}

// Save replaces the record atomically.
func (s *FileGenerationStore) Save(r Reservation) error {
	if err := atrest.EnsureSecretDir(s.dir); err != nil {
		return fmt.Errorf("runnerworker: reservation dir: %w", err)
	}
	b, err := json.Marshal(r)
	if err != nil {
		return fmt.Errorf("runnerworker: encode reservation record: %w", err)
	}
	if err := atrest.WriteSecretFile(filepath.Join(s.dir, reservationFile), b); err != nil {
		return fmt.Errorf("runnerworker: write reservation record: %w", err)
	}
	return nil
}
