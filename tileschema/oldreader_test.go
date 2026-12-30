package tileschema

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"slices"
	"testing"
)

// TC-1227-14 (functional, geekdojo/geekdojo-brain#1227): every supported control
// plane in the field refuses a runner-pool tile alone and keeps the rest of its
// catalog.
//
// It runs the REAL published reader, not a copy of its rules: the nested module
// testdata/oldreader requires tileschema v1.9.0, pinned by its go.sum, and
// calls that version's ParseFetchedBundle on a bundle this build marshals. 1.9
// is the contract the oldest supported release (2026.12.1) reads, so this also
// covers a rollback reading a cached bundle. The same bytes then go through
// today's reader, which keeps both tiles.
//
// It has no skip path: a missing go binary, a failed module fetch or a non-zero
// exit fails it. Run it alone with:
//
//	go test ./tileschema -run TestReaderAtV1_9_0
func TestReaderAtV1_9_0RefusesOnlyTheRunnerPoolTile(t *testing.T) {
	ordinary := okBundleTile()
	pool := BundleTile{Tile: rpTile("both"), Compose: rpTile("both").ComposeYAML, Safety: rpFacts()}
	b := okBundle()
	b.SchemaMinor = ContractMinor
	b.Tiles = []BundleTile{pool, ordinary}
	SortTiles(b.Tiles)
	raw := mustJSON(t, b)

	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Fatalf("the go binary is not on PATH, so the v1.9.0 reader cannot run: %v", err)
	}
	cmd := exec.Command(goBin, "run", ".")
	cmd.Dir = "testdata/oldreader"
	cmd.Env = append(os.Environ(), "GOWORK=off", "GOFLAGS=-mod=readonly", "GOTOOLCHAIN=local")
	cmd.Stdin = bytes.NewReader(raw)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("running the v1.9.0 reader failed: %v\n%s", err, stderr.String())
	}

	var old struct {
		Kept     []string        `json:"kept"`
		Rejected []TileRejection `json:"rejected"`
		Err      string          `json:"err"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &old); err != nil {
		t.Fatalf("the v1.9.0 reader printed %q, which is not its result: %v", stdout.String(), err)
	}
	t.Logf("v1.9.0 reader: %s", bytes.TrimSpace(stdout.Bytes()))

	if old.Err != "" {
		t.Fatalf("the v1.9.0 reader refused the whole bundle: %s", old.Err)
	}
	if !slices.Equal(old.Kept, []string{ordinary.Tile.ID}) {
		t.Errorf("the v1.9.0 reader kept %v, want exactly [%s]", old.Kept, ordinary.Tile.ID)
	}
	wantReason := `Requires unknown capability "tile.runner-pool", which this control plane (contract 1.9) does not know: refusing this tile rather than loading it without it.`
	if len(old.Rejected) != 1 || old.Rejected[0].ID != pool.Tile.ID || old.Rejected[0].Reason != wantReason {
		t.Errorf("the v1.9.0 reader rejected %+v, want exactly one rejection of %q with Reason\n%q",
			old.Rejected, pool.Tile.ID, wantReason)
	}

	now, rejected, err := ParseFetchedBundle(raw)
	if err != nil {
		t.Fatalf("today's reader refused the bundle: %v", err)
	}
	var kept []string
	for _, bt := range now.Tiles {
		kept = append(kept, bt.Tile.ID)
	}
	t.Logf("today's reader: kept %v, rejected %+v", kept, rejected)
	if len(rejected) != 0 || !slices.Equal(kept, []string{pool.Tile.ID, ordinary.Tile.ID}) {
		t.Errorf("today's reader kept %v and rejected %+v, want both tiles kept and none rejected", kept, rejected)
	}
}
