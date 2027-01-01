// Package catalogsync holds the effective app catalog and the rules for
// replacing it.
//
// ADR-0006 Decision 6 states resolution once: the effective catalog is the
// most recent VERIFIED fetch, or the embedded floor if no fetch has ever
// succeeded. Not a union, not a merge — a union would make "which tile is
// live" depend on two sources with no obvious precedence.
//
// Everything here is deliberately offline. Fetching is a separate concern; this
// package decides whether a bundle that has already been obtained is allowed to
// become the catalog, and makes the replacement survivable across a crash.
package catalogsync

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/geekdojo/rasputin-control-plane/tileschema"
)

// Verifier checks a detached signature over a bundle file. It exists as an
// interface so this package's rules can be tested without crypto, and so the
// one production implementation can be the shared artifactsig — bound to the
// CATALOG purpose, never a generic "is this signed" check.
type Verifier interface {
	VerifyForPurpose(artifactPath, sigPath string) error
}

const (
	bundleName  = "catalog-%d.json"
	sigSuffix   = ".sig"
	pointerName = "current"
	dirName     = "catalog"
	// pendingName holds the catalog versions whose runner-pool versions are
	// not yet recorded, one number a line. Only numbers: a version's tiles
	// are always re-read from its re-verified bundle file, never from here.
	pendingName = "runner-pool-pending"

	// The catalog is not secret, but it is api-owned state and nothing else
	// on the box reads it. 0700/0600 keeps the blast radius of a compromised
	// unprivileged process to what it already had, and costs nothing.
	dirPerm  = 0o700
	filePerm = 0o600
)

// RunnerPoolVersion is one Available runner-pool tile as a catalog put into
// effect carried it (geekdojo/geekdojo-brain#1228): the tile, the compose an
// install of it stores (BundleTile.Compose), the catalog's version and the
// tile's signed RunnerPool block.
type RunnerPoolVersion struct {
	TileID         string
	Compose        string
	CatalogVersion int
	RunnerPool     tileschema.RunnerPool
}

// BindingRecorder records runner-pool versions: that a compose was a signed
// runner-pool tile's, in a catalog this control plane put into effect. It is
// the only writer of that record (runnerpools.Store). A failure is its own to
// log; the store keeps the versions pending and carries on.
type BindingRecorder interface {
	RecordRunnerPoolVersions(ctx context.Context, vs []RunnerPoolVersion) error
}

// recordBound bounds one recorder call: a local database write, so the bound
// only marks a hung one dead (ARCH-FACTS, clarified 2026-11-14).
const recordBound = 5 * time.Second

// Store is the live catalog and the state directory behind it.
type Store struct {
	mu      sync.RWMutex
	current tileschema.Bundle
	// fetched is false while the floor is in effect. The UI needs to
	// distinguish "no fetch has succeeded yet" from "fetched and it happens to
	// match" — otherwise a cluster that has never reached the internet looks
	// identical to one that is up to date (#163's failure mode).
	fetched bool

	floor    tileschema.Bundle
	dir      string
	verify   Verifier
	lastErr  error
	lastNote string

	// rejected is the per-tile refusals from the catalog CURRENTLY in effect
	// (ADR-0006 Decision 7, #162). Held rather than only logged because a
	// catalog that quietly loses tiles is a worse failure than one that fails
	// loudly: the operator's symptom is an app that simply is not there, with
	// nothing to search for. While the floor is in effect it holds only the
	// floor's reserved-id refusals (rejectReserved): the floor is otherwise
	// validated strictly, so it cannot have any other.
	rejected []tileschema.TileRejection

	// rec records the runner-pool versions of every catalog put into effect.
	rec BindingRecorder
	// recordMu serializes recorder calls, and is held across each one's
	// snapshot of the pending set, the call and the update after it, so two
	// facts never lose a pending version between them (F-1228-26). It is
	// never held together with mu, so catalog readers never wait on a
	// record; pendMu, the inner lock, guards pending itself for readers.
	recordMu sync.Mutex
	pendMu   sync.Mutex
	// pending is each catalog version whose runner-pool versions a record
	// failed to save, by version. Its numbers are kept on disk in
	// pendingName.
	pending map[int][]RunnerPoolVersion
}

// New builds the store, adopting any previously verified bundle from disk.
//
// A persisted bundle is RE-VERIFIED on load rather than trusted because it is
// on our disk. The signature travels with it precisely so that trust does not
// have to be re-established by provenance, and re-checking costs milliseconds
// once per boot. A persisted bundle that fails falls back to the floor loudly
// rather than refusing to start — a cluster with a corrupt cache should still
// serve apps.
//
// rec is required: every catalog New and Apply put into effect has its
// runner-pool versions recorded through it, before any install can read the
// catalog's tiles (geekdojo/geekdojo-brain#1228). A failed record never fails
// New: the versions stay pending, in memory and by number on disk, and are
// recorded again on the next fact (a restart, a newer catalog, or a deploy of
// the tile), never on a timer.
func New(stateDir string, v Verifier, floor tileschema.Bundle, rec BindingRecorder) (*Store, error) {
	if v == nil {
		return nil, errors.New("catalogsync: a verifier is required; there is no unverified mode")
	}
	if rec == nil {
		return nil, errors.New("catalogsync: a runner-pool recorder is required; every catalog put into effect is recorded")
	}
	if err := floor.Validate(); err != nil {
		return nil, fmt.Errorf("catalogsync: the embedded floor is not a valid bundle: %w", err)
	}
	floor, floorRejected := rejectReserved(floor, nil)
	for _, r := range floorRejected {
		log.Printf("catalog: embedded floor v%d tile %q refused, serving the rest: %s", floor.Version, r.ID, r.Reason)
	}
	s := &Store{
		current:  floor,
		floor:    floor,
		dir:      filepath.Join(stateDir, dirName),
		verify:   v,
		rejected: floorRejected,
		rec:      rec,
		pending:  map[int][]RunnerPoolVersion{},
	}
	if err := os.MkdirAll(s.dir, dirPerm); err != nil {
		return nil, fmt.Errorf("catalogsync: %w", err)
	}

	b, rejected, err := s.loadPersisted()
	switch {
	case err != nil:
		s.lastNote = "using the embedded floor: " + err.Error()
	case b.Version > floor.Version:
		s.current, s.fetched, s.rejected = b, true, rejected
		for _, r := range rejected {
			log.Printf("catalog: cached v%d tile %q refused, serving the rest: %s", b.Version, r.ID, r.Reason)
		}
	default:
		// A persisted bundle no newer than the floor means the image was
		// updated past it. The floor wins; the stale file is left for the next
		// successful fetch to supersede rather than deleted on a guess.
		s.lastNote = fmt.Sprintf("embedded floor v%d supersedes the cached catalog v%d", floor.Version, b.Version)
	}

	// The catalog in effect, and every version still pending from an earlier
	// run, are recorded now, before anything can install from them. A failed
	// record is the recorder's to log, and the versions stay pending (F-1228-23).
	add := map[int][]RunnerPoolVersion{floor.Version: runnerPoolVersions(floor)}
	if s.fetched {
		add[s.current.Version] = runnerPoolVersions(s.current)
	}
	for _, pv := range s.readPending() {
		if _, ok := add[pv]; ok {
			continue
		}
		pb, err := s.loadVersion(pv)
		if err != nil {
			log.Printf("catalog: runner-pool pending catalog v%d dropped: %v", pv, err)
			continue
		}
		add[pv] = runnerPoolVersions(pb)
	}
	_ = s.record(add) // a failure keeps add pending; the recorder logged it
	return s, nil
}

// runnerPoolVersions is every Available runner-pool tile in b, with the
// compose an install stores (BundleTile.Compose: Tile.ComposeYAML is empty in
// a bundle, F-1228-24).
func runnerPoolVersions(b tileschema.Bundle) []RunnerPoolVersion {
	var out []RunnerPoolVersion
	for _, bt := range b.Tiles {
		if bt.Tile.Available() && bt.Tile.RunnerPool != nil {
			out = append(out, RunnerPoolVersion{TileID: bt.Tile.ID, Compose: bt.Compose, CatalogVersion: b.Version, RunnerPool: *bt.Tile.RunnerPool})
		}
	}
	return out
}

// record records add's versions together with every pending one, in one
// recorder call. Success clears what it recorded from the pending set; a
// failure adds add's versions to it, so a newer catalog never drops an older
// pending version. With nothing pending and nothing in add there is no call.
// The pending file follows the set.
func (s *Store) record(add map[int][]RunnerPoolVersion) error {
	s.recordMu.Lock()
	defer s.recordMu.Unlock()

	s.pendMu.Lock()
	batch := map[int][]RunnerPoolVersion{}
	for v, vs := range s.pending {
		batch[v] = vs
	}
	for v, vs := range add {
		if len(vs) > 0 {
			batch[v] = vs
		}
	}
	s.pendMu.Unlock()
	if len(batch) == 0 {
		return nil
	}
	var all []RunnerPoolVersion
	for _, v := range slices.Sorted(maps.Keys(batch)) {
		all = append(all, batch[v]...)
	}
	ctx, cancel := context.WithTimeout(context.Background(), recordBound)
	err := s.rec.RecordRunnerPoolVersions(ctx, all)
	cancel()

	s.pendMu.Lock()
	defer s.pendMu.Unlock()
	if err == nil {
		for v := range batch {
			delete(s.pending, v)
		}
	} else {
		for v, vs := range batch {
			s.pending[v] = vs
		}
	}
	s.writePending()
	return err
}

// writePending writes the pending set's version numbers, or removes the file
// when the set is empty. A failure is one log line: the in-memory set still
// refuses and retries, and only a restart would lose it. pendMu is held.
func (s *Store) writePending() {
	path := filepath.Join(s.dir, pendingName)
	if len(s.pending) == 0 {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			log.Printf("catalog: could not remove %s: %v", path, err)
		}
		return
	}
	var b strings.Builder
	for _, v := range slices.Sorted(maps.Keys(s.pending)) {
		b.WriteString(strconv.Itoa(v) + "\n")
	}
	if err := writeSyncRename(path, []byte(b.String())); err != nil {
		log.Printf("catalog: could not write %s: %v", path, err)
	}
}

// readPending reads the pending file's version numbers. An absent file is an
// empty set; an empty, malformed or unreadable one is logged in one line and
// read as empty, so it never stops the api (F-1228-27).
func (s *Store) readPending() []int {
	path := filepath.Join(s.dir, pendingName)
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		log.Printf("catalog: %s is unreadable, read as empty: %v", path, err)
		return nil
	}
	lines := strings.Fields(string(raw))
	if len(lines) == 0 {
		log.Printf("catalog: %s is empty, read as empty", path)
		return nil
	}
	var out []int
	for _, l := range lines {
		v, err := strconv.Atoi(l)
		if err != nil || v < 1 {
			log.Printf("catalog: %s is malformed, read as empty: line %q is not a catalog version", path, l)
			return nil
		}
		out = append(out, v)
	}
	return out
}

// RetryPending records the pending set again when any pending version holds
// tileID: the deploy of that tile's app is a fact to try on. Otherwise it
// returns at once, with no recorder call. A failure is the recorder's to log.
func (s *Store) RetryPending(ctx context.Context, tileID string) {
	if len(s.PendingVersions(tileID)) == 0 {
		return
	}
	_ = s.record(nil) // a failure keeps the set pending; the recorder logged it
}

// PendingVersions is every pending runner-pool version of tileID.
func (s *Store) PendingVersions(tileID string) []RunnerPoolVersion {
	s.pendMu.Lock()
	defer s.pendMu.Unlock()
	var out []RunnerPoolVersion
	for _, v := range slices.Sorted(maps.Keys(s.pending)) {
		for _, pv := range s.pending[v] {
			if pv.TileID == tileID {
				out = append(out, pv)
			}
		}
	}
	return out
}

// rejectReserved moves every tile whose id is a label the sign-in doors
// reserve (proto.IsReservedLabel) out of b and into rejected
// (geekdojo/geekdojo-brain#983). A tile's id is its default app name, so a
// signin tile would install at the app door's own name. It runs on every load
// a cluster makes, the floor, a fetch and the persisted bundle, so the
// refusal is reported through Rejected() and the per-tile log line like any
// other. b's tile slice is copied, never edited in place.
func rejectReserved(b tileschema.Bundle, rejected []tileschema.TileRejection) (tileschema.Bundle, []tileschema.TileRejection) {
	kept := make([]tileschema.BundleTile, 0, len(b.Tiles))
	for _, bt := range b.Tiles {
		if proto.IsReservedLabel(bt.Tile.ID) {
			rejected = append(rejected, tileschema.TileRejection{
				ID:     bt.Tile.ID,
				Reason: fmt.Sprintf("Tile id %s is kept for the cluster's sign-in addresses.", bt.Tile.ID),
			})
			continue
		}
		kept = append(kept, bt)
	}
	b.Tiles = kept
	return b, rejected
}

// Current returns the effective catalog.
func (s *Store) Current() tileschema.Bundle {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.current
}

// Get returns one tile from the catalog in effect, with its compose attached.
//
// This is the lookup /api/catalog/{id} performs and the one the backup
// fan-out joins installed apps against — the SAME lookup, deliberately. The
// 2026-09-03 e3bench run had the fan-out reading the tile set embedded in the
// binary while /api/catalog served a verified v17 whose tiles carried the
// volume classifications the fan-out needed; the two disagreed, and a
// `critical` volume vanished from a manifest stamped complete. A lookup that
// lives here cannot be wired to the wrong object.
func (s *Store) Get(id string) (tileschema.Tile, bool) {
	t, _, ok := s.GetVersioned(id)
	return t, ok
}

// GetVersioned is Get plus the version of the catalog the tile was read from,
// both taken under one lock.
//
// An app records which catalog its compose came from (#409), and reading the
// tile and then State() separately would let a bundle Apply land between the
// two — stamping a compose with the version of a catalog that did not supply
// it. The pair has to be read together or the record is a guess.
func (s *Store) GetVersioned(id string) (tileschema.Tile, int, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, bt := range s.current.Tiles {
		if bt.Tile.ID == id {
			t := bt.Tile
			t.ComposeYAML = bt.Compose
			return t, s.current.Version, true
		}
	}
	return tileschema.Tile{}, 0, false
}

// Source names the catalog in effect for a record that has to say which one
// answered: "v17 (verified fetch)" while a fetched bundle is live, or
// "v14 (embedded floor — no verified catalog has been fetched)" before one is.
//
// The provenance travels with the version on purpose. A backup manifest that
// says a tile "declares no volumes" is read weeks later, and whether that was
// the published catalog or the floor a fresh cluster boots on is the
// difference between "the tile needs classifying" and "this cluster has never
// reached the catalog".
func (s *Store) Source() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.fetched {
		return fmt.Sprintf("v%d (verified fetch)", s.current.Version)
	}
	return fmt.Sprintf("v%d (embedded floor — no verified catalog has been fetched)", s.current.Version)
}

// State reports what the operator needs to answer "which catalog am I on, and
// is that because a fetch worked or because nothing ever has".
func (s *Store) State() (version int, fromFetch bool, note string) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	n := s.lastNote
	if s.lastErr != nil {
		n = s.lastErr.Error()
	}
	return s.current.Version, s.fetched, n
}

// Apply verifies a downloaded bundle and, if it supersedes the current one,
// makes it the catalog and persists it.
//
// Every refusal leaves the current catalog untouched — that is the whole
// contract. A cluster that rejects an update keeps serving the last good
// catalog rather than falling to empty, because an empty catalog is
// indistinguishable to a user from a broken product.
func (s *Store) Apply(bundlePath, sigPath string) error {
	// Verify BEFORE reading the content into anything that parses it
	// (Decision 4). The signature is checked against the catalog purpose, so a
	// release leaf — equally valid, equally chained to our root — is refused.
	if err := s.verify.VerifyForPurpose(bundlePath, sigPath); err != nil {
		return s.fail(fmt.Errorf("signature: %w", err))
	}
	raw, err := os.ReadFile(bundlePath)
	if err != nil {
		return s.fail(err)
	}
	// Tolerant here, strict for the floor and the publisher: a tile this build
	// cannot accept costs that tile, not the catalog (Decision 7, #162). The
	// bundle still fails whole if its envelope is untrustworthy or if EVERY
	// tile is refused.
	b, rejected, err := tileschema.ParseFetchedBundle(raw)
	if err != nil {
		return s.fail(err)
	}
	b, rejected = rejectReserved(b, rejected)

	s.mu.Lock()
	have := s.current.Version
	s.mu.Unlock()

	// Decision 5. A validly-signed OLD bundle is a rollback to image digests
	// with known CVEs, and a signature check cannot tell that from an update.
	if !b.SupersedesVersion(have) {
		return s.fail(fmt.Errorf("catalog v%d does not supersede the v%d already in effect", b.Version, have))
	}

	// Record this catalog's runner-pool versions, with any still pending,
	// before it can go into effect (geekdojo/geekdojo-brain#1228). A failure
	// never stops the catalog: the recorder logged it, the versions stay
	// pending, and lastErr and State() are untouched (F-1228-23).
	_ = s.record(map[int][]RunnerPoolVersion{b.Version: runnerPoolVersions(b)})

	sig, err := os.ReadFile(sigPath)
	if err != nil {
		return s.fail(err)
	}
	// `raw`, deliberately — the bytes as published, NOT a re-marshalling of the
	// filtered corpus. The detached signature covers exactly these bytes, so
	// writing the survivors instead would produce a pair that fails its own
	// re-verification on the next boot and drop the cluster to the floor. The
	// filtering is a decision this reader makes about content it keeps intact.
	if err := s.persist(b.Version, raw, sig); err != nil {
		return s.fail(err)
	}

	if len(rejected) > 0 {
		// Once per adopt, not once per poll: the poller re-reads the same
		// bundle every 24h and a line per tile per day would bury it.
		for _, r := range rejected {
			log.Printf("catalog: v%d tile %q refused, serving the rest: %s", b.Version, r.ID, r.Reason)
		}
	}

	s.mu.Lock()
	s.current, s.fetched, s.lastErr = b, true, nil
	s.rejected = rejected
	s.lastNote = ""
	s.mu.Unlock()
	return nil
}

// Rejected returns the per-tile refusals behind the catalog in effect.
func (s *Store) Rejected() []tileschema.TileRejection {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.rejected) == 0 {
		return nil
	}
	out := make([]tileschema.TileRejection, len(s.rejected))
	copy(out, s.rejected)
	return out
}

func (s *Store) fail(err error) error {
	s.mu.Lock()
	s.lastErr = err
	s.mu.Unlock()
	return err
}

// persist writes the pair, then flips a pointer file.
//
// Two renames are not atomic TOGETHER, so a crash between them could leave a
// bundle paired with the previous signature — which would then fail
// verification on the next boot and silently drop the cluster to the floor.
// Writing version-suffixed files and renaming a single small pointer LAST
// makes the switch one atomic operation: until the pointer moves, the old pair
// is still what loads.
func (s *Store) persist(version int, bundle, sig []byte) error {
	base := fmt.Sprintf(bundleName, version)
	if err := writeSync(filepath.Join(s.dir, base), bundle); err != nil {
		return err
	}
	if err := writeSync(filepath.Join(s.dir, base+sigSuffix), sig); err != nil {
		return err
	}
	return writeSyncRename(filepath.Join(s.dir, pointerName), []byte(strconv.Itoa(version)+"\n"))
}

func (s *Store) loadPersisted() (tileschema.Bundle, []tileschema.TileRejection, error) {
	ptr, err := os.ReadFile(filepath.Join(s.dir, pointerName))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return tileschema.Bundle{}, nil, errors.New("no catalog has been fetched yet")
		}
		return tileschema.Bundle{}, nil, err
	}
	version, err := strconv.Atoi(strings.TrimSpace(string(ptr)))
	if err != nil {
		return tileschema.Bundle{}, nil, fmt.Errorf("unreadable catalog pointer: %w", err)
	}
	return s.loadBundle(version)
}

// loadVersion is a retained catalog version's bundle, re-verified and parsed
// exactly as loadPersisted reads the one in effect: the only source a pending
// version's tiles are read from.
func (s *Store) loadVersion(version int) (tileschema.Bundle, error) {
	b, _, err := s.loadBundle(version)
	return b, err
}

// loadBundle reads catalog-<version>.json: verified first, then parsed
// tolerantly, with the reserved ids refused, and its claimed version checked.
func (s *Store) loadBundle(version int) (tileschema.Bundle, []tileschema.TileRejection, error) {
	base := filepath.Join(s.dir, fmt.Sprintf(bundleName, version))
	if err := s.verify.VerifyForPurpose(base, base+sigSuffix); err != nil {
		return tileschema.Bundle{}, nil, fmt.Errorf("cached catalog v%d failed verification: %w", version, err)
	}
	raw, err := os.ReadFile(base)
	if err != nil {
		return tileschema.Bundle{}, nil, err
	}
	// Same disposition as Apply, and it must be: this re-parses the very bytes
	// Apply adopted, so a stricter reading here would make a cluster lose
	// tiles across a reboot with nothing having been published.
	b, rejected, err := tileschema.ParseFetchedBundle(raw)
	if err != nil {
		return tileschema.Bundle{}, nil, fmt.Errorf("cached catalog v%d: %w", version, err)
	}
	b, rejected = rejectReserved(b, rejected)
	if b.Version != version {
		return tileschema.Bundle{}, nil, fmt.Errorf("cached catalog claims v%d but the pointer says v%d", b.Version, version)
	}
	return b, rejected, nil
}

// writeSync writes and fsyncs. The Sync matters: without it the rename below
// can be durable while the bytes it points at are not, which on a power cut
// leaves a pointer to a truncated bundle — the exact state the pointer scheme
// exists to prevent.
//
// Close is checked on every path, including the error paths. On a filesystem
// that reports write errors late, Close is where a failed write surfaces, and
// discarding it turns a lost catalog into a silent success.
func writeSync(path string, data []byte) (err error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, filePerm)
	if err != nil {
		return err
	}
	defer func() {
		cerr := f.Close()
		if err == nil {
			err = cerr
		}
	}()
	if _, err = f.Write(data); err != nil {
		return err
	}
	return f.Sync()
}

// writeSyncRename writes to a sibling temp file and renames over the target,
// which is atomic within a directory on every filesystem we run on.
func writeSyncRename(path string, data []byte) error {
	tmp := path + ".tmp"
	if err := writeSync(tmp, data); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		// Report the rename failure, but say so if the temp file also could
		// not be cleaned up — a stray .tmp is harmless, silently swallowing
		// the reason a directory is unwritable is not.
		if rmErr := os.Remove(tmp); rmErr != nil {
			return fmt.Errorf("rename %s: %w (and the temp file could not be removed: %v)", path, err, rmErr)
		}
		return err
	}
	return nil
}

// marshal renders a bundle the way the publisher does. Used by tests and by
// any caller that needs the canonical bytes.
func marshal(b tileschema.Bundle) ([]byte, error) {
	tileschema.SortTiles(b.Tiles)
	return json.MarshalIndent(b, "", "  ")
}
