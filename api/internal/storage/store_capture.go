package storage

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/tlsca"
	"github.com/geekdojo/rasputin-control-plane/backupxfer/fsat"
)

// The secret store in the identity archive (geekdojo/geekdojo-brain#765,
// ADR-0010 S15 parts 1, 3 and 6).
//
// # The capture
//
// Step 3b, snapshot_store, runs straight after the database snapshot and
// inside the capture lock the run already holds (#830): readiness, the seal
// fragment's key id, the store's version, then quiesce, stop, a cold copy of
// the data directory into one staged tar, start, and a wait for the store to
// answer 200 before the quiesce is released. The staged tar holds the data
// and the version member only (F-765-04): the seal files and the store CA are
// read live at assemble, still under the lock, so no self-contained,
// decryptable copy of the store ever sits in the staging root.
//
// # Why one tar and not a staged directory
//
// CleanStaging, the sweep every terminal path and every run's start rely on,
// removes only regular files directly under the staging root. A staged
// directory would outlive a crash.

// Archive paths of the store's members.
const (
	storeDataArchivePrefix   = "store/data/"
	storeSealKeyArchivePath  = "store/seal-key"
	storeSealHCLArchivePath  = "store/seal.hcl"
	storeVersionArchivePath  = "store/openbao-version"
	storeCAKeyArchivePath    = "trust/" + tlsca.StoreKeyFile
	storeCACertArchivePath   = "trust/" + tlsca.StoreCertFile
	storeUnitArchivePrefix   = "store/"
	storeSealKeyFileName     = "seal-key"
	storeSealFragmentName    = "seal.hcl"
	storeCaptureStagingKind  = "store"
	storeAppliedMarkerName   = "applied"
	storeCaptureStepName     = "snapshot_store"
	storeCaptureStepTimeout  = 20 * time.Minute
	storeCaptureVersionLimit = 256
)

// The member notes the manifest and the restore report carry.
const (
	storeDataNote    = "the secret store's data, a cold copy taken with the store stopped — every secret the cluster's apps were given"
	storeSealKeyNote = "the secret store's seal key — without it the restored store data cannot be unsealed"
	storeSealHCLNote = "the secret store's seal fragment — it names the seal key's id, which the restored store unseals under"
	storeVersionNote = "the secret store release that wrote the data, so a restore can refuse data a newer release wrote"
	storeCAKeyNote   = "the secret store CA's PRIVATE key — the store trusts only leaves it issued, so the api's login works again after a restore"
	storeCACertNote  = "the secret store CA certificate"
)

// SecretStore is what the backup asks of the running secret store
// (ARCH-ISP). main's storeBackupControl implements it over the readiness
// monitor, the store client, the seal files and systemctl.
type SecretStore interface {
	// Readiness reports whether the store can be captured: "" when it is
	// ready, else the clause after "The secret store" that says why not.
	Readiness(ctx context.Context) (notReady string, err error)
	// SealKeyID is the key id the seal fragment names; it refuses a fragment
	// that is not Clean.
	SealKeyID() (string, error)
	// Version is the running store's release, from sys/health.
	Version(ctx context.Context) (string, error)
	// Stop stops the store and Start starts it again; ctx carries the job id
	// (jobs.ContextWithJobID) for their log records.
	Stop(ctx context.Context) error
	Start(ctx context.Context) error
	// WaitReady returns once the store answers 200 unsealed, or its bound's
	// error.
	WaitReady(ctx context.Context) error
	// Quiesce holds the store quiesced for the backup jobID, so a watcher
	// reads "paused for a backup", not "unreachable", until release.
	Quiesce(jobID string) (release func())
}

// runStoreCaptureResult is snapshot_store's result: counts, the version and
// the key id, and nothing key-shaped.
type runStoreCaptureResult struct {
	StagingName string `json:"stagingName"`
	Files       int    `json:"files"`
	SizeBytes   uint64 `json:"sizeBytes"`
	Version     string `json:"version"`
	KeyID       string `json:"keyId"`
}

// The capture's refusals. Each is a sentence the job records and the
// job-failed alert carries; the cause goes to the job feed, never a path or
// the store's own text into the sentence (ERR-MESSAGE).
const (
	errStoreCaptureNoArchive      = "so this backup captured nothing and wrote nothing: an archive without the secret store cannot be restored."
	errStoreReadinessUnknown      = sentenceError("The secret store's readiness could not be read, " + errStoreCaptureNoArchive + " Run the backup again once the store is ready.")
	errStoreSealUnknown           = sentenceError("The secret store's seal key id could not be read, " + errStoreCaptureNoArchive + " The api log names the defect.")
	errStoreVersionUnknown        = sentenceError("The secret store's version could not be read, " + errStoreCaptureNoArchive + " Run the backup again once the store is ready.")
	errStoreStopFailed            = sentenceError("The secret store could not be stopped for its copy, " + errStoreCaptureNoArchive + " The store was started again; the job feed names the cause.")
	errStoreCopyFailed            = sentenceError("The secret store's data could not be copied, " + errStoreCaptureNoArchive + " The store was started again; the job feed names the cause.")
	errStoreStartFailed           = sentenceError("The secret store did not come back after its copy, so this backup wrote nothing. The store's own unit keeps restarting it, and the secret store alert says when it is back.")
	errStoreCaptureMissing        = sentenceError("This backup has no copy of the secret store, so it wrote nothing: an archive without the secret store cannot be restored. Run the backup again.")
	errStoreCaptureKeyIDChanged   = sentenceError("The secret store's seal key changed between its copy and the archive, so this backup wrote nothing. Run the backup again.")
	errStoreCaptureNotConfigured  = sentenceError("This api captures the secret store but knows no store data directory, so this backup wrote nothing. The api's configuration names it.")
	errStoreCaptureSealUnreadable = sentenceError("The secret store's seal files could not be read for the archive, so this backup wrote nothing. The api log names the defect.")
	errStoreCaptureStoreCAMissing = sentenceError("The secret store CA could not be read for the archive, so this backup wrote nothing. The api log names the defect.")
)

// storeNotReady is the refusal for a store whose readiness names a state.
func storeNotReady(clause string) error {
	return sentenceError("The secret store " + clause + ", " + errStoreCaptureNoArchive + " Run the backup again once the store is ready.")
}

// runSnapshotStore is step 3b. It fails closed: every refusal before the
// stop leaves the store alone, and every failure after it starts the store
// again and releases the quiesce (S15 part 3).
func runSnapshotStore(cfg RunConfig) jobs.DoFn {
	return func(sc *jobs.StepCtx) (json.RawMessage, error) {
		tgt, err := priorRunTarget(sc)
		if err != nil {
			return nil, err
		}
		// The database snapshot comes first (S15 part 2): an entry the store
		// holds is written before the row that names it, so a row in the
		// snapshot always has its entry in the copy taken after it.
		var snap runSnapshotResult
		if err := priorResult(sc, "snapshot_db", &snap); err != nil {
			return nil, err
		}
		if strings.TrimSpace(cfg.Sources.StoreDataDir) == "" {
			return nil, errStoreCaptureNotConfigured
		}
		st := cfg.SecretStore
		notReady, err := st.Readiness(sc.Ctx)
		if err != nil {
			sc.Log("error", fmt.Sprintf("secret store readiness unreadable: %v", err))
			return nil, errStoreReadinessUnknown
		}
		if notReady != "" {
			return nil, storeNotReady(notReady)
		}
		keyID, err := st.SealKeyID()
		if err != nil {
			sc.Log("error", fmt.Sprintf("secret store seal key id unreadable: %v", err))
			return nil, errStoreSealUnknown
		}
		version, err := st.Version(sc.Ctx)
		if err != nil || strings.TrimSpace(version) == "" || len(version) > storeCaptureVersionLimit {
			sc.Log("error", fmt.Sprintf("secret store version unreadable: %v", err))
			return nil, errStoreVersionUnknown
		}
		name := stagingName(tgt.GenerationID, storeCaptureStagingKind)
		dst, err := stagedPath(sc, name)
		if err != nil {
			return nil, err
		}
		// coldCopy has put a failure's cause in the job feed; the stage picks
		// the sentence.
		files, _, size, stage, _ := coldCopy(sc, st, dst, storeCopyNoun, func(dst string) (coldCopyCount, error) {
			return stageColdCopy(dst, cfg.Sources.StoreDataDir, storeCopyLayout(version))
		})
		switch stage {
		case coldCopyStop:
			return nil, errStoreStopFailed
		case coldCopyCopy:
			return nil, errStoreCopyFailed
		case coldCopyStart, coldCopyReady:
			return nil, errStoreStartFailed
		}
		sc.Log("info", fmt.Sprintf("secret store started and ready: version %s, seal key %s", version, keyID))
		return json.Marshal(runStoreCaptureResult{
			StagingName: name, Files: files, SizeBytes: byteCount(size), Version: version, KeyID: keyID,
		})
	}
}

// coldCopyStage is the stage of coldCopy that failed; "" when none did.
type coldCopyStage string

// The stages of coldCopy.
const (
	coldCopyStop  coldCopyStage = "stop"
	coldCopyCopy  coldCopyStage = "copy"
	coldCopyStart coldCopyStage = "start"
	coldCopyReady coldCopyStage = "ready"
)

// coldSource is what coldCopy stops, copies and starts (ARCH-ISP): the
// secret store's control (SecretStore satisfies it) and the identity
// service's (geekdojo/geekdojo-brain#1008).
type coldSource interface {
	// Stop stops the service and Start starts it again; ctx carries the job
	// id (jobs.ContextWithJobID) for their log records.
	Stop(ctx context.Context) error
	Start(ctx context.Context) error
	// WaitReady returns once the service answers ready, or an error.
	WaitReady(ctx context.Context) error
	// Quiesce holds the service quiesced for jobID until release.
	Quiesce(jobID string) (release func())
}

// coldCopyCount is what a stage wrote: data files, directories and the
// bytes copied.
type coldCopyCount struct {
	files, dirs int
	size        int64
}

// coldStageFunc writes the cold copy to dst.
type coldStageFunc func(dst string) (coldCopyCount, error)

// storeCopyNoun is the secret store's name in coldCopy's job-feed lines.
const storeCopyNoun = "secret store"

// coldCopy is the stop-copy-start sequence the backup's snapshot_store and
// the OS update's pre-update copies share (geekdojo/geekdojo-brain#765, #800,
// #1008): quiesce the service for sc's job, then coldCopyHeld. It returns
// the data file count, the directory count and bytes copied, or the stage
// that failed with its cause; each caller maps the stage to its own
// sentence. noun names the service in the job feed.
func coldCopy(sc *jobs.StepCtx, st coldSource, dst, noun string, stage coldStageFunc) (int, int, int64, coldCopyStage, error) {
	release := st.Quiesce(sc.JobID)
	defer release()
	c, failed, err := coldCopyHeld(sc, st, dst, noun, stage)
	return c.files, c.dirs, c.size, failed, err
}

// coldCopyHeld stops the service, writes the cold copy to dst with stage,
// starts it, and waits for it to answer ready, under a quiesce the caller
// holds. It fails closed: a failure after the stop starts the service again
// (once, when the start itself was not what failed), and every failure
// removes dst.
func coldCopyHeld(sc *jobs.StepCtx, st coldSource, dst, noun string, stage coldStageFunc) (coldCopyCount, coldCopyStage, error) {
	ctx := jobs.ContextWithJobID(sc.Ctx, sc.JobID)
	if err := st.Stop(ctx); err != nil {
		sc.Log("error", fmt.Sprintf("stopping the %s failed: %v", noun, err))
		startAfterFailure(ctx, sc, st, noun)
		return coldCopyCount{}, coldCopyStop, err
	}
	sc.Log("info", noun+" stopped for its cold copy")
	c, cerr := stage(dst)
	if cerr != nil {
		_ = os.Remove(dst)
		sc.Log("error", fmt.Sprintf("copying the %s's data failed: %v", noun, cerr))
		startAfterFailure(ctx, sc, st, noun)
		return coldCopyCount{}, coldCopyCopy, cerr
	}
	sc.Log("info", fmt.Sprintf("copied %d %s file(s) (%s)", c.files, noun, humanBytes(byteCount(c.size))))
	if err := st.Start(ctx); err != nil {
		_ = os.Remove(dst)
		sc.Log("error", fmt.Sprintf("starting the %s after its copy failed: %v", noun, err))
		return coldCopyCount{}, coldCopyStart, err
	}
	// The quiesce is held until the service answers ready: the store's
	// unit's READY=1 comes before unseal (T24), and the identity service's
	// comes before /health/ready.
	if err := st.WaitReady(ctx); err != nil {
		_ = os.Remove(dst)
		sc.Log("error", fmt.Sprintf("the %s did not answer ready after its copy: %v", noun, err))
		return coldCopyCount{}, coldCopyReady, err
	}
	return c, "", nil
}

// startAfterFailure starts the service once after a failure that followed
// (or was) the stop. Its own failure is logged and otherwise left to the
// unit's Restart=always: the step already fails with the first error.
func startAfterFailure(ctx context.Context, sc *jobs.StepCtx, st coldSource, noun string) {
	if err := st.Start(ctx); err != nil {
		sc.Log("error", fmt.Sprintf("starting the %s again failed: %v", noun, err))
	}
}

// stageColdCopy writes the cold copy of dataDir in layout to dst, created
// exclusively 0600.
func stageColdCopy(dst, dataDir string, layout coldLayout) (coldCopyCount, error) {
	f, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
	if err != nil {
		return coldCopyCount{}, err
	}
	c, werr := writeColdCopy(f, dataDir, layout)
	if werr == nil {
		werr = f.Sync()
	}
	if cerr := f.Close(); cerr != nil && werr == nil {
		werr = cerr
	}
	return c, werr
}

// coldLayout is how a cold copy lays its data directory out as a tar.
type coldLayout struct {
	// prefix is the data members' directory: store/data or identity/data.
	prefix string
	// keepTree records every directory (TypeDir, the empty ones included)
	// and each entry's own mode bits and numeric owner, as PostgreSQL's data
	// needs to open again. Without it, only regular files are written, each
	// 0600, as the store's copy always was.
	keepTree bool
	// trailer is written after the data, in order; a member with nil bytes
	// is left out.
	trailer []coldMember
}

// coldMember is one member written from bytes.
type coldMember struct {
	name string
	b    []byte
}

// storeCopyLayout is the secret store's copy: store/data/<rel>, regular files
// only, then store/openbao-version holding exactly version.
func storeCopyLayout(version string) coldLayout {
	return coldLayout{prefix: strings.TrimSuffix(storeDataArchivePrefix, "/"),
		trailer: []coldMember{{name: storeVersionArchivePath, b: []byte(version)}}}
}

// Archive paths of the identity copy's members (geekdojo/geekdojo-brain#1008):
// the names #1006 specifies for the archive, so one reader extracts both.
const (
	identityDataArchivePrefix    = "identity/data"
	identityVersionArchivePath   = "identity/keycloak-version"
	identityPGVersionArchivePath = identityDataArchivePrefix + "/PG_VERSION"
	identityCopyVersionByteLimit = storeCaptureVersionLimit
)

// identityCopyLayout is the identity copy: identity/data and identity/data/<rel>
// for every directory and regular file with its mode and owner, then
// identity/keycloak-version when the version marker exists (version not "").
func identityCopyLayout(version string) coldLayout {
	l := coldLayout{prefix: identityDataArchivePrefix, keepTree: true}
	if version != "" {
		l.trailer = []coldMember{{name: identityVersionArchivePath, b: []byte(version)}}
	}
	return l
}

// Archive paths of the private network coordinator's copy
// (geekdojo/geekdojo-brain#1037).
const (
	meshDataArchivePrefix  = "mesh/data"
	meshVersionArchivePath = "mesh/headscale-version"
)

// meshCopyLayout is the coordinator's copy: mesh/data/<rel> for each regular
// file, then mesh/headscale-version holding exactly version.
func meshCopyLayout(version string) coldLayout {
	return coldLayout{prefix: meshDataArchivePrefix,
		trailer: []coldMember{{name: meshVersionArchivePath, b: []byte(version)}}}
}

// writeColdCopy writes dataDir's cold copy to w as a tar in layout, sorted.
// It refuses any file that is neither a directory nor regular, a name a
// restore would refuse, an owner it cannot read (keepTree) and a data
// directory with no file, rather than write a copy that cannot be put back.
func writeColdCopy(w io.Writer, dataDir string, layout coldLayout) (coldCopyCount, error) {
	type entry struct {
		abs, arc string
		info     fs.FileInfo
	}
	var found []entry
	files := 0
	err := filepath.WalkDir(dataDir, func(p string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return werr
		}
		if d.IsDir() && !layout.keepTree {
			return nil
		}
		if !d.IsDir() && !d.Type().IsRegular() {
			return fmt.Errorf("%s is neither a directory nor a regular file, and a cold copy holds no other kind", p)
		}
		rel, err := filepath.Rel(dataDir, p)
		if err != nil {
			return err
		}
		arc := path.Join(layout.prefix, filepath.ToSlash(rel))
		if err := validateRestorePath(arc); err != nil {
			return fmt.Errorf("a restore could not put back %s: %w", p, err)
		}
		info, err := os.Lstat(p)
		if err != nil {
			return err
		}
		if !d.IsDir() {
			files++
		}
		found = append(found, entry{abs: p, arc: arc, info: info})
		return nil
	})
	if err != nil {
		return coldCopyCount{}, err
	}
	if files == 0 {
		return coldCopyCount{}, fmt.Errorf("the data directory %s holds no file", dataDir)
	}
	sort.Slice(found, func(i, j int) bool { return found[i].arc < found[j].arc })
	tw := tar.NewWriter(w)
	now := time.Now().UTC()
	var c coldCopyCount
	for _, e := range found {
		if !layout.keepTree {
			if err := writeTarFile(tw, e.arc, e.abs, e.info.Size(), now); err != nil {
				return coldCopyCount{}, err
			}
			c.files++
			c.size += e.info.Size()
			continue
		}
		uid, gid, ok := fileOwner(e.info)
		if !ok {
			return coldCopyCount{}, fmt.Errorf("the owner of %s could not be read", e.abs)
		}
		hdr := &tar.Header{Name: e.arc, Mode: int64(e.info.Mode().Perm()), Uid: uid, Gid: gid, ModTime: now, Format: tar.FormatPAX}
		if e.info.IsDir() {
			hdr.Typeflag = tar.TypeDir
			if err := tw.WriteHeader(hdr); err != nil {
				return coldCopyCount{}, err
			}
			c.dirs++
			continue
		}
		hdr.Typeflag, hdr.Size = tar.TypeReg, e.info.Size()
		if err := writeTarFileAs(tw, hdr, e.abs); err != nil {
			return coldCopyCount{}, err
		}
		c.files++
		c.size += e.info.Size()
	}
	for _, m := range layout.trailer {
		if err := writeTarBytes(tw, m.name, m.b, now); err != nil {
			return coldCopyCount{}, err
		}
	}
	if err := tw.Close(); err != nil {
		return coldCopyCount{}, err
	}
	return c, nil
}

// captureKind is how assemble reads one staged cold copy: the secret
// store's (#765) or the sign-in data's (geekdojo/geekdojo-brain#1006). One
// reader serves both, so the two captures share the hashing, the shape
// checks and the second pass (ARCH-DRY).
type captureKind struct {
	// noun names the copy in errors: "secret store", "sign-in data".
	noun string
	// dataPrefix is the data members' directory, without its trailing
	// slash: store/data or identity/data.
	dataPrefix string
	// version is the version member's path.
	version string
	// dirs allows TypeDir entries: the data directory itself and every
	// directory under it. Without it, only regular files are members.
	dirs bool
	// keep names the members whose bytes the read returns, each bounded by
	// storeCaptureVersionLimit: the version member and, for the sign-in
	// data, PG_VERSION.
	keep []string
	// missing is the sentence a copy that cannot be read is refused with.
	missing error
}

// The two kinds of staged copy.
var (
	storeCaptureKind = captureKind{
		noun: storeCopyNoun, dataPrefix: strings.TrimSuffix(storeDataArchivePrefix, "/"), version: storeVersionArchivePath,
		missing: errStoreCaptureMissing,
	}
	identityCaptureKind = captureKind{
		noun: "sign-in data", dataPrefix: identityDataArchivePrefix, version: identityVersionArchivePath, dirs: true,
		keep:    []string{identityPGVersionArchivePath, identityVersionArchivePath},
		missing: errIdentityCaptureMissing,
	}
)

// inData reports whether name is the data directory itself (dirs only) or
// a member under it.
func (k captureKind) inData(name string) bool {
	return strings.HasPrefix(name, k.dataPrefix+"/") || (k.dirs && name == k.dataPrefix)
}

// captureMember is one entry of a staged copy, hashed in assemble's first
// pass. A directory has no size and no digest.
type captureMember struct {
	arc    string
	dir    bool
	size   int64
	sha256 string
}

// captureRead is what readCapture found: the members in tar order, and the
// bytes of the members the kind keeps.
type captureRead struct {
	members []captureMember
	kept    map[string][]byte
	// files counts the regular files under the data prefix.
	files int
}

// readCapture hashes every entry of the staged copy at p, refusing anything
// but the kind's data members and its version member: a regular file, or a
// directory under the data prefix when the kind allows directories.
func readCapture(p string, k captureKind) (captureRead, error) {
	f, err := openStaged(p)
	if err != nil {
		return captureRead{}, err
	}
	defer func() { _ = f.Close() }()
	tr := tar.NewReader(f)
	out := captureRead{kept: map[string][]byte{}}
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return captureRead{}, err
		}
		name := hdr.Name
		dir := hdr.Typeflag == tar.TypeDir
		ok := validateRestorePath(name) == nil &&
			((hdr.Typeflag == tar.TypeReg && (name == k.version || k.inData(name))) || (dir && k.dirs && k.inData(name)))
		if !ok {
			return captureRead{}, fmt.Errorf(errCaptureUnexpectedEntry, k.noun, name)
		}
		if dir {
			out.members = append(out.members, captureMember{arc: name, dir: true})
			continue
		}
		var body bytes.Buffer
		var w io.Writer = io.Discard
		keep := slices.Contains(k.keep, name) && hdr.Size <= storeCaptureVersionLimit
		if keep {
			w = &body
		}
		sum, n, err := hashReader(io.TeeReader(tr, w))
		if err != nil {
			return captureRead{}, err
		}
		if n != hdr.Size {
			return captureRead{}, fmt.Errorf("%s: read %d of %d bytes", name, n, hdr.Size)
		}
		if keep {
			out.kept[name] = body.Bytes()
		}
		if name != k.version {
			out.files++
		}
		out.members = append(out.members, captureMember{arc: name, size: n, sha256: sum})
	}
	return out, nil
}

// openStaged opens the staged copy at p: its directory as the root, then
// the copy by its one name, no-follow, taking only a regular file. p is
// stagedPath's join of the checked staging root and a minted name, so the
// split gives back those two parts, and a symlink or anything but a file put
// in the copy's place is refused rather than read.
func openStaged(p string) (*os.File, error) {
	root, err := fsat.OpenRoot(filepath.Dir(p))
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	return fsat.OpenFile(root, filepath.Base(p))
}

// errCaptureUnexpectedEntry is a staged copy holding an entry that is not
// one of its members.
const errCaptureUnexpectedEntry = "the staged %s copy holds %q, which is not one of its members"

// readStoreCapture is readCapture for the secret store's copy, refusing one
// with no data or no version member.
func readStoreCapture(p string) ([]captureMember, error) {
	r, err := readCapture(p, storeCaptureKind)
	if err != nil {
		return nil, err
	}
	if r.files == 0 || !slices.ContainsFunc(r.members, func(m captureMember) bool { return m.arc == storeVersionArchivePath }) {
		return nil, errors.New("the staged secret store copy has no data or no version member")
	}
	return r.members, nil
}

// storeLiveMembers are the seal files and the store CA, read live at
// assemble under the capture lock, in archive order.
func storeLiveMembers(src IdentitySources) []trustFile {
	return []trustFile{
		{abs: filepath.Join(src.SealDir, storeSealKeyFileName), arc: storeSealKeyArchivePath, note: storeSealKeyNote},
		{abs: filepath.Join(src.SealDir, storeSealFragmentName), arc: storeSealHCLArchivePath, note: storeSealHCLNote},
		{abs: filepath.Join(src.TrustDir, tlsca.StoreKeyFile), arc: storeCAKeyArchivePath, note: storeCAKeyNote},
		{abs: filepath.Join(src.TrustDir, tlsca.StoreCertFile), arc: storeCACertArchivePath, note: storeCACertNote},
	}
}

// storeIdentityBytes is the store's share of MeasureIdentitySet: the data
// tree, the seal files and the store CA. Zero when no store data directory
// is configured.
func storeIdentityBytes(src IdentitySources) uint64 {
	if strings.TrimSpace(src.StoreDataDir) == "" {
		return 0
	}
	total := treeBytes(src.StoreDataDir)
	for _, f := range storeLiveMembers(src) {
		if info, err := os.Stat(f.abs); err == nil && info.Mode().IsRegular() {
			total += byteCount(info.Size())
		}
	}
	return total
}

// treeBytes sums the regular files under dir; an unreadable subtree counts
// zero, as MeasureIdentitySet's other terms do. An unreadable dir counts
// zero too: an estimate never fails.
func treeBytes(dir string) uint64 {
	n, _ := DirBytes(dir)
	return n
}

// DirBytes sums the sizes of the regular files under dir. An unreadable
// subtree below dir contributes zero; dir itself being unreadable (missing,
// not permitted) is an error, so a caller that plots the size never shows a
// false 0 (geekdojo/geekdojo-brain#939). It is the measure backup sizing
// uses (treeBytes).
func DirBytes(dir string) (uint64, error) {
	var total uint64
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if p == dir {
				return err
			}
			return nil //nolint:nilerr // an unreadable subtree contributes zero, it does not fail the sum
		}
		if d.IsDir() {
			return nil
		}
		if info, ierr := d.Info(); ierr == nil && info.Mode().IsRegular() {
			total += byteCount(info.Size())
		}
		return nil
	})
	if err != nil {
		return 0, fmt.Errorf("storage: sizing %s: %w", dir, err)
	}
	return total, nil
}
