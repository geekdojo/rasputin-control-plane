package storage

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"

	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/secretstore/sealrotate"
)

// The copies taken before an OS update (geekdojo/geekdojo-brain#800, #1008).
//
// A store binary may not open data a newer release wrote, and an identity
// service upgrade migrates its database forward, so an update that moves
// either forward is one-way. Before node.update installs on the control
// plane, a copier takes a cold copy of the service's data and publishes it at
// one path. A fallback to the slot the update left puts that copy back (#801
// for the store, Identity 5.6 for the identity data). The previous copy is
// only ever replaced by a complete new one: the new copy is staged beside it
// and renamed over it once the service has started again and answered ready.
// The copy lives until the api commits the update that took it: RetireCopy
// deletes it then, so a fallback after the commit finds no copy and the
// rollback gate refuses rather than putting old data back (#873).
//
// One core serves both services; a preUpdateInstance holds what differs:
// the service's readiness and version, its layout, its log fields and its
// sentences.

// UpdateLock is the capture lock as the pre-update copy takes it (ARCH-ISP):
// sealrotate.Gate, whose refusals name the OS update.
type UpdateLock interface {
	// AcquireForUpdate waits for the lock and takes it for jobID, or refuses
	// with an error whose text is a sentence, or returns ctx's error.
	AcquireForUpdate(ctx context.Context, jobID string) error
	// Release frees the lock when jobID holds it; it is idempotent.
	Release(jobID string)
}

// FreeSpace reads the bytes free to the api on the filesystem holding dir:
// FreeBytes.
type FreeSpace func(dir string) (uint64, error)

// PreUpdateCopierDeps is everything the secret store's PreUpdateCopier
// needs. NewPreUpdateCopier refuses a nil or empty one.
type PreUpdateCopierDeps struct {
	// Store is the running store, quiescing for an OS update.
	Store SecretStore
	Lock  UpdateLock
	// DataDir is the store's data directory; CopyPath is where the copy is
	// published.
	DataDir  string
	CopyPath string
	// Free reads the free space where the copy is staged.
	Free FreeSpace
	Log  *slog.Logger
}

// IdentitySource is the identity service as its pre-update copy uses it
// (ARCH-ISP): coldcopy.Control.
type IdentitySource interface {
	coldSource
	// Readiness is "" when the service can be copied, else the sentence that
	// says why not; an error is readiness that could not be read.
	Readiness(ctx context.Context) (notReady string, err error)
	// Version is the version marker's value, "" when there is no marker; an
	// error is a marker that could not be read.
	Version(ctx context.Context) (string, error)
}

// IdentityPreUpdateDeps is everything the identity data's PreUpdateCopier
// needs. NewIdentityPreUpdateCopier refuses a nil or empty one.
type IdentityPreUpdateDeps struct {
	Source IdentitySource
	Lock   UpdateLock
	// DataDir is PostgreSQL's data directory; CopyPath is where the copy is
	// published.
	DataDir  string
	CopyPath string
	// AsidePath is where the OS's identity rollback gate sets the live data
	// aside when it puts a pre-update copy back (geekdojo/geekdojo-brain#1009).
	// RetireCopy deletes it with the copy, so it lives until the next update
	// commits.
	AsidePath string
	Free      FreeSpace
	Log       *slog.Logger
}

// MeshSource is the private network coordinator as its pre-update copy uses
// it (ARCH-ISP, geekdojo/geekdojo-brain#1037): mesh.DockerSupervisor.
type MeshSource interface {
	coldSource
	// Readiness is "" when the coordinator can be copied, else the sentence
	// that says why not; an error is readiness that could not be read.
	Readiness(ctx context.Context) (notReady string, err error)
}

// MeshPreUpdateDeps is everything the coordinator data's PreUpdateCopier
// needs. NewMeshPreUpdateCopier refuses a nil or empty one.
type MeshPreUpdateDeps struct {
	Source MeshSource
	Lock   UpdateLock
	// DataDir is the coordinator's data directory; CopyPath is where the copy
	// is published.
	DataDir  string
	CopyPath string
	// AsidePath is where the mesh data gate sets the live data aside when it
	// puts a pre-update copy back; RetireCopy deletes it with the copy.
	AsidePath string
	// MarkerPath is the data's version marker, which the gate writes; the
	// copy refuses an update while it is absent.
	MarkerPath string
	Free       FreeSpace
	Log        *slog.Logger
}

// preUpdateInstance is what one service's copy holds beside the core.
type preUpdateInstance struct {
	// component and event are the log fields; what names the data in log
	// messages and the job feed; noun names the service in coldCopy's lines.
	component, event, what, noun string
	src                          coldSource
	readiness                    func(ctx context.Context) (string, error)
	version                      func(ctx context.Context) (string, error)
	// versionRequired refuses an empty version; layout lays the data out.
	versionRequired bool
	// retireEvent is the copy's retirement event; "" uses event, as the
	// store's and the identity copier's always have.
	retireEvent string
	layout      func(version string) coldLayout
	refusals    preUpdateRefusals
	// aside names the set-aside copy's retirement in the log: its event and
	// its three messages. Empty for the store's copier, which has no aside.
	aside retireNames
}

// preUpdateRefusals are one instance's sentences. Each opens with the
// sentence every refusal of that instance shares, and carries no path,
// vendor or engine text (ERR-MESSAGE); the cause goes to the job feed and
// the log.
type preUpdateRefusals struct {
	lockWait, readinessUnknown, versionUnknown, spaceUnknown, prepare, stop, copy, start, ready, publish error
	notReady                                                                                             func(clause string) error
	spaceShort                                                                                           func(free, need, size uint64) error
}

// PreUpdateCopier copies a service's data before an OS update of its host.
type PreUpdateCopier struct {
	inst     preUpdateInstance
	lock     UpdateLock
	dataDir  string
	copyPath string
	// asidePath is the identity copier's set-aside copy, retired with the
	// copy; "" for the store's copier, which has none.
	asidePath string
	free      FreeSpace
	log       *slog.Logger
}

// NewPreUpdateCopier checks d and returns the secret store's copier. It does
// no I/O.
func NewPreUpdateCopier(d PreUpdateCopierDeps) (*PreUpdateCopier, error) {
	if d.Store == nil {
		return nil, errors.New("storage: NewPreUpdateCopier: Deps.Store is nil")
	}
	inst := preUpdateInstance{
		component: "secretstore", event: "secretstore.preupdate_copy", what: "secret store", noun: storeCopyNoun,
		src: d.Store, readiness: d.Store.Readiness, version: d.Store.Version,
		versionRequired: true, layout: storeCopyLayout, refusals: storeRefusals,
	}
	return newPreUpdateCopier("NewPreUpdateCopier", inst, d.Lock, d.DataDir, d.CopyPath, d.Free, d.Log)
}

// NewIdentityPreUpdateCopier checks d and returns the identity data's
// copier (geekdojo/geekdojo-brain#1008). It does no I/O.
func NewIdentityPreUpdateCopier(d IdentityPreUpdateDeps) (*PreUpdateCopier, error) {
	if d.Source == nil {
		return nil, errors.New("storage: NewIdentityPreUpdateCopier: Deps.Source is nil")
	}
	inst := preUpdateInstance{
		component: "identity", event: "identity.preupdate_copy", what: "sign-in data", noun: identityCopyNoun,
		src: d.Source, readiness: d.Source.Readiness, version: d.Source.Version,
		layout: identityCopyLayout, refusals: identityRefusals,
		aside: retireNames{
			event:   "identity.aside_retire",
			retired: "set-aside sign-in data retired; the update committed",
			absent:  "no set-aside sign-in data to retire; the update committed",
			failed:  "set-aside sign-in data not retired after the update committed",
		},
	}
	if strings.TrimSpace(d.AsidePath) == "" {
		return nil, errors.New("storage: NewIdentityPreUpdateCopier: Deps.AsidePath is empty")
	}
	c, err := newPreUpdateCopier("NewIdentityPreUpdateCopier", inst, d.Lock, d.DataDir, d.CopyPath, d.Free, d.Log)
	if err != nil {
		return nil, err
	}
	c.asidePath = d.AsidePath
	return c, nil
}

// NewMeshPreUpdateCopier checks d and returns the private network
// coordinator data's copier (geekdojo/geekdojo-brain#1037). Its version is
// the data's marker, required. It does no I/O.
func NewMeshPreUpdateCopier(d MeshPreUpdateDeps) (*PreUpdateCopier, error) {
	if d.Source == nil {
		return nil, errors.New("storage: NewMeshPreUpdateCopier: Deps.Source is nil")
	}
	switch {
	case strings.TrimSpace(d.AsidePath) == "":
		return nil, errors.New("storage: NewMeshPreUpdateCopier: Deps.AsidePath is empty")
	case strings.TrimSpace(d.MarkerPath) == "":
		return nil, errors.New("storage: NewMeshPreUpdateCopier: Deps.MarkerPath is empty")
	}
	marker := d.MarkerPath
	inst := preUpdateInstance{
		component: "mesh", event: "mesh.preupdate_copy", what: "private network data", noun: meshCopyNoun,
		src: d.Source, readiness: d.Source.Readiness,
		version:         func(context.Context) (string, error) { return readMeshMarker(marker) },
		versionRequired: true, layout: meshCopyLayout, refusals: meshRefusals,
		aside: retireNames{
			event:   "mesh.aside_retire",
			retired: "set-aside private network data retired; the update committed",
			absent:  "no set-aside private network data to retire; the update committed",
			failed:  "set-aside private network data not retired after the update committed",
		},
	}
	inst.retireEvent = "mesh.preupdate_retire"
	c, err := newPreUpdateCopier("NewMeshPreUpdateCopier", inst, d.Lock, d.DataDir, d.CopyPath, d.Free, d.Log)
	if err != nil {
		return nil, err
	}
	c.asidePath = d.AsidePath
	return c, nil
}

func newPreUpdateCopier(ctor string, inst preUpdateInstance, lock UpdateLock, dataDir, copyPath string, free FreeSpace, log *slog.Logger) (*PreUpdateCopier, error) {
	missing := ""
	switch {
	case lock == nil:
		missing = "Lock is nil"
	case strings.TrimSpace(dataDir) == "":
		missing = "DataDir is empty"
	case strings.TrimSpace(copyPath) == "":
		missing = "CopyPath is empty"
	case free == nil:
		missing = "Free is nil"
	case log == nil:
		missing = "Log is nil"
	}
	if missing != "" {
		return nil, fmt.Errorf("storage: %s: Deps.%s", ctor, missing)
	}
	return &PreUpdateCopier{inst: inst, lock: lock, dataDir: dataDir, copyPath: copyPath, free: free, log: log}, nil
}

// preUpdateCopyResult is a copy step's result: counts and the version,
// nothing from the data.
type preUpdateCopyResult struct {
	Copied    bool   `json:"copied"`
	Version   string `json:"version"`
	Files     int    `json:"files"`
	Dirs      int    `json:"dirs,omitempty"`
	SizeBytes uint64 `json:"sizeBytes"`
}

// The store's refusals.
var storeRefusals = preUpdateRefusals{
	lockWait:         sentenceError(sealrotate.UpdateCopyRefused + " The update waited for a backup or a seal-key rotation to finish and ran out of time."),
	readinessUnknown: sentenceError(sealrotate.UpdateCopyRefused + " The store's readiness could not be read; run the update again once the store is ready."),
	versionUnknown:   sentenceError(sealrotate.UpdateCopyRefused + " The store's version could not be read; run the update again once the store is ready."),
	spaceUnknown:     sentenceError(sealrotate.UpdateCopyRefused + " The free space for the copy could not be read; the api log names the cause."),
	prepare:          sentenceError(sealrotate.UpdateCopyRefused + " The copy's file could not be prepared; the api log names the cause."),
	stop:             sentenceError(sealrotate.UpdateCopyRefused + " The store could not be stopped for its copy; it was started again, and the job feed names the cause."),
	copy:             sentenceError(sealrotate.UpdateCopyRefused + " The store's data could not be copied; the store was started again, and the job feed names the cause."),
	start:            sentenceError(sealrotate.UpdateCopyRefused + " The store did not come back after its copy; its own unit keeps restarting it, and the secret store alert says when it is back."),
	ready:            sentenceError(sealrotate.UpdateCopyRefused + " The store did not come back after its copy; its own unit keeps restarting it, and the secret store alert says when it is back."),
	publish:          sentenceError(sealrotate.UpdateCopyRefused + " The copy could not be saved; the job feed names the cause."),
	notReady:         updateStoreNotReady,
	spaceShort: func(free, need, size uint64) error {
		return spaceShortSentence(sealrotate.UpdateCopyRefused, "the secret store's copy", free, need, size)
	},
}

// The store's refusals, by the names its tests use.
var (
	errUpdateLockWait         = storeRefusals.lockWait
	errUpdateReadinessUnknown = storeRefusals.readinessUnknown
	errUpdateVersionUnknown   = storeRefusals.versionUnknown
	errUpdatePrepareFailed    = storeRefusals.prepare
	errUpdateStopFailed       = storeRefusals.stop
	errUpdateCopyFailed       = storeRefusals.copy
	errUpdateStartFailed      = storeRefusals.start
	errUpdatePublishFailed    = storeRefusals.publish
)

// updateStoreNotReady is the refusal for a store whose readiness names a
// state.
func updateStoreNotReady(clause string) error {
	return sentenceError(sealrotate.UpdateCopyRefused + " The secret store " + clause + "; run the update again once it is ready.")
}

// IdentityUpdateCopyRefused opens every sentence that refuses an OS update
// because the identity data could not be copied first.
const IdentityUpdateCopyRefused = "Sign-in data could not be copied before this OS update, so the update was refused and nothing was installed."

// identityCopyNoun is the identity service's name in coldCopy's job-feed
// lines. It never names the vendor.
const identityCopyNoun = "sign-in service"

// The identity data's refusals.
var identityRefusals = preUpdateRefusals{
	lockWait:         sentenceError(IdentityUpdateCopyRefused + " The update waited for a backup or a seal-key rotation to finish and ran out of time."),
	readinessUnknown: sentenceError(IdentityUpdateCopyRefused + " Whether sign-in is ready could not be read; run the update again once sign-in is ready."),
	versionUnknown:   sentenceError(IdentityUpdateCopyRefused + " The sign-in service's version could not be read; the api log names the cause."),
	spaceUnknown:     sentenceError(IdentityUpdateCopyRefused + " The free space for the copy could not be read; the api log names the cause."),
	prepare:          sentenceError(IdentityUpdateCopyRefused + " The copy's file could not be prepared; the api log names the cause."),
	stop:             sentenceError(IdentityUpdateCopyRefused + " The sign-in service could not be stopped for its copy; it was started again, and the job feed names the cause."),
	copy:             sentenceError(IdentityUpdateCopyRefused + " The sign-in data could not be copied; the sign-in service was started again, and the job feed names the cause."),
	start:            sentenceError(IdentityUpdateCopyRefused + " The sign-in service did not start again after its copy; its own unit keeps restarting it, and the sign-in alert says when it is back."),
	ready:            sentenceError(IdentityUpdateCopyRefused + " The sign-in service did not answer ready after its copy; the sign-in alert says when it is back."),
	publish:          sentenceError(IdentityUpdateCopyRefused + " The copy could not be saved; the job feed names the cause."),
	notReady: func(clause string) error {
		return sentenceError(IdentityUpdateCopyRefused + " " + clause + " Run the update again once sign-in is ready.")
	},
	spaceShort: func(free, need, size uint64) error {
		return spaceShortSentence(IdentityUpdateCopyRefused, "the sign-in data's copy", free, need, size)
	},
}

// MeshUpdateCopyRefused opens every sentence that refuses an OS update
// because the private network coordinator's data could not be copied first.
const MeshUpdateCopyRefused = "Private network data could not be copied before this OS update, so the update was refused and nothing was installed."

// meshCopyNoun is the coordinator's name in coldCopy's job-feed lines. It
// never names the vendor.
const meshCopyNoun = "private network coordinator"

// The coordinator data's refusals.
var meshRefusals = preUpdateRefusals{
	lockWait:         sentenceError(MeshUpdateCopyRefused + " The update waited for a backup or a seal-key rotation to finish and ran out of time."),
	readinessUnknown: sentenceError(MeshUpdateCopyRefused + " Whether the private network is ready could not be read; run the update again once it is ready."),
	versionUnknown:   sentenceError(MeshUpdateCopyRefused + " The private network data's version is not recorded yet; run the update again once the private network has started."),
	spaceUnknown:     sentenceError(MeshUpdateCopyRefused + " The free space for the copy could not be read; the api log names the cause."),
	prepare:          sentenceError(MeshUpdateCopyRefused + " The copy's file could not be prepared; the api log names the cause."),
	stop:             sentenceError(MeshUpdateCopyRefused + " The private network coordinator could not be stopped for its copy; it was started again, and the job feed names the cause."),
	copy:             sentenceError(MeshUpdateCopyRefused + " The private network data could not be copied; the coordinator was started again, and the job feed names the cause."),
	start:            sentenceError(MeshUpdateCopyRefused + " The private network coordinator did not start again after its copy and stays stopped until the api restarts; the job feed names the cause."),
	ready:            sentenceError(MeshUpdateCopyRefused + " The private network coordinator did not answer healthy after its copy; if it is down, nothing starts it again until the api restarts. The job feed names the cause."),
	publish:          sentenceError(MeshUpdateCopyRefused + " The copy could not be saved; the job feed names the cause."),
	notReady: func(clause string) error {
		return sentenceError(MeshUpdateCopyRefused + " " + clause + " Run the update again once the private network is ready.")
	},
	spaceShort: func(free, need, size uint64) error {
		return spaceShortSentence(MeshUpdateCopyRefused, "the private network data's copy", free, need, size)
	},
}

// spaceShortSentence is a refusal for a disk too full for the copy.
func spaceShortSentence(prefix, copyNoun string, free, need, size uint64) error {
	return sentenceError(fmt.Sprintf("%s This control plane has %s free, and %s needs %s (%s of data plus a reserve of %s); free some space and run the update again.",
		prefix, humanBytes(free), copyNoun, humanBytes(need), humanBytes(size), humanBytes(StagingReserveBytes)))
}

// CopyBeforeUpdate takes the capture lock for sc's job, checks the service
// is ready, reads its version and checks the free space, takes the cold copy,
// and publishes it once the service is ready again, all under one quiesce.
// It fails closed: any refusal leaves the previous copy byte-identical and no
// staged file behind, the lock and the quiesce are released on every path,
// and the core starts a service it stopped.
func (c *PreUpdateCopier) CopyBeforeUpdate(sc *jobs.StepCtx) (json.RawMessage, error) {
	ctx := jobs.ContextWithJobID(sc.Ctx, sc.JobID)
	r := c.inst.refusals
	if err := c.lock.AcquireForUpdate(sc.Ctx, sc.JobID); err != nil {
		if sc.Ctx.Err() != nil {
			return nil, c.refuse(ctx, sc, "lock", err, r.lockWait)
		}
		return nil, c.refuse(ctx, sc, "lock", err, err)
	}
	defer c.lock.Release(sc.JobID)

	notReady, err := c.inst.readiness(sc.Ctx)
	if err != nil {
		return nil, c.refuse(ctx, sc, "readiness", err, r.readinessUnknown)
	}
	if notReady != "" {
		return nil, c.refuse(ctx, sc, "readiness", errors.New("the service is not ready"), r.notReady(notReady))
	}
	version, err := c.inst.version(sc.Ctx)
	if err == nil && ((c.inst.versionRequired && strings.TrimSpace(version) == "") || len(version) > storeCaptureVersionLimit) {
		err = fmt.Errorf("the service reported an unusable version of %d byte(s)", len(version))
	}
	if err != nil {
		return nil, c.refuse(ctx, sc, "version", err, r.versionUnknown)
	}
	if err := c.checkSpace(ctx, sc); err != nil {
		return nil, err
	}

	partial := c.copyPath + ".partial"
	// stageColdCopy creates its file exclusively, so a leftover from a
	// crashed copy would block every later one.
	if err := os.Remove(partial); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, c.refuse(ctx, sc, "prepare", err, r.prepare)
	}
	release := c.inst.src.Quiesce(sc.JobID)
	defer release()
	n, stage, err := coldCopyHeld(sc, c.inst.src, partial, c.inst.noun, func(dst string) (coldCopyCount, error) {
		return stageColdCopy(dst, c.dataDir, c.inst.layout(version))
	})
	switch stage {
	case coldCopyStop:
		return nil, c.refuse(ctx, sc, string(stage), err, r.stop)
	case coldCopyCopy:
		return nil, c.refuse(ctx, sc, string(stage), err, r.copy)
	case coldCopyStart:
		return nil, c.refuse(ctx, sc, string(stage), err, r.start)
	case coldCopyReady:
		return nil, c.refuse(ctx, sc, string(stage), err, r.ready)
	}
	if err := publishCopy(partial, c.copyPath); err != nil {
		_ = os.Remove(partial)
		sc.Log("error", fmt.Sprintf("saving the %s's copy failed: %v", c.inst.what, err))
		return nil, c.refuse(ctx, sc, "publish", err, r.publish)
	}
	c.log.LogAttrs(ctx, slog.LevelInfo, c.inst.what+" copied before an OS update",
		slog.String("component", c.inst.component), slog.String("event", c.inst.event),
		slog.String("outcome", "copied"), slog.String("version", version), slog.Int("files", n.files),
		slog.Int("dirs", n.dirs), slog.Int64("bytes", n.size), slog.String("job_id", sc.JobID))
	sc.Log("info", fmt.Sprintf("%s copied before the update: version %s, %d file(s) (%s)", c.inst.what, versionText(version), n.files, humanBytes(byteCount(n.size))))
	return json.Marshal(preUpdateCopyResult{Copied: true, Version: version, Files: n.files, Dirs: n.dirs, SizeBytes: byteCount(n.size)})
}

// versionText is a version for the job feed; an identity copy with no
// version marker says so.
func versionText(v string) string {
	if v == "" {
		return "not recorded"
	}
	return v
}

// checkSpace refuses a copy that would take the copy's filesystem below
// StagingReserveBytes, the line where the metrics store stops writing: the
// data directory's size plus the reserve must be free.
func (c *PreUpdateCopier) checkSpace(ctx context.Context, sc *jobs.StepCtx) error {
	size, err := DirBytes(c.dataDir)
	if err != nil {
		return c.refuse(ctx, sc, "space", err, c.inst.refusals.spaceUnknown)
	}
	free, err := c.free(filepath.Dir(c.copyPath))
	if err != nil {
		return c.refuse(ctx, sc, "space", err, c.inst.refusals.spaceUnknown)
	}
	need := size + StagingReserveBytes
	if need < size || free < need {
		return c.refuse(ctx, sc, "space", fmt.Errorf("%d byte(s) free, %d needed", free, need),
			c.inst.refusals.spaceShort(free, need, size))
	}
	return nil
}

// refuse logs a refusal at stage at ERROR, with its cause, and returns the
// sentence the job records.
func (c *PreUpdateCopier) refuse(ctx context.Context, sc *jobs.StepCtx, stage string, cause, sentence error) error {
	c.log.LogAttrs(ctx, slog.LevelError, c.inst.what+" not copied before an OS update; the update was refused",
		slog.String("component", c.inst.component), slog.String("event", c.inst.event),
		slog.String("outcome", "refused"), slog.String("stage", stage), slog.String("job_id", sc.JobID),
		slog.String("err", cause.Error()))
	return sentence
}

// publishCopy renames the staged copy, already synced, over the published
// one and syncs the directory, so the published path holds the old copy or
// the new one and never a part.
func publishCopy(partial, published string) error {
	if err := os.Rename(partial, published); err != nil {
		return err
	}
	return syncDir(filepath.Dir(published))
}

// RetireCopy deletes the published copy once the api has committed the
// update that took it (#873), and syncs the directory so the deletion
// survives a power cut. The identity copier then deletes the set-aside copy
// the OS's rollback gate left when it put a copy back
// (geekdojo/geekdojo-brain#1009): it holds the data from before that
// fallback, people since removed and credentials since changed among it, and
// the commit is the only point that retires it. A file that is already gone
// is retired: a repeat call, or an update with nothing to copy or no
// fallback behind it. A failure is logged at ERROR and returned, and never
// stops the other file's retirement; it leaves the file where it was until
// the next commit retires it.
func (c *PreUpdateCopier) RetireCopy(ctx context.Context, jobID string) error {
	ctx = jobs.ContextWithJobID(ctx, jobID)
	event := c.inst.retireEvent
	if event == "" {
		event = c.inst.event
	}
	err := c.retireFile(ctx, jobID, c.copyPath, retireNames{
		event:   event,
		retired: c.inst.what + "'s pre-update copy retired; the update committed",
		absent:  "no " + c.inst.what + " pre-update copy to retire; the update committed",
		failed:  c.inst.what + "'s pre-update copy not retired after the update committed",
	})
	if c.asidePath == "" {
		return err
	}
	names := c.inst.aside
	names.attrs = []slog.Attr{slog.String("cause", "commit")}
	aerr := c.retireFile(ctx, jobID, c.asidePath, names)
	return errors.Join(err, aerr)
}

// retireNames is one retired file's log event, messages and extra fields.
type retireNames struct {
	event, retired, absent, failed string
	attrs                          []slog.Attr
}

// retireFile removes path and syncs its directory, logging retired or
// absent at INFO, or retire_failed at ERROR with the stage and cause, which
// it returns.
func (c *PreUpdateCopier) retireFile(ctx context.Context, jobID, path string, n retireNames) error {
	log := func(level slog.Level, msg, outcome string, more ...slog.Attr) {
		attrs := append([]slog.Attr{slog.String("component", c.inst.component), slog.String("event", n.event),
			slog.String("outcome", outcome)}, n.attrs...)
		attrs = append(attrs, more...)
		c.log.LogAttrs(ctx, level, msg, append(attrs, slog.String("job_id", jobID))...)
	}
	failed := func(stage string, cause error) error {
		log(slog.LevelError, n.failed, "retire_failed", slog.String("stage", stage), slog.String("err", cause.Error()))
		return fmt.Errorf("storage: retire %s (%s): %w", filepath.Base(path), stage, cause)
	}
	err := os.Remove(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		log(slog.LevelInfo, n.absent, "absent")
		return nil
	case err != nil:
		return failed("remove", err)
	}
	if err := syncDir(filepath.Dir(path)); err != nil {
		return failed("sync", err)
	}
	log(slog.LevelInfo, n.retired, "retired")
	return nil
}
