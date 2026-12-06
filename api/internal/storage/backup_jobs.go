package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/apps"
	"github.com/geekdojo/rasputin-control-plane/api/internal/inventory"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/backupxfer"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

// RunJobKind is the workflow kind for design/storage.md §4.1's backup producer:
// a normal saga on the normal job bus, visible in the Tasks feed like every
// other job. Scheduled weekly by default, and submitted on demand by the
// "Back up now" control.
const RunJobKind = "backup.run"

// ReasonScheduled and ReasonManual are §4.1's two producers, recorded on the
// run so an operator looking at a 3 a.m. failure knows which one it was.
const (
	ReasonScheduled = "scheduled"
	ReasonManual    = "manual"
)

// Step timeouts. Each api step's budget is its own work; each agent step's is
// the AGENT's budget from proto plus slack for the round trip and the marshal —
// the api must outwait the agent or it gives up on a handler about to answer.
//
// snapshot and assemble get generous budgets because they are I/O over the
// whole identity set on a machine whose storage may be an SD card.
const (
	runValidateTimeout  = 15 * time.Second
	runPreflightTimeout = proto.BackupPreflightWork + rpcSlack
	runSnapshotTimeout  = 20 * time.Minute
	// runFanOutTimeout bounds the WHOLE app-volume phase, not one volume: each
	// stage RPC is separately bounded at the agent's own budget plus slack, and
	// the phase stops asking for more volumes when what is left of this budget
	// would not cover another one — recording the rest as not captured rather
	// than being cut off mid-copy with an app stopped.
	//
	// Two hours because the phase is serial by design and a `stop`-strategy
	// volume on an SD card is genuinely slow. A cluster whose app data cannot
	// be staged inside two hours has a backup that does not fit its weekly
	// window, and the record of which volumes were dropped is the signal.
	runFanOutTimeout   = runFanOutBudget
	runAssembleTimeout = 20 * time.Minute
	// runFanOutBudget is the same number, named, because the fan-out quotes it
	// back to an operator when it runs out of it.
	runFanOutBudget = 2 * time.Hour
	runSealTimeout  = 20 * time.Minute
	runWriteTimeout = proto.BackupWriteWork + 90*time.Second
	runPruneTimeout = proto.BackupPruneWork + rpcSlack
)

// RunConfig is the environment a backup run executes in.
type RunConfig struct {
	// ClusterID is stamped into the manifest.
	ClusterID string
	// ControlPlaneVersion is this api build's release version, stamped at link
	// time and wired by main. It is recorded in the manifest so a restore
	// can refuse the archive on any other version (#872). Empty refuses every
	// run at step 1: a backup no build could restore is not a backup.
	ControlPlaneVersion string
	// SelfNodeID is the node this api runs on, and step 1 refuses any target
	// that is not on it.
	//
	// Not a tidiness check. A run seals the IDENTITY archive on THIS host and
	// hands the agent a file name to find on ITS host, and the ingest endpoint
	// writes volume members under the mount that agent reports — so both
	// handoffs only exist when the two are the same machine. (App volumes on
	// OTHER nodes travel over the transport and do not need this; the target
	// disk itself still has to be on the controlplane.) And since the staging
	// directory and the mount path arrive in that node's preflight ack,
	// accepting either from a node the api does not share a filesystem with would
	// mean letting a remote party name a directory this process creates files
	// in and sweeps files out of. Refusing at step 1 closes both: the only
	// staging root this api will ever act on comes from the agent running
	// beside it, which is already root on the same box and gains nothing by
	// steering the api.
	//
	// Empty refuses every run rather than defaulting to "trust whoever
	// answers": see runValidate.
	SelfNodeID string
	// Sources says where the §4.5 identity set lives on this controlplane.
	Sources IdentitySources
	// Apps and Tiles are the two halves of §4.5's app-volume enumeration, and
	// there is deliberately no third: the api's `apps` rows say what is
	// installed, on which node, from which tile, and the catalog says what
	// volumes that tile declares and how §4.2 classes each one. See
	// PlanAppVolumes.
	//
	// Both are required. A run that could not enumerate installed apps would
	// write an archive that silently contains no app data — which is exactly
	// the outcome this whole slice exists to make impossible — so step 1
	// refuses rather than proceeding without them.
	Apps  AppLister
	Tiles TileVolumes
	// Inventory is what the fan-out consults when nobody on a node answers a
	// stage request, so the manifest says whether the node was offline or
	// online with an agent that predates the verb
	// (inventory.ExplainNoResponder). Nil reads every silence as offline —
	// the 2026-09-04 e3bench misreport — so main wires it and only the tests
	// that are not about it leave it out.
	Inventory *inventory.Store
	// DB is the live control-plane database, snapshotted with VACUUM INTO by
	// step 3. Never copied as a file — see SnapshotDB.
	DB *sql.DB
	// DBPath is the live database file, used only to SIZE it for the staging
	// guard before the snapshot is taken.
	DBPath string
	// Retain is §4.4's retention when there is no settings store to read one
	// from. Zero means proto.BackupRetainGenerations. With Settings wired the
	// schedule's depth wins: step 1 reads it live, so an operator's change is
	// the next run's policy without an api restart — the cadence already
	// behaves that way (DueFunc) and the two knobs sit beside each other.
	Retain int
	// Settings is where the operator's schedule — cadence AND retention —
	// lives. Nil means Retain (or the default) is the depth.
	Settings ScheduleSettings
	// Jobs is the job ledger, read by step 2 for the manifests earlier runs
	// kept, which is where every captured volume's size on the target is
	// recorded. Nil means no volume has a known size and every one is counted
	// at its class placeholder — documented in target_estimate.go.
	Jobs StepLister
	// Ingest is the endpoint volume members land at — the same *Ingest the
	// HTTP server mounts, so the credentials this run mints are verifiable by
	// exactly the endpoint that receives them — and Router decides, per node,
	// which node-listener URL the agent is handed for it, or refuses the node
	// (TransferRouter). Both required: step 1 refuses a run that
	// could not land a single app volume rather than writing an identity-only
	// generation and recording every volume failed.
	Ingest *backupxfer.Ingest
	Router *TransferRouter
	// Store is the backup ledger, so the write step can record its generation
	// the moment it lands rather than at the end of the saga. Set by
	// RunWorkflow from its own argument — a caller never fills it in.
	Store *Store
	// staging remembers the staging root step 2 was told about, for the ONE
	// consumer that cannot read a step result: the OnTerminal hook, which is
	// handed a job id and a verdict and nothing else. Set by RunWorkflow.
	staging *stagingRootRef
	// generation remembers the generation id step 1 minted, for the same
	// consumer: the terminal hook has to close the ingest generation and
	// remove its partial directory on a run that never reached the write.
	generation *stagingRootRef
	// heldUploadCredential, when set, is handed each upload credential the
	// fan-out mints (fanOutOpts.heldCredential). Unset in production; tests
	// observe that each is destroyed.
	heldUploadCredential func(secret.Value)
	// Restores is the app-volume restore registry (#291 phase 2). Step 1
	// refuses to start a run while a restore holds a session: the run's
	// prune could delete the generation the restore is reading. Nil means
	// no restore surface is wired and nothing is checked.
	Restores *RestoreSessions
	// CaptureLock is the seal-key rotation's backup capture lock
	// (geekdojo/geekdojo-brain#830, AC4). Step 3 acquires it before it
	// captures anything, waiting while a rotation holds it, and step 5
	// releases it once the archive is assembled; the terminal hook releases
	// it on every other path. Nil means no secret store is wired and there
	// is nothing to wait for.
	CaptureLock CaptureLock
	// SecretStore is the running secret store, captured by step 3b
	// (snapshot_store) into a version-3 archive (#765). Nil means no store
	// is requested: there is no store step and the archive is version 2. A
	// run with it wired never writes a version-2 archive.
	SecretStore SecretStore
	// Identity is the running sign-in service, captured by step 3c
	// (snapshot_identity) into the archive's identity/data members
	// (geekdojo/geekdojo-brain#1006). Nil means no sign-in service: there is
	// no step 3c and the archive carries no sign-in data.
	Identity IdentitySource
}

// CaptureLock is the one lock a backup takes around its capture (ARCH-ISP):
// sealrotate.Gate is the implementation main wires.
type CaptureLock interface {
	// Acquire waits for the lock and takes it for jobID, or refuses with an
	// error whose text is a sentence, or returns ctx's error.
	Acquire(ctx context.Context, jobID string) error
	// Release frees the lock when jobID holds it; it is idempotent.
	Release(jobID string)
}

// sentenceError is an error whose text is a sentence a person reads as the
// job's error (ERR-MESSAGE); the string type follows storeaudit's jobError.
type sentenceError string

func (e sentenceError) Error() string { return string(e) }

// errCaptureLockWait is a backup whose wait for a seal-key rotation outlived
// the snapshot step's budget.
const errCaptureLockWait sentenceError = "This backup waited for a seal-key rotation to finish and ran out of time, so it did not capture anything. Run the backup again once the rotation has finished."

// acquireCapture takes cfg.CaptureLock for the job, when one is wired.
func acquireCapture(sc *jobs.StepCtx, cfg RunConfig) error {
	if cfg.CaptureLock == nil {
		return nil
	}
	err := cfg.CaptureLock.Acquire(sc.Ctx, sc.JobID)
	if err != nil && sc.Ctx.Err() != nil {
		return errCaptureLockWait
	}
	return err
}

// releaseCapture frees cfg.CaptureLock for jobID, when one is wired.
func releaseCapture(cfg RunConfig, jobID string) {
	if cfg.CaptureLock != nil {
		cfg.CaptureLock.Release(jobID)
	}
}

// stagingRootRef carries the agent-reported staging root from step 2 to
// finalizeRunRow.
//
// A field on the config rather than a package variable, and written only by
// preflight. It is safe to keep one per workflow because step 1 refuses to
// start a second run while one is in flight, so there is never a second run
// whose root this could be confused with — the same argument the blanket sweep
// in finalizeRunRow already rests on.
type stagingRootRef struct {
	mu   sync.Mutex
	root string
}

func (r *stagingRootRef) set(dir string) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.root = dir
}

func (r *stagingRootRef) get() string {
	if r == nil {
		return ""
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.root
}

// storeStagingBytes is the staged store copy's size for the staging guard:
// the live data directory, when a store is captured, else zero.
func (c RunConfig) storeStagingBytes() uint64 {
	if c.SecretStore == nil || strings.TrimSpace(c.Sources.StoreDataDir) == "" {
		return 0
	}
	return treeBytes(c.Sources.StoreDataDir)
}

// identityStagingBytes is the staged sign-in data copy's size for the
// staging guard: the live data directory, when the sign-in data is captured,
// else zero (F-1006-05).
func (c RunConfig) identityStagingBytes() uint64 {
	if c.Identity == nil {
		return 0
	}
	return identityDataBytes(c.Sources)
}

// removeIfSet removes p when it names a file.
func removeIfSet(p string) {
	if p != "" {
		_ = os.Remove(p)
	}
}

func (c RunConfig) retain() int {
	if c.Retain <= 0 {
		return proto.BackupRetainGenerations
	}
	return c.Retain
}

// resolveRetain is the depth THIS run prunes to: the schedule setting when
// there is one, read now. The second value is a warning for the log when the
// setting could not be read — the run proceeds on the fallback rather than
// failing, because a settings hiccup is not a reason to skip a backup, but it
// is a reason to say which depth was used.
func (c RunConfig) resolveRetain(ctx context.Context) (int, string) {
	if c.Settings == nil {
		return c.retain(), ""
	}
	sched, err := GetBackupSchedule(ctx, c.Settings, true)
	if err != nil {
		return c.retain(), fmt.Sprintf("could not read the backup schedule (%v); this run keeps %d generation(s), the fallback", err, c.retain())
	}
	return sched.Generations(), ""
}

// RunSpec is the spec body of a backup.run job.
//
// Deliberately tiny. Everything else — which disk, which key, how many
// generations — is POLICY, and §4.1 puts policy on the control plane. A spec
// that carried a partition UUID or a retention count would let a caller aim a
// run at a disk the operator never claimed, or empty the retained set, through
// the job ledger.
type RunSpec struct {
	// Reason is ReasonScheduled or ReasonManual. Anything else is normalised to
	// manual rather than refused: it is a label on a row, and refusing a backup
	// over it would be the wrong trade.
	Reason string `json:"reason,omitempty"`
}

// ParseRunSpec decodes a run spec. Every failure is a step-1 refusal, which is
// the cheapest kind: nothing has been read, staged or written.
func ParseRunSpec(raw json.RawMessage) (*RunSpec, error) {
	spec := RunSpec{}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &spec); err != nil {
			return nil, fmt.Errorf("invalid spec: %w", err)
		}
	}
	if spec.Reason != ReasonScheduled {
		spec.Reason = ReasonManual
	}
	return &spec, nil
}

// RunWorkflow returns the eight-step backup.run saga.
//
//	1 validate     api    a claimed target exists, resolved by partition UUID,
//	                      with a §4.6 public key; no other run is in flight
//	2 preflight    agent  the target is present, mounted and has room (§4.4)
//	3 snapshot_db  api    VACUUM INTO — never a file copy of a live database
//	4 fan_out      agent  §4.5's app volumes on EVERY node, one at a time:
//	                      quiesce, stage, seal on the node, upload to the
//	                      ingest endpoint, confirm, unstage. STOPS APPS.
//	5 assemble     api    the §4.5 identity set + the manifest that indexes
//	                      every member and names every volume that was not
//	6 seal         api    encrypt to the target's PUBLIC key, fresh ephemeral
//	                      per run; record a digest
//	7 write        agent  THE IRREVERSIBLE STEP — land the sealed archive as a
//	                      new generation
//	8 prune        agent  converge on §4.4's four generations, and fail the run
//	                      if the fan-out left an app down
//
// # Why the order is what it is
//
// jobs.Runner has no compensation: a step's failure leaves every prior step
// exactly as it ran. So every refusal that can happen has to happen before the
// write, and the write is the last thing that changes the target's contents
// except for the prune that follows it.
//
// # Why step 7 is NOT Irreversible, when it deletes archives
//
// This is the one judgement call in the file worth stating out loud, because
// "it deletes data, therefore mark it Irreversible" is the obvious reading and
// it is the wrong one.
//
// Irreversible means: running this step twice does the thing twice. It is for a
// `dd`, a mkfs, a mint-and-hand-out of a credential. proto.BackupPruneCmd is
// not that shape — it is DECLARATIVE. It says "the target should end up holding
// Keep generations", so a second run on a settled target finds Keep generations
// and deletes nothing. The effect does not compound.
//
// And the cost of marking it Irreversible would be real. A prune that is never
// retried leaves the target OVER-RETAINED after any transient failure — a lost
// ack on a slow USB disk, an RPC timeout — and an over-retained target fills,
// which is precisely §4.4's stated failure mode ("a full-every-week policy with
// no space guard fails on the same night every week once the disk fills"). So
// refusing to retry would make the disk-full outcome MORE likely, in exchange
// for protecting against a compounding effect that cannot occur.
//
// The protections that actually matter for prune are on the verb instead:
// keep < 1 is refused outright, the run's own generation is named in
// ProtectGenerationID and never deleted, and prune only ever removes a
// directory it found by listing the target's own generations directory. And its
// PLACE in the saga is a protection too: it runs after the write, so a failure
// here leaves a complete, fresh backup on the disk and an over-retained set —
// the benign side of the trade.
func RunWorkflow(store *Store, cfg RunConfig) jobs.Workflow {
	cfg.Store = store
	cfg.staging = &stagingRootRef{}
	cfg.generation = &stagingRootRef{}
	steps := []jobs.WorkflowStep{
		{Name: "validate", Timeout: runValidateTimeout, Do: runValidate(store, cfg)},
		{Name: "preflight", Timeout: runPreflightTimeout, Retries: 1, Do: runPreflight(cfg)},
		{Name: "snapshot_db", Timeout: runSnapshotTimeout, Do: runSnapshotDB(cfg)},
	}
	if cfg.SecretStore != nil {
		// Step 3b, straight after the database snapshot and inside the
		// capture lock (#765). Retries: 0 — a retry would stop the store a
		// second time for a copy that already failed closed.
		steps = append(steps, jobs.WorkflowStep{Name: storeCaptureStepName, Timeout: storeCaptureStepTimeout, Retries: 0, Do: runSnapshotStore(cfg)})
	}
	if cfg.Identity != nil {
		// Step 3c, after the store's step (or the database snapshot) and
		// inside the same capture lock (#1006). Retries: 0, for the store's
		// reason: a retry would stop the sign-in service a second time.
		steps = append(steps, jobs.WorkflowStep{Name: identityCaptureStepName, Timeout: storeCaptureStepTimeout, Retries: 0, Do: runSnapshotIdentity(cfg)})
	}
	return jobs.Workflow{
		Kind: RunJobKind,
		Steps: append(steps, []jobs.WorkflowStep{
			// The app-volume fan-out. It runs BEFORE assemble, not after,
			// because the manifest is the archive's first member and cannot
			// both go first and describe volumes nobody has staged yet.
			//
			// Retries: 0. A retried fan-out would stop every app a second time
			// — an outage repeated because of a backoff, which is the one thing
			// §4.7's restart contract is written against.
			{Name: "fan_out", Timeout: runFanOutTimeout, Retries: 0, Do: runFanOutStep(cfg)},
			{Name: "assemble", Timeout: runAssembleTimeout, Do: runAssemble(cfg)},
			{Name: "seal", Timeout: runSealTimeout, Do: runSeal(cfg)},
			// Irreversible: the runner refuses to retry it, and refuses to
			// re-run it for a job whose ledger already records an attempt. A
			// generation is a file on somebody's disk; a second attempt is a
			// human's decision, not a backoff's.
			{Name: "write", Timeout: runWriteTimeout, Retries: 0, Irreversible: true, Do: runWrite(cfg)},
			{Name: "prune", Timeout: runPruneTimeout, Retries: 1, Do: runPrune(store, cfg)},
		}...),
		OnTerminal: finalizeRunRow(store, cfg),
	}
}

// ----- Step results -------------------------------------------------------
//
// Typed structs, and every one of them is a published surface: a step result is
// persisted in the job ledger and rendered in the Tasks view. So the rule that
// governs every field below is the same one ClaimWorkflow's results follow —
// identifiers, sizes, digests and prose, and NOTHING key-shaped. The archive
// public key is the one piece of §4.6 material that appears, because it is a
// public key and §4.6's amendment is precisely that a public key at rest is
// harmless.

// runTarget is step 1's verdict: which target this run writes to.
type runTarget struct {
	TargetJobID string `json:"targetJobId"`
	PartUUID    string `json:"partUuid"`
	NodeID      string `json:"nodeId"`
	Label       string `json:"label,omitempty"`
	MountPath   string `json:"mountPath,omitempty"`
	KeyID       string `json:"keyId,omitempty"`
	// PublicKey is the X25519 public key step 5 seals to. In clear, which is
	// the 2026-09-02 amendment and not an exception to the rule above.
	PublicKey string `json:"publicKey"`
	// GenerationID is minted here, at the start, so every later step and every
	// log line names the same generation — including the ones that run before
	// anything has been written.
	GenerationID string `json:"generationId"`
	Scope        string `json:"scope"`
	Reason       string `json:"reason"`
	// EstimateBytes is the measured size of the §4.5 identity set, used as the
	// target-side preflight estimate. A measurement, not a guess.
	EstimateBytes uint64 `json:"estimateBytes"`
	// Retain is the retention depth this run prunes to, read from the
	// schedule setting at the start so the whole run — and a retried prune —
	// works from one number, and so the ledger says what it was before
	// anything is deleted.
	Retain int `json:"retain"`
}

// runPreflightResult is what the target said about itself.
type runPreflightResult struct {
	PartUUID         string `json:"partUuid"`
	MountPath        string `json:"mountPath,omitempty"`
	TotalBytes       uint64 `json:"totalBytes,omitempty"`
	FreeBytes        uint64 `json:"freeBytes,omitempty"`
	RequiredBytes    uint64 `json:"requiredBytes,omitempty"`
	GenerationsFound int    `json:"generationsFound"`
	// Estimate is what the api told the agent the generation would need and
	// how it got there: the identity set, each app volume at its recorded
	// size or its class placeholder (named), and the margin. RequiredBytes
	// above is the agent's arithmetic over the same input; the two should
	// agree, and a reader can check.
	Estimate TargetEstimate `json:"estimate"`
	// StagingRoot is the directory the TARGET NODE'S agent will read the staged
	// archive from, as that agent reported it. Every later step stages into
	// this and the api derives no staging path of its own — see runStagingDir.
	// A path, and it is in the ledger on purpose: the one thing an operator
	// reading a "staged archive not found" failure needs is both halves of the
	// disagreement, and this is the api's half.
	StagingRoot string `json:"stagingRoot,omitempty"`
}

// runSnapshotResult is step 3's output. StagingName is a plain file name, never
// a path: it is what the agent joins onto ITS staging root.
type runSnapshotResult struct {
	StagingName string        `json:"stagingName"`
	SizeBytes   uint64        `json:"sizeBytes"`
	Budget      StagingBudget `json:"budget"`
}

// runFanOutResult is the app-volume phase's own row in the ledger. The whole
// AppVolumeReport travels in it, because the ledger is a published surface and
// the per-volume record is the thing an operator needs to be able to read
// without decrypting an archive. Note what is NOT in it: any credential. They
// are minted per member, live in one command each, and expire.
type runFanOutResult struct {
	// GenerationDir is the partial generation directory on the target the
	// members landed in. Where each node uploaded to is per node now, and is
	// in the feed (fanOutOpts.routeFor).
	GenerationDir string          `json:"generationDir,omitempty"`
	Report        AppVolumeReport `json:"report"`
}

// runAssembleResult is step 5's, and it is where the fan-out's outcome becomes
// a fact in the ledger rather than a property of the code.
type runAssembleResult struct {
	StagingName string `json:"stagingName"`
	SizeBytes   uint64 `json:"sizeBytes"`
	Scope       string `json:"scope"`
	Complete    bool   `json:"complete"`
	EntryCount  int    `json:"entryCount"`
	// AppVolumesCaptured and AppVolumesSkipped are in the step result so the
	// Tasks view renders numbers rather than an absence — and so "two of three"
	// is legible without opening the manifest.
	AppVolumesCaptured int `json:"appVolumesCaptured"`
	AppVolumesSkipped  int `json:"appVolumesSkipped"`
	// AppVolumesFailed and FailedVolumes are §4.4's failed-not-skipped: the
	// volumes the run tried to take and could not. Non-empty fails the run at
	// step 8, with the generation still written and recorded.
	AppVolumesFailed int      `json:"appVolumesFailed"`
	FailedVolumes    []string `json:"failedVolumes,omitempty"`
	// FailedApps is the same failure grouped BY APP with each app's reason —
	// the structured form of the terminal error, so the Tasks page can render
	// "immich (n-compute): node is OFFLINE" as its own line rather than
	// finding it inside a paragraph (#298). One entry per app, never a
	// synthetic job per app.
	FailedApps []AppFailure `json:"failedApps,omitempty"`
	// AppsLeftDown names every app the fan-out stopped and could not start
	// again. Non-empty fails the run at step 8 — see runPrune.
	AppsLeftDown []string `json:"appsLeftDown,omitempty"`
	// Warning is the fan-out's prose, verbatim.
	Warning string `json:"warning"`
	// ManifestJSON is the clear-text sidecar the agent writes beside the
	// archive. Carried through the ledger because it IS the honest record and
	// there is nothing in it that should not be readable.
	ManifestJSON string `json:"manifestJson"`
}

// runSealResult is step 6's. See backupxfer.SealResult for why no secret can
// be here.
type runSealResult struct {
	StagingName string                 `json:"stagingName"`
	Seal        *backupxfer.SealResult `json:"seal"`
}

// runWriteResult is step 6's.
type runWriteResult struct {
	GenerationID string `json:"generationId"`
	ArchivePath  string `json:"archivePath,omitempty"`
	SizeBytes    uint64 `json:"sizeBytes"`
	Digest       string `json:"digest"`
	FreeBytes    uint64 `json:"freeBytes,omitempty"`
}

// ----- Step 1: validate ---------------------------------------------------

// errNoVersionStampBackup is step 1's refusal on a build with no
// control-plane version stamp. The Tasks page shows it as the job's error.
const errNoVersionStampBackup = sentenceError("This control plane build carries no version stamp, so a backup it took could never be restored. Back up from a released image, which carries the stamp.")

// runValidate is the whole of the api's own policy check, and it is where four
// separate refusals live. Each of them costs a re-run; none of them touches a
// disk.
func runValidate(store *Store, cfg RunConfig) jobs.DoFn {
	return func(sc *jobs.StepCtx) (json.RawMessage, error) {
		spec, err := ParseRunSpec(sc.Spec)
		if err != nil {
			return nil, err
		}
		if strings.TrimSpace(cfg.ControlPlaneVersion) == "" {
			return nil, errNoVersionStampBackup
		}

		// A second run while one is in flight is refused BEFORE the row is
		// created, so the refusal cannot be the thing that makes the ledger
		// look busy. Two runs staging archives at once is exactly the disk
		// pressure §4.7 warns about, and the weekly schedule colliding with an
		// operator's "Back up now" is the normal way it would happen.
		running, err := store.ListRunning(sc.Ctx)
		if err != nil {
			return nil, fmt.Errorf("in-flight runs: %w", err)
		}
		for _, r := range running {
			if r.JobID != sc.JobID {
				return nil, fmt.Errorf("a backup is already running (job %s, started %s). Only one runs at a time — two archives staged at once is how a backup fills the disk it is protecting",
					r.JobID, r.StartedAt.Format(time.RFC3339))
			}
		}

		if cfg.Restores != nil {
			if jobID, active := cfg.Restores.Active(); active {
				return nil, fmt.Errorf("%w (restore job %s). Wait for it to finish", ErrRestoreActive, jobID)
			}
		}
		claimed, err := store.ListClaimed(sc.Ctx)
		if err != nil {
			return nil, fmt.Errorf("claimed targets: %w", err)
		}
		if len(claimed) == 0 {
			// §4.4's install-time gate says a `critical` app may be installed
			// with no backup target — loudly. The consequence lands here: a
			// scheduled run with no target fails with a sentence saying what to
			// do, rather than succeeding at nothing.
			return nil, errors.New("no backup target is claimed, so there is nowhere to write. Claim a disk under Storage → Backups first — until then nothing on this cluster is backed up anywhere")
		}
		target := claimed[0]
		// The archive is sealed HERE and read by the agent THERE, by name. That
		// only works when here and there are the same machine, and it is also
		// what confines the staging root this run will accept to the agent
		// sharing this filesystem — see RunConfig.SelfNodeID.
		self := strings.TrimSpace(cfg.SelfNodeID)
		if self == "" {
			return nil, errors.New("this api does not know which node it runs on (RASPUTIN_SELF_NODE_ID is unset), and a backup run has to know that before it will stage an archive for an agent to read. Nothing was staged")
		}
		if target.NodeID != self {
			// The wording after the dash is CanHoldTarget's: a target that
			// reached this row on another node predates the picker refusing
			// it (#397), and the run's refusal and the target row on the
			// Storage page must tell the operator one story.
			return nil, fmt.Errorf("the claimed backup target (%s, partUuid %s) is on node %s, and this api runs on %s. "+
				"A run seals the identity archive on the control plane and hands the agent BESIDE IT a file name to find, and the ingest "+
				"endpoint writes volume members under the mount that agent reports; a target on another node has no such handoff — %s. Claim a target on %s",
				displayLabel(target.Label), target.PartUUID, target.NodeID, self, targetTransportExplanation, self)
		}
		if strings.TrimSpace(target.PartUUID) == "" {
			return nil, fmt.Errorf("the claimed backup target (%s on %s) has no partition UUID recorded, which is the only identifier a target has. Re-claim the disk",
				displayLabel(target.Label), target.NodeID)
		}
		if strings.TrimSpace(target.PublicKey) == "" {
			// The single most consequential refusal in the saga. See
			// ErrNoPublicKey: writing in clear here would put an unencrypted,
			// portable copy of every secret in the cluster on a disk somebody
			// can unplug, which is the exposure §4.6 exists to close, on the
			// path where nobody is watching.
			return nil, fmt.Errorf("the claimed backup target (%s, partUuid %s) has no archive public key, so an archive cannot be encrypted to it — and this will not write one in clear. "+
				"Targets claimed before encryption was configured, or under the earlier symmetric design, are in this state; re-claim the disk to mint a keypair",
				displayLabel(target.Label), target.PartUUID)
		}
		if err := validatePublicKey(target.PublicKey); err != nil {
			return nil, fmt.Errorf("the claimed backup target's archive public key is unusable: %w. Nothing was written; re-claim the disk", err)
		}
		// #398: a target the five-minute poll has found missing, unmounted,
		// unwritable or unreachable — and found so RECENTLY — refuses the run
		// here, citing the poll's own record, so the run's failure and the
		// target row tell one story. A stale record (an api that was down)
		// refuses nothing: step 2's preflight decides against the live disk,
		// and records what it finds.
		if h := target.Health; h != nil && h.State.Unhealthy() && HealthFresh(h, time.Now().UTC()) {
			return nil, fmt.Errorf("the backup target %s has been %s; nothing was written. %s",
				displayLabel(target.Label), DescribeHealth(*h), healthNextStep(h.State))
		}
		if cfg.Apps == nil || cfg.Tiles == nil {
			// Refused rather than proceeding with an empty fan-out. An api that
			// cannot enumerate installed apps would write an archive containing
			// no app data and no record of why — which is the precise failure
			// §4.5's fan-out exists to make impossible. A loud refusal at step 1
			// costs a re-run; a silently identity-only archive costs a vault.
			return nil, errors.New("this api is not wired to the installed-app list or the tile catalog, so it cannot know which app volumes to capture. " +
				"Refusing rather than writing an archive that would silently contain no app data")
		}
		if cfg.Ingest == nil {
			return nil, errors.New("this api has no backup ingest endpoint, so no app volume could land anywhere. " +
				"Refusing rather than writing a generation that would record every volume as failed")
		}
		if cfg.Router == nil {
			return nil, errors.New("this api cannot route uploads: it has no transfer router, so it cannot tell the nodes where to upload volumes. Nothing was staged")
		}

		// The retention depth, read NOW rather than at api start, so an
		// operator's change is this run's policy. The agent is handed it at
		// step 8 as Keep; it is in the ledger from here so a reader knows
		// what the run intended before the prune has happened.
		retain, retainWarning := cfg.resolveRetain(sc.Ctx)
		if retainWarning != "" {
			sc.Log("warn", retainWarning)
		}

		now := time.Now().UTC()
		gen := proto.BackupGenerationID(now, sc.JobID, proto.BackupScopeFull)
		cfg.generation.set(gen)
		if err := store.StartRun(sc.Ctx, sc.JobID, spec.Reason, proto.BackupScopeFull, now); err != nil {
			return nil, fmt.Errorf("record backup run: %w", err)
		}
		if err := store.BindRunTarget(sc.Ctx, sc.JobID, target.JobID, target.PartUUID, target.NodeID, target.KeyID); err != nil {
			return nil, fmt.Errorf("bind run to target: %w", err)
		}

		out := runTarget{
			TargetJobID:  target.JobID,
			PartUUID:     target.PartUUID,
			NodeID:       target.NodeID,
			Label:        target.Label,
			MountPath:    target.MountPath,
			KeyID:        target.KeyID,
			PublicKey:    target.PublicKey,
			GenerationID: gen,
			Scope:        proto.BackupScopeFull,
			Reason:       spec.Reason,
			Retain:       retain,
		}
		sc.Log("info", fmt.Sprintf("backup run %s → target %s (partUuid %s) on %s, sealing to key %s; retention keeps %d generation(s)",
			gen, displayLabel(target.Label), target.PartUUID, target.NodeID, displayLabel(target.KeyID), retain))
		// Said at the START of every run, not only in the manifest at the end.
		// An operator watching the live stream should learn the scope before
		// the run has done anything, so "my apps are not in this" is never a
		// discovery made after the fact.
		sc.Log("warn", "SCOPE: "+appVolumeFanOutReason)
		return json.Marshal(out)
	}
}

// healthNextStep is the one line of advice a refusal on health carries.
func healthNextStep(state proto.BackupTargetHealthState) string {
	switch state {
	case proto.BackupTargetHealthMissing:
		return "Plug the claimed disk back in (the same disk — a different one at the same port is reported as a different disk), or claim another under Storage → Backups"
	case proto.BackupTargetHealthUnmounted:
		return "The disk is attached and its filesystem will not mount; check it on another machine before trusting it again, or claim another"
	case proto.BackupTargetHealthUnwritable:
		return "The disk is attached and mounted and refuses writes — the way a failing USB stick fails. Replace it"
	case proto.BackupTargetHealthUnreachable:
		return "The node holding the disk did not answer; the health check runs again within " + proto.BackupTargetHealthInterval.String()
	}
	return ""
}

// ----- Step 2: preflight --------------------------------------------------

// runPreflight is §4.4's pre-flight free-space check, on the TARGET side. The
// SOURCE side's guard is step 3's, because it needs a measurement step 3 makes.
//
// The estimate it sends is the whole generation, not the archive alone: the
// measured identity set, plus every app volume the fan-out will land on the
// same disk — at the size the most recent generation holding it recorded, or
// at a named class placeholder when none has — and the agent adds its margin.
// See target_estimate.go for the composition and its honest limits.
//
// It is also where the api learns WHERE TO STAGE. The ack carries the node's
// staging root, and every step that touches a staged file reads it from this
// step's result rather than deriving one — see runStagingDir.
func runPreflight(cfg RunConfig) jobs.DoFn {
	return func(sc *jobs.StepCtx) (json.RawMessage, error) {
		tgt, err := priorRunTarget(sc)
		if err != nil {
			return nil, err
		}
		// Size the estimate from the live identity set. A measurement, so the
		// target-side check is against real numbers rather than a constant that
		// was true when it was written.
		identityBytes := MeasureIdentitySet(cfg.Sources, fileSize(cfg.DBPath))
		// The volumes this run will take, planned here exactly as step 4 will
		// plan them, so the estimate counts what the fan-out will land. A
		// cluster that cannot be enumerated cannot be sized: step 1 already
		// refused an api with no app source, and the guard is repeated here
		// for the same reason the fan-out repeats it — an error, never a nil
		// dereference, on a step that is retried.
		if cfg.Apps == nil || cfg.Tiles == nil {
			return nil, errors.New("this api cannot enumerate installed apps, so it cannot size the backup")
		}
		installed, err := cfg.Apps.List(sc.Ctx)
		if err != nil {
			return nil, fmt.Errorf("list installed apps to size the backup: %w", err)
		}
		plan := PlanAppVolumes(installed, cfg.Tiles)
		want := make(map[string]bool, len(plan.Stage))
		for _, p := range plan.Stage {
			want[p.Member()] = true
		}
		est := EstimateTargetPayload(identityBytes, plan.Stage, PriorVolumeSizes(sc.Ctx, cfg.Store, cfg.Jobs, want))
		// On the row BEFORE the agent answers: a run refused for space is the
		// one whose numbers the operator needs, and it never reaches a step
		// that would otherwise record them.
		if cfg.Store != nil {
			if err := cfg.Store.MarkRunPreflight(sc.Ctx, sc.JobID, est); err != nil {
				log.Printf("storage: record preflight estimate for run %s: %v", sc.JobID, err)
			}
		}
		sc.Log("info", est.Explain())
		cmd, err := json.Marshal(proto.BackupPreflightCmd{
			PartUUID: tgt.PartUUID, EstimateBytes: est.PayloadBytes(),
		})
		if err != nil {
			return nil, err
		}
		msg, err := sc.NATS.RequestWithContext(sc.Ctx, proto.BackupPreflightSubject(tgt.NodeID), cmd)
		if err != nil {
			return nil, fmt.Errorf("backup preflight rpc to %s: %w", tgt.NodeID, err)
		}
		var ack proto.BackupPreflightAck
		if err := json.Unmarshal(msg.Data, &ack); err != nil {
			return nil, fmt.Errorf("backup preflight: unreadable reply from %s: %w", tgt.NodeID, err)
		}
		if !ack.Present {
			// The live check disagreed with (or predates) the last poll:
			// record it, so the row says what the run found, then cite it.
			h := proto.BackupTargetHealth{
				State:     proto.BackupTargetHealthMissing,
				CheckedAt: time.Now().UTC(),
				Detail:    fmt.Sprintf("backup preflight: nothing attached to %s carries partition UUID %s", tgt.NodeID, tgt.PartUUID),
			}
			if cfg.Store != nil {
				if rec, rerr := cfg.Store.RecordHealth(sc.Ctx, tgt.PartUUID, h); rerr == nil {
					h = rec
				}
			}
			return nil, fmt.Errorf("the backup target %s (partUuid %s) is not attached to %s — it was unplugged. Nothing was written. Health: %s",
				displayLabel(tgt.Label), tgt.PartUUID, tgt.NodeID, DescribeHealth(h))
		}
		if !ack.OK {
			refused := refusalError("backup preflight on "+tgt.NodeID, ack.Refusal, ack.Detail)
			if ack.Refusal == proto.BackupRefusalInsufficientSpace {
				// Both numbers are the agent's; the BREAKDOWN is ours, and a
				// refusal that names which terms were guesses is one an
				// operator can act on — free the disk, or run once so the
				// placeholders become measurements.
				return nil, fmt.Errorf("%w. %s", refused, est.Explain())
			}
			return nil, refused
		}
		stagingRoot := strings.TrimSpace(ack.StagingRoot)
		if err := checkStagingRoot(stagingRoot); err != nil && stagingRoot != "" {
			return nil, fmt.Errorf("the agent on %s named %q as its backup staging root: %w. Nothing was staged", tgt.NodeID, stagingRoot, err)
		}
		if stagingRoot == "" {
			// Refused HERE, which is the cheapest place: nothing has been
			// snapshotted, assembled or sealed. An agent that does not name its
			// staging root is one the api would have to guess for, and guessing
			// is the bug this field exists to end — the guess was wrong on
			// every shipping image until 2026-09-02.
			return nil, fmt.Errorf("the agent on %s did not say where its backup staging root is, so there is nowhere to stage an archive it will read. "+
				"That field arrived with the fix for the staging-root disagreement; this node is running an agent older than its api. Nothing was staged",
				tgt.NodeID)
		}
		// The mount path is where the ingest endpoint will write volume
		// members, under generations/. Same shape gate as the staging root,
		// for the same reason: it came off the wire, and it is about to be
		// joined and opened.
		mountPath := strings.TrimSpace(ack.MountPath)
		if err := checkStagingRoot(mountPath); err != nil {
			return nil, fmt.Errorf("the agent on %s named %q as the target's mount path: %w. Nothing was staged", tgt.NodeID, mountPath, err)
		}
		// Remembered for the OnTerminal sweep, which gets no step results.
		cfg.staging.set(stagingRoot)
		res := runPreflightResult{
			PartUUID: tgt.PartUUID, MountPath: mountPath,
			TotalBytes: ack.TotalBytes, FreeBytes: ack.FreeBytes,
			RequiredBytes: ack.RequiredBytes, GenerationsFound: len(ack.Generations),
			Estimate:    est,
			StagingRoot: stagingRoot,
		}
		sc.Log("info", fmt.Sprintf("target %s: %s free of %s, %d generation(s) retained; this run needs about %s (%s of app volumes in that)",
			ack.MountPath, humanBytes(ack.FreeBytes), humanBytes(ack.TotalBytes),
			len(ack.Generations), humanBytes(ack.RequiredBytes), humanBytes(est.VolumeBytes)))
		sc.Log("info", fmt.Sprintf("%s stages backup archives in %s; this run will seal into it", tgt.NodeID, stagingRoot))
		return json.Marshal(res)
	}
}

// ----- Step 3: snapshot_db ------------------------------------------------

// runSnapshotDB takes a consistent snapshot of the live database, guarded by
// §4.7's source-side free-space check.
//
// The guard runs FIRST, before a byte is written, because the thing being
// guarded against is this step filling `/var/lib/rasputin` — the partition with
// a real 100%-full incident on record. See staging.go for the arithmetic and
// for what is deliberately left to #393.
func runSnapshotDB(cfg RunConfig) jobs.DoFn {
	return func(sc *jobs.StepCtx) (json.RawMessage, error) {
		tgt, err := priorRunTarget(sc)
		if err != nil {
			return nil, err
		}
		// Before anything is captured: a seal-key rotation holding the lock
		// finishes first, so the capture sees one settled key (#830, AC4).
		if err := acquireCapture(sc, cfg); err != nil {
			return nil, err
		}
		stagingDir, err := runStagingDir(sc)
		if err != nil {
			return nil, err
		}
		if err := EnsureStagingDir(stagingDir); err != nil {
			return nil, fmt.Errorf("staging dir %s: %w", stagingDir, err)
		}
		// §4.7's third discipline, immediately before the guard that cares
		// about it: an archive orphaned by a run that died between sealing and
		// writing is a permanent disk leak, and it is also free space this
		// run's budget would otherwise be denied. Swept here rather than at api
		// start because this is the first moment the api knows which directory
		// the handoff uses — and it is the moment the space matters. Safe as a
		// blanket sweep for the same reason finalizeRunRow's is: step 1 refuses
		// to start a second run while one is in flight.
		if n, freed := CleanStaging(stagingDir); n > 0 {
			sc.Log("warn", fmt.Sprintf("swept %d orphaned staged archive(s) from %s before staging (%s reclaimed) — a previous run died between sealing and writing",
				n, stagingDir, humanBytes(byteCount(freed))))
		}
		dbBytes := fileSize(cfg.DBPath)
		identityBytes := MeasureIdentitySet(cfg.Sources, dbBytes)
		// Zero for the two volume terms: nothing has been staged yet, so
		// nothing is known about their sizes. The fan-out re-runs this guard
		// before every stage with what it has measured — see PlanStaging.
		// The staged store copy is resident beside the snapshot until
		// assemble consumes it; sized here from the live data directory.
		// The staged sign-in data copy likewise, from its data directory.
		budget, err := PlanStaging(stagingDir, dbBytes, identityBytes, cfg.storeStagingBytes(), cfg.identityStagingBytes(), 0, 0)
		if err != nil {
			return nil, err
		}
		sc.Log("info", fmt.Sprintf("staging %s: %s free, this run peaks at about %s plus a %s reserve",
			stagingDir, humanBytes(budget.FreeBytes), humanBytes(budget.PeakBytes),
			humanBytes(budget.ReserveBytes)))

		name := stagingName(tgt.GenerationID, "db")
		dst, err := stagedPath(sc, name)
		if err != nil {
			return nil, err
		}
		// A leftover from a previous attempt is removed rather than adopted:
		// SnapshotDB refuses to write onto an existing file, and adopting a
		// stale snapshot would mean sealing yesterday's database as today's.
		_ = os.Remove(dst)
		size, err := SnapshotDB(sc.Ctx, cfg.DB, dst)
		if err != nil {
			_ = os.Remove(dst)
			return nil, err
		}
		sc.Log("info", fmt.Sprintf("database snapshot via VACUUM INTO: %s (live database is %s)",
			humanBytes(size), humanBytes(dbBytes)))
		return json.Marshal(runSnapshotResult{StagingName: name, SizeBytes: size, Budget: budget})
	}
}

// ----- Step 4: fan_out ----------------------------------------------------

// runFanOutStep is §4.5's per-node app-volume phase, and it is the step that
// makes a backup contain something a user would recognise as theirs.
//
// It opens the generation at the ingest endpoint — `.partial-<generation>`
// under the target's generations directory — enumerates the installed apps
// against the catalog's classification, and for every `critical`/`state`
// volume on every node, one at a time: stages it through the hosting agent
// (proto.BackupStageVolumeCmd), has that agent seal and upload it on a
// credential minted for that one member (proto.BackupTransferCmd), confirms
// against the endpoint's own record, and unstages it before asking for the
// next. Then it closes the generation, so no member can land after the
// manifest that indexes them is built.
//
// Everything it cannot take — a node that is offline, a refusal, an upload
// that did not land, a `bulk` volume, an app with no tile — is RECORDED by
// name with its reason and the run continues. See fanout.go for why
// continuing is the right trade, and runPrune for the two outcomes that end
// the run failed anyway: a volume the run tried to take and could not, and an
// app the fan-out stopped and could not start again.
func runFanOutStep(cfg RunConfig) jobs.DoFn {
	return func(sc *jobs.StepCtx) (json.RawMessage, error) {
		tgt, err := priorRunTarget(sc)
		if err != nil {
			return nil, err
		}
		var pre runPreflightResult
		if err := priorResult(sc, "preflight", &pre); err != nil {
			return nil, err
		}
		if cfg.Apps == nil || cfg.Tiles == nil {
			return nil, errors.New("this api cannot enumerate installed apps, so it cannot know which app volumes to capture")
		}
		if cfg.Ingest == nil {
			return nil, errors.New("this api has no backup ingest endpoint for volumes to land at")
		}
		installed, err := cfg.Apps.List(sc.Ctx)
		if err != nil {
			// A failure to LIST is not a volume-level problem and is not
			// recorded as one: it means the run does not know what exists, and
			// an archive assembled in that state would be silently short with
			// nothing to say so.
			return nil, fmt.Errorf("list installed apps: %w", err)
		}
		plan := PlanAppVolumes(installed, cfg.Tiles)
		if cfg.Router == nil {
			return nil, errors.New("this api cannot route uploads to its ingest endpoint")
		}

		// The mount path is the co-located agent's answer, shape-checked on
		// the way in and again here on the way out of the ledger, exactly as
		// the staging root is. The generations directory beneath it is the
		// only place the api writes on the target, and the ingest endpoint
		// writes beneath THAT through openat: nothing below this join is a
		// path-based open.
		mountPath := strings.TrimSpace(pre.MountPath)
		if err := checkStagingRoot(mountPath); err != nil {
			return nil, fmt.Errorf("the recorded mount path %q is unusable: %w", mountPath, err)
		}
		gensDir := filepath.Join(mountPath, proto.BackupGenerationsDir)
		genDir, err := cfg.Ingest.Open(gensDir, tgt.GenerationID, sc.JobID)
		if err != nil {
			return nil, fmt.Errorf("open generation %s for ingest: %w", tgt.GenerationID, err)
		}
		// Closed on every path out of this step: after this, no member may
		// land, because the manifest built next is the index of what did.
		defer cfg.Ingest.Close(tgt.GenerationID)
		sc.Log("info", fmt.Sprintf("generation %s is open for ingest at %s", tgt.GenerationID, genDir))

		report, err := runFanOut(sc.Ctx, fanOutOpts{
			NATS:         sc.NATS,
			Nodes:        nodeLookupOrNil(cfg.Inventory),
			JobID:        sc.JobID,
			GenerationID: tgt.GenerationID,
			Ingest:       cfg.Ingest,
			Router:       cfg.Router,
			PublicKey:    tgt.PublicKey,
			KeyID:        tgt.KeyID,
			Scope:        tgt.Scope,
			Plan:         plan.Stage,
			Skipped:      plan.Skipped,
			Enumeration:  plan.AppEnumeration,
			Log:          sc.Log,

			heldCredential: cfg.heldUploadCredential,
		})
		if err != nil {
			return nil, err
		}
		return json.Marshal(runFanOutResult{GenerationDir: genDir, Report: report})
	}
}

// ----- Step 5: assemble ---------------------------------------------------

func runAssemble(cfg RunConfig) jobs.DoFn {
	return func(sc *jobs.StepCtx) (json.RawMessage, error) {
		tgt, err := priorRunTarget(sc)
		if err != nil {
			return nil, err
		}
		var snap runSnapshotResult
		if err := priorResult(sc, "snapshot_db", &snap); err != nil {
			return nil, err
		}
		var fan runFanOutResult
		if err := priorResult(sc, "fan_out", &fan); err != nil {
			return nil, err
		}
		snapPath, err := stagedPath(sc, snap.StagingName)
		if err != nil {
			return nil, err
		}
		// A store-era run carries the store or writes nothing (#765): its
		// staged copy must be here, and the archive is version 3.
		var capture *StoreCapture
		var capturePath string
		if cfg.SecretStore != nil {
			var sres runStoreCaptureResult
			if err := priorResult(sc, storeCaptureStepName, &sres); err != nil {
				_ = os.Remove(snapPath)
				return nil, errStoreCaptureMissing
			}
			if capturePath, err = stagedPath(sc, sres.StagingName); err != nil {
				_ = os.Remove(snapPath)
				return nil, err
			}
			if _, err := os.Stat(capturePath); err != nil {
				_ = os.Remove(snapPath)
				return nil, errStoreCaptureMissing
			}
			capture = &StoreCapture{Path: capturePath, KeyID: sres.KeyID}
		}
		// A run with a sign-in service carries its data or writes nothing
		// (#1006): step 3c's staged copy must be here.
		var identityPath string
		if cfg.Identity != nil {
			var ires IdentityCaptureResult
			if err := priorResult(sc, identityCaptureStepName, &ires); err != nil {
				_ = os.Remove(snapPath)
				removeIfSet(capturePath)
				return nil, errIdentityCaptureMissing
			}
			if identityPath, err = stagedPath(sc, ires.StagingName); err != nil {
				_ = os.Remove(snapPath)
				removeIfSet(capturePath)
				return nil, err
			}
			if _, err := os.Stat(identityPath); err != nil {
				_ = os.Remove(snapPath)
				removeIfSet(capturePath)
				return nil, errIdentityCaptureMissing
			}
		}
		// The api's staging root holds the identity set and nothing else —
		// the volumes went node-to-target and never touched it — so the
		// source-side guard is sized for the identity set, and the staged
		// store copy beside it, re-checked here before a byte of the archive
		// is written.
		dbBytes := fileSize(cfg.DBPath)
		identityBytes := MeasureIdentitySet(cfg.Sources, dbBytes)
		if _, err := PlanStaging(filepath.Dir(snapPath), dbBytes, identityBytes, fileSize(capturePath), cfg.identityStagingBytes(), 0, 0); err != nil {
			return nil, err
		}
		name := stagingName(tgt.GenerationID, "tar")
		dst, err := stagedPath(sc, name)
		if err != nil {
			return nil, err
		}
		_ = os.Remove(dst)
		f, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
		if err != nil {
			return nil, fmt.Errorf("stage archive: %w", err)
		}
		manifest, aerr := Assemble(f, AssembleOptions{
			Sources:             cfg.Sources,
			SnapshotPath:        snapPath,
			GenerationID:        tgt.GenerationID,
			JobID:               sc.JobID,
			ClusterID:           cfg.ClusterID,
			ControlPlaneVersion: cfg.ControlPlaneVersion,
			KeyID:               tgt.KeyID,
			Now:                 time.Now().UTC(),
			AppVolumes:          fan.Report,
			Scope:               tgt.Scope,
			StoreCapture:        capture,
			IdentityCapture:     identityPath,
		})
		if cerr := f.Close(); cerr != nil && aerr == nil {
			aerr = cerr
		}
		if aerr != nil {
			// Every artefact, not just this step's. The snapshot is a plaintext
			// copy of the whole database; leaving it for the boot sweep means
			// leaving it on disk until the next restart.
			_ = os.Remove(dst)
			_ = os.Remove(snapPath)
			removeIfSet(capturePath)
			removeIfSet(identityPath)
			if errors.Is(aerr, errIdentityCaptureMissing) {
				// The sentence is the job's error; the cause goes to the
				// job feed (ERR-MESSAGE).
				sc.Log("error", fmt.Sprintf("the sign-in data copy could not be assembled: %v", aerr))
				return nil, errIdentityCaptureMissing
			}
			return nil, aerr
		}
		// The snapshot's job is done the moment it is inside the tar. Deleting
		// it here rather than at the end of the saga is what keeps §4.7's peak
		// residency down to the tar plus the sealed archive. The store copy
		// likewise.
		_ = os.Remove(snapPath)
		removeIfSet(capturePath)
		removeIfSet(identityPath)

		manifestJSON, err := manifest.JSON()
		if err != nil {
			_ = os.Remove(dst)
			return nil, err
		}
		info, err := os.Stat(dst)
		if err != nil {
			return nil, err
		}
		for _, e := range manifest.Entries {
			sc.Log("info", fmt.Sprintf("captured %s (%s)", e.Path, humanBytes(byteCount(e.SizeBytes))))
		}
		// The capture is done: the archive holds everything this run takes
		// from the control plane, so a seal-key rotation may start (#830).
		releaseCapture(cfg, sc.JobID)
		// The scope, in the job feed, on every run — the fourth of the six
		// surfaces that carry it, and the one an operator is watching live.
		level := "warn"
		if manifest.Complete {
			level = "info"
		}
		if manifest.AppVolumes.FailedCount > 0 {
			level = "error"
		}
		sc.Log(level, fmt.Sprintf("scope %s: %d app volume(s) captured across %d node(s), %d NOT captured, %d FAILED. %s",
			manifest.Scope, manifest.AppVolumes.CapturedCount, manifest.AppVolumes.NodesConsulted,
			manifest.AppVolumes.SkippedCount, manifest.AppVolumes.FailedCount, manifest.AppVolumes.Summary))

		out := volumeOutcome(manifest.AppVolumes, manifest.Complete)
		return json.Marshal(runAssembleResult{
			StagingName:        name,
			SizeBytes:          byteCount(info.Size()),
			Scope:              manifest.Scope,
			Complete:           out.Complete,
			EntryCount:         len(manifest.Entries),
			AppVolumesCaptured: out.AppVolumesCaptured,
			AppVolumesSkipped:  out.AppVolumesSkipped,
			AppVolumesFailed:   out.AppVolumesFailed,
			FailedVolumes:      out.FailedVolumes,
			FailedApps:         out.FailedApps,
			AppsLeftDown:       out.AppsLeftDown,
			Warning:            manifest.Warning,
			ManifestJSON:       string(manifestJSON),
		})
	}
}

// ----- Step 6: seal -------------------------------------------------------

func runSeal(cfg RunConfig) jobs.DoFn {
	return func(sc *jobs.StepCtx) (json.RawMessage, error) {
		tgt, err := priorRunTarget(sc)
		if err != nil {
			return nil, err
		}
		var asm runAssembleResult
		if err := priorResult(sc, "assemble", &asm); err != nil {
			return nil, err
		}
		src, err := stagedPath(sc, asm.StagingName)
		if err != nil {
			return nil, err
		}
		in, err := os.Open(src)
		if err != nil {
			return nil, fmt.Errorf("open assembled archive: %w", err)
		}
		defer func() { _ = in.Close() }()

		name := stagingName(tgt.GenerationID, "sealed")
		dst, err := stagedPath(sc, name)
		if err != nil {
			return nil, err
		}
		_ = os.Remove(dst)
		out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
		if err != nil {
			return nil, fmt.Errorf("stage sealed archive: %w", err)
		}
		res, serr := backupxfer.Seal(out, in, tgt.PublicKey, tgt.KeyID, asm.Scope)
		if serr == nil {
			// fsync before the agent is told the file exists: the write verb
			// re-hashes what it finds on disk, and a sealed archive still in
			// the page cache when the api dies is a digest mismatch at best.
			serr = out.Sync()
		}
		if cerr := out.Close(); cerr != nil && serr == nil {
			serr = cerr
		}
		if serr != nil {
			// The tar goes with it. It is the plaintext identity set — the mesh
			// CA's private key and the whole database — and a failed seal is
			// exactly the case where it would otherwise linger longest.
			_ = os.Remove(dst)
			_ = os.Remove(src)
			return nil, serr
		}
		// The plaintext tar is deleted the instant it has been sealed. It is a
		// clear copy of the controlplane CA's private key and the whole database; the
		// window in which it exists on disk is the one thing this step can
		// shorten, and this is where it shortens it.
		_ = os.Remove(src)

		sc.Log("info", fmt.Sprintf("sealed %s to key %s (%s plaintext → %s sealed, sha256 %s)",
			tgt.GenerationID, displayLabel(tgt.KeyID),
			humanBytes(res.PlaintextBytes), humanBytes(res.SizeBytes), proto.ShortFingerprint(res.Digest)))
		return json.Marshal(runSealResult{StagingName: name, Seal: res})
	}
}

// ----- Step 7: write ------------------------------------------------------

// runWrite lands the sealed archive as a new generation. THE IRREVERSIBLE STEP.
//
// Like ClaimWorkflow's claim step, it acts only on what earlier steps produced
// and re-derives nothing: a missing seal result fails the job with nothing
// written, rather than reconstructing its own authorization.
func runWrite(cfg RunConfig) jobs.DoFn {
	return func(sc *jobs.StepCtx) (json.RawMessage, error) {
		tgt, err := priorRunTarget(sc)
		if err != nil {
			return nil, err
		}
		var asm runAssembleResult
		if err := priorResult(sc, "assemble", &asm); err != nil {
			return nil, err
		}
		var sealed runSealResult
		if err := priorResult(sc, "seal", &sealed); err != nil {
			return nil, err
		}
		if sealed.Seal == nil || sealed.Seal.Digest == "" {
			return nil, errors.New("refusing to write: the seal step produced no digest, so nothing can verify what would be written")
		}
		cmd, err := json.Marshal(proto.BackupWriteCmd{
			PartUUID:     tgt.PartUUID,
			GenerationID: tgt.GenerationID,
			StagingName:  sealed.StagingName,
			Digest:       sealed.Seal.Digest,
			SizeBytes:    sealed.Seal.SizeBytes,
			ManifestJSON: asm.ManifestJSON,
		})
		if err != nil {
			return nil, err
		}
		sc.Log("info", fmt.Sprintf("writing generation %s (%s identity archive, %d volume member(s) already landed) to the backup target on %s",
			tgt.GenerationID, humanBytes(sealed.Seal.SizeBytes), asm.AppVolumesCaptured, tgt.NodeID))
		msg, err := sc.NATS.RequestWithContext(sc.Ctx, proto.BackupWriteSubject(tgt.NodeID), cmd)
		if err != nil {
			return nil, fmt.Errorf("backup write rpc to %s: %w", tgt.NodeID, err)
		}
		var ack proto.BackupWriteAck
		if err := json.Unmarshal(msg.Data, &ack); err != nil {
			return nil, fmt.Errorf("backup write: unreadable reply from %s: %w", tgt.NodeID, err)
		}
		if !ack.OK {
			return nil, refusalError("backup write to "+tgt.NodeID, ack.Refusal, ack.Detail)
		}
		// The staged copy is removed once the agent says it landed. Not before:
		// the agent reads it, so deleting it earlier would break the very RPC
		// that is in flight. And not never: §4.7's third discipline is that an
		// orphaned staging file is a permanent disk leak with no owner.
		if staged, derr := stagedPath(sc, sealed.StagingName); derr == nil {
			_ = os.Remove(staged)
		}

		// Recorded NOW, not at the end of the saga. Step 7 runs after this one,
		// so a prune failure would otherwise leave a `failed` row naming no
		// generation while a complete, fresh archive sat on the target — and an
		// operator reading that row would conclude they had no backup from
		// tonight. They do. Best-effort: a ledger write that fails must not
		// un-write a generation that is already on the platter.
		if err := cfg.Store.MarkRunGeneration(sc.Ctx, sc.JobID, ack.Generation.ID,
			ack.Generation.Digest, ack.Generation.SizeBytes, asm.AppVolumesCaptured, asm.AppVolumesSkipped, asm.AppVolumesFailed); err != nil {
			log.Printf("storage: record generation %s for run %s: %v", ack.Generation.ID, sc.JobID, err)
		}
		sc.Log("info", fmt.Sprintf("generation %s written: %s at %s (%s free on the target)",
			ack.Generation.ID, humanBytes(ack.Generation.SizeBytes), ack.Generation.ArchivePath,
			humanBytes(ack.FreeBytes)))
		return json.Marshal(runWriteResult{
			GenerationID: ack.Generation.ID,
			ArchivePath:  ack.Generation.ArchivePath,
			SizeBytes:    ack.Generation.SizeBytes,
			Digest:       ack.Generation.Digest,
			FreeBytes:    ack.FreeBytes,
		})
	}
}

// ----- Step 8: prune ------------------------------------------------------

// runPrune converges the target on §4.4's retention and records the run.
//
// It also does the ledger write for the whole saga, because it is the last
// step: a run is not "done" until the disk holds four generations and the row
// says which one this run added.
func runPrune(store *Store, cfg RunConfig) jobs.DoFn {
	return func(sc *jobs.StepCtx) (json.RawMessage, error) {
		tgt, err := priorRunTarget(sc)
		if err != nil {
			return nil, err
		}
		var asm runAssembleResult
		if err := priorResult(sc, "assemble", &asm); err != nil {
			return nil, err
		}
		var wrote runWriteResult
		if err := priorResult(sc, "write", &wrote); err != nil {
			return nil, err
		}
		// The depth step 1 read from the schedule. A row from a build that
		// did not record one — a run stranded across an upgrade and retried —
		// falls back to the config's, never to zero, which the agent would
		// refuse.
		keep := tgt.Retain
		if keep < MinBackupRetain {
			keep = cfg.retain()
		}
		sc.Log("info", fmt.Sprintf("retention depth %d: the target keeps the newest %d generation(s) including this one; a lower setting takes effect here on the next run",
			keep, keep))
		cmd, err := json.Marshal(proto.BackupPruneCmd{
			PartUUID: tgt.PartUUID, Keep: keep,
			// The run's own output, named so no ordering accident can cost it.
			ProtectGenerationID: wrote.GenerationID,
		})
		if err != nil {
			return nil, err
		}
		msg, err := sc.NATS.RequestWithContext(sc.Ctx, proto.BackupPruneSubject(tgt.NodeID), cmd)
		if err != nil {
			return nil, fmt.Errorf("backup prune rpc to %s: %w", tgt.NodeID, err)
		}
		var ack proto.BackupPruneAck
		if err := json.Unmarshal(msg.Data, &ack); err != nil {
			return nil, fmt.Errorf("backup prune: unreadable reply from %s: %w", tgt.NodeID, err)
		}
		if !ack.OK {
			return nil, refusalError("backup prune on "+tgt.NodeID, ack.Refusal, ack.Detail)
		}
		if len(ack.Pruned) > 0 {
			sc.Log("info", fmt.Sprintf("retention: kept %d generation(s), pruned %d oldest (%s)",
				len(ack.Kept), len(ack.Pruned), strings.Join(ack.Pruned, ", ")))
		} else {
			sc.Log("info", fmt.Sprintf("retention: %d generation(s) retained, nothing to prune", len(ack.Kept)))
		}

		res := RunResult{
			GenerationID:       wrote.GenerationID,
			Digest:             wrote.Digest,
			SizeBytes:          wrote.SizeBytes,
			AppVolumesCaptured: asm.AppVolumesCaptured,
			AppVolumesSkipped:  asm.AppVolumesSkipped,
			AppVolumesFailed:   asm.AppVolumesFailed,
			Scope:              asm.Scope,
			Complete:           asm.Complete,
			GenerationsKept:    len(ack.Kept),
			GenerationsPruned:  len(ack.Pruned),
			At:                 time.Now().UTC(),
		}

		// §4.7's one intolerable outcome and §4.4's other red outcome, and the
		// reason this step can fail a run that produced a perfectly good
		// archive. runVerdict holds the rule and its order; this step records
		// the facts and says why in the feed.
		//
		// AppsLeftDown non-empty means the agent stopped an app to copy a
		// volume and could not start it again. The app is DOWN, right now,
		// because of a backup — which §4.7 says is worse than a failed backup.
		// The watchdog is still retrying and a boot sweep will restart it, but
		// nothing tells the operator unless this does: #298's alert path is not
		// built, so the job feed is the only place it can be loud today.
		//
		// AppVolumesFailed non-zero is a volume this run tried to take and
		// could not — its node was offline, its agent refused, its upload did
		// not land. "Failed, not skipped": the job feed, the OVERDUE tile and
		// the alert path (#298) all see red rather than a green run with a
		// caveat nobody reads.
		//
		// The archive is NOT thrown away for either. It is already written,
		// sealed and pruned to; discarding it would turn one problem into two.
		// So the generation is recorded, the retention is recorded, and then
		// the run ends FAILED with the app or volumes named — the terminal hook
		// writes that verdict onto the row, which still names the generation
		// that landed.
		errMsg, warning := runVerdict(asm.volumeOutcome())
		if errMsg != "" {
			res.Warning = errMsg
			if err := store.MarkRunRetention(sc.Ctx, sc.JobID, res); err != nil {
				log.Printf("storage: record retention for run %s: %v", sc.JobID, err)
			}
			if len(asm.AppsLeftDown) > 0 {
				for _, app := range asm.AppsLeftDown {
					sc.Log("error", fmt.Sprintf("APP LEFT DOWN: %s did not come back after this backup stopped it", app))
				}
				sc.Log("info", fmt.Sprintf("generation %s IS on the target (%s) and is intact — this run is failed for the app(s) above, not for the archive",
					wrote.GenerationID, humanBytes(wrote.SizeBytes)))
			} else {
				for _, v := range asm.FailedVolumes {
					sc.Log("error", fmt.Sprintf("VOLUME FAILED: %s was not backed up by this run; the manifest names why", v))
				}
				sc.Log("info", fmt.Sprintf("generation %s IS on the target (%s) with %d volume member(s) — this run is failed for the volume(s) above, not for what landed",
					wrote.GenerationID, humanBytes(wrote.SizeBytes), asm.AppVolumesCaptured))
			}
			return nil, errors.New(errMsg)
		}

		res.Warning = warning
		if err := store.FinishRun(sc.Ctx, sc.JobID, res); err != nil {
			return nil, fmt.Errorf("record backup run outcome: %w", err)
		}
		// Last word on a successful run. It is the caveat rather than the
		// congratulation whenever anything was missed — a run that ended
		// "backup complete" over a skipped volume would be a false statement
		// about what is on that disk.
		if asm.Complete {
			sc.Log("info", fmt.Sprintf("generation %s is on the target, scope %s: the controlplane's identity set and all %d classified app volume(s) on this cluster, each sealed on its own node",
				wrote.GenerationID, asm.Scope, asm.AppVolumesCaptured))
		} else {
			sc.Log("warn", fmt.Sprintf("generation %s is on the target, scope %s: %d app volume(s) captured, %d NOT — %s",
				wrote.GenerationID, asm.Scope, asm.AppVolumesCaptured, asm.AppVolumesSkipped, appVolumeFanOutReason))
		}
		return json.Marshal(map[string]any{
			"kept":               ack.Kept,
			"pruned":             ack.Pruned,
			"retain":             keep,
			"freeBytes":          ack.FreeBytes,
			"scope":              asm.Scope,
			"complete":           asm.Complete,
			"appVolumesCaptured": asm.AppVolumesCaptured,
			"appVolumesSkipped":  asm.AppVolumesSkipped,
		})
	}
}

// ----- OnTerminal ---------------------------------------------------------

// finalizeRunRow gives the backup_runs row a terminal status on EVERY path the
// job can end on — ADR-0005 Decision 5, and the #53 lesson that
// finalizeTargetRow was written for.
//
// It matters more here than it does for a claim. §4.4 requires failure to be
// LOUD, and a run stranded `running` is the opposite: it renders as a backup
// still in progress, indefinitely, which is the one appearance a failed backup
// must never be able to take. The OVERDUE tile and the alert path (#298) will
// read this table; a row that never reaches `failed` is a row those never fire
// on.
func finalizeRunRow(store *Store, cfg RunConfig) func(context.Context, string, bool, string) {
	return func(ctx context.Context, jobID string, success bool, errMsg string) {
		// Every terminal path frees the capture lock this run may still hold
		// (#830); a run that released it at assemble, or never took it,
		// releases nothing.
		releaseCapture(cfg, jobID)
		row, err := store.GetRun(ctx, jobID)
		if err != nil || row == nil {
			return // not a backup run, or the row was never created
		}
		// §4.7's third discipline, on every terminal path: a run that died
		// between sealing and writing leaves the sealed archive staged, and an
		// orphaned staging file is a permanent disk leak with no owner and no
		// alert. The per-step error paths clean up what they can see; this is
		// the backstop for the ones that cannot (a write that failed after the
		// agent had already been handed the name).
		//
		// A blanket sweep is safe because step 1 refuses to start a second run
		// while one is in flight, so there is never another run's staged
		// artefact here to destroy.
		//
		// The directory is the one step 2 was told about, remembered on the
		// config. Empty means the run never got past step 1 — no staging root
		// was ever resolved, so nothing was staged and there is nothing to
		// sweep.
		if dir := cfg.staging.get(); dir != "" {
			if n, freed := CleanStaging(dir); n > 0 {
				log.Printf("storage: backup run %s left %d staged file(s) behind; removed them (%d bytes)", jobID, n, freed)
			}
		}
		// The ingest generation, on every terminal path. A run that reached
		// the write has already renamed `.partial-<gen>` into place and this
		// finds nothing; a run that died before it leaves the partial
		// directory — with whatever members landed — and that is litter with
		// no manifest, removed here rather than left for a boot sweep the
		// target has no owner for.
		if cfg.Ingest != nil {
			if gen := cfg.generation.get(); gen != "" {
				if err := cfg.Ingest.Abandon(gen); err != nil {
					log.Printf("storage: backup run %s: remove the partial generation %s: %v", jobID, gen, err)
				}
			}
		}
		if row.Status != RunRunning {
			return // already has a verdict
		}
		if errMsg == "" {
			// A job that succeeded with its row still running means a step
			// ended the saga without recording an outcome. Say so rather than
			// inventing a generation that is not on any disk.
			errMsg = "job ended without recording a backup generation"
		}
		if err := store.FailRun(ctx, jobID, errMsg, time.Now().UTC()); err != nil {
			log.Printf("storage: finalize backup run %s: %v", jobID, err)
			return
		}
		log.Printf("storage: backup run %s finalized as failed (%s)", jobID, errMsg)
	}
}

// ReconcileStrandedRuns finalizes running rows whose job is already terminal.
// Called once at api start, for the same reason ReconcileStrandedRows is: the
// hook cannot reach back to a row stranded by a process that died between
// failing the job and firing it.
func ReconcileStrandedRuns(ctx context.Context, store *Store, jobStore *jobs.Store) error {
	rows, err := store.ListRunning(ctx)
	if err != nil {
		return err
	}
	for _, row := range rows {
		j, err := jobStore.GetJob(ctx, row.JobID)
		if err != nil || j == nil {
			continue
		}
		if j.Status != jobs.StatusFailed && j.Status != jobs.StatusSucceeded {
			continue // still genuinely running
		}
		msg := j.Error
		if msg == "" {
			msg = "job reached a terminal state without recording a backup generation"
		}
		if err := store.FailRun(ctx, row.JobID, msg, time.Now().UTC()); err != nil {
			log.Printf("storage: reconcile stranded backup run %s: %v", row.JobID, err)
			continue
		}
		log.Printf("storage: reconciled stranded backup run %s (job already %s)", row.JobID, j.Status)
	}
	return nil
}

// ----- helpers ------------------------------------------------------------

// priorRunTarget reads step 1's verdict.
//
// There is deliberately NO fallback that re-derives it from the store, the way
// claimCheckExisting re-derives an enumeration. Step 1 is where the run's
// generation id is minted and where the target is bound to the ledger row; a
// step that reconstructed a target for itself could write a generation to a
// disk that the recorded run does not name.
func priorRunTarget(sc *jobs.StepCtx) (*runTarget, error) {
	var tgt runTarget
	if err := priorResult(sc, "validate", &tgt); err != nil {
		return nil, err
	}
	if tgt.PartUUID == "" || tgt.NodeID == "" || tgt.GenerationID == "" {
		return nil, errors.New("the validate step left no usable target, so nothing has decided where this backup would go")
	}
	return &tgt, nil
}

// runStagingDir is the ONLY way a step learns where to stage, and it re-derives
// nothing: the answer came off the target node in step 2 and is read back out
// of that step's persisted result.
//
// The alternative — each step resolving a directory from the api's own
// configuration — is the bug this saga shipped with. Two independent
// derivations of one path agree exactly as long as nobody changes either, and
// then they do not, silently, in the configuration that ships.
// checkStagingRoot is the shape gate on the one path in this saga that comes
// off the wire.
//
// Step 1 has already established that the answering agent is the one on this
// host, which is the substantive control — a directory named by a process that
// is already root beside us is not an escalation. This is the second, cheap
// one: a value that is not an absolute, already-clean path is not a staging
// root any agent of ours resolves, so it is a bug or a corrupted reply, and
// either way it must not reach os.MkdirAll, CleanStaging or a file open. `..`
// in particular can never travel: filepath.Clean would have removed it, so a
// path containing one is refused rather than normalised.
func checkStagingRoot(dir string) error {
	if dir == "" {
		return errors.New("it is empty")
	}
	if !filepath.IsAbs(dir) {
		return errors.New("it is not an absolute path")
	}
	if filepath.Clean(dir) != dir {
		return errors.New("it is not a clean path — a staging root with a `..`, a doubled separator or a trailing slash is not one this api will write into")
	}
	return nil
}

// stagedPath is the ONE place a path under the staging root is built, and the
// only way any step in this saga names a staged file.
//
// Both halves are checked HERE, immediately before the join, rather than at the
// boundary each arrived at. That is the point: the root and the name both
// round-trip through the job ledger as JSON between steps, so a check that ran
// once when the value was produced does not cover the read that actually opens
// the file. The root passes checkStagingRoot (absolute, already clean); the
// name passes proto.BackupValidStagingName, the SAME predicate the agent's
// write verb applies to what it is sent — a single path component of
// [A-Za-z0-9._-], no separator, no leading dot. Neither can contribute a
// traversal, so the result is always a direct child of the staging root.
func stagedPath(sc *jobs.StepCtx, name string) (string, error) {
	dir, err := runStagingDir(sc)
	if err != nil {
		return "", err
	}
	if !proto.BackupValidStagingName(name) {
		return "", fmt.Errorf("refusing to touch %q under %s: a staged file is named by a single plain file name and this is not one", name, dir)
	}
	return filepath.Join(dir, name), nil
}

func runStagingDir(sc *jobs.StepCtx) (string, error) {
	var pre runPreflightResult
	if err := priorResult(sc, "preflight", &pre); err != nil {
		return "", err
	}
	dir := strings.TrimSpace(pre.StagingRoot)
	if dir == "" {
		return "", errors.New("the preflight step recorded no staging root, so nothing knows where the agent would look for this archive. Nothing was staged")
	}
	// Re-checked on the way out of the ledger, not only on the way in. The
	// value round-trips through JSON in the job store between steps, and a
	// guard that runs once at the boundary is a guard that does not cover the
	// read — which is where the path is actually joined and opened.
	if err := checkStagingRoot(dir); err != nil {
		return "", fmt.Errorf("the recorded staging root %q is unusable: %w", dir, err)
	}
	return dir, nil
}

func priorResult(sc *jobs.StepCtx, step string, into any) error {
	raw, ok := sc.PriorResults[step]
	if !ok || len(raw) == 0 {
		return fmt.Errorf("step %q left no result; a backup step does not reconstruct its own inputs", step)
	}
	if err := json.Unmarshal(raw, into); err != nil {
		return fmt.Errorf("decode %q result: %w", step, err)
	}
	return nil
}

// stagingName builds the plain file name a staged artefact gets. It must
// satisfy proto.BackupValidStagingName, which is what the agent checks before
// it will read anything.
func stagingName(generationID, kind string) string {
	return generationID + "." + kind
}

// fileSize is the size of a file, or zero if it cannot be read. Zero is a safe
// answer for the two callers: the staging guard sizes UP from it (a zero
// contribution only makes the estimate smaller, and the database is always
// present in production), and the preflight estimate is advisory.
func fileSize(path string) uint64 {
	if strings.TrimSpace(path) == "" {
		return 0
	}
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return 0
	}
	return byteCount(info.Size())
}

// AppLister is the installed-app list §4.5's fan-out enumerates, narrowed to
// the one method it calls. Satisfied by *apps.Store.
//
// An interface rather than the concrete store so this package does not have to
// stand up an app database to test a plan, and so the dependency reads as what
// it is: the fan-out needs to know what is installed, and nothing else.
type AppLister interface {
	List(ctx context.Context) ([]*apps.App, error)
}

// runVolumeOutcome is what a run's fan-out decided, in the shape runPrune's
// verdict reads. It is derived from the manifest's own record by
// volumeOutcome, which both runAssemble (into its step result) and the restore
// boot's RestoredRunReconciler (from the restored manifest) call, so the two
// cannot reach different verdicts over the same generation (#903).
type runVolumeOutcome struct {
	Complete           bool
	AppVolumesCaptured int
	AppVolumesSkipped  int
	AppVolumesFailed   int
	FailedVolumes      []string
	FailedApps         []AppFailure
	AppsLeftDown       []string
}

// volumeOutcome derives the verdict inputs from a manifest's fan-out record
// and its Complete flag.
func volumeOutcome(r AppVolumeReport, complete bool) runVolumeOutcome {
	return runVolumeOutcome{
		Complete:           complete,
		AppVolumesCaptured: r.CapturedCount,
		AppVolumesSkipped:  r.SkippedCount,
		AppVolumesFailed:   r.FailedCount,
		FailedVolumes:      r.Failed,
		FailedApps:         r.FailedApps(),
		AppsLeftDown:       r.AppsLeftDown,
	}
}

// volumeOutcome is the same inputs, as the assemble step recorded them.
func (a runAssembleResult) volumeOutcome() runVolumeOutcome {
	return runVolumeOutcome{
		Complete:           a.Complete,
		AppVolumesCaptured: a.AppVolumesCaptured,
		AppVolumesSkipped:  a.AppVolumesSkipped,
		AppVolumesFailed:   a.AppVolumesFailed,
		FailedVolumes:      a.FailedVolumes,
		FailedApps:         a.FailedApps,
		AppsLeftDown:       a.AppsLeftDown,
	}
}

// runVerdict is the rule a run that wrote its generation ends on. A non-empty
// errMsg fails the run with that message: an app left down first (§4.7), then
// a volume the run tried to take and could not (§4.4). Otherwise the run
// succeeds, and warning is the caveat an incomplete generation carries.
func runVerdict(o runVolumeOutcome) (errMsg, warning string) {
	switch {
	case len(o.AppsLeftDown) > 0:
		return appsLeftDownMessage(o.AppsLeftDown), ""
	case o.AppVolumesFailed > 0:
		return failedVolumesMessage(o.FailedApps, o.FailedVolumes), ""
	case !o.Complete:
		return "", fmt.Sprintf("%d app volume(s) were not captured; the manifest names each one and its reason", o.AppVolumesSkipped)
	}
	return "", ""
}

// appsLeftDownMessage is the sentence a run dies on when a backup stopped an
// app and could not start it again. It names the apps, says what is happening
// about it, and says what the operator should check.
func appsLeftDownMessage(apps []string) string {
	subject := "an app"
	if len(apps) > 1 {
		subject = "apps"
	}
	return fmt.Sprintf("BACKUP LEFT %s DOWN: %s was stopped to take a consistent copy and did not come back. "+
		"The archive for this run IS on the backup target and is intact — this run is failed for the outage, not for the backup. "+
		"The agent keeps retrying in the background and will try again at its next start; check the app's own job history "+
		"if it is still down. design/storage.md §4.7 treats an app left down by a backup as worse than a failed backup, "+
		"which is why this run ends red",
		strings.ToUpper(subject), strings.Join(apps, ", "))
}

// failedVolumesMessage is the terminal entry a run dies on when a classified
// volume it tried to take did not make it into the generation.
//
// One line per APP, each naming the app, its node, the volumes and the
// fan-out's own reason — the job feed's terminal entry is the third of §4.4's
// three surfaces, and "the manifest names the reason" is not naming it. The
// flat volume list is the fallback for a result written by a build that
// carried no per-app grouping.
func failedVolumesMessage(apps []AppFailure, vols []string) string {
	var b strings.Builder
	switch {
	case len(apps) == 1:
		fmt.Fprintf(&b, "BACKUP FAILED FOR APP %s", apps[0].App)
	case len(apps) > 1:
		fmt.Fprintf(&b, "BACKUP FAILED FOR %d APPS", len(apps))
	case len(vols) == 1:
		fmt.Fprintf(&b, "BACKUP FAILED FOR APP VOLUME %s", vols[0])
	default:
		fmt.Fprintf(&b, "BACKUP FAILED FOR APP VOLUMES %s", strings.Join(vols, ", "))
	}
	b.WriteString(" — each app's backup did not happen, and here is why:")
	if len(apps) == 0 {
		b.WriteString(" a node offline at backup time, an agent that refused, or an upload that did not land; the manifest names the reason for each.")
	}
	for _, f := range apps {
		ids := make([]string, 0, len(f.Volumes))
		for _, v := range f.Volumes {
			ids = append(ids, f.App+"/"+v)
		}
		where := ""
		if f.Node != "" {
			where = " on " + f.Node
		}
		fmt.Fprintf(&b, "\n  • %s%s: %s — %s", f.App, where, strings.Join(ids, ", "), f.Reason)
	}
	b.WriteString("\nEverything else this run captured IS on the backup target, sealed and indexed — this run is failed for what is missing, not for what landed. " +
		"design/storage.md §4.4: an app whose backup did not happen has a FAILED backup, not a skipped one")
	return b.String()
}
