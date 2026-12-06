package storage

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
)

// The sign-in data in the identity archive (geekdojo/geekdojo-brain#1006,
// Identity 5.3).
//
// # The capture
//
// Step 3c, snapshot_identity, runs straight after the secret store's step
// (or the database snapshot when there is no store), inside the capture lock
// the run already holds: readiness, the version marker, then quiesce, stop,
// a cold copy of the sign-in database's data directory into one staged tar,
// start, and a wait for the sign-in service to answer ready before the
// quiesce is released. The stop, the copy and the start are #1008's
// pre-update copy's, reused (coldCopy and identityCopyLayout).
//
// # What the archive carries
//
// identity/data and every directory and file under it, and
// identity/keycloak-version. Assemble writes the directories 0700 and the
// files 0600 with no owner, the modes initdb writes, and records the
// sign-in service's release and the database's major version in the inner
// manifest (Manifest.IdentityVersions), so a restore lands only where both
// are the same. The identity CA is not in it (identityExclusions).

// Names of the sign-in data's capture.
const (
	identityCaptureStagingKind = "identity"
	identityCaptureStepName    = "snapshot_identity"
)

// The member notes the manifest and the restore report carry.
const (
	identityDataNote    = "the sign-in data, a cold copy of the sign-in database taken with it stopped — every account, password, passkey, app client and realm key"
	identityVersionNote = "the sign-in service release that wrote the sign-in data, so a restore can refuse data another release wrote"
)

// IdentityCaptureResult is snapshot_identity's result: counts and the
// version, nothing from the data.
type IdentityCaptureResult struct {
	StagingName string `json:"stagingName"`
	Files       int    `json:"files"`
	Dirs        int    `json:"dirs"`
	SizeBytes   uint64 `json:"sizeBytes"`
	Version     string `json:"version"`
}

// errIdentityCaptureNoArchive opens every refusal of step 3c.
const errIdentityCaptureNoArchive = "The sign-in data could not be copied for this backup, so it captured nothing and wrote nothing: an archive without the sign-in data would restore a blank sign-in service."

// The capture's refusals. Each is a sentence the job records and the
// job-failed alert carries; the cause goes to the job feed, never a path or
// the service's own text into the sentence (ERR-MESSAGE).
const (
	errIdentityReadinessUnknown = sentenceError(errIdentityCaptureNoArchive + " Whether sign-in is ready could not be read; run the backup again once sign-in is ready.")
	errIdentityVersionUnknown   = sentenceError(errIdentityCaptureNoArchive + " The sign-in service's version could not be read; the job feed names the cause.")
	errIdentityStopFailed       = sentenceError(errIdentityCaptureNoArchive + " The sign-in service could not be stopped for its copy; it was started again, and the job feed names the cause.")
	errIdentityCopyFailed       = sentenceError(errIdentityCaptureNoArchive + " The sign-in data could not be copied; the sign-in service was started again, and the job feed names the cause.")
	errIdentityStartFailed      = sentenceError(errIdentityCaptureNoArchive + " The sign-in service did not start again after its copy; its own unit keeps restarting it, and the sign-in alert says when it is back.")
	errIdentityReadyFailed      = sentenceError(errIdentityCaptureNoArchive + " The sign-in service did not answer ready after its copy; the sign-in alert says when it is back.")
	errIdentityCaptureMissing   = sentenceError("This backup has no usable copy of the sign-in data, so it wrote nothing: an archive without the sign-in data would restore a blank sign-in service. Run the backup again.")
	// errIdentityCaptureNotConfigured is an api that captures the sign-in
	// data with no data directory to copy.
	errIdentityCaptureNotConfigured = sentenceError("This api captures the sign-in data but knows no sign-in data directory, so this backup wrote nothing. The api's configuration names it.")
)

// identityCaptureNotReady is the refusal for a sign-in service whose
// readiness names a state: that state's own sentence.
func identityCaptureNotReady(sentence string) error {
	return sentenceError(errIdentityCaptureNoArchive + " " + sentence + " Run the backup again once sign-in is ready.")
}

// CaptureIdentity is step 3c's core: it refuses a sign-in service that is
// not ready or whose version marker is absent, empty, unreadable or too
// long, before anything stops; then takes the cold copy of dataDir to dst
// under one quiesce. It fails closed: a failure after the stop starts the
// service again, and every failure leaves no file at dst. Exported for the
// real-systemd test (TC-1006-18).
func CaptureIdentity(sc *jobs.StepCtx, src IdentitySource, dataDir, dst string) (IdentityCaptureResult, error) {
	notReady, err := src.Readiness(sc.Ctx)
	if err != nil {
		sc.Log("error", fmt.Sprintf("sign-in readiness unreadable: %v", err))
		return IdentityCaptureResult{}, errIdentityReadinessUnknown
	}
	if notReady != "" {
		return IdentityCaptureResult{}, identityCaptureNotReady(notReady)
	}
	version, err := src.Version(sc.Ctx)
	if err == nil && (strings.TrimSpace(version) == "" || len(version) > storeCaptureVersionLimit) {
		err = fmt.Errorf("the version marker is absent or unusable (%d byte(s))", len(version))
	}
	if err != nil {
		sc.Log("error", fmt.Sprintf("sign-in service version unreadable: %v", err))
		return IdentityCaptureResult{}, errIdentityVersionUnknown
	}
	// coldCopy has put a failure's cause in the job feed; the stage picks
	// the sentence.
	files, dirs, size, stage, _ := coldCopy(sc, src, dst, identityCopyNoun, func(dst string) (coldCopyCount, error) {
		return stageColdCopy(dst, dataDir, identityCopyLayout(version))
	})
	switch stage {
	case coldCopyStop:
		return IdentityCaptureResult{}, errIdentityStopFailed
	case coldCopyCopy:
		return IdentityCaptureResult{}, errIdentityCopyFailed
	case coldCopyStart:
		return IdentityCaptureResult{}, errIdentityStartFailed
	case coldCopyReady:
		return IdentityCaptureResult{}, errIdentityReadyFailed
	}
	sc.Log("info", fmt.Sprintf("sign-in service started and ready: version %s", version))
	return IdentityCaptureResult{Files: files, Dirs: dirs, SizeBytes: byteCount(size), Version: version}, nil
}

// runSnapshotIdentity is step 3c: the staged path the way snapshot_store
// resolves its own, then CaptureIdentity.
func runSnapshotIdentity(cfg RunConfig) jobs.DoFn {
	return func(sc *jobs.StepCtx) (json.RawMessage, error) {
		tgt, err := priorRunTarget(sc)
		if err != nil {
			return nil, err
		}
		var snap runSnapshotResult
		if err := priorResult(sc, "snapshot_db", &snap); err != nil {
			return nil, err
		}
		if strings.TrimSpace(cfg.Sources.IdentityDataDir) == "" {
			return nil, errIdentityCaptureNotConfigured
		}
		name := stagingName(tgt.GenerationID, identityCaptureStagingKind)
		dst, err := stagedPath(sc, name)
		if err != nil {
			return nil, err
		}
		res, err := CaptureIdentity(sc, cfg.Identity, cfg.Sources.IdentityDataDir, dst)
		if err != nil {
			return nil, err
		}
		res.StagingName = name
		return json.Marshal(res)
	}
}

// readIdentityCapture reads the staged sign-in data copy at p for Assemble:
// its members, and the versions that wrote it. It refuses a copy with no
// data file, no PG_VERSION or no version member, so an archive that claims
// the sign-in data always carries it.
func readIdentityCapture(p string) ([]captureMember, *IdentityVersions, error) {
	r, err := readCapture(p, identityCaptureKind)
	if err != nil {
		return nil, nil, fmt.Errorf("%w (%v)", errIdentityCaptureMissing, err)
	}
	pg := strings.TrimSpace(string(r.kept[identityPGVersionArchivePath]))
	kc := strings.TrimSpace(string(r.kept[identityVersionArchivePath]))
	if r.files == 0 || pg == "" || kc == "" {
		return nil, nil, fmt.Errorf("%w (the staged copy has %d data file(s), PG_VERSION %t, version member %t)",
			errIdentityCaptureMissing, r.files, pg != "", kc != "")
	}
	return r.members, &IdentityVersions{Keycloak: kc, PostgresMajor: pg}, nil
}
