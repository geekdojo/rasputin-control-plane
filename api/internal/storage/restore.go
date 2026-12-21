package storage

import (
	"archive/tar"
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/nats-io/nats.go"

	"github.com/geekdojo/rasputin-control-plane/backupxfer/fsat"
	"github.com/geekdojo/rasputin-control-plane/proto"
)

// design/storage.md §4.5's restore, phase 1: the IDENTITY SET, before the
// api's first start (#291).
//
// # Where this runs, and what it is
//
// A re-flashed controlplane boots into first-run with an empty
// /var/lib/rasputin. If a disk attached to it carries a Rasputin backup set
// with generations, the first-run surface offers "Restore from this backup"
// beside "Set up fresh". No OS-image change; the api does all of it, and the
// path is open only while NO OPERATOR EXISTS — the moment a passkey is
// registered it closes (see the HTTP handler). That is the same posture as
// the first-user registration race iam.md §3.1 already accepts, on the same
// window, and it is what "restore-before-first-boot" means in a product where
// the api is the only thing that runs.
//
// # Custody is authorization
//
// The archive is authenticated by its AEAD under a key only the holder of the
// passphrase or the recovery code can derive. There is no separate signature:
// a signing key that survived re-flash would be the same custody problem
// again. Possession of a custody secret IS the authorization to restore, and
// the api proves it before touching anything — the supplied private key must
// derive the public key the disk's own marker carries.
//
// # The private key transits once
//
// The browser unwraps it and sends it over TLS; the api holds it in memory
// for the duration of one restore and zeroes it on every exit path. It is
// never logged, never written to the ledger, never in a step result — there
// is no job for it to be a step result OF, deliberately: a job spec is
// persisted and rendered, and this is the one request body that must not be.
// So the restore is a synchronous handler, not a saga.
//
// # This is the trust-injection seam #230's MEDIUM lived in
//
// Root writing into the identity directory from a disk somebody plugged in.
// Every extracted path is validated beneath the root; every open goes through
// backupxfer/fsat (openat, O_NOFOLLOW, fstat) relative to an fd, never by
// path; symlink members are refused, not recreated; `..` and absolute paths
// are refused; sizes are bounded by the manifest; the manifest's per-entry
// sha256 is verified on every entry before it counts as restored. Everything
// lands in a staging directory first and moves into place once, at the next
// start, before any database is opened — so a failed restore leaves the
// partition exactly as it found it.
//
// # Scope: identity only, and said so
//
// rasputin.db, trust/mesh-ca.{key,pem}, bus/bus.key and mesh/headscale. App volumes live
// on compute nodes and their restore is the reverse transport — phase 2.
// Every app-volume member the generation holds is recorded BY NAME in the
// restore's own report as present and not restored, so nobody mistakes an
// identity restore for a full one.

// Directory names under the data dir. restorePendingDirName is the handoff to
// the next start; restoreAppliedDirName is the report waiting to be written
// into the restored database; restoreStagingPrefix is an extraction in
// progress, swept if the process dies mid-way.
const (
	restorePendingDirName = "restore-pending"
	restoreAppliedDirName = "restore-applied"
	restoreStagingPrefix  = ".restore-staging-"
	restoreReportFile     = "restore.json"
	// restoreReplacedPrefix holds the fresh install's own identity files,
	// moved aside rather than deleted when the restore is applied.
	restoreReplacedPrefix = "restore-replaced-"
)

// RestorePhase names what this build restores. Stamped into every report so a
// reader years from now knows an "identity" restore put no app data back.
const RestorePhase = "identity"

// Bounds on what is read off the disk before anything is trusted.
const (
	maxMarkerBytes   = 64 << 10
	maxManifestBytes = 8 << 20
	// maxRestoreEntries bounds the manifest's entry list; the identity set is
	// a database, two PEMs and a small state tree.
	maxRestoreEntries = 10000
)

// Errors a caller branches on. Each is a refusal that touched nothing.
var (
	// ErrRestoreKeyMismatch — the supplied private key does not derive the
	// public key on the disk's marker. The passphrase or recovery code opened
	// a wrapping, and what was inside is not this disk's key.
	ErrRestoreKeyMismatch = errors.New("the supplied archive key does not belong to this disk: it does not derive the public key its marker carries")
	// ErrRestorePending — a prepared restore is already waiting for the next
	// start. One at a time; the operator restarts, or removes it.
	ErrRestorePending = errors.New("a restore is already prepared and waiting for the api to restart; refusing to prepare a second one")
	// ErrRestoreArchive — the archive or its manifest failed a check. The
	// message names which. Nothing outside the staging directory was written,
	// and the staging directory is gone.
	ErrRestoreArchive = errors.New("the archive did not pass verification")
	// ErrRestoreSealBusy — RestoreConfig.SealGuard refused: a seal-key
	// rotation holds the capture lock, or the seal files are not Clean or
	// cannot be read (#765, AC8). Nothing was read or written. The error's
	// text is the guard's own sentence (RestoreSealBusyError).
	ErrRestoreSealBusy = errors.New("the seal key is being rotated or is not settled")
)

// ErrRestoreVersion — the archive was not taken on this control-plane
// version, records no version, or this build carries no version stamp
// (geekdojo/geekdojo-brain#872). Refused before anything is staged or
// stopped. RestoreVersionError carries the operator's sentence.
var ErrRestoreVersion = errors.New("the backup was not taken on this control-plane version")

// RestoreVersionError is a version-lock refusal. Taken is the version the
// archive's inner (AEAD-protected) manifest records, empty when it records
// none; Running is this build's stamp, empty when it has none. Error() is the
// Go-style value for wrapping and logs; Sentence() is what the operator
// reads. It matches ErrRestoreVersion.
type RestoreVersionError struct{ Taken, Running string }

func (e *RestoreVersionError) Error() string {
	switch {
	case e.Running == "":
		return "restore version: this build carries no control-plane version stamp"
	case e.Taken == "":
		return fmt.Sprintf("restore version: the backup records no control-plane version; this build runs %s", e.Running)
	default:
		return fmt.Sprintf("restore version: the backup was taken on control-plane version %s; this build runs %s", e.Taken, e.Running)
	}
}

// Sentence is the refusal in the operator's words: one sentence or two, each
// with a capital and a full stop (ERR-MESSAGE). It names version strings
// only, never a path.
func (e *RestoreVersionError) Sentence() string {
	switch {
	case e.Running == "":
		return "This control plane build carries no version stamp, so it cannot tell whether a backup belongs to it. Restore from a released image."
	case e.Taken == "":
		return "This backup records no control plane version, so this control plane cannot tell which release took it. Restore it on the release it was taken on."
	default:
		return fmt.Sprintf("This backup was taken on control plane version %s, and this control plane runs version %s. Flash release %s onto this board and restore again.", e.Taken, e.Running, e.Taken)
	}
}

func (e *RestoreVersionError) Is(target error) bool { return target == ErrRestoreVersion }

// ErrRestoreCluster — the archive was taken on another cluster, or either
// side names none (geekdojo/geekdojo-brain#1006). Refused before anything is
// staged. RestoreClusterError carries the operator's sentence.
var ErrRestoreCluster = errors.New("the backup was not taken on this cluster")

// RestoreClusterError is a cluster-id refusal. Taken is the cluster id the
// archive's inner manifest records; Running is the one this control plane was
// flashed with. Either may be empty.
type RestoreClusterError struct{ Taken, Running string }

func (e *RestoreClusterError) Error() string {
	return fmt.Sprintf("restore cluster: the backup was taken on cluster %q; this control plane was flashed as %q", e.Taken, e.Running)
}

// Sentence is the refusal in the operator's words (ERR-MESSAGE): cluster ids
// only, never a path.
func (e *RestoreClusterError) Sentence() string {
	switch {
	case e.Taken == "":
		return "This backup records no cluster id, so this control plane cannot tell which cluster took it. Restore a backup this cluster took."
	case e.Running == "":
		return fmt.Sprintf("This control plane was flashed with no cluster id, so it cannot tell whether this backup belongs to it. Flash this board with cluster id %s and restore again.", e.Taken)
	default:
		return fmt.Sprintf("This backup was taken on cluster %s, and this control plane was flashed as cluster %s. Flash this board with cluster id %s and restore again.", e.Taken, e.Running, e.Taken)
	}
}

func (e *RestoreClusterError) Is(target error) bool { return target == ErrRestoreCluster }

// ErrRestoreIdentityVersion — the archive's sign-in data was written by
// other sign-in versions than this control plane runs, or this control plane
// could not read its own (geekdojo/geekdojo-brain#1006). Refused before
// anything is staged. RestoreIdentityVersionError carries the sentence.
var ErrRestoreIdentityVersion = errors.New("the backup's sign-in data was not written by this control plane's sign-in versions")

// RestoreIdentityVersionError is an identity-version refusal. Taken is the
// archive's IdentityVersions and Running this board's; nil is "no sign-in
// data" and "no sign-in service". Release is the control-plane release the
// backup was taken on. Unreadable, when set, is why this board's versions
// could not be read, and then Running is nil.
type RestoreIdentityVersionError struct {
	Taken, Running *IdentityVersions
	Release        string
	Unreadable     error
}

func (e *RestoreIdentityVersionError) Error() string {
	if e.Unreadable != nil {
		return fmt.Sprintf("restore identity versions: this control plane's could not be read: %v", e.Unreadable)
	}
	return fmt.Sprintf("restore identity versions: the backup's are %s; this control plane runs %s", e.Taken.text(), e.Running.text())
}

// Sentence is the refusal in the operator's words (ERR-MESSAGE): version
// strings only, never a path or an engine's text.
func (e *RestoreIdentityVersionError) Sentence() string {
	switch {
	case e.Unreadable != nil:
		return "This control plane could not read its own sign-in service versions, so it cannot tell whether this backup's sign-in data belongs to it. Nothing was changed; restart the control plane and restore again, and if this returns the api log names the cause."
	case e.Taken == nil:
		return fmt.Sprintf("This backup carries no sign-in data, and this control plane runs sign-in service %s on database version %s, so restoring it would leave sign-in empty. Restore a backup taken with sign-in running.", e.Running.Keycloak, e.Running.PostgresMajor)
	case e.Running == nil:
		return fmt.Sprintf("This backup's sign-in data was written by sign-in service %s on database version %s, and this control plane runs no sign-in service. Flash release %s onto this board and restore again.", e.Taken.Keycloak, e.Taken.PostgresMajor, e.Release)
	default:
		return fmt.Sprintf("This backup's sign-in data was written by sign-in service %s on database version %s, and this control plane runs sign-in service %s on database version %s. Flash release %s onto this board and restore again.",
			e.Taken.Keycloak, e.Taken.PostgresMajor, e.Running.Keycloak, e.Running.PostgresMajor, e.Release)
	}
}

func (e *RestoreIdentityVersionError) Is(target error) bool {
	return target == ErrRestoreIdentityVersion
}

func (e *RestoreIdentityVersionError) Unwrap() error { return e.Unreadable }

// text is v for an error value.
func (v *IdentityVersions) text() string {
	if v == nil {
		return "none"
	}
	return fmt.Sprintf("keycloak %q postgres %q", v.Keycloak, v.PostgresMajor)
}

// equal compares two readings exactly, nil counting as a value.
func (v *IdentityVersions) equal(o *IdentityVersions) bool {
	if v == nil || o == nil {
		return v == nil && o == nil
	}
	return *v == *o
}

// RestoreSealBusyError is a SealGuard refusal. Its Error() is the guard's
// sentence, which names no path; it matches ErrRestoreSealBusy.
type RestoreSealBusyError struct{ Reason error }

func (e *RestoreSealBusyError) Error() string        { return e.Reason.Error() }
func (e *RestoreSealBusyError) Unwrap() error        { return e.Reason }
func (e *RestoreSealBusyError) Is(target error) bool { return target == ErrRestoreSealBusy }

// SealGuard is the seal-key rotation's restore check (ARCH-ISP):
// sealrotate.Gate implements it.
type SealGuard interface {
	// CheckRestore returns nil when a restore may be staged, or a sentence.
	CheckRestore() error
}

// RestoreConfig is the environment a restore runs in.
type RestoreConfig struct {
	// NC is the bus, for the co-located agent's storage verbs.
	NC *nats.Conn
	// SelfNodeID is the node this api runs on. Restore reads the disk through
	// the filesystem — the agent mounts it and reports where — so the disk
	// has to be on this host, and every RPC goes to this node and no other.
	// Empty refuses every restore rather than trusting whoever answers.
	SelfNodeID string
	// DataDir is /var/lib/rasputin: where the staging directory is created
	// and where the pending restore waits.
	DataDir string
	// ClusterID is what THIS box was flashed with (RASPUTIN_CLUSTER_ID). It is
	// reported beside each candidate so the UI can warn when an archive was
	// written by a cluster of a different name — the RP ID passkeys bind to
	// is derived from it, so the two must agree for the restored passkeys to
	// work.
	ClusterID string
	// Store is the backup ledger, optional. When wired, a CLAIMED target that
	// is not among the attached disks is named in the response with its last
	// health check (#398), so the restore surface says "your backup disk is
	// MISSING since …" rather than showing an empty list. A fresh
	// replacement controlplane has no ledger and no such rows.
	Store *Store
	// SealGuard refuses a restore while a seal-key rotation runs or the seal
	// files are not Clean (#765). Nil means no secret store is wired and
	// nothing is checked.
	SealGuard SealGuard
	// ControlPlaneVersion is this api build's release version, stamped at
	// link time and wired by main. A restore accepts only an archive whose
	// inner manifest records this exact string (#872). Empty refuses every
	// restore.
	ControlPlaneVersion string
	// IdentityVersions reads this board's sign-in service release (its
	// version marker) and sign-in database major version
	// (geekdojo/geekdojo-brain#1006). A restore accepts only an archive whose
	// IdentityVersions are exactly these. Nil means no sign-in service: then
	// only an archive with no sign-in data is accepted. An error refuses the
	// restore.
	IdentityVersions func(ctx context.Context) (*IdentityVersions, error)

	// unsealStarted, when set, is handed the unseal goroutine's finished
	// channel as soon as it starts. Unexported: only this package's tests set
	// it, to prove the goroutine ends on every refusal path.
	unsealStarted func(finished <-chan struct{})
}

// ClaimedTargetAbsent is a claimed target the candidate scan did not find
// (#398): the disk this cluster believes is its backup target is not attached
// to the node that should hold it.
type ClaimedTargetAbsent struct {
	PartUUID string                    `json:"partUuid"`
	Label    string                    `json:"label,omitempty"`
	NodeID   string                    `json:"nodeId"`
	Health   *proto.BackupTargetHealth `json:"health,omitempty"`
	// Problem is the sentence: the target's label, and its last health check
	// in the same words the storage page and the run's refusal use.
	Problem string `json:"problem"`
}

// RestoreCandidate is one attached disk carrying a Rasputin backup set, as
// the first-run restore surface shows it.
type RestoreCandidate struct {
	NodeID     string                 `json:"nodeId"`
	DevicePath string                 `json:"devicePath"`
	Model      string                 `json:"model,omitempty"`
	Serial     string                 `json:"serial,omitempty"`
	SizeBytes  uint64                 `json:"sizeBytes"`
	Transport  proto.StorageTransport `json:"transport"`
	Removable  bool                   `json:"removable"`
	// Marker is the disk's own record of itself: cluster id, partition UUID,
	// key id, the PUBLIC key, and the two WRAPPED copies of the private key
	// the browser needs in order to unwrap. Ciphertext and identifiers — the
	// same thing the disk publishes to anyone holding it.
	Marker *proto.StorageBackupSet `json:"marker,omitempty"`
	// Generations are the retained generations on the disk, newest first,
	// each with what its clear-text manifest says it holds.
	Generations []RestoreGeneration `json:"generations"`
	// Restorable is true when this disk can be restored from at all; Problem
	// says why not when it is false.
	Restorable bool   `json:"restorable"`
	Problem    string `json:"problem,omitempty"`
}

// RestoreGeneration is one generation as its clear-text manifest describes it.
type RestoreGeneration struct {
	ID              string    `json:"id"`
	CreatedAt       time.Time `json:"createdAt"`
	Scope           string    `json:"scope,omitempty"`
	Complete        bool      `json:"complete"`
	KeyID           string    `json:"keyId,omitempty"`
	ClusterID       string    `json:"clusterId,omitempty"`
	ManifestVersion int       `json:"manifestVersion"`
	ArchiveBytes    uint64    `json:"archiveBytes"`
	// IdentityEntries is how many files the identity archive holds.
	IdentityEntries int `json:"identityEntries"`
	// AppVolumesPresent names every app volume the generation holds — which
	// this phase will NOT restore — and AppVolumesAbsent every classified
	// volume the run did not capture, with its reason.
	AppVolumesPresent []AppVolumeMention `json:"appVolumesPresent"`
	AppVolumesAbsent  []AppVolumeMention `json:"appVolumesAbsent"`
	Restorable        bool               `json:"restorable"`
	Problem           string             `json:"problem,omitempty"`
}

// AppVolumeMention is one app volume named in a report: present in the
// generation (Member set) or absent from it (Reason set).
type AppVolumeMention struct {
	Name      string `json:"name"`
	Class     string `json:"class,omitempty"`
	NodeID    string `json:"nodeId,omitempty"`
	Member    string `json:"member,omitempty"`
	SizeBytes uint64 `json:"sizeBytes,omitempty"`
	Reason    string `json:"reason,omitempty"`
}

// RestoreCandidatesResponse is GET /api/restore/candidates.
type RestoreCandidatesResponse struct {
	NodeID string `json:"nodeId"`
	// ClusterID is this box's own cluster id, for the mismatch warning.
	ClusterID  string             `json:"clusterId"`
	Candidates []RestoreCandidate `json:"candidates"`
	// ClaimedAbsent names every claimed target the scan did not find (#398).
	// Empty on a fresh controlplane with no ledger, and whenever every claimed
	// disk is attached.
	ClaimedAbsent []ClaimedTargetAbsent `json:"claimedAbsent"`
	Ts            time.Time             `json:"ts"`
}

// RestoreRequest is one restore, as PrepareRestore takes it.
type RestoreRequest struct {
	PartUUID     string
	GenerationID string
	KeyID        string
	// PrivateKey is the 32-byte X25519 scalar the browser unwrapped. Borrowed:
	// the caller zeroes it when PrepareRestore returns, on every path.
	PrivateKey []byte
}

// RestoredEntry is one identity file put back, with the digest that was
// verified before it counted.
type RestoredEntry struct {
	Path      string `json:"path"`
	SizeBytes int64  `json:"sizeBytes"`
	SHA256    string `json:"sha256"`
	Note      string `json:"note,omitempty"`
}

// NotRestoredItem is an identity-archive member this phase did not put back.
type NotRestoredItem struct {
	Path   string `json:"path"`
	Reason string `json:"reason"`
}

// RestoreReport is the record of one restore: what was put back, with
// digests; what was present and NOT put back, by name; the generation; the
// key id; and when. Written into the restored database so the Storage page
// can say "this cluster was restored from generation X on date Y".
//
// No field here carries key material, and none can be added: this struct is
// persisted and served.
type RestoreReport struct {
	ID string `json:"id"`
	// Phase is RestorePhase (identity, phase 1) or RestorePhaseAppVolumes
	// (one app's data, phase 2). JobID is the saga for a phase-2 restore;
	// phase 1 has none.
	Phase string `json:"phase"`
	JobID string `json:"jobId,omitempty"`
	// The generation, as its manifest described it.
	GenerationID        string    `json:"generationId"`
	GenerationCreatedAt time.Time `json:"generationCreatedAt"`
	ClusterID           string    `json:"clusterId,omitempty"`
	KeyID               string    `json:"keyId,omitempty"`
	Scope               string    `json:"scope,omitempty"`
	Complete            bool      `json:"complete"`
	ManifestVersion     int       `json:"manifestVersion"`
	// GenerationJobID and GenerationAppVolumes are the manifest's jobId and
	// appVolumes: the backup run that wrote the generation and what it
	// captured. The restore boot settles that run from them, because the
	// restored database caught it mid-job (#903). Phase 1 only; JobID above
	// already means the phase-2 saga.
	GenerationJobID      string           `json:"generationJobId,omitempty"`
	GenerationAppVolumes *AppVolumeReport `json:"generationAppVolumes,omitempty"`
	// The disk it came from.
	PartUUID    string `json:"partUuid"`
	SourceLabel string `json:"sourceLabel,omitempty"`
	NodeID      string `json:"nodeId"`
	// SealedDigest is over the archive as read; SealedBytes its length.
	SealedDigest string `json:"sealedDigest"`
	SealedBytes  uint64 `json:"sealedBytes"`
	// Restored is every identity file put back, with its verified digest.
	Restored []RestoredEntry `json:"restored"`
	// NotRestored is every member of the identity archive this phase left
	// alone — a version-1 generation's in-archive app volumes, for instance.
	NotRestored []NotRestoredItem `json:"notRestored"`
	// AppVolumesPresent names every app-volume member the generation holds.
	// PRESENT AND NOT RESTORED: app volumes are phase 2.
	AppVolumesPresent []AppVolumeMention `json:"appVolumesPresent"`
	// AppVolumesAbsent names every classified volume the run did not capture.
	AppVolumesAbsent []AppVolumeMention `json:"appVolumesAbsent"`
	// AppID, AppName and AppVolumes are a phase-2 report's own: which app,
	// and every volume the restore considered — restored, failed or
	// skipped, each with its reason and the restart facts.
	AppID      string                   `json:"appId,omitempty"`
	AppName    string                   `json:"appName,omitempty"`
	AppVolumes []AppVolumeRestoreRecord `json:"appVolumes,omitempty"`
	// Warning is the standing caveat, in prose, for a reader who has this
	// record and nothing else.
	Warning    string     `json:"warning"`
	PreparedAt time.Time  `json:"preparedAt"`
	AppliedAt  *time.Time `json:"appliedAt,omitempty"`
	RecordedAt *time.Time `json:"recordedAt,omitempty"`
	// TrustRedelivery is what the start that applied an identity restore
	// found when it kicked the mesh reconcile: which enrolled nodes were
	// still trusting the CA the restore replaced and were re-delivered the
	// restored one, and which had not yet said what they trust. Nil until
	// that kick has run (the mesh takes a while to come up after the
	// restart); see RecordRestoreTrustRedelivery.
	TrustRedelivery *TrustRedeliveryRecord `json:"trustRedelivery,omitempty"`
}

// RestoredStore reports whether this restore staged the secret store's
// members, which the empty-store marker re-bases on (#765).
func (r *RestoreReport) RestoredStore() bool {
	for _, e := range r.Restored {
		if strings.HasPrefix(e.Path, storeUnitArchivePrefix) {
			return true
		}
	}
	return false
}

// RestoredIdentity reports whether this restore put back the identity
// service's data: a restored member under identity/data/, which the
// blank-identity marker re-bases on (geekdojo/geekdojo-brain#1010). The
// identity/data directory entry alone, the version marker, and a member
// listed only as not restored do not count.
func (r *RestoreReport) RestoredIdentity() bool {
	for _, e := range r.Restored {
		if strings.HasPrefix(e.Path, identityDataArchivePrefix+"/") {
			return true
		}
	}
	return false
}

// TrustRedeliveryRecord is the controlplane-CA re-delivery an identity restore
// kicked (mesh converge_trust), as the report records it. An identity
// restore swaps the controlplane CA under every node enrolled since the box was
// re-flashed; each of those keeps trusting the interim CA, and every
// node→api TLS client on it fails, until the restored CA is delivered again
// (e3bench 2026-09-04). Fingerprints only, never PEMs.
type TrustRedeliveryRecord struct {
	CheckedAt time.Time `json:"checkedAt"`
	// CAFingerprint is the restored controlplane CA the nodes were compared against.
	CAFingerprint string `json:"caFingerprint,omitempty"`
	// Redelivered is every enrolled node the kick re-delivered the CA to.
	Redelivered []string `json:"redelivered"`
	// Stale is every enrolled node trusting something else — Redelivered
	// plus any a guard held back (Skipped says why).
	Stale []string `json:"stale"`
	// Current is every enrolled node already trusting the restored CA.
	Current []string `json:"current"`
	// Unreported is every enrolled node that had not reported what it
	// trusts when the kick ran: pending, left alone — an older agent, or one
	// not yet registered since the restart. The scheduled reconcile picks
	// them up as they report.
	Unreported []string       `json:"unreported"`
	Skipped    map[string]int `json:"skipped,omitempty"`
	// Detail is why the kick could not run or finish, when it could not:
	// the mesh never became ready in time, or the reconcile failed. The
	// scheduled reconcile converges regardless.
	Detail string `json:"detail,omitempty"`
}

// restoreWarning is the report's standing caveat.
const restoreWarning = "This restore put back the control-plane IDENTITY SET only — the database (users and passkeys, node bus tokens, app declarations, mesh intents), " +
	"the controlplane CA, the bus key, Headscale state and the app-secret seed, and from an archive that carries it, the secret store with its seal key and store CA. " +
	"Every operator device, user and node re-authenticates with no ceremony. " +
	"APP DATA WAS NOT RESTORED: every app volume the generation holds is listed by name under appVolumesPresent and is still on the backup disk, sealed. " +
	"Restoring app volumes to the nodes that host them is a later phase. Do not read this record as a full restore of the cluster."

// restoreKeptStoreWarning is added for a pre-store (version 1 or 2) archive:
// it carries no store, so the restore keeps the one the cluster has (#765).
const restoreKeptStoreWarning = " This archive predates the secret store, so the cluster's current secret store, seal key and store CA were kept."

// restoreSignInWarning is added when the restore put back the sign-in data
// (geekdojo/geekdojo-brain#1006, SR-6): sign-in comes back as it was when the
// backup was taken.
const restoreSignInWarning = " SIGN-IN IS BACK AS IT WAS WHEN THIS BACKUP WAS TAKEN: a person removed since then can sign in again, a password or passkey changed since then is back to the old one, and a sign-in revoked since then works again. Remove or revoke them again after the restore."

// identityRestoreWarning is the report's warning: the standing caveat, the
// store-kept sentence for a pre-store archive, and then every archive member
// this restore saw and did not put back, by path, so a skipped member is
// named rather than hidden in a green report.
func identityRestoreWarning(manifestVersion int, notRestored []NotRestoredItem, signIn bool) string {
	w := restoreWarning
	if manifestVersion < ManifestVersion {
		w += restoreKeptStoreWarning
	}
	if signIn {
		w += restoreSignInWarning
	}
	if len(notRestored) == 0 {
		return w
	}
	paths := make([]string, 0, len(notRestored))
	for _, n := range notRestored {
		paths = append(paths, n.Path)
	}
	return w + " Present in the archive and NOT put back: " + strings.Join(paths, ", ") + "."
}

// identityRestorePath reports whether an archive member path is part of the
// identity set this phase restores, and the note the report carries for it.
func identityRestorePath(p string) (note string, ok bool) {
	switch {
	case p == "rasputin.db":
		return "the control-plane database — users and passkey credentials, the bus-token store, app declarations, mesh intents, the job ledger", true
	case p == "trust/mesh-ca.key":
		return "the per-installation controlplane CA private key — every operator device's installed trust", true
	case p == "trust/mesh-ca.pem":
		return "the per-installation controlplane CA certificate", true
	case p == busKeyArchivePath:
		return busKeyNote, true
	case p == busCertArchivePath:
		return busCertNote, true
	case p == busTombstonesArchivePath:
		return busTombstonesNote, true
	case p == appSecretSeedArchivePath:
		return appSecretSeedNote, true
	case strings.HasPrefix(p, "mesh/headscale/"):
		return "Headscale state — tailnet identity; nodes stay enrolled", true
	case strings.HasPrefix(p, storeDataArchivePrefix):
		return storeDataNote, true
	case p == storeSealKeyArchivePath:
		return storeSealKeyNote, true
	case p == storeSealHCLArchivePath:
		return storeSealHCLNote, true
	case p == storeVersionArchivePath:
		return storeVersionNote, true
	case p == storeCAKeyArchivePath:
		return storeCAKeyNote, true
	case p == storeCACertArchivePath:
		return storeCACertNote, true
	case p == networkCAKeyArchivePath:
		return networkCAKeyNote, true
	case p == networkCACertArchivePath:
		return networkCACertNote, true
	case p == identityDataArchivePrefix, p == identityDataArchivePrefix+"/":
		// The data directory's own entry: created 0700 in staging, never
		// listed as restored (geekdojo/geekdojo-brain#1006).
		return "the sign-in data's directory", true
	case strings.HasPrefix(p, identityDataArchivePrefix+"/"):
		return identityDataNote, true
	case p == identityVersionArchivePath:
		return identityVersionNote, true
	}
	return "", false
}

// storeMembersMissing names the first store member a version-3 manifest
// lacks, or "" when it has them all (S15 part 6). A version 1 or 2 manifest
// is pre-store and needs none.
func storeMembersMissing(m *Manifest) string {
	if m.ManifestVersion < ManifestVersion {
		return ""
	}
	data := false
	have := map[string]bool{}
	for _, e := range m.Entries {
		have[e.Path] = true
		data = data || strings.HasPrefix(e.Path, storeDataArchivePrefix)
	}
	if !data {
		return storeDataArchivePrefix
	}
	for _, p := range []string{storeSealKeyArchivePath, storeSealHCLArchivePath, storeVersionArchivePath, storeCAKeyArchivePath, storeCACertArchivePath} {
		if !have[p] {
			return p
		}
	}
	return ""
}

// safePathSegment is one component of an archive member path: the same
// alphabet the writer can produce, with `.` and `..` refused separately.
var safePathSegment = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

// safePartUUID mirrors the agent's own shape check on a partition UUID: what
// blkid prints, and nothing that could be a path.
var safePartUUID = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)

// validateRestorePath refuses anything that is not a clean, relative,
// slash-separated path of safe components. It is a validation by SHAPE, not a
// sanitisation: a member the writer could not have named is refused, never
// repaired into something that opens.
func validateRestorePath(p string) error {
	if p == "" {
		return errors.New("empty member path")
	}
	if strings.HasPrefix(p, "/") || filepath.IsAbs(p) {
		return fmt.Errorf("member path %q is absolute", p)
	}
	if strings.Contains(p, `\`) {
		return fmt.Errorf("member path %q contains a backslash", p)
	}
	if path.Clean(p) != p {
		return fmt.Errorf("member path %q is not clean", p)
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "." || seg == ".." {
			return fmt.Errorf("member path %q contains %q", p, seg)
		}
		if !safePathSegment.MatchString(seg) {
			return fmt.Errorf("member path %q has a component outside [A-Za-z0-9._-]", p)
		}
	}
	return nil
}

// ----- Candidates ---------------------------------------------------------

// ListRestoreCandidates asks the co-located agent for its disks and reports
// every one carrying a Rasputin backup set, with what its generations hold.
// Read-only.
func ListRestoreCandidates(ctx context.Context, cfg RestoreConfig) (*RestoreCandidatesResponse, error) {
	if strings.TrimSpace(cfg.SelfNodeID) == "" {
		return nil, errors.New("this api does not know which node it runs on (RASPUTIN_SELF_NODE_ID is unset), so it cannot look for a backup disk beside it")
	}
	ack, err := Enumerate(ctx, cfg.NC, cfg.SelfNodeID)
	if err != nil {
		return nil, err
	}
	out := &RestoreCandidatesResponse{
		NodeID: cfg.SelfNodeID, ClusterID: cfg.ClusterID, Ts: ack.Ts,
		Candidates: []RestoreCandidate{}, ClaimedAbsent: []ClaimedTargetAbsent{},
	}
	out.ClaimedAbsent = claimedTargetsAbsent(ctx, cfg.Store, ack)
	for i := range ack.Candidates {
		c := ack.Candidates[i]
		if !c.HasBackupSet {
			continue
		}
		cand := RestoreCandidate{
			NodeID: cfg.SelfNodeID, DevicePath: c.DevicePath, Model: c.Model, Serial: c.Serial,
			SizeBytes: c.SizeBytes, Transport: c.Transport, Removable: c.Removable,
			Marker: c.BackupSet, Generations: []RestoreGeneration{},
		}
		switch {
		case c.Protected:
			cand.Problem = "this is the disk the controlplane is running from; it cannot be a backup source"
		case c.BackupSet == nil:
			cand.Problem = "the disk announces a Rasputin backup set but its marker could not be read"
		case strings.TrimSpace(c.BackupSet.PartUUID) == "":
			cand.Problem = "the marker names no partition UUID, so the disk cannot be mounted by its own account"
		case strings.TrimSpace(c.BackupSet.PublicKey) == "" || c.BackupSet.WrappedByPassphrase == "" || c.BackupSet.WrappedByRecoveryCode == "":
			cand.Problem = "this disk's archive key predates the keypair design (no public key or no wrapped private key on the marker); its generations cannot be opened by this build"
		default:
			mountPath, merr := mountTarget(ctx, cfg.NC, cfg.SelfNodeID, c.BackupSet.PartUUID)
			if merr != nil {
				cand.Problem = "the disk could not be mounted: " + merr.Error()
				break
			}
			gens, gerr := listRestoreGenerations(mountPath, c.BackupSet.KeyID)
			if gerr != nil {
				cand.Problem = "the generations directory could not be read: " + gerr.Error()
				break
			}
			cand.Generations = gens
			for _, g := range gens {
				if g.Restorable {
					cand.Restorable = true
				}
			}
			if !cand.Restorable {
				cand.Problem = "the disk carries no generation this build can restore from"
			}
		}
		out.Candidates = append(out.Candidates, cand)
	}
	return out, nil
}

// claimedTargetsAbsent lists the claimed targets whose partition UUID no
// attached disk's marker carries, each with its last health check (#398).
// The restore surface's version of "your backup disk is MISSING": the same
// record, in the same words, as the storage page and the run's refusal.
func claimedTargetsAbsent(ctx context.Context, store *Store, ack *proto.StorageEnumerateAck) []ClaimedTargetAbsent {
	out := []ClaimedTargetAbsent{}
	if store == nil {
		return out
	}
	claimed, err := store.ListClaimed(ctx)
	if err != nil {
		return out
	}
	present := map[string]bool{}
	for _, c := range ack.Candidates {
		if c.BackupSet != nil && c.BackupSet.PartUUID != "" {
			present[c.BackupSet.PartUUID] = true
		}
		for _, p := range c.Partitions {
			if p.PartUUID != "" {
				present[p.PartUUID] = true
			}
		}
	}
	for _, t := range claimed {
		if t.PartUUID == "" || present[t.PartUUID] {
			continue
		}
		a := ClaimedTargetAbsent{PartUUID: t.PartUUID, Label: t.Label, NodeID: t.NodeID, Health: t.Health}
		a.Problem = fmt.Sprintf("the claimed backup target %s (partUuid %s) is not attached to %s", displayLabel(t.Label), t.PartUUID, t.NodeID)
		if t.Health != nil && t.Health.State != proto.BackupTargetHealthUnknown {
			a.Problem += " — " + DescribeHealth(*t.Health)
		}
		out = append(out, a)
	}
	return out
}

// mountTarget asks the agent to mount a claimed target by partition UUID and
// returns where it landed, after the same shape gate the run applies to a
// mount path that came off the wire.
func mountTarget(ctx context.Context, nc *nats.Conn, nodeID, partUUID string) (string, error) {
	if nc == nil {
		return "", errors.New("no bus connection")
	}
	if !safePartUUID.MatchString(partUUID) {
		return "", fmt.Errorf("%q is not a partition UUID", partUUID)
	}
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, proto.StorageMountWork+rpcSlack)
		defer cancel()
	}
	cmd, err := json.Marshal(proto.StorageMountCmd{PartUUID: partUUID})
	if err != nil {
		return "", err
	}
	msg, err := nc.RequestWithContext(ctx, proto.StorageMountSubject(nodeID), cmd)
	if err != nil {
		return "", fmt.Errorf("storage mount rpc to %s: %w", nodeID, err)
	}
	var ack proto.StorageMountAck
	if err := json.Unmarshal(msg.Data, &ack); err != nil {
		return "", fmt.Errorf("storage mount: unreadable reply from %s: %w", nodeID, err)
	}
	if !ack.OK {
		return "", refusalError("mount", ack.Refusal, ack.Detail)
	}
	mountPath := strings.TrimSpace(ack.MountPath)
	if err := checkStagingRoot(mountPath); err != nil {
		return "", fmt.Errorf("the agent on %s named %q as the mount path: %w", nodeID, mountPath, err)
	}
	return mountPath, nil
}

// listRestoreGenerations reads the target's generations through fsat and
// describes each from its clear-text manifest, newest first.
func listRestoreGenerations(mountPath, markerKeyID string) ([]RestoreGeneration, error) {
	root, err := fsat.OpenRoot(mountPath)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	gens, err := fsat.OpenDir(root, proto.BackupGenerationsDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return []RestoreGeneration{}, nil
		}
		return nil, err
	}
	defer func() { _ = gens.Close() }()
	ents, err := gens.ReadDir(-1)
	if err != nil {
		return nil, err
	}
	out := make([]RestoreGeneration, 0, len(ents))
	for _, e := range ents {
		name := e.Name()
		if strings.HasPrefix(name, ".") || !proto.BackupValidGenerationID(name) {
			continue
		}
		dir, derr := fsat.OpenDir(gens, name)
		if derr != nil {
			// A file, or a symlink, where a generation directory should be:
			// not a generation.
			continue
		}
		g := describeGeneration(dir, name, markerKeyID)
		_ = dir.Close()
		out = append(out, g)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.After(out[j].CreatedAt)
		}
		return out[i].ID > out[j].ID
	})
	return out, nil
}

// describeGeneration reads one generation's sidecar manifest and archive size.
// The sidecar is what an operator sees in the picker; the copy INSIDE the
// archive is what the restore trusts.
func describeGeneration(dir *os.File, id, markerKeyID string) RestoreGeneration {
	g := RestoreGeneration{ID: id, AppVolumesPresent: []AppVolumeMention{}, AppVolumesAbsent: []AppVolumeMention{}}
	if f, err := fsat.OpenFile(dir, proto.BackupArchiveFile); err == nil {
		if st, serr := f.Stat(); serr == nil {
			g.ArchiveBytes = byteCount(st.Size())
			g.CreatedAt = st.ModTime().UTC()
		}
		_ = f.Close()
	} else {
		g.Problem = "the generation has no identity archive"
		return g
	}
	raw, err := readBounded(dir, proto.BackupManifestFile, maxManifestBytes)
	if err != nil {
		g.Problem = "the generation's manifest could not be read: " + err.Error()
		return g
	}
	var m Manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		g.Problem = "the generation's manifest is not readable JSON"
		return g
	}
	fillGenerationFromManifest(&g, &m)
	switch {
	case m.ManifestVersion < 1 || m.ManifestVersion > ManifestVersion:
		g.Problem = fmt.Sprintf("the manifest is version %d; this build reads versions 1 to %d", m.ManifestVersion, ManifestVersion)
		if v := strings.TrimSpace(m.ControlPlaneVersion); v != "" {
			// Advice on a path that already refuses: the release the restore's
			// own refusal would name (#872). Read from the clear sidecar, so
			// it is a hint; the inner manifest decides at prepare.
			g.Problem = fmt.Sprintf("The manifest is version %d, and this build reads versions 1 to %d. This backup was taken on control plane version %s: flash release %s onto this board and restore again.", m.ManifestVersion, ManifestVersion, v, v)
		}
	case markerKeyID != "" && m.KeyID != "" && m.KeyID != markerKeyID:
		g.Problem = fmt.Sprintf("the generation is sealed to key %s but the disk's marker names key %s; the disk has been re-keyed since this generation was written", m.KeyID, markerKeyID)
	case !hasIdentityEntry(m.Entries, "rasputin.db"):
		g.Problem = "the manifest names no rasputin.db; an archive without the database restores nothing this phase puts back"
	default:
		g.Restorable = true
	}
	return g
}

func fillGenerationFromManifest(g *RestoreGeneration, m *Manifest) {
	if !m.CreatedAt.IsZero() {
		g.CreatedAt = m.CreatedAt.UTC()
	}
	g.Scope = m.Scope
	g.Complete = m.Complete
	g.KeyID = m.KeyID
	g.ClusterID = m.ClusterID
	g.ManifestVersion = m.ManifestVersion
	g.IdentityEntries = len(m.Entries)
	g.AppVolumesPresent, g.AppVolumesAbsent = appVolumeMentions(m)
}

// appVolumeMentions splits a manifest's per-volume record into the members
// the generation holds and the classified volumes it does not.
func appVolumeMentions(m *Manifest) (present, absent []AppVolumeMention) {
	present, absent = []AppVolumeMention{}, []AppVolumeMention{}
	for _, v := range m.AppVolumes.Volumes {
		name := v.App + "/" + v.Volume
		if v.Captured {
			present = append(present, AppVolumeMention{
				Name: name, Class: v.Class, NodeID: v.Node, Member: v.Member, SizeBytes: v.SizeBytes,
			})
			continue
		}
		absent = append(absent, AppVolumeMention{Name: name, Class: v.Class, NodeID: v.Node, Reason: v.Reason})
	}
	return present, absent
}

func hasIdentityEntry(entries []ManifestEntry, p string) bool {
	for _, e := range entries {
		if e.Path == p {
			return true
		}
	}
	return false
}

// readBounded reads parent/name through fsat, refusing a file over limit.
func readBounded(parent *os.File, name string, limit int64) ([]byte, error) {
	f, err := fsat.OpenFile(parent, name)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if st.Size() > limit {
		return nil, fmt.Errorf("%s is %d bytes; refusing to read more than %d", name, st.Size(), limit)
	}
	return io.ReadAll(io.LimitReader(f, limit))
}

// ----- Prepare ------------------------------------------------------------

// PrepareRestore verifies custody, opens the generation and unpacks the
// identity set into a staging directory under the data dir, then moves that
// directory to the pending location the next start applies. It returns the
// report it wrote there.
//
// Nothing under the data dir other than the staging directory is written, and
// on any failure the staging directory is removed — so a restore that fails
// mid-way leaves the partition as it found it. The live database is not
// touched: this process has it open, and replacing a file under an open
// SQLite connection is not a restore, it is corruption. The swap is the next
// start's first act, before any store opens (ApplyPendingRestore).
//
// req.PrivateKey is borrowed. The caller zeroes it.
func PrepareRestore(ctx context.Context, cfg RestoreConfig, req RestoreRequest) (*RestoreReport, error) {
	// Before the disk is touched: a restore staged in the middle of a
	// seal-key rotation could put back a key the store no longer opens with.
	if cfg.SealGuard != nil {
		if err := cfg.SealGuard.CheckRestore(); err != nil {
			return nil, &RestoreSealBusyError{Reason: err}
		}
	}
	if strings.TrimSpace(cfg.SelfNodeID) == "" {
		return nil, errors.New("this api does not know which node it runs on (RASPUTIN_SELF_NODE_ID is unset); a restore reads the disk beside it and needs that name")
	}
	if strings.TrimSpace(cfg.DataDir) == "" {
		return nil, errors.New("no data directory configured")
	}
	if strings.TrimSpace(cfg.ControlPlaneVersion) == "" {
		return nil, &RestoreVersionError{}
	}
	if !safePartUUID.MatchString(req.PartUUID) {
		return nil, fmt.Errorf("%w: %q is not a partition UUID", ErrRestoreArchive, req.PartUUID)
	}
	if strings.TrimSpace(req.GenerationID) == "" ||
		req.GenerationID == "." ||
		req.GenerationID == ".." ||
		strings.Contains(req.GenerationID, "/") ||
		strings.Contains(req.GenerationID, "\\") {
		return nil, fmt.Errorf("%w: invalid generation id %q", ErrRestoreArchive, req.GenerationID)
	}
	if !proto.BackupValidGenerationID(req.GenerationID) {
		return nil, fmt.Errorf("%w: %q is not a generation id", ErrRestoreArchive, req.GenerationID)
	}
	if strings.TrimSpace(req.KeyID) == "" {
		return nil, fmt.Errorf("%w: the request names no key id", ErrRestoreArchive)
	}
	suppliedPub, err := PublicKeyForPrivate(req.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrRestoreArchive, err)
	}
	if allZero(req.PrivateKey) {
		return nil, fmt.Errorf("%w: the supplied key is all zeroes", ErrRestoreArchive)
	}
	if !fsat.Supported {
		return nil, fsat.ErrUnsupported
	}

	// One at a time, and refused before the disk is touched.
	dataRoot, err := fsat.OpenRoot(cfg.DataDir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = dataRoot.Close() }()
	if exists, err := fsat.Exists(dataRoot, restorePendingDirName); err != nil {
		return nil, err
	} else if exists {
		return nil, ErrRestorePending
	}

	// The disk, through the agent's mount, then through fsat from its root.
	mountPath, err := mountTarget(ctx, cfg.NC, cfg.SelfNodeID, req.PartUUID)
	if err != nil {
		return nil, err
	}
	root, err := fsat.OpenRoot(mountPath)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()

	// Custody first: the marker's public key against the supplied private
	// key. Nothing else is opened until this holds.
	rawMarker, err := readBounded(root, proto.StorageMarkerFile, maxMarkerBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: the disk's marker could not be read: %v", ErrRestoreArchive, err)
	}
	var marker proto.StorageBackupSet
	if err := json.Unmarshal(rawMarker, &marker); err != nil {
		return nil, fmt.Errorf("%w: the disk's marker is not readable JSON", ErrRestoreArchive)
	}
	if marker.PartUUID != "" && marker.PartUUID != req.PartUUID {
		return nil, fmt.Errorf("%w: the disk mounted for %s carries a marker for %s", ErrRestoreArchive, req.PartUUID, marker.PartUUID)
	}
	if marker.KeyID != req.KeyID {
		return nil, fmt.Errorf("%w: the request names key %s but the disk's marker names key %s", ErrRestoreArchive, req.KeyID, marker.KeyID)
	}
	if !publicKeysEqual(marker.PublicKey, suppliedPub) {
		return nil, ErrRestoreKeyMismatch
	}

	gens, err := fsat.OpenDir(root, proto.BackupGenerationsDir)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrRestoreArchive, err)
	}
	defer func() { _ = gens.Close() }()
	gen, err := fsat.OpenDir(gens, req.GenerationID)
	if err != nil {
		return nil, fmt.Errorf("%w: generation %s: %v", ErrRestoreArchive, req.GenerationID, err)
	}
	defer func() { _ = gen.Close() }()
	// The sidecar is read for the one check that should fail before a
	// passphrase-worth of work is spent: the key it names.
	if raw, rerr := readBounded(gen, proto.BackupManifestFile, maxManifestBytes); rerr == nil {
		var side Manifest
		if json.Unmarshal(raw, &side) == nil && side.KeyID != "" && side.KeyID != req.KeyID {
			return nil, fmt.Errorf("%w: generation %s is sealed to key %s, not %s", ErrRestoreArchive, req.GenerationID, side.KeyID, req.KeyID)
		}
	}
	archive, err := fsat.OpenFile(gen, proto.BackupArchiveFile)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrRestoreArchive, err)
	}
	defer func() { _ = archive.Close() }()

	// The inner manifest — the AEAD-protected copy — is read and checked
	// before the staging directory exists, so no refusal it decides creates
	// one. Closing the stream ends the unseal goroutine on every path below.
	stream, err := openIdentity(ctx, archive, req, cfg)
	if err != nil {
		return nil, err
	}
	defer stream.Close()

	// Staging: a fresh directory under the data dir, created exclusively,
	// removed on every failure path below.
	stagingName := restoreStagingPrefix + randomHex(8)
	if exists, err := fsat.Exists(dataRoot, stagingName); err != nil || exists {
		return nil, fmt.Errorf("staging directory %s already exists", stagingName)
	}
	staging, err := fsat.MkdirOpen(dataRoot, stagingName)
	if err != nil {
		return nil, err
	}
	committed := false
	defer func() {
		_ = staging.Close()
		if !committed {
			_ = os.RemoveAll(filepath.Join(cfg.DataDir, stagingName))
		}
	}()

	report, err := stream.extract(staging)
	if err != nil {
		return nil, err
	}
	report.PartUUID = req.PartUUID
	report.SourceLabel = marker.Label
	report.NodeID = cfg.SelfNodeID

	// The report goes into the staging directory beside what it describes,
	// and the rename is the commit.
	if err := writeReport(staging, report); err != nil {
		return nil, err
	}
	if err := staging.Sync(); err != nil {
		return nil, err
	}
	if err := fsat.Rename(dataRoot, stagingName, restorePendingDirName); err != nil {
		return nil, fmt.Errorf("commit restore: %w", err)
	}
	committed = true
	_ = dataRoot.Sync()
	return report, nil
}

// identityStream is an archive being unsealed into a tar reader, with its
// inner manifest already read and checked. extract consumes the rest; Close
// ends the unseal goroutine whether or not extract ran.
type identityStream struct {
	pr *io.PipeReader
	u  *unsealer
	tr *tar.Reader
	m  Manifest
	// expected is the manifest's entries by path, already validated.
	expected map[string]ManifestEntry
	req      RestoreRequest
}

// Close closes the pipe, so a blocked unseal write fails and the goroutine
// returns, and waits for it. Safe to call more than once and after extract.
func (s *identityStream) Close() {
	_ = s.pr.Close()
	s.u.wait()
}

// openIdentity starts the unseal and reads the first tar member, the inner
// manifest, and runs every check that manifest decides, the version lock
// first. Chunks are authenticated before they reach the pipe, so what the tar
// reader sees is authentic — completeness is decided by Unseal's return,
// which extract checks after the tar is exhausted. On error the stream is
// already closed.
func openIdentity(ctx context.Context, archive io.Reader, req RestoreRequest, cfg RestoreConfig) (_ *identityStream, err error) {
	pr, pw := io.Pipe()
	u := &unsealer{finished: make(chan struct{})}
	go func() {
		defer close(u.finished)
		u.res, u.err = Unseal(pw, bufio.NewReaderSize(archive, 256<<10), req.PrivateKey)
		_ = pw.CloseWithError(u.err)
	}()
	if cfg.unsealStarted != nil {
		cfg.unsealStarted(u.finished)
	}
	s := &identityStream{pr: pr, u: u, tr: tar.NewReader(pr), req: req}
	defer func() {
		if err != nil {
			s.Close()
		}
	}()

	tr := s.tr
	hdr, err := tr.Next()
	if err != nil {
		return nil, fmt.Errorf("%w: the archive did not open as a tar: %v", ErrRestoreArchive, u.explain(err))
	}
	if hdr.Name != proto.BackupManifestFile || hdr.Typeflag != tar.TypeReg {
		return nil, fmt.Errorf("%w: the archive's first member is %q, not the manifest", ErrRestoreArchive, hdr.Name)
	}
	if hdr.Size > maxManifestBytes {
		return nil, fmt.Errorf("%w: the inner manifest is %d bytes; refusing to read more than %d", ErrRestoreArchive, hdr.Size, maxManifestBytes)
	}
	rawManifest, err := io.ReadAll(io.LimitReader(tr, maxManifestBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%w: reading the inner manifest: %v", ErrRestoreArchive, u.explain(err))
	}
	m := &s.m
	if err := json.Unmarshal(rawManifest, m); err != nil {
		return nil, fmt.Errorf("%w: the inner manifest is not readable JSON", ErrRestoreArchive)
	}
	// The version lock comes before the format range, so a backup from a
	// newer build that also bumped the format still names the release to
	// flash.
	if m.ControlPlaneVersion != cfg.ControlPlaneVersion || m.ControlPlaneVersion == "" {
		return nil, &RestoreVersionError{Taken: m.ControlPlaneVersion, Running: cfg.ControlPlaneVersion}
	}
	// The cluster, then the sign-in versions (geekdojo/geekdojo-brain#1006):
	// a backup lands only on the cluster that took it, and its sign-in data
	// only under the versions that wrote it.
	if m.ClusterID != cfg.ClusterID || m.ClusterID == "" {
		return nil, &RestoreClusterError{Taken: m.ClusterID, Running: cfg.ClusterID}
	}
	var running *IdentityVersions
	if cfg.IdentityVersions != nil {
		if running, err = cfg.IdentityVersions(ctx); err != nil {
			return nil, &RestoreIdentityVersionError{Taken: m.IdentityVersions, Release: m.ControlPlaneVersion, Unreadable: err}
		}
		if running == nil {
			return nil, &RestoreIdentityVersionError{Taken: m.IdentityVersions, Release: m.ControlPlaneVersion,
				Unreadable: errors.New("the sign-in versions reading returned nothing")}
		}
	}
	if !m.IdentityVersions.equal(running) {
		return nil, &RestoreIdentityVersionError{Taken: m.IdentityVersions, Running: running, Release: m.ControlPlaneVersion}
	}
	if m.ManifestVersion < 1 || m.ManifestVersion > ManifestVersion {
		return nil, fmt.Errorf("%w: the manifest is version %d; this build reads versions 1 to %d", ErrRestoreArchive, m.ManifestVersion, ManifestVersion)
	}
	if m.GenerationID != "" && m.GenerationID != req.GenerationID {
		return nil, fmt.Errorf("%w: the archive's manifest is for generation %s, not %s", ErrRestoreArchive, m.GenerationID, req.GenerationID)
	}
	if m.KeyID != "" && m.KeyID != req.KeyID {
		return nil, fmt.Errorf("%w: the archive's manifest names key %s, not %s", ErrRestoreArchive, m.KeyID, req.KeyID)
	}
	if len(m.Entries) > maxRestoreEntries {
		return nil, fmt.Errorf("%w: the manifest lists %d entries; refusing more than %d", ErrRestoreArchive, len(m.Entries), maxRestoreEntries)
	}
	if s.expected, err = expectedEntries(m); err != nil {
		return nil, err
	}
	return s, nil
}

// expectedEntries is what the manifest decides may be extracted: every
// identity entry it names, at the size and digest it names, and nothing it
// does not name.
func expectedEntries(m *Manifest) (map[string]ManifestEntry, error) {
	expected := map[string]ManifestEntry{}
	identity := false
	for _, e := range m.Entries {
		if err := validateRestorePath(e.Path); err != nil {
			return nil, fmt.Errorf("%w: manifest: %v", ErrRestoreArchive, err)
		}
		identity = identity || strings.HasPrefix(e.Path, identityUnitArchivePrefix)
		switch e.Type {
		case manifestEntryDir:
			// A directory is only ever the sign-in data's, with no size and
			// no digest (geekdojo/geekdojo-brain#1006).
			if !identityCaptureKind.inData(e.Path) || e.SizeBytes != 0 || e.SHA256 != "" {
				return nil, fmt.Errorf("%w: manifest entry %s is a directory outside the sign-in data, or carries a size or a digest", ErrRestoreArchive, e.Path)
			}
		case "":
			if e.SizeBytes < 0 {
				return nil, fmt.Errorf("%w: manifest entry %s has a negative size", ErrRestoreArchive, e.Path)
			}
			if _, err := hex.DecodeString(e.SHA256); err != nil || len(e.SHA256) != sha256.Size*2 {
				return nil, fmt.Errorf("%w: manifest entry %s has no usable sha256", ErrRestoreArchive, e.Path)
			}
		default:
			return nil, fmt.Errorf("%w: manifest entry %s has type %q", ErrRestoreArchive, e.Path, e.Type)
		}
		if _, dup := expected[e.Path]; dup {
			return nil, fmt.Errorf("%w: manifest names %s twice", ErrRestoreArchive, e.Path)
		}
		expected[e.Path] = e
	}
	if _, ok := expected["rasputin.db"]; !ok {
		return nil, fmt.Errorf("%w: the manifest names no rasputin.db; an archive without the database restores nothing this phase puts back", ErrRestoreArchive)
	}
	if missing := storeMembersMissing(m); missing != "" {
		return nil, fmt.Errorf("%w: the version-%d manifest names no %s; an archive of this version carries the secret store, and one without it cannot be restored", ErrRestoreArchive, m.ManifestVersion, missing)
	}
	if identity != (m.IdentityVersions != nil) {
		return nil, fmt.Errorf("%w: the manifest's sign-in members and its identityVersions disagree (members %t, versions %t)", ErrRestoreArchive, identity, m.IdentityVersions != nil)
	}
	return expected, nil
}

// extract writes the rest of the archive into the staging directory,
// verifying every member against the inner manifest, and returns the report.
// On error the caller removes the staging directory.
func (s *identityStream) extract(staging *os.File) (*RestoreReport, error) {
	m, req, tr, u, pr, expected := s.m, s.req, s.tr, s.u, s.pr, s.expected

	report := &RestoreReport{
		ID: "rs-" + randomHex(8), Phase: RestorePhase,
		GenerationID: req.GenerationID, GenerationCreatedAt: m.CreatedAt.UTC(),
		ClusterID: m.ClusterID, KeyID: req.KeyID, Scope: m.Scope, Complete: m.Complete,
		ManifestVersion: m.ManifestVersion,
		Restored:        []RestoredEntry{}, NotRestored: []NotRestoredItem{},
		PreparedAt: time.Now().UTC(),
	}
	report.AppVolumesPresent, report.AppVolumesAbsent = appVolumeMentions(&m)
	report.GenerationJobID = m.JobID
	appVolumes := m.AppVolumes
	report.GenerationAppVolumes = &appVolumes

	seen := map[string]bool{}
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("%w: reading the archive: %v", ErrRestoreArchive, u.explain(err))
		}
		name := hdr.Name
		// The archive-entry name is the one string in this function that came
		// off the disk and is about to become a path. Two refusals, and the
		// second is not redundant with the first: validateRestorePath refuses
		// every component that is not a plain name (so `..`, `.`, empty and
		// absolute all fail), and the explicit `..` check is the shape the
		// CodeQL zip-slip query recognises as a sanitiser — stated in the form
		// the scanner reads so the control is visible to it, not only to us.
		// Below this point every open is fd-relative through fsat, so even a
		// component that slipped past both could not leave the staging
		// directory by traversal; it could only name a child of it.
		if strings.Contains(name, "..") || strings.HasPrefix(name, "/") {
			return nil, fmt.Errorf("%w: member path %q is not beneath the archive root", ErrRestoreArchive, name)
		}
		if err := validateRestorePath(name); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrRestoreArchive, err)
		}
		isDir := hdr.Typeflag == tar.TypeDir && expected[name].Type == manifestEntryDir
		if hdr.Typeflag != tar.TypeReg && !isDir {
			// The writer produces regular files, and directories only where
			// the manifest declares the sign-in data's. A symlink, an
			// undeclared directory, a device: not something this archive can
			// contain, and not something a restore will recreate.
			return nil, fmt.Errorf("%w: member %s is not a regular file or a declared directory (type %q), and a symlink is never recreated", ErrRestoreArchive, name, string(hdr.Typeflag))
		}
		if hdr.Typeflag == tar.TypeReg && expected[name].Type == manifestEntryDir {
			return nil, fmt.Errorf("%w: member %s is a file and the manifest names a directory", ErrRestoreArchive, name)
		}
		if seen[name] {
			return nil, fmt.Errorf("%w: the archive holds %s twice", ErrRestoreArchive, name)
		}
		seen[name] = true
		if isDir {
			// 0700, as initdb makes them; listed in no report entry, since
			// every file under it is.
			if err := mkdirMember(staging, name); err != nil {
				return nil, fmt.Errorf("%w: %s: %v", ErrRestoreArchive, name, err)
			}
			continue
		}
		note, identity := identityRestorePath(name)
		if !identity {
			// Present, not restored, and said so: a version-1 generation's
			// in-archive app volumes are the case.
			report.NotRestored = append(report.NotRestored, NotRestoredItem{
				Path: name, Reason: "not part of the identity set this phase restores",
			})
			continue
		}
		want, ok := expected[name]
		if !ok {
			return nil, fmt.Errorf("%w: the archive holds %s but the manifest does not name it", ErrRestoreArchive, name)
		}
		if hdr.Size != want.SizeBytes {
			return nil, fmt.Errorf("%w: %s is %d bytes in the archive and %d in the manifest", ErrRestoreArchive, name, hdr.Size, want.SizeBytes)
		}
		sum, err := writeMember(staging, name, tr, want.SizeBytes)
		if err != nil {
			return nil, fmt.Errorf("%w: %s: %v", ErrRestoreArchive, name, u.explain(err))
		}
		if !strings.EqualFold(sum, want.SHA256) {
			return nil, fmt.Errorf("%w: %s does not match the manifest's sha256 (archive %s, manifest %s)", ErrRestoreArchive, name, sum, want.SHA256)
		}
		report.Restored = append(report.Restored, RestoredEntry{Path: name, SizeBytes: want.SizeBytes, SHA256: sum, Note: note})
	}
	// Every identity entry the manifest names must have arrived.
	for p := range expected {
		if _, identity := identityRestorePath(p); identity && !seen[p] {
			return nil, fmt.Errorf("%w: the manifest names %s but the archive has no such member", ErrRestoreArchive, p)
		}
	}
	// The tar is exhausted; let the unseal finish (there may be trailing
	// zero blocks after the last entry) and require it to have ended well.
	_, _ = io.Copy(io.Discard, pr)
	u.wait()
	if u.err != nil {
		return nil, fmt.Errorf("%w: %v", ErrRestoreArchive, u.err)
	}
	if u.res.Header.KeyID != "" && u.res.Header.KeyID != req.KeyID {
		return nil, fmt.Errorf("%w: the sealed header names key %s, not %s", ErrRestoreArchive, u.res.Header.KeyID, req.KeyID)
	}
	if m.Scope != "" && u.res.Header.Scope != m.Scope {
		return nil, fmt.Errorf("%w: the sealed header's scope %q disagrees with the manifest's %q", ErrRestoreArchive, u.res.Header.Scope, m.Scope)
	}
	report.SealedDigest = u.res.SealedDigest
	report.SealedBytes = u.res.SealedBytes
	report.Warning = identityRestoreWarning(m.ManifestVersion, report.NotRestored, report.RestoredIdentity())
	sort.Slice(report.Restored, func(i, j int) bool { return report.Restored[i].Path < report.Restored[j].Path })
	return report, nil
}

// unsealer is the unseal goroutine's outcome, readable once finished is
// closed.
type unsealer struct {
	finished chan struct{}
	res      *UnsealResult
	err      error
}

func (u *unsealer) wait() { <-u.finished }

// explain prefers the unseal's own error when a pipe read failed because of
// it: a tar error that is really "the key was wrong" should say so.
func (u *unsealer) explain(err error) error {
	select {
	case <-u.finished:
		if u.err != nil {
			return u.err
		}
	default:
	}
	return err
}

// writeMember writes one member beneath the staging directory through fsat,
// creating parent directories exclusively as it goes, bounded by size, and
// returns the sha256 of what it wrote. The file is fsynced.
func writeMember(staging *os.File, name string, src io.Reader, size int64) (string, error) {
	parts := strings.Split(name, "/")
	dir := staging
	for _, p := range parts[:len(parts)-1] {
		next, err := fsat.MkdirOpen(dir, p)
		if dir != staging {
			_ = dir.Close()
		}
		if err != nil {
			return "", err
		}
		dir = next
	}
	defer func() {
		if dir != staging {
			_ = dir.Close()
		}
	}()
	f, err := fsat.CreateExclusive(dir, parts[len(parts)-1])
	if err != nil {
		return "", err
	}
	h := sha256.New()
	// One byte past the declared size, so an over-long member is detected
	// rather than silently truncated to the manifest's number.
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(src, size+1))
	if err != nil {
		_ = f.Close()
		return "", err
	}
	if n != size {
		_ = f.Close()
		return "", fmt.Errorf("wrote %d bytes, expected %d", n, size)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return "", err
	}
	if err := f.Close(); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// mkdirMember creates the directory member name beneath the staging
// directory through fsat, every component 0700, as writeMember creates a
// file's parents.
func mkdirMember(staging *os.File, name string) error {
	dir := staging
	for _, p := range strings.Split(name, "/") {
		next, err := fsat.MkdirOpen(dir, p)
		if dir != staging {
			_ = dir.Close()
		}
		if err != nil {
			return err
		}
		dir = next
	}
	if dir != staging {
		return dir.Close()
	}
	return nil
}

// writeReport writes restore.json beside the staged files, fsynced.
func writeReport(dir *os.File, r *RestoreReport) error {
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	f, err := fsat.CreateExclusive(dir, restoreReportFile)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		// crypto/rand failing is a broken host; a fixed suffix still yields
		// an exclusive create, which is the property that matters.
		return "00000000"
	}
	return hex.EncodeToString(b)
}

func allZero(b []byte) bool {
	var acc byte
	for _, x := range b {
		acc |= x
	}
	return acc == 0
}
