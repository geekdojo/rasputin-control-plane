package storage

import (
	"archive/tar"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/appsecret"
	"github.com/geekdojo/rasputin-control-plane/api/internal/busauth"
	"github.com/geekdojo/rasputin-control-plane/api/internal/bustls"
	"github.com/geekdojo/rasputin-control-plane/api/internal/secretstore/sealrotate"
	"github.com/geekdojo/rasputin-control-plane/api/internal/tlsca"
	"github.com/geekdojo/rasputin-control-plane/proto"
)

// §4.5's contents list, assembled — and, just as importantly, §4.5's contents
// list NOT assembled, recorded in writing.
//
// # What goes in the identity archive
//
//	rasputin.db                 jobs, inventory, users + passkey credentials,
//	                            bus-token store, app declarations, mesh intents
//	<trustDir>/mesh-ca.{key,pem} the per-installation CA — without it every
//	                            operator device's installed trust is orphaned
//	<trustDir>/app-secret.seed   the app-secret seed — every generated app
//	                            credential derives from it and nothing else can
//	<dataDir>/mesh/headscale/    tailnet identity; nodes stay enrolled
//	the secret store (#765)      store/data/ (a cold copy), store/seal-key,
//	                            store/seal.hcl, store/openbao-version and
//	                            trust/store-ca.{key,pem}; version 3 only
//	the sign-in data (#1006)     identity/data/** (a cold copy of the sign-in
//	                            database, directories included) and
//	                            identity/keycloak-version; under keycloak only
//
// Every one of those is a local file on the controlplane, sealed HERE by the
// api to the target's public key.
//
// # Where the app volumes are, and why they are not in this archive
//
// §4.5 calls for "app volumes classed `critical` or `state`, on any node".
// Each one is sealed by the agent on the node that hosts it (§4.6: the
// per-node encryption cost lands on the agent) and uploaded to the api's
// ingest endpoint as its OWN member of the generation —
// volumes/<app>/<volume>.rasputin-archive beside this archive. It is not
// copied into this archive, on any node, including the controlplane's own:
// one layout whatever the site, one path to test, and the api never holds a
// volume's bytes.
//
// The manifest is the INDEX. AppVolumes.Volumes names every member the
// generation holds with the digest over its sealed bytes and the digest over
// the tar inside; a restore (#291) reads the manifest and then each member. A
// file in the generation that no record names is not part of the generation.
//
// Every classified volume that is NOT a member is recorded by name with its
// reason — `bulk` (a different lane, §4.7), an app with no tile, a node that
// was offline, an upload that did not land. Silence is the one outcome that is
// not permitted, and a volume the run TRIED to take and could not is a
// FAILURE (§4.4) that ends the run red with the volume named.
//
// The scope is in the generation's directory name on the platter, in the
// sealed header of every member, in the clear-text manifest, in the
// backup_runs row, in the job's own log lines, and in the UI — one exported
// constant behind all six. This file writes four of them.

// ManifestVersion is the manifest schema version. Bumped when a field changes
// meaning, so a restore reading a two-year-old generation knows what it has.
//
// 2 (2026-09-03): app volumes are per-volume sealed members in the generation
// directory (appVolumes.volumes[].member), not `app-volumes/` entries inside
// the identity archive. A version-1 generation holds its volumes inside the
// archive; a version-2 one holds none there.
//
// 3 (geekdojo/geekdojo-brain#765, S15 part 6): the secret store's members are
// mandatory — store/data/, store/seal-key, store/seal.hcl,
// store/openbao-version and trust/store-ca.{key,pem}. Versions 1 and 2 are
// pre-store: a restore of one keeps the cluster's current store, seal key and
// store CA. Only an archive assembled with a store capture is version 3, and
// a run with a store wired never writes a version-2 one.
const ManifestVersion = 3

// manifestVersionPreStore is what an archive with no store capture is
// written as: a cluster with no secret store backs up exactly as before.
const manifestVersionPreStore = 2

// IdentitySources says where on this controlplane the §4.5 identity set lives.
//
// Injected rather than derived from constants so the workflow is testable
// without a /var/lib/rasputin, and so the one place these paths are decided is
// main.go, next to where the same directories are created.
type IdentitySources struct {
	// TrustDir holds mesh-ca.key and mesh-ca.pem.
	TrustDir string
	// MeshStateDir is <dataDir>/mesh; its `headscale` subdirectory is the
	// tailnet state §4.5 lists.
	MeshStateDir string
	// BusDir is <dataDir>/bus; its bus.key is the key every node pins the bus
	// by (geekdojo/geekdojo-brain#448).
	BusDir string
	// StoreDataDir is the secret store's data directory (<dataDir>/openbao)
	// and SealDir the seal directory holding seal-key and seal.hcl. Both are
	// set only when a store backend is requested; the store CA is read from
	// TrustDir beside them (#765).
	StoreDataDir string
	SealDir      string
	// IdentityDataDir is the sign-in database's data directory
	// (<dataDir>/identity-db/data), set only under keycloak
	// (geekdojo/geekdojo-brain#1006). Assemble reads the staged copy step 3c
	// took, never this directory; it sizes the staging guard and the target
	// estimate.
	IdentityDataDir string
}

// ManifestEntry is one file captured into an archive.
type ManifestEntry struct {
	// Path is the entry's path INSIDE the archive, which is also where a
	// restore puts it back relative to /var/lib/rasputin.
	Path      string `json:"path"`
	SizeBytes int64  `json:"sizeBytes"`
	// SHA256 is over the file's plaintext, so a restore can verify each member
	// after decrypting the whole. Lower-case hex.
	SHA256 string `json:"sha256"`
	// Note says what this file IS, in an operator's words. A manifest that
	// lists `trust/mesh-ca.key` and does not say it is the per-installation CA
	// is a manifest only its authors can read.
	Note string `json:"note,omitempty"`
	// Type is "dir" for a directory entry, which only the sign-in data
	// carries (geekdojo/geekdojo-brain#1006): it has no size and no digest.
	// Empty is a regular file.
	Type string `json:"type,omitempty"`
}

// manifestEntryDir is ManifestEntry.Type for a directory.
const manifestEntryDir = "dir"

// IdentityVersions are the versions that wrote an archive's sign-in data
// (geekdojo/geekdojo-brain#1006): the sign-in service's release and the
// sign-in database's major version. A restore accepts the data only where
// both are the same, compared as exact strings.
type IdentityVersions struct {
	Keycloak      string `json:"keycloak"`
	PostgresMajor string `json:"postgresMajor"`
}

// Manifest is the honest record of one generation, written in CLEAR TEXT beside
// the sealed archive and again inside it.
//
// The duplication is deliberate: the sidecar is readable by an operator holding
// the disk and no custody secret, and the copy inside the archive cannot be
// edited without breaking every AEAD tag. A restore path trusts the inner one;
// a human reads the outer one.
type Manifest struct {
	ManifestVersion int       `json:"manifestVersion"`
	GenerationID    string    `json:"generationId"`
	JobID           string    `json:"jobId,omitempty"`
	ClusterID       string    `json:"clusterId,omitempty"`
	CreatedAt       time.Time `json:"createdAt"`
	// ControlPlaneVersion is the release of the api build that took this
	// generation (main.ControlPlaneVersion). A restore accepts the generation
	// only on that same version, compared as exact strings, and refuses one
	// that records none (geekdojo/geekdojo-brain#872). No omitempty: the
	// sidecar always shows the key.
	ControlPlaneVersion string `json:"controlPlaneVersion"`
	// Scope is the run's REACH — proto.BackupScopeFull for everything this
	// build writes: every node. The same string that is in the generation's
	// directory name and bound into every sealed header's AEAD additional
	// data.
	Scope string `json:"scope"`
	// Complete is the run's OUTCOME: true only when every classified volume in
	// the cluster is actually a member of this generation. Separate from Scope
	// because the scope is minted before the fan-out has staged anything and
	// cannot depend on what it found — and stated as a boolean because a
	// reader skimming JSON for reassurance finds one before they find a string
	// to interpret. When it is false, appVolumes.volumes names which.
	Complete bool `json:"complete"`
	// Warning is prose, present on every manifest, and written to be understood
	// by somebody who has never read design/storage.md. It states the BUILD's
	// reach; appVolumes.summary states what this run did.
	Warning string `json:"warning,omitempty"`
	// KeyID names the §4.6 keypair the sealed archive beside this manifest is
	// encrypted to. An identifier — never key material, and there is no field
	// here for any.
	KeyID string `json:"keyId,omitempty"`
	// Layout says, for a reader with no access to this source, how the
	// generation directory is arranged. Prose; the fields are the contract.
	Layout string `json:"layout"`
	// Entries is what the identity archive beside this manifest holds.
	Entries []ManifestEntry `json:"entries"`
	// AppVolumes is the fan-out's own record — every classified volume in the
	// cluster, captured or not, each with its size, digest, consistency,
	// downtime and (when not captured) its reason. Present on every manifest
	// even when it is empty, because a section that vanished when it found
	// nothing would make "no app volumes" and "nobody looked" identical.
	AppVolumes AppVolumeReport `json:"appVolumes"`
	// Excluded is §4.5's exclusion list, restated so a restore does not go
	// looking for observability data it was never given.
	Excluded []string `json:"excluded,omitempty"`
	// AppVolumeBytes is the sum of the CAPTURED volumes' staged tars — the
	// plaintext inside the members — and SealedVolumeBytes the sum of the
	// members as they sit on the disk.
	AppVolumeBytes    uint64 `json:"appVolumeBytes"`
	SealedVolumeBytes uint64 `json:"sealedVolumeBytes"`
	// PlaintextBytes is the identity archive's payload: Entries' sizes.
	PlaintextBytes int64 `json:"plaintextBytes"`
	// IdentityVersions are the versions that wrote the archive's sign-in
	// data; nil when it carries none (geekdojo/geekdojo-brain#1006). Inside
	// the archive it is AEAD-protected with the rest of the inner manifest.
	IdentityVersions *IdentityVersions `json:"identityVersions,omitempty"`
}

// manifestLayout is Manifest.Layout.
const manifestLayout = "generations/<id>/manifest.json is this index; archive.rasputin-archive is the identity set, sealed by the controlplane; " +
	"volumes/<app>/<volume>.rasputin-archive is one app volume each, sealed by the node named in its record's `sealedBy`. " +
	"Every member is listed under appVolumes.volumes with `sealedSha256` over the file and `sha256` over the tar inside it; " +
	"a file no record names is not part of this generation. Every sealed file opens with the private half of key `keyId`."

// AppVolumeReport is the per-node volume fan-out's own record: what it
// captured, what it did not, and — for every one it did not — why, by name.
//
// A type of its own rather than a list of paths, because the whole risk this
// slice carries is somebody reading a generation and assuming their apps are in
// it. `"appVolumes": {"capturedCount": 2, "skippedCount": 1, "volumes": [...]}`
// is an answer. A missing key is not, and neither is a captured list with no
// record of what fell out of it.
type AppVolumeReport struct {
	// Captured is the `app/volume` identifier of every volume that went into
	// the archive, in the order it went in.
	Captured []string `json:"captured"`
	// CapturedCount is len(Captured), stated separately so a reader who skimmed
	// past an array still sees a number.
	CapturedCount int `json:"capturedCount"`
	// SkippedCount is how many CLASSIFIED volumes were not captured. Its
	// counterpart, and it is a peer field rather than a derived one because the
	// two together are the sentence: "two of three".
	SkippedCount int `json:"skippedCount"`
	// FailedCount is how many of those the run TRIED to take and could not —
	// §4.4's failed-not-skipped. Non-zero ends the run failed; Failed names
	// them so a reader need not scan Volumes.
	FailedCount int      `json:"failedCount"`
	Failed      []string `json:"failed,omitempty"`
	// NodesConsulted is how many nodes the fan-out sent a staging request to.
	NodesConsulted int `json:"nodesConsulted"`
	// Volumes is the per-volume record, captured and not, in the order the run
	// considered them. THE honest artefact: every classified volume in the
	// cluster appears exactly once, and one carrying Captured false carries a
	// Reason with it.
	Volumes []VolumeRecord `json:"volumes"`
	// AppsLeftDown names every app that was stopped to take a copy and did not
	// come back. §4.7 says that is worse than a failed backup, so it is a field
	// of its own and not something a reader has to find by scanning Volumes.
	AppsLeftDown []string `json:"appsLeftDown,omitempty"`
	// Reason is the STANDING caveat — what this build can and cannot reach,
	// unchanged from run to run. Summary is what THIS run did.
	Reason  string `json:"reason"`
	Summary string `json:"summary"`
	// BlockedBy is the machine-readable form of what holds the rest back.
	BlockedBy []string `json:"blockedBy,omitempty"`

	// AppEnumeration is what the plan looked at: how many apps are installed,
	// how many resolved to a tile that classifies its volumes, and which
	// catalog answered. See the type for why an empty record list needs it.
	AppEnumeration
	// Enumerated is true only for a report built from a plan over the
	// installed-app list. The zero value is a report nobody built, and it is
	// never complete — "nobody looked" must not be able to render as "nothing
	// was missed".
	Enumerated bool `json:"enumerated"`
}

// Complete reports whether every classified volume in the cluster was captured
// — which is what Manifest.Complete means and the only thing that earns it.
//
// A POSITIVE assertion, in three parts, each of which the manifest states so an
// operator can check it by hand: the fan-out enumerated the installed apps at
// all (Enumerated); every one of them resolved to a tile that declares its
// volumes (AppsResolved == AppsInstalled — an app that did not leaves a record,
// so this is belt and braces, and cheap); and every record is captured. A
// cluster with no apps installed passes all three and is complete: nothing
// was classified, nothing was missed, and the manifest says `appsInstalled:
// 0` rather than leaving that to be inferred from an empty list.
//
// It is a scan of the records rather than `SkippedCount == 0` restated, because
// the record list is what an operator can check by hand, and the boolean has to
// be the thing they would arrive at.
func (r AppVolumeReport) Complete() bool {
	if !r.Enumerated || r.AppsResolved != r.AppsInstalled {
		return false
	}
	for _, v := range r.Volumes {
		if !v.Captured {
			return false
		}
	}
	return true
}

// appVolumeFanOutReason is the STANDING caveat: what a generation from this
// build reaches, in one place, so the manifest, the job log, the api's HTTP
// surface and the UI all say the same words.
//
// It is about the BUILD, not about one run, which is why it says nothing about
// counts. The per-run facts are AppVolumeReport.Summary and Volumes.
const appVolumeFanOutReason = "This generation covers EVERY NODE (scope `" + proto.BackupScopeFull + "`). " +
	"It contains the control-plane identity set — the database, the controlplane CA, the bus key and Headscale state — sealed by the controlplane, " +
	"plus every volume classed `critical` or `state` belonging to every installed app, each sealed on the node that hosts it and " +
	"landed as its own member under volumes/. " +
	"`bulk` volumes are a different lane (design/storage.md §4.7: streamed direct, never staged, not sealed) and that lane is not built; " +
	"they are listed by name and are not in here. `cache` volumes are never copied by design. " +
	"Every volume that was not captured is listed by name, with its reason, under `appVolumes.volumes`; one the run TRIED to take " +
	"and could not is marked `failed` and the run ends failed. `complete` is false whenever anything classified was missed — " +
	"when it is false, THIS IS NOT A COMPLETE BACKUP OF THIS CLUSTER. Read that list before assuming an app's data is in this generation."

// AppVolumeFanOutReason is the fan-out's standing prose, exported so the api's
// HTTP surface and the UI say the SAME words as the manifest on the platter and
// the warning in the job feed.
//
// One string in one place, deliberately. The risk this slice carries is an
// operator believing a generation contains their app data; six paraphrases of
// the caveat, drifting apart, is how one of them eventually says something
// weaker than the truth.
func AppVolumeFanOutReason() string { return appVolumeFanOutReason }

// summarize renders what THIS run did, in one sentence, for the job feed and
// the manifest.
func summarize(r AppVolumeReport) string {
	switch {
	case !r.Enumerated:
		return "The app-volume fan-out did not run for this archive, so nothing here says whether any app data was captured. This is not a complete backup."
	case r.AppsInstalled == 0:
		return "No app is installed on this cluster, so there was no app data to capture; the identity set is the whole of it."
	case len(r.Volumes) == 0:
		// Every installed app resolved (an unresolved one leaves a record) and
		// none declared a copied class. The only way here is `cache`-only.
		return fmt.Sprintf("The %d installed app(s) declare only `cache` volumes, which §4.2 never copies, so there was no app data to capture.", r.AppsInstalled)
	}
	if r.Complete() {
		return fmt.Sprintf("Captured %d of %d classified app volume(s) across %d node(s) — every one this cluster has.", r.CapturedCount, len(r.Volumes), r.NodesConsulted)
	}
	if r.FailedCount > 0 {
		return fmt.Sprintf("Captured %d of %d classified app volume(s); %d FAILED (%s) and %d more were not captured — each is listed by name with its reason.",
			r.CapturedCount, len(r.Volumes), r.FailedCount, strings.Join(r.Failed, ", "), r.SkippedCount-r.FailedCount)
	}
	return fmt.Sprintf("Captured %d of %d classified app volume(s); %d were NOT captured and are listed by name with their reason.",
		r.CapturedCount, len(r.Volumes), r.SkippedCount)
}

// NewAppVolumeReport assembles a report from the fan-out's per-volume records
// and the enumeration the plan made them from.
//
// The counts are derived here, once, rather than incremented at each call site:
// a CapturedCount that disagreed with the records is the exact failure this
// structure exists to make impossible.
func NewAppVolumeReport(enum AppEnumeration, records []VolumeRecord, nodesConsulted int) AppVolumeReport {
	r := AppVolumeReport{
		Captured:       []string{},
		Volumes:        records,
		NodesConsulted: nodesConsulted,
		Reason:         appVolumeFanOutReason,
		AppEnumeration: enum,
		Enumerated:     true,
	}
	if r.Volumes == nil {
		r.Volumes = []VolumeRecord{}
	}
	down := map[string]bool{}
	for _, v := range r.Volumes {
		if v.Captured {
			r.Captured = append(r.Captured, v.App+"/"+v.Volume)
		} else {
			r.SkippedCount++
			if v.Failed {
				r.FailedCount++
				r.Failed = append(r.Failed, v.App+"/"+v.Volume)
			}
		}
		// Checked on EVERY record, captured or not. proto says it plainly: the
		// copy may have succeeded and the app still be down, and that is the
		// case that matters most — a backup that worked and left the service
		// off. Scanning only the failures would miss exactly it.
		//
		// De-duplicated by app: a two-volume app that did not come back is one
		// app down, not two, and the operator-facing sentence names apps.
		if !v.AppRestored && !down[v.App] {
			down[v.App] = true
			r.AppsLeftDown = append(r.AppsLeftDown, v.App)
		}
	}
	r.CapturedCount = len(r.Captured)
	r.Summary = summarize(r)
	for _, v := range r.Volumes {
		if !v.Captured && v.Class == "bulk" {
			// The one gap that is a missing BUILD rather than a failed run,
			// so it is named as such. Nothing else is: #292–#296 shipped,
			// and naming a closed issue would send an operator looking in
			// the wrong place.
			r.BlockedBy = []string{"design/storage.md §4.7 direct-stream lane for `bulk` volumes (not built)"}
			break
		}
	}
	return r
}

// unenumeratedReport is the section an archive gets when no fan-out ran for it.
// Present, empty, never complete, and its summary says why.
func unenumeratedReport() AppVolumeReport {
	r := AppVolumeReport{Captured: []string{}, Volumes: []VolumeRecord{}, Reason: appVolumeFanOutReason}
	r.Summary = summarize(r)
	return r
}

// identityExclusions is §4.5's "Excluded" column, restated in the manifest.
var identityExclusions = []string{
	"app volumes are NOT inside this archive — each captured one is its own sealed member under volumes/, indexed under appVolumes",
	"`cache`-class volumes (regenerable index, queue and model caches) — §4.2 says these are never copied, on any node",
	"`bulk`-class volumes — §4.7 streams these direct rather than staging them, and that lane is not built; each is listed by name under appVolumes",
	"the bundle store (`bundles/`) — re-downloadable",
	"observability data (`vm-data/`, Loki) — re-accumulates",
	"IDS JSONL — bounded and re-accumulates",
	"the backup staging directory itself — an archive containing the previous archive fills disks",
	"the secret store's audit log (`openbao-audit/`) — S11: audit does not survive a restore",
	"the secret store's server and client leaves (`tls/openbao-server/`, `tls/openbao-client/`) — re-minted from the restored store CA at the next start",
	"the identity CA and its leaves (`trust/identity-ca.*`) — they stay as the control plane they are restored onto made them, and nothing in the sign-in data depends on them",
}

// MeasureIdentitySet reports the total size of the §4.5 identity set on disk,
// before anything has been snapshotted.
//
// Used by the staging guard and by the target preflight estimate, so both are
// sized from measurement rather than from a guess. Missing files count zero
// rather than erroring: a mesh-less dev install genuinely has no Headscale
// state, and the estimate is not the place to refuse over it.
func MeasureIdentitySet(src IdentitySources, dbBytes uint64) uint64 {
	total := dbBytes
	for _, f := range trustFiles(src) {
		if info, err := os.Stat(f.abs); err == nil && info.Mode().IsRegular() {
			total += byteCount(info.Size())
		}
	}
	if hs := headscaleDir(src); hs != "" {
		total += treeBytes(hs)
	}
	return total + storeIdentityBytes(src) + identityDataBytes(src)
}

// identityDataBytes is the sign-in data's share of MeasureIdentitySet: its
// data tree, which the assembled archive and the sealed one each carry
// (F-1006-11). Zero when no sign-in data directory is configured.
func identityDataBytes(src IdentitySources) uint64 {
	if strings.TrimSpace(src.IdentityDataDir) == "" {
		return 0
	}
	return treeBytes(src.IdentityDataDir)
}

type trustFile struct {
	abs  string
	arc  string
	note string
}

func trustFiles(src IdentitySources) []trustFile {
	var out []trustFile
	if strings.TrimSpace(src.TrustDir) != "" {
		out = append(out,
			trustFile{
				abs:  filepath.Join(src.TrustDir, "mesh-ca.key"),
				arc:  "trust/mesh-ca.key",
				note: "the per-installation controlplane CA's PRIVATE key — without it every operator device's installed trust is orphaned after a restore",
			},
			trustFile{
				abs:  filepath.Join(src.TrustDir, "mesh-ca.pem"),
				arc:  "trust/mesh-ca.pem",
				note: "the per-installation controlplane CA certificate",
			},
			trustFile{
				abs:  filepath.Join(src.TrustDir, appsecret.SeedFileName),
				arc:  appSecretSeedArchivePath,
				note: appSecretSeedNote,
			},
			// The network-access CA (geekdojo/geekdojo-brain#1042): present
			// only once RADIUS was enabled, skipped like any absent
			// optional member otherwise.
			trustFile{
				abs:  filepath.Join(src.TrustDir, tlsca.NetworkAccessKeyFile),
				arc:  networkCAKeyArchivePath,
				note: networkCAKeyNote,
			},
			trustFile{
				abs:  filepath.Join(src.TrustDir, tlsca.NetworkAccessCertFile),
				arc:  networkCACertArchivePath,
				note: networkCACertNote,
			},
		)
	}
	if strings.TrimSpace(src.BusDir) != "" {
		out = append(out, trustFile{
			abs:  filepath.Join(src.BusDir, "bus.key"),
			arc:  busKeyArchivePath,
			note: busKeyNote,
		}, trustFile{
			abs:  filepath.Join(src.BusDir, bustls.CertFileName),
			arc:  busCertArchivePath,
			note: busCertNote,
		}, trustFile{
			abs:  filepath.Join(src.BusDir, busauth.TombstoneFileName),
			arc:  busTombstonesArchivePath,
			note: busTombstonesNote,
		})
	}
	return out
}

// appSecretSeedArchivePath is where the app-secret seed sits in an identity
// archive (ADR-0006 Decision 11a, geekdojo/geekdojo-brain#520).
//
// It is in this archive because there is NO other copy of it, anywhere, and no
// way to recompute one. Every ${secret:<name>} an installed app holds — its
// database password, its session-signing key — is a pure function of this seed,
// and the app's own data volume keeps the value it was given. A restore without
// the seed therefore comes up with apps whose credentials cannot be re-derived:
// not degraded, not recoverable by redeploying, gone. That is why it ships out
// AND comes back in the same change — see its row in restore_apply.go's
// identityApplyRules table, which refuses an entry no row names, and
// TestEveryIdentityMemberHasARestorePath, which fails on a member no row names.
//
// One file, not two, and the derivation version rides inside it (appsecret's
// seed.go says why): a version that could be separated from its seed is a way to
// restore half a key.
const appSecretSeedArchivePath = "trust/" + appsecret.SeedFileName

// networkCAKeyArchivePath and networkCACertArchivePath are where the
// network-access CA sits in an identity archive. Every device certificate a
// Wi-Fi client holds chains to it, so a restore without it orphans them.
const (
	networkCAKeyArchivePath  = "trust/" + tlsca.NetworkAccessKeyFile
	networkCACertArchivePath = "trust/" + tlsca.NetworkAccessCertFile
	networkCAKeyNote         = "the network-access CA's PRIVATE key — every device certificate RADIUS accepts chains to it"
	networkCACertNote        = "the network-access CA certificate"
)

const appSecretSeedNote = "the per-installation app-secret seed — every generated app credential on the cluster is derived from it, the apps' own data volumes still hold the values, and nothing can re-derive them without this file"

// busKeyArchivePath is where the bus key sits in an identity archive, and so
// where a restore puts it back relative to /var/lib/rasputin.
const busKeyArchivePath = "bus/bus.key"

// busTombstonesArchivePath is where the bus-token revocation tombstones sit in
// an identity archive. A restore MERGES them into the live file rather than
// replacing it (restore_apply.go).
const busTombstonesArchivePath = "bus/" + busauth.TombstoneFileName

const busTombstonesNote = "bus join-token revocation tombstones — a restore unions them with the live file and re-applies them, so restoring this archive cannot un-revoke a token"

// busCertArchivePath is where the bus certificate sits in an identity
// archive. It is public and derivable from the key beside it, so a restore
// without it is not fatal — the api mints one at its next start. It is
// captured so a restore puts back the same file beside the key. Nothing pins
// its bytes (geekdojo/geekdojo-brain#672), so a re-minted one breaks no client.
const busCertArchivePath = "bus/" + bustls.CertFileName

const busCertNote = "the cluster bus's certificate — public, and re-minted from the key if it is missing; nodes verify the bus by the key's pin and no client pins the certificate, so a re-minted one changes nothing"

const busKeyNote = "the cluster bus's PRIVATE key — every node verifies the bus by its pin, so without it a restored or reflashed controlplane generates a new key and no node can join its bus"

func headscaleDir(src IdentitySources) string {
	if strings.TrimSpace(src.MeshStateDir) == "" {
		return ""
	}
	return filepath.Join(src.MeshStateDir, "headscale")
}

// AssembleOptions is one call to Assemble.
type AssembleOptions struct {
	Sources IdentitySources
	// SnapshotPath is the `VACUUM INTO` output from step 3 — never the live
	// database file. Assemble refuses an empty one rather than producing an
	// archive with no database in it, which would restore as an appliance with
	// no users, no nodes and no apps.
	SnapshotPath string
	GenerationID string
	JobID        string
	ClusterID    string
	KeyID        string
	Now          time.Time
	// ControlPlaneVersion is RunConfig.ControlPlaneVersion, recorded in the
	// manifest (Manifest.ControlPlaneVersion).
	ControlPlaneVersion string
	// AppVolumes is the fan-out step's finished record: every classified volume
	// in the cluster, captured or not, with its reason. Assemble does not run
	// the fan-out — it happened before this call, one volume at a time, because
	// staging a volume STOPS AN APP and that is not something an archive writer
	// should be doing behind its caller.
	AppVolumes AppVolumeReport
	// Scope is the run's scope, minted at step 1 and stamped into the
	// generation id. Passed in rather than read from a constant here so the id
	// on the platter and the scope inside the seal can never be two different
	// decisions.
	Scope string
	// StoreCapture is snapshot_store's staged copy. Set, the archive is
	// version 3 and carries the store; nil, it is version 2 (#765).
	StoreCapture *StoreCapture
	// IdentityCapture is snapshot_identity's staged copy of the sign-in data
	// (geekdojo/geekdojo-brain#1006). Set, the archive carries identity/data
	// and identity/keycloak-version, and the manifest its IdentityVersions;
	// empty, it carries no sign-in data.
	IdentityCapture string
}

// StoreCapture is the staged store tar and the seal key id recorded when it
// was taken. Assemble reads the seal files and the store CA live, and
// refuses when the live fragment names another key id.
type StoreCapture struct {
	Path  string
	KeyID string
}

// Assemble writes the identity set plus the manifest to dst as a tar, and
// returns the manifest.
//
// Uncompressed, deliberately. The set is a SQLite database (already compact
// after `VACUUM INTO`), two PEM files and Headscale's state; compression would
// buy little, and it would put a second CPU pass in front of the seal on
// hardware §4.6 already flags as compute-bound. The knob to reach for when
// archives get big is §4.7's staging, not gzip here.
//
// The manifest is the FIRST entry in the tar. That is a real property, not
// aesthetics: a reader streaming a decrypted archive learns the scope, the
// completeness and the whole per-volume record before it has read a single byte
// of payload, so a restore can refuse an archive it was told was complete
// without buffering the lot. It is also why the fan-out runs in its own step
// BEFORE this one — the manifest cannot go first and also describe volumes
// nobody has staged yet.
//
// Layout of the identity archive, the contract the restore side (#291) reads:
//
//	manifest.json                         the record, first
//	rasputin.db                           the §4.5 identity set
//	trust/mesh-ca.{key,pem}
//	bus/bus.key
//	bus/revoked.json                      revocation tombstones, when any exist
//	store/data/..., store/openbao-version the secret store's cold copy (version 3)
//	store/seal-key, store/seal.hcl        read live, under the capture lock
//	trust/store-ca.{key,pem}
//	identity/data, identity/data/...      the sign-in data's cold copy (#1006)
//	identity/keycloak-version
//	mesh/headscale/...
//
// The app volumes are NOT in here. Each is its own sealed member beside this
// archive in the generation directory, and the manifest is their index — see
// the file comment.
func Assemble(dst io.Writer, opts AssembleOptions) (*Manifest, error) {
	if strings.TrimSpace(opts.SnapshotPath) == "" {
		return nil, fmt.Errorf("refusing to assemble generation %s: no database snapshot was produced, and an archive without rasputin.db restores as an appliance with no users, no nodes and no apps", opts.GenerationID)
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}

	// Sources, in archive order. The database first because it is the thing a
	// restore cannot proceed without.
	type member struct {
		abs  string
		arc  string
		note string
		// required marks a file whose absence fails the assembly rather than
		// being recorded as absent.
		required bool
		// fromCapture marks an entry of a staged copy, hashed in pass one
		// and streamed from that tar in pass two; kind is its copy's kind
		// and dir marks a directory entry.
		fromCapture bool
		kind        captureKind
		dir         bool
		size        int64
		sha256      string
	}
	members := []member{{
		abs:      opts.SnapshotPath,
		arc:      "rasputin.db",
		note:     "consistent snapshot of the control-plane database via SQLite VACUUM INTO — jobs, inventory, users and passkey credentials, the bus-token store, app declarations and mesh intents",
		required: true,
	}}
	for _, f := range trustFiles(opts.Sources) {
		members = append(members, member{abs: f.abs, arc: f.arc, note: f.note})
	}
	version := manifestVersionPreStore
	if sc := opts.StoreCapture; sc != nil {
		version = ManifestVersion
		if strings.TrimSpace(opts.Sources.SealDir) == "" || strings.TrimSpace(opts.Sources.TrustDir) == "" {
			return nil, errStoreCaptureNotConfigured
		}
		captured, err := readStoreCapture(sc.Path)
		if err != nil {
			return nil, fmt.Errorf("%w (%v)", errStoreCaptureMissing, err)
		}
		for _, c := range captured {
			note := storeDataNote
			if c.arc == storeVersionArchivePath {
				note = storeVersionNote
			}
			members = append(members, member{abs: sc.Path, arc: c.arc, note: note, fromCapture: true, kind: storeCaptureKind, size: c.size, sha256: c.sha256})
		}
		frag, err := os.ReadFile(filepath.Join(opts.Sources.SealDir, storeSealFragmentName))
		if err != nil {
			return nil, fmt.Errorf("%w (%v)", errStoreCaptureSealUnreadable, err)
		}
		live, err := sealrotate.CurrentKeyID(frag)
		if err != nil {
			return nil, fmt.Errorf("%w (%v)", errStoreCaptureSealUnreadable, err)
		}
		if string(live) != sc.KeyID {
			return nil, errStoreCaptureKeyIDChanged
		}
		for _, f := range storeLiveMembers(opts.Sources) {
			members = append(members, member{abs: f.abs, arc: f.arc, note: f.note, required: true})
		}
	}
	var identityVersions *IdentityVersions
	if p := opts.IdentityCapture; p != "" {
		captured, versions, err := readIdentityCapture(p)
		if err != nil {
			return nil, err
		}
		identityVersions = versions
		for _, c := range captured {
			note := identityDataNote
			if c.arc == identityVersionArchivePath {
				note = identityVersionNote
			}
			members = append(members, member{abs: p, arc: c.arc, note: note, fromCapture: true, kind: identityCaptureKind,
				dir: c.dir, size: c.size, sha256: c.sha256})
		}
	}
	hsDir := headscaleDir(opts.Sources)
	if hsDir != "" {
		var found []member
		err := filepath.WalkDir(hsDir, func(p string, d fs.DirEntry, werr error) error {
			if werr != nil {
				return werr
			}
			if d.IsDir() {
				return nil
			}
			info, ierr := d.Info()
			if ierr != nil || !info.Mode().IsRegular() {
				// Sockets, symlinks and devices are not state a restore can put
				// back; skipping them is correct, and skipping them SILENTLY
				// would not be — the manifest's entry list is the record of what
				// was taken, so what is absent from it is absent from the archive.
				return nil //nolint:nilerr // a non-regular file is skipped, not an assembly failure
			}
			rel, rerr := filepath.Rel(hsDir, p)
			if rerr != nil {
				return rerr
			}
			found = append(found, member{
				abs:  p,
				arc:  path.Join("mesh/headscale", filepath.ToSlash(rel)),
				note: "Headscale state — tailnet identity; nodes stay enrolled after a restore",
			})
			return nil
		})
		if err != nil && !os.IsNotExist(err) {
			return nil, fmt.Errorf("walk headscale state at %s: %w", hsDir, err)
		}
		sort.Slice(found, func(i, j int) bool { return found[i].arc < found[j].arc })
		members = append(members, found...)
	}

	// The fan-out already ran, one volume at a time, in its own step. What
	// arrives here is its finished record — see AppVolumeReport.
	fanOut := opts.AppVolumes
	if !fanOut.Enumerated {
		// A caller that ran no fan-out at all gets a present section that
		// SAYS so, and a manifest that is not complete: "no app volumes" and
		// "nobody looked" must not render identically, and the second cannot
		// be allowed to earn the boolean.
		fanOut = unenumeratedReport()
	}
	scope := strings.TrimSpace(opts.Scope)
	if scope == "" {
		return nil, fmt.Errorf("refusing to assemble generation %s with no scope: the scope is the one field every surface repeats", opts.GenerationID)
	}

	m := &Manifest{
		ManifestVersion:     version,
		GenerationID:        opts.GenerationID,
		JobID:               opts.JobID,
		ClusterID:           opts.ClusterID,
		CreatedAt:           now,
		ControlPlaneVersion: opts.ControlPlaneVersion,
		Scope:               scope,
		// Complete is the OUTCOME, and the scope is the REACH. They are
		// separate on purpose: the scope is minted at step 1, before a volume
		// has been staged, so it cannot depend on what the run found. Complete
		// can, and it is true only when every classified volume in the cluster
		// is in this archive.
		Complete:   fanOut.Complete(),
		Warning:    appVolumeFanOutReason,
		KeyID:      opts.KeyID,
		Layout:     manifestLayout,
		AppVolumes: fanOut,
		Excluded:   identityExclusions,

		IdentityVersions: identityVersions,
	}

	// Pass one: hash and size everything, so the manifest that goes in FIRST is
	// already complete. Reading twice is the price of a manifest a streaming
	// reader can trust before it has seen the payload, and the identity set is
	// small enough for that to be the right trade.
	for _, mem := range members {
		if mem.fromCapture {
			e := ManifestEntry{Path: mem.arc, SizeBytes: mem.size, SHA256: mem.sha256, Note: mem.note}
			if mem.dir {
				e.Type = manifestEntryDir
			}
			m.Entries = append(m.Entries, e)
			m.PlaintextBytes += mem.size
			continue
		}
		info, err := os.Stat(mem.abs)
		if err != nil {
			if mem.required {
				return nil, fmt.Errorf("assemble %s: %w", mem.arc, err)
			}
			// Absent, and that is legitimate: a dev install with no mesh has no
			// CA. It is simply not in Entries, which is the manifest saying so.
			continue
		}
		sum, err := fileSHA256(mem.abs)
		if err != nil {
			return nil, fmt.Errorf("hash %s: %w", mem.arc, err)
		}
		m.Entries = append(m.Entries, ManifestEntry{
			Path: mem.arc, SizeBytes: info.Size(), SHA256: sum, Note: mem.note,
		})
		m.PlaintextBytes += info.Size()
	}
	// The captured volumes are summed for the reader, not for this archive:
	// they are members beside it, and `plaintextBytes` describes only what
	// is inside this file.
	for _, v := range m.AppVolumes.Volumes {
		if v.Captured {
			m.AppVolumeBytes += v.SizeBytes
			m.SealedVolumeBytes += v.SealedSizeBytes
		}
	}

	manifestJSON, err := m.JSON()
	if err != nil {
		return nil, err
	}

	tw := tar.NewWriter(dst)
	if err := writeTarBytes(tw, proto.BackupManifestFile, manifestJSON, now); err != nil {
		return nil, err
	}
	// One stream per staged copy, each read in the order pass one hashed it.
	captures := map[string]*captureStream{}
	defer func() {
		for _, c := range captures {
			c.close()
		}
	}()
	for _, e := range m.Entries {
		var src *member
		for i := range members {
			if members[i].arc == e.Path {
				src = &members[i]
				break
			}
		}
		if src == nil {
			return nil, fmt.Errorf("internal: no source for manifest entry %s", e.Path)
		}
		if src.fromCapture {
			capture := captures[src.abs]
			if capture == nil {
				if capture, err = openCaptureStream(src.abs, src.kind); err != nil {
					return nil, fmt.Errorf("%w (%v)", src.kind.missing, err)
				}
				captures[src.abs] = capture
			}
			if err := capture.copyNext(tw, e, now); err != nil {
				return nil, err
			}
			continue
		}
		if err := writeTarFile(tw, e.Path, src.abs, e.SizeBytes, now); err != nil {
			return nil, err
		}
	}
	// Every volume the manifest calls captured must name its member: a
	// record with no member is an index entry pointing at nothing, and it
	// would be discovered on restore day.
	for _, v := range m.AppVolumes.Volumes {
		if v.Captured && (v.Member == "" || v.SealedSHA256 == "") {
			return nil, fmt.Errorf("internal: %s/%s is recorded as captured with no member or no sealed digest; refusing to write an index that over-claims", v.App, v.Volume)
		}
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	return m, nil
}

// JSON renders the manifest for the sidecar and for the tar entry — the same
// bytes in both places, so the clear-text copy an operator reads and the
// authenticated copy inside the archive can never disagree.
func (m *Manifest) JSON() ([]byte, error) {
	// Indented: a human reads the sidecar off a disk with `cat`, and the
	// warning should be legible there without a JSON formatter to hand.
	return json.MarshalIndent(m, "", "  ")
}

func writeTarBytes(tw *tar.Writer, name string, b []byte, now time.Time) error {
	if err := tw.WriteHeader(&tar.Header{
		Name: name, Mode: 0o600, Size: int64(len(b)), ModTime: now, Typeflag: tar.TypeReg,
	}); err != nil {
		return err
	}
	_, err := tw.Write(b)
	return err
}

// writeTarFile copies one file in, refusing if it changed size since it was
// hashed.
//
// The size check matters because the manifest already committed to a digest: a
// file that grew between pass one and pass two would produce an archive whose
// own manifest does not verify, and the discovery would happen on restore day.
// Failing the run instead costs a re-run tonight.
func writeTarFile(tw *tar.Writer, name, abs string, size int64, now time.Time) error {
	return writeTarFileAs(tw, &tar.Header{Name: name, Mode: 0o600, Size: size, ModTime: now, Typeflag: tar.TypeReg}, abs)
}

// writeTarFileAs is writeTarFile under the caller's header, whose Size is
// the size the file must still have: the identity copy keeps each file's own
// mode and owner (geekdojo/geekdojo-brain#1008).
func writeTarFileAs(tw *tar.Writer, hdr *tar.Header, abs string) error {
	name, size := hdr.Name, hdr.Size
	f, err := os.Open(abs)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if info.Size() != size {
		return fmt.Errorf("%s changed size while the archive was being built (%d → %d); refusing to write an archive whose own manifest does not verify",
			name, size, info.Size())
	}
	if err := tw.WriteHeader(hdr); err != nil {
		return err
	}
	n, err := io.Copy(tw, io.LimitReader(f, size))
	if err != nil {
		return err
	}
	if n != size {
		return fmt.Errorf("%s: wrote %d of %d bytes", name, n, size)
	}
	return nil
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	sum, _, err := hashReader(f)
	return sum, err
}

// hashReader is the lower-case hex sha256 of r and how many bytes it held.
func hashReader(r io.Reader) (string, int64, error) {
	h := sha256.New()
	n, err := io.Copy(h, r)
	if err != nil {
		return "", n, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

// captureStream is assemble's second pass over one staged copy: its entries
// are copied into the archive in the order pass one hashed them, each
// re-hashed on the way and refused if it changed. A file goes in 0600 and a
// directory 0700, with no owner: the modes initdb writes without -g, which
// the restore puts back (geekdojo/geekdojo-brain#1006).
type captureStream struct {
	f    *os.File
	tr   *tar.Reader
	kind captureKind
}

func openCaptureStream(p string, kind captureKind) (*captureStream, error) {
	f, err := openStaged(p)
	if err != nil {
		return nil, err
	}
	return &captureStream{f: f, tr: tar.NewReader(f), kind: kind}, nil
}

func (c *captureStream) close() {
	if c != nil {
		_ = c.f.Close()
	}
}

// copyNext copies the staged copy's next entry into tw as e.
func (c *captureStream) copyNext(tw *tar.Writer, e ManifestEntry, now time.Time) error {
	hdr, err := c.tr.Next()
	if err != nil {
		return fmt.Errorf("%w (%v)", c.kind.missing, err)
	}
	dir := e.Type == manifestEntryDir
	if hdr.Name != e.Path || hdr.Size != e.SizeBytes || (hdr.Typeflag == tar.TypeDir) != dir {
		return c.changed(e.Path)
	}
	if dir {
		return tw.WriteHeader(&tar.Header{Name: e.Path, Mode: 0o700, ModTime: now, Typeflag: tar.TypeDir})
	}
	if err := tw.WriteHeader(&tar.Header{
		Name: e.Path, Mode: 0o600, Size: e.SizeBytes, ModTime: now, Typeflag: tar.TypeReg,
	}); err != nil {
		return err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(tw, h), io.LimitReader(c.tr, e.SizeBytes))
	if err != nil {
		return err
	}
	if n != e.SizeBytes || hex.EncodeToString(h.Sum(nil)) != e.SHA256 {
		return c.changed(e.Path)
	}
	return nil
}

// changed is the refusal for a staged copy that changed between the passes.
func (c *captureStream) changed(p string) error {
	return fmt.Errorf("the staged %s copy changed while the archive was being built (%s); refusing to write an archive whose own manifest does not verify", c.kind.noun, p)
}
