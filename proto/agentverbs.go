package proto

import "strings"

// Which agent release answers which verb.
//
// A node-scoped request that draws no responder (NATS ErrNoResponders) has
// three honest readings, and the api can tell them apart because inventory
// already holds both facts it needs: the node's presence and the agent
// version it reported at registration. The node is offline; the node is
// online but its agent predates the verb and has no subscription for it; or
// the node is online, its agent is new enough, and it still did not answer —
// a real fault. Before this table the first two were reported as the same
// thing, and on e3bench (2026-09-04) a compute node running 2026.08.4-dev.130
// was called OFFLINE by a backup run and "no container runtime" by the
// orphaned-volumes list, when it was online with Docker fine and simply
// running an agent that had never heard of storage.backup_stage_volume or
// docker.volumes.list.
//
// Each entry is the FIRST published release whose agent subscribes to the
// verb, derived from `git log -S"<verb>" -- proto agent` (the commit that
// introduced the subject constant and its handler) and `git tag --contains`
// on that commit (the first tag containing it). Bare CalVer, the way the
// agent reports its own version (build-release.sh stamps main.AgentVersion
// without the tag's leading "v"), so inventory's Node.AgentVersion compares
// against it directly under releases.SchemeCalVer.
//
// A new verb belongs here the release it ships, with that release's version:
// a verb missing from this table is still reported honestly ("did not
// answer"), but without the "update the node" advice that turns a fault
// report into an instruction.
var verbMinAgentVersion = map[string]string{
	// diag.health: 5adf6e9 (2026-07-01), first in v2026.07.1-dev.33.
	"diag.health": "2026.07.1-dev.33",
	// app.leaf: 6128ace (2026-08-08), first in v2026.08.2-dev.91.
	"app.leaf": "2026.08.2-dev.91",
	// storage.enumerate/claim/mount/inspect: 1295df4 (2026-08-31), first in
	// v2026.08.5-dev.132.
	"storage.enumerate": "2026.08.5-dev.132",
	"storage.claim":     "2026.08.5-dev.132",
	"storage.mount":     "2026.08.5-dev.132",
	"storage.inspect":   "2026.08.5-dev.132",
	// storage.backup_preflight/write/prune: 9f9aae9 (2026-09-02), first in
	// v2026.08.5-dev.134.
	"storage.backup_preflight": "2026.08.5-dev.134",
	"storage.backup_write":     "2026.08.5-dev.134",
	"storage.backup_prune":     "2026.08.5-dev.134",
	// storage.backup_stage_volume/backup_unstage: 580c453 (2026-09-02), first
	// in v2026.08.5-dev.136.
	"storage.backup_stage_volume": "2026.08.5-dev.136",
	"storage.backup_unstage":      "2026.08.5-dev.136",
	// storage.backup_transfer: 994c690 (2026-09-03), first in v2026.08.5-dev.138.
	"storage.backup_transfer": "2026.08.5-dev.138",
	// docker.volumes.list/remove: a5a28ac (2026-09-03), first in
	// v2026.08.5-dev.138.
	"docker.volumes.list":   "2026.08.5-dev.138",
	"docker.volumes.remove": "2026.08.5-dev.138",
	// storage.backup_restore_volume (#291 phase 2): entered when the verb was
	// authored, before its release existed, as the NEXT release run after
	// v2026.08.5-dev.139 (the newest published control-plane release at the
	// time). If a release was cut between this entry and the one that ships
	// the verb, an agent at that in-between version is reported as "should
	// answer and did not" rather than "predates the verb"; confirm with
	// `git tag --contains` once the release exists and correct the floor.
	"storage.backup_restore_volume": "2026.08.5-dev.140",
	// docker.pull (#411): ce9a3c2, first in v2026.09.0-dev.151 (confirmed
	// with `git tag --contains`). Entered at authoring as dev.150, the guessed
	// next release run; run 150 went to the stable v2026.08.5 tag push, so no
	// v2026.09.0-dev.150 release exists.
	"docker.pull": "2026.09.0-dev.151",
	// docker.volumes.check/drop (#412): 9cc7ca0, first in
	// v2026.09.0-dev.151 (confirmed with `git tag --contains`), the same
	// release as docker.pull. Entered at authoring as dev.150 for the same
	// reason, and corrected for the same reason.
	"docker.volumes.check": "2026.09.0-dev.151",
	"docker.volumes.drop":  "2026.09.0-dev.151",
	// console.root_hash (geekdojo/geekdojo-brain#587): entered when the verb
	// was authored, before its release existed, as the NEXT release run
	// after v2026.09.4-dev.171 (the newest published control-plane release
	// at the time). If a release was cut between this entry and the one
	// that ships the verb, an agent at that in-between version is reported
	// as "should answer and did not" rather than "predates the verb";
	// confirm with `git tag --contains` once the release exists and correct
	// the floor.
	//
	// This floor is load-bearing rather than cosmetic. A node whose agent
	// predates the verb draws no responder, and the console root push has
	// to tell that apart from a fault so it can say "update the node"
	// instead of "the node did not answer" — and so it can FAIL that node
	// rather than skip it (#558: never silently skip).
	ConsoleRootHashVerb: "2026.09.4-dev.172",
	// trust.install (geekdojo/geekdojo-brain#741): entered when the verb was
	// authored, before its release existed, as the NEXT release run after
	// v2026.10.0-dev.190 (the newest published control-plane release at the
	// time). If a release was cut between this entry and the one that ships
	// the verb, an agent at that in-between version is reported as "should
	// answer and did not" rather than "predates the verb"; confirm with
	// `git tag --contains` once the release exists and correct the floor.
	//
	// Load-bearing: below this floor the api carries the trust bundle in
	// mesh.enroll (MeshEnrollCmd.LegacyTrustBundlePEM) instead, and
	// trust.converge leaves the node to the mesh reconcile.
	TrustInstallVerb: "2026.10.0-dev.191",
	// docker.deploy_secrets (geekdojo/geekdojo-brain#776): entered when the
	// verb was authored, before its release existed, as the NEXT release run
	// after v2026.10.3 (run 203, the newest published control-plane release at
	// the time, and a STABLE one). Its base is 2026.10.4, not 2026.10.3: a
	// stable release outranks every -dev of its own base, so a floor of
	// 2026.10.3-dev.204 would sort BELOW v2026.10.3 and let an agent that has
	// no subscription for the verb through the api's gate. If a release was
	// cut between this entry and the one that ships the verb, confirm with
	// `git tag --contains` once the release exists and correct the floor.
	//
	// Load-bearing: the api refuses a secret-bearing deploy to a node below
	// this floor, or one whose version is unreported or unparseable, before
	// it marks the app DEPLOYING (api/internal/apps).
	AppDeploySecretsVerb: "2026.10.4-dev.204",
	// app.relay (geekdojo/geekdojo-brain#1081): entered when the verb was
	// authored, before its release existed, as the NEXT release run after
	// v2026.11.2-dev.220 (the newest published control-plane release at the
	// time). If a release was cut between this entry and the one that ships
	// the verb, an agent at that in-between version is reported as "should
	// answer and did not" rather than "predates the verb"; confirm with
	// `git tag --contains` once the release exists and correct the floor.
	//
	// Load-bearing: a granted app's push draws no responder from an agent
	// below this floor, and the issuer turns that silence into "update the
	// node" through inventory's ExplainNoResponder.
	AppRelayVerb: "2026.11.2-dev.221",
	// docker.deploy_platform (geekdojo/geekdojo-brain#1026): entered when the
	// verb was authored, before its release existed, as the NEXT release run
	// after v2026.12.0 (run 250, the newest published control-plane release
	// at the time, and a STABLE one; `gh run list --workflow release.yml`).
	// Its base is 2026.12.1 for the reason docker.deploy_secrets' is: a
	// stable release outranks every -dev of its own base. If a release was
	// cut between this entry and the one that ships the verb, confirm with
	// `git tag --contains` once the release exists and correct the floor.
	//
	// Load-bearing: the api refuses to deploy an app that signs people in
	// with the cluster's account to a node below this floor, or one whose
	// version is unreported or unparseable, before it marks the app
	// DEPLOYING (api/internal/apps). It is above docker.deploy_secrets'
	// floor, so that one check also covers a compose with secrets.
	AppDeployPlatformVerb: "2026.12.1-dev.251",
	// app.backchannel_logout (geekdojo/geekdojo-brain#1029): entered when the
	// verb was authored, before its release existed, as the NEXT release run
	// after v2026.12.0 (the newest published control-plane release at the
	// time, and a STABLE one; `gh release list`), on base 2026.12.1 for the
	// reason docker.deploy_platform's is. If a release was cut between this
	// entry and the one that ships the verb, confirm with `git tag
	// --contains` once the release exists and correct the floor.
	//
	// Load-bearing: a relayed sign-out to an app on a node below this floor
	// draws no responder, and the relay step turns that silence into "the
	// agent is too old to deliver sign-outs" through inventory's
	// ExplainNoResponder.
	AppLogoutVerb: "2026.12.1-dev.251",
	// roster.install (geekdojo/geekdojo-brain#1299): entered when the verb was
	// authored, before its release existed, as the NEXT release run after
	// v2026.12.1 (run 253, the newest published control-plane release at the
	// time, and a STABLE one; `gh run list --workflow release.yml`), on base
	// 2026.12.2 for the reason docker.deploy_platform's is. If a release was
	// cut between this entry and the one that ships the verb, confirm with
	// `git tag --contains` once the release exists and correct the floor.
	//
	// Load-bearing: roster.converge skips a compute below this floor without
	// a send, in event and refresh passes alike, and ExplainNoResponder reads
	// its silence as an agent too old for the verb.
	RosterInstallVerb: "2026.12.2-dev.254",
	// runner.worker.preload, admit and start (geekdojo/geekdojo-brain#1219):
	// entered when start was authored, before its release existed, as the
	// NEXT release run after v2026.12.2-dev.254 (the newest published
	// control-plane release at the time; `gh release list`). That release
	// already carries preload and admit (#1217) but never subscribes them, so
	// all three share the first release that does. If a release was cut
	// between this entry and the one that ships the subscription, confirm
	// with `git tag --contains` once the release exists and correct the
	// floor.
	//
	// Load-bearing: a start to an older agent draws no responder, and the
	// api's runnerstart turns that silence into "update the node" through
	// inventory's ExplainNoResponder.
	RunnerWorkerPreloadVerb: "2026.12.2-dev.255",
	RunnerWorkerAdmitVerb:   "2026.12.2-dev.255",
	RunnerWorkerStartVerb:   "2026.12.2-dev.255",
	// runner.worker.remove and list (geekdojo/geekdojo-brain#1220): entered
	// before their release existed, as the NEXT release run after
	// v2026.12.2-dev.254 on the base the org's RASPUTIN_VERSION names today
	// (2026.12.2), the same value as start's (F-1220-17). Every build before
	// run 255 compares below it, and every build from run 255 on, dev or
	// stable and on this base or a later one, compares at or above it. If a
	// release was cut between this entry and the one that ships the
	// subscription, confirm with `git tag --contains` once the release
	// exists and correct the floor.
	//
	// Load-bearing: a remove or list to an older agent draws no responder,
	// and the api's runnerstart turns that silence into "unsupported", never
	// into a removal, through inventory's ExplainNoResponder.
	RunnerWorkerRemoveVerb: "2026.12.2-dev.255",
	RunnerWorkerListVerb:   "2026.12.2-dev.255",
}

// RestoreReplayMinAgentVersion is the first agent release whose
// storage.backup_restore_volume keeps a durable record of a completed swap
// under the command's RestoreID and answers a repeat of that id from it
// (BackupRestoreVolumeAck.Replayed) instead of restoring again
// (geekdojo/geekdojo-brain#396). Not a verb — the subject is unchanged, so
// an older agent still ANSWERS, just by running the restore a second time —
// which is why it is a separate floor and not an entry in
// verbMinAgentVersion. The restore saga re-issues a command whose reply was
// lost and reads the answer against this floor: at or above it a fresh,
// non-replayed ack is proof the first request never ran; below it the ack
// is only what the second run did, and the record says so.
//
// Entered when the change was authored, before its release existed, as the
// NEXT release run after v2026.08.5-dev.146 (the newest published
// control-plane release at the time). Confirm with `git tag --contains`
// once the release exists and correct the floor if a release was cut in
// between.
const RestoreReplayMinAgentVersion = "2026.08.5-dev.147"

// StorageInspectProbeMinAgentVersion is the first agent release whose
// storage.inspect honours StorageInspectCmd.Probe and answers with a
// WriteProbe. Not a verb — the subject is unchanged, so an older agent still
// ANSWERS, just without the probe — which is why it is a separate floor and
// not an entry in verbMinAgentVersion: a no-responder explanation would never
// fire for it. The health poll compares the node's reported agent version
// against this when an ack comes back without a probe, so the row can say
// "update the node" rather than "the agent did not probe" (#398).
//
// Entered when the field was authored, before its release existed, as the
// NEXT release run after v2026.08.5-dev.143 (the newest published
// control-plane release at the time). Confirm with `git tag --contains` once
// the release exists and correct the floor if a release was cut in between.
const StorageInspectProbeMinAgentVersion = "2026.08.5-dev.144"

// StorageClaimPurposeMinAgentVersion is the first agent release whose
// storage.claim reads StorageClaimCmd.Purpose. Not a verb — the subject is
// unchanged, so an older agent still ANSWERS storage.claim — which is why it
// is a separate floor and not an entry in verbMinAgentVersion: a no-responder
// explanation would never fire for it.
//
// What it protects is worse than a missing feature. An agent below this floor
// does not ignore an unknown purpose and refuse; it ignores the FIELD, and an
// unmarshalled StorageClaimCmd whose Purpose never arrived is
// indistinguishable from one that was never sent — which EffectivePurpose
// resolves to backup, deliberately, so that an api predating §6 keeps working.
// So a `data` claim sent to such an agent formats the disk with the backup
// GPT name and filesystem label, drops the BACKUP marker on it, and the disk
// then reads back to discovery as a backup target. The api refuses to send a
// non-backup purpose below this floor for exactly that reason: silently
// downgrading to backup is the failure, not the fallback.
//
// Entered when the field was authored, before its release existed, as the
// NEXT release run after v2026.08.5-dev.147 (the newest published
// control-plane release at the time). Confirm with `git tag --contains` once
// the release exists and correct the floor if a release was cut in between.
const StorageClaimPurposeMinAgentVersion = "2026.08.5-dev.148"

// MeshEnrollDeadlineMinAgentVersion is the first agent release whose
// mesh.enroll runs under MeshEnrollWork and, when that deadline kills
// `tailscale up`, says so in its ack — which command, after how long, what
// it was waiting on (geekdojo/geekdojo-brain#402). Not a verb, for the same
// reason as StorageInspectProbeMinAgentVersion: an older agent still
// ANSWERS mesh.enroll, and when its own 30 s deadline fires mid-login the
// answer is the bare `tailscale up: signal: killed (stderr=)`. The enroll
// saga compares the node's reported agent version against this when such
// an ack comes back, so the job can name the kill and the release that
// fixes it instead of relaying a string nobody can read.
//
// Entered when the change was authored, before its release existed, as the
// NEXT release run after v2026.08.5-dev.144 (the newest published
// control-plane release at the time). Confirm with `git tag --contains`
// once the release exists and correct the floor if a release was cut in
// between.
const MeshEnrollDeadlineMinAgentVersion = "2026.08.5-dev.145"

// metadataMinAgentVersion is the same table for registration-metadata keys
// the api acts on: the first agent release whose registration carries the
// key. A node whose agent predates the key has not failed to report it —
// it never could — and a consumer that tells the two apart can say "update
// the node" instead of "the node did not answer". Same conventions as
// verbMinAgentVersion: bare CalVer, the release the key ships.
var metadataMinAgentVersion = map[string]string{
	// meshCaFingerprint (converge_trust, e3bench 2026-09-04): entered when
	// the field was authored, before its release existed, as the NEXT release
	// run after v2026.08.5-dev.140 (the newest published control-plane
	// release at the time). If a release was cut between this entry and the
	// one that ships the field, an agent at that in-between version reads as
	// "should report and did not" rather than "predates the field"; confirm
	// with `git tag --contains` once the release exists and correct the
	// floor.
	MetadataTrustFingerprint: "2026.08.5-dev.141",
	// nodeKeys (geekdojo/geekdojo-brain#514), methodology §7 4.0: a cutover
	// fact, entered when it was authored, before its release existed, as the
	// NEXT release run after v2026.09.4-dev.171 (the newest published
	// control-plane release at the time). If a release was cut between this
	// entry and the one that ships the key, an agent at that in-between
	// version reads as "should report and did not" rather than "predates the
	// key"; confirm with `git tag --contains` once the release exists and
	// correct the floor.
	//
	// An agent at or above this floor reports its keys on every
	// registration. Agents at this floor up to 2026.09.5 sent them only over
	// a pinned TLS connection, and the bus now accepts nothing else
	// (geekdojo/geekdojo-brain#517), so a node at or above the floor that
	// reports none is a fault.
	MetadataNodeKeys: "2026.09.4-dev.172",
	// clusterRoster, sshGuard and hostAddrs (geekdojo/geekdojo-brain#1299):
	// entered with roster.install, at the same floor and for the same reason.
	// An agent below it reports none of them: a compute then has no guard
	// report, and a controlplane or firewall is listed by its LANIP and mesh
	// addresses only.
	MetadataClusterRoster: "2026.12.2-dev.254",
	MetadataSSHGuard:      "2026.12.2-dev.254",
	MetadataHostAddrs:     "2026.12.2-dev.254",
}

// MetadataMinAgentVersion reports the first agent release whose registration
// carries the metadata key, as the bare CalVer string the agent reports
// itself under. ok is false for a key this table does not record.
func MetadataMinAgentVersion(key string) (version string, ok bool) {
	version, ok = metadataMinAgentVersion[key]
	return version, ok
}

// VerbMinAgentVersion reports the first agent release that answers verb (a
// dotted cmd verb such as "storage.backup_stage_volume"), as the bare CalVer
// string the agent reports itself under. ok is false for a verb this table
// does not record.
func VerbMinAgentVersion(verb string) (version string, ok bool) {
	version, ok = verbMinAgentVersion[verb]
	return version, ok
}

// CmdSubjectVerb takes a subject built by NodeCmdSubject apart again:
// "rasputin.node.<node-id>.cmd.<verb>" → (node-id, verb). ok is false for any
// other subject shape. Node ids carry no dots (they are hostnames' first
// labels), so the first ".cmd." is the boundary.
func CmdSubjectVerb(subject string) (nodeID, verb string, ok bool) {
	const prefix = "rasputin.node."
	if !strings.HasPrefix(subject, prefix) {
		return "", "", false
	}
	rest := subject[len(prefix):]
	i := strings.Index(rest, ".cmd.")
	if i <= 0 {
		return "", "", false
	}
	nodeID, verb = rest[:i], rest[i+len(".cmd."):]
	if verb == "" {
		return "", "", false
	}
	return nodeID, verb, true
}
