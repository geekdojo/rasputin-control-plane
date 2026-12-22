package apps

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/inventory"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/geekdojo/rasputin-control-plane/secret"
	"github.com/geekdojo/rasputin-control-plane/tileschema"
	"github.com/nats-io/nats.go"
)

// DeploySpec is the spec body of an app.deploy job and of app.stop — both are
// keyed only by appId. (app.upgrade and app.edit also carry the volumes the
// owner named for deletion, see ComposeChangeSpec; app.revert names its target
// compose too, see RevertSpec; app.edit's compose is never in its spec, see
// ComposeStash.) Decoded strictly: a field this saga does not
// know is a refusal, which is what keeps app.delete's deleteVolumes from ever
// meaning anything to a stop or a deploy.
type DeploySpec struct {
	AppID string `json:"appId"`
}

// DeleteSpec is the spec body of an app.delete job.
type DeleteSpec struct {
	AppID string `json:"appId"`
	// DeleteVolumes is the exact list of volume names the operator confirmed
	// for deletion on the uninstall confirmation (geekdojo/geekdojo-brain#399).
	// Absent or empty keeps every volume the app has on the node — named,
	// anonymous, and any an earlier compose version left — and the app row
	// goes, which is what every uninstall did before the question existed;
	// the agent keeps what the orphan reaper needs to list them.
	//
	// A non-empty list must be exactly the volumes the app has on its node
	// (deletevolumes.go): the agent, told to delete data, removes every
	// volume the app ever had (geekdojo/geekdojo-brain#413) — `compose down
	// -v`, then by exact name, through the reaper's refusal gates, what
	// `down -v` cannot see — so the stop step sends that instruction only
	// once the node's listing, taken after the containers are down, matches
	// the list name for name.
	DeleteVolumes []string `json:"deleteVolumes,omitempty"`
}

// DeployWorkflow drives the deploy saga:
//
//  1. load     — look up the app, validate target node is online
//  2. push     — RPC the target agent's docker.deploy handler
//  3. confirm  — agent's ack persists; emit a change event
//
// The agent owns whether the deploy actually succeeded (container running,
// healthchecks passing). The api just records what the agent reported.
//
// It refuses a nil secrets source or a nil platform source, returning the
// zero Workflow. identity is the app-identity switch the push step consults
// (AppIdentity); platform builds a sign-in app's platform values (#1026).
func DeployWorkflow(store *Store, inv *inventory.Store, nc *nats.Conn, rotate LeafRotator, secrets SecretSource, identity AppIdentity, platform platformSource, sso *SSOClients) (jobs.Workflow, error) {
	const kind = "app.deploy"
	if err := requireSecretSource(kind, secrets); err != nil {
		return jobs.Workflow{}, err
	}
	if err := requireSSO(kind, sso); err != nil {
		return jobs.Workflow{}, err
	}
	if err := requirePlatform(kind, platform); err != nil {
		return jobs.Workflow{}, err
	}
	return jobs.Workflow{
		Kind: kind,
		Steps: []jobs.WorkflowStep{
			{Name: "load", Timeout: 2 * time.Second, Do: deployLoad(store, inv)},
			// The app's sign-in client, before anything is pushed
			// (geekdojo/geekdojo-brain#1027).
			sso.ssoClientStep(deploySpecAppID),
			// This is a BACKSTOP, not the deploy deadline. The real deadline is
			// per-app and lives inside deployPush, because the budget comes from
			// the app's catalog tile and a workflow's steps are declared once at
			// registration, before any app is known. So this is set to the
			// longest budget any tile could ever declare; if it ever fires,
			// deployPush's own deadline failed to, which is a bug.
			//
			// Both are longer than the agent's work budget on purpose, so the
			// agent answers with the real failure instead of a step timing out
			// on top of it — see proto.AppDeployWorkFor.
			{Name: "push", Timeout: proto.AppDeployRPCFor(int(proto.AppDeployWorkMax.Seconds())), Do: deployPush(store, inv, nc, secrets, identity, platform)},
			{Name: "leaf", Timeout: 15 * time.Second, Do: deployLeaf(store, inv, nc, rotate)},
		},
	}, nil
}

// deployLeaf mints the app's TLS leaf and delivers it (+ proxy route info) to
// the target node, where the node-local Caddy fronts the app at its real HTTPS
// URL (ADR-0004 §6/§9). Best-effort: a successful container deploy is not undone
// by a leaf hiccup — the failure is logged, and a redeploy (or the node's
// startup reconcile) retries. Skipped for a headless app (no published port) or
// when leaf delivery is disabled (nil rotator).
func deployLeaf(store *Store, inv *inventory.Store, nc *nats.Conn, rotate LeafRotator) jobs.DoFn {
	return leafStep(store, inv, nc, rotate, deploySpecAppID)
}

// leafStep is deployLeaf for a saga whose spec has its own shape.
func leafStep(store *Store, inv *inventory.Store, nc *nats.Conn, rotate LeafRotator, appID specAppID) jobs.DoFn {
	return func(sc *jobs.StepCtx) (json.RawMessage, error) {
		if rotate == nil {
			return nil, nil
		}
		app, err := loadAppFor(sc, store, inv, appID)
		if err != nil {
			return nil, err
		}
		if app.PublishedPort == 0 {
			sc.Log("info", "no published port — skipping proxy leaf")
			return nil, nil
		}
		ok, detail, upstream := provisionAppLeaf(sc.Ctx, nc, rotate, app)
		if !ok {
			sc.Log("warn", detail+" (app is deployed; proxy unavailable)")
			return nil, nil
		}
		sc.Log("info", detail)
		noteUpstream(sc.Ctx, store, nc, app, app.LastStatus, upstream, time.Now().UTC(), sc.Log)
		return nil, nil
	}
}

// noteUpstream records why an app's declared HTTPS upstream cannot be reached
// (AppLeafAck.UpstreamDetail, geekdojo/geekdojo-brain#1153) as the app's
// last_detail, so the Apps page shows it beside the status. One helper for
// every delivery the api runs after a deploy: the sagas' leaf step, the
// reconcile sweep's recovery path and re-assert, and the daily renewal sweep.
//
// status is the app's status as the caller knows it NOW: the row's for the
// leaf step and the sweeps, the post-drift status for the recovery path. Only
// a running app is noted: the reason explains why a running app's HTTPS name
// is not served, and must not overwrite a failed or stopped row's own reason
// (ledger F-1153-07). The write is also conditional on the row still holding
// status, so an app that stopped in between keeps its detail.
//
// A detail equal to the stored one is skipped, so the 5-minute re-assert
// writes and emits once, not every tick. The status itself is not changed:
// the reconcile sweep would flip a failed-but-running app straight back.
//
// A failed write is logged at warn and dropped, as every leaf-step failure is:
// the route already fails closed (a 502 at the HTTPS name), and the next
// delivery records the reason again.
func noteUpstream(ctx context.Context, store *Store, nc *nats.Conn, app *App, status proto.AppStatus, detail string, now time.Time, log func(level, text string)) {
	if detail == "" || status != proto.AppStatusRunning || detail == app.LastDetail {
		return
	}
	ok, err := store.NoteStatusDetail(ctx, app.ID, status, detail, now)
	if err != nil {
		log("warn", fmt.Sprintf("%s: could not record why its HTTPS upstream is unreachable: %v", app.Name, err))
		return
	}
	if !ok {
		log("warn", fmt.Sprintf("%s: its status changed from %s before the HTTPS upstream reason was recorded; not recorded", app.Name, status))
		return
	}
	log("warn", fmt.Sprintf("%s: %s", app.Name, detail))
	emitChange(nc, app.ID, proto.AppDeployed, status, detail, now)
}

// provisionAppLeaf provisions an app's TLS leaf and ships it with its proxy
// route.
//
// One implementation, two callers — the deploy saga's leaf step and the
// reconcile sweep's recovery path. A second copy would differ in exactly the
// case that matters and nobody would notice until an app was unreachable.
//
// It runs the SAME prepare → ship → commit contract as the renewal sweep, and
// that is the whole point of it taking a LeafRotator rather than a minter of
// its own. A deploy used to mint in memory and never persist, so the app's leaf
// directory stayed empty and the first renewal sweep to look at the app saw a
// leaf-less app, minted a second one and re-shipped it — every deployed app was
// re-leafed exactly once, for nothing (geekdojo/geekdojo-brain#603). Sharing
// the rotator closes that by construction: a deploy that the node accepts
// leaves the same on-disk leaf the sweep would have left.
//
// Commit only after the node accepts, and only for a fresh leaf. That ordering
// is load-bearing for the same reason it is in RotateAppLeaf: the on-disk copy
// must never advance past what the node actually holds, or a node that failed
// to take the leaf is never retried.
//
// Returns whether the node is now serving the app, plus a line to log, plus
// the node's reason its declared HTTPS upstream cannot be reached
// (AppLeafAck.UpstreamDetail; "" for none), for noteUpstream. Callers treat
// failure as non-fatal: an app that is up but unrouted is worth another
// attempt on the next sweep, not a rollback of a working container.
func provisionAppLeaf(ctx context.Context, nc *nats.Conn, rotate LeafRotator, app *App) (ok bool, detail, upstream string) {
	if rotate == nil || app.PublishedPort == 0 {
		return false, "no published port or leaf delivery disabled — nothing to route", ""
	}
	leaf, renewed, commit, err := rotate(app)
	// The leaf key is destroyed on every outcome, committed or not
	// (ADR-0009). commit has run by the time this fires.
	defer leaf.Key.Destroy()
	if err != nil {
		return false, "mint leaf failed: " + err.Error(), ""
	}
	dctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	ack, err := deliverLeaf(dctx, nc, app.TargetNode, leaf)
	if err != nil {
		return false, "deliver leaf failed: " + err.Error(), ""
	}
	if !ack.OK {
		return false, "node rejected leaf: " + ack.Detail, ""
	}
	if renewed && commit != nil {
		if err := commit(); err != nil {
			// Delivered but not persisted. Harmless — the renewal sweep will
			// re-mint and re-ship an equivalent leaf — but it is the state this
			// function exists to avoid, so it is said out loud.
			return true, "delivered TLS leaf + proxy route (persist failed: " + err.Error() + ")", ack.UpstreamDetail
		}
	}
	return true, "delivered TLS leaf + proxy route", ack.UpstreamDetail
}

// deliverLeaf ships an AppLeafCmd to nodeID over the bus and returns the node's
// ack: whether it accepted (OK), any rejection detail, and any reason its
// declared HTTPS upstream cannot be reached (UpstreamDetail). Shared by the
// deploy saga and the rotation sweep so mint-and-ship lives in one place.
//
// It is where the leaf key leaves its secret.Value: revealed into the command's
// KeyPEM immediately before marshalling, and into nothing else. The caller
// owns the Value and destroys it.
func deliverLeaf(ctx context.Context, nc *nats.Conn, nodeID string, leaf Leaf) (proto.AppLeafAck, error) {
	cmd := leaf.Cmd
	cmd.KeyPEM = leaf.Key.Reveal()
	payload, err := json.Marshal(cmd)
	if err != nil {
		return proto.AppLeafAck{}, err
	}
	msg, err := nc.RequestWithContext(ctx, proto.AppLeafSubject(nodeID), payload)
	if err != nil {
		return proto.AppLeafAck{}, err
	}
	var ack proto.AppLeafAck
	if err := json.Unmarshal(msg.Data, &ack); err != nil {
		return proto.AppLeafAck{}, err
	}
	return ack, nil
}

// LeafRemover deletes an app's on-disk leaf material on the control plane
// (keyed by AppID). main backs it with an os.RemoveAll of the app's leaf dir;
// nil is a no-op (dev without a CA — no leaves were ever persisted).
type LeafRemover func(appID string) error

// deleteLeaf tears down the app's leaf + proxy route on the target node, and
// removes the CP-side leaf material, before the ledger row is removed
// (ADR-0004 §6). Best-effort — an offline node must not block delete (its files
// go when it's reflashed / the app never returns).
func deleteLeaf(store *Store, inv *inventory.Store, nc *nats.Conn, removeLeaf LeafRemover) jobs.DoFn {
	return func(sc *jobs.StepCtx) (json.RawMessage, error) {
		spec, err := parseDeleteSpec(sc.Spec)
		if err != nil {
			return nil, err
		}
		app, err := loadAppByID(sc, store, inv, spec.AppID)
		if err != nil {
			// Node gone/de-registered: nothing to tear down on it. Let delete
			// proceed, but still clean the CP-side leaf dir of an app that has
			// a row. The dir is named by the row's id, never the spec's: an
			// app with no row owns no leaf dir, so there is nothing to clean.
			sc.Log("warn", "skip leaf teardown: "+err.Error())
			if removeLeaf != nil {
				if row, gerr := store.Get(sc.Ctx, spec.AppID); gerr == nil && row != nil {
					if err := removeLeaf(row.ID); err != nil {
						sc.Log("warn", "remove CP leaf dir failed: "+err.Error())
					}
				}
			}
			return nil, nil
		}
		cmd, _ := json.Marshal(proto.AppLeafCmd{AppID: app.ID, Remove: true})
		if _, err := nc.RequestWithContext(sc.Ctx, proto.AppLeafSubject(app.TargetNode), cmd); err != nil {
			sc.Log("warn", "leaf teardown rpc failed: "+err.Error())
		}
		if removeLeaf != nil {
			if err := removeLeaf(app.ID); err != nil {
				sc.Log("warn", "remove CP leaf dir failed: "+err.Error())
			}
		}
		return nil, nil
	}
}

// StopWorkflow drives the stop saga. Symmetrical with deploy but smaller.
func StopWorkflow(store *Store, inv *inventory.Store, nc *nats.Conn) jobs.Workflow {
	return jobs.Workflow{
		Kind: "app.stop",
		Steps: []jobs.WorkflowStep{
			{Name: "load", Timeout: 2 * time.Second, Do: stopLoad(store, inv)},
			{Name: "push", Timeout: 30 * time.Second, Do: stopPush(store, inv, nc)},
		},
	}
}

// DeleteWorkflow drives the delete saga: stop the running deployment on the
// target node (docker compose down), THEN remove the api's ledger row. This is
// what makes "delete" actually tear down containers instead of orphaning them.
//
//  1. stop   — if the node is online, RPC docker.stop (compose down, or,
//     when the spec names volumes in deleteVolumes: compose down, then the
//     node's listing of the app's volumes, which must be exactly the names
//     the operator confirmed, then compose down -v followed by the agent
//     removing every other volume the app ever had — #413); this must
//     succeed, else the saga fails and the row stays (no silent orphan
//     on a reachable node — the user can retry). If the node is offline
//     or de-registered, we can't reach it: log a warning and proceed to
//     remove the record (delete should still work on a dead node), with
//     the caveat that a container may reappear if that node returns —
//     UNLESS deleteVolumes is set, in which case the step refuses naming
//     the node, because data the operator asked to destroy would
//     otherwise be left behind as an orphan they believe is gone.
//  2. remove — delete the ledger row + emit the `deleted` change event. The
//     secret names the row had (its recorded references and the ${secret:}
//     names in its compose and previous compose) are read in the same
//     transaction and become the step's result.
//  3. destroy_secrets — delete each of those entries from the secret
//     store, every version and its metadata, on behalf of the operator who
//     submitted the job (geekdojo/geekdojo-brain#783). Every delete does
//     this, with the volumes kept or deleted (F-783-05). Store order is
//     S15's: the row first, then the store.
//
// The stop step first checks the store can take the deletes and refuses,
// before anything is stopped, when it cannot (F-783-04). With the volumes
// kept, the stop asks the agent to remove the app's compose file and
// config-hash record as well, keeping volumes.json.
//
// Ordering, and the failure between the two steps (geekdojo/geekdojo-brain#399):
// with deleteVolumes the volumes are gone at the end of step 1, and if step 2
// then fails the app row remains with no data behind it. That is accepted:
// an app with no data is recoverable by reinstall, and the saga is retryable
// (deleteStop treats a missing compose file as stopped and says the volumes
// were not touched). The reverse ordering — row first, volumes second — is
// the failure mode this issue exists to fix: data with no owner.
//
// With any tile granted an identity (identity.Any), a teardown_relay step
// after teardown_leaf removes the app's relay socket from its node
// (geekdojo/geekdojo-brain#1081). With none granted, the shipped wiring, the
// saga's steps are the four above.
//
// It refuses a DeleteSecretsDeps with a nil field.
func DeleteWorkflow(store *Store, inv *inventory.Store, nc *nats.Conn, removeLeaf LeafRemover, d DeleteSecretsDeps, identity AppIdentity, sso *SSOClients) (jobs.Workflow, error) {
	if err := d.check("DeleteWorkflow"); err != nil {
		return jobs.Workflow{}, err
	}
	if err := requireSSO("app.delete", sso); err != nil {
		return jobs.Workflow{}, err
	}
	steps := []jobs.WorkflowStep{
		// Keeping data is one `compose down`. Deleting it is a `down`, a
		// volume listing (appVolumesListRPC) and a `down -v` with the
		// sweep behind it, each a single round trip to the node.
		{Name: "stop", Timeout: 90 * time.Second, Do: deleteStop(store, inv, nc, d.Store)},
		{Name: "teardown_leaf", Timeout: 10 * time.Second, Do: deleteLeaf(store, inv, nc, removeLeaf)},
	}
	if identity.Any() {
		steps = append(steps, jobs.WorkflowStep{Name: "teardown_relay", Timeout: 10 * time.Second, Do: deleteRelay(store, inv, identity)})
	}
	steps = append(steps,
		// The sign-in client and its vault entry go before the row, whose
		// record keys them (geekdojo/geekdojo-brain#1027).
		sso.teardownStep(),
		jobs.WorkflowStep{Name: "remove", Timeout: 2 * time.Second, Do: deleteRemove(store, nc)},
		// One store call per entry. Never retried: a retry would be a
		// timer-driven re-attempt, and a failure names what is left.
		jobs.WorkflowStep{Name: "destroy_secrets", Timeout: 60 * time.Second, Do: deleteDestroySecrets(d)},
	)
	return jobs.Workflow{Kind: "app.delete", Steps: steps}, nil
}

// deleteRelay removes the app's relay socket from its node
// (geekdojo/geekdojo-brain#1081). Best effort, as deleteLeaf is: an offline
// node, an agent that does not answer or one that refuses is a WARN line and
// the delete proceeds. The revocation that matters is the api's: once the row
// is gone, the api refuses every call naming the app, so a socket left on an
// offline node is answered by nothing.
func deleteRelay(store *Store, inv *inventory.Store, identity AppIdentity) jobs.DoFn {
	return func(sc *jobs.StepCtx) (json.RawMessage, error) {
		spec, err := parseDeleteSpec(sc.Spec)
		if err != nil {
			return nil, err
		}
		app, err := loadAppByID(sc, store, inv, spec.AppID)
		if err != nil {
			sc.Log("warn", "skip relay teardown: "+err.Error())
			return nil, nil
		}
		if err := identity.revoke(jobs.ContextWithJobID(sc.Ctx, sc.JobID), app); err != nil {
			sc.Log("warn", fmt.Sprintf("relay teardown of %s on %s failed: %v", app.ID, app.TargetNode, err))
		}
		return nil, nil
	}
}

// ReconcileWorkflow sweeps every app's actual status from its target node
// and reconciles the api's stored lastStatus. Fired by the scheduler on a
// 5-minute (default) interval; also manually invokable.
//
// Two steps:
//
//  1. list  — pull every app from the store; the result is just metadata
//     for the next step (kept for observability + step result).
//  2. sweep — for each app, if its target node is online, NATS-RPC
//     docker.status; if the derived status differs from the
//     stored lastStatus, update + emit a change event. Apps on
//     offline nodes are recorded but not failed.
//
// The saga never fails as a whole — individual app failures are logged
// and counted but don't abort the sweep. This is "honest drift
// reporting", not "apply intent".
//
// A third step, platform_ca (geekdojo/geekdojo-brain#1026), submits app.deploy
// through submit for each running sign-in app whose last deploy carried a
// cluster CA other than platform's (reconcilePlatformCA). It refuses a nil
// platform or submit, returning the zero Workflow.
func ReconcileWorkflow(store *Store, inv *inventory.Store, nc *nats.Conn, rotate LeafRotator, platform caFingerprinter, submit jobSubmitter) (jobs.Workflow, error) {
	if platform == nil || submit == nil {
		return jobs.Workflow{}, errors.New("apps: apps.reconcile workflow: a CA fingerprint source and a job submitter are required; without them a sign-in app would keep a CA the cluster no longer uses")
	}
	return jobs.Workflow{
		Kind: "apps.reconcile",
		Steps: []jobs.WorkflowStep{
			{Name: "list", Timeout: 2 * time.Second, Do: reconcileList(store)},
			{Name: "sweep", Timeout: 90 * time.Second, Do: reconcileSweep(store, inv, nc, rotate)},
			{Name: "platform_ca", Timeout: 30 * time.Second, Do: reconcilePlatformCA(store, platform, submit)},
		},
	}, nil
}

// Leaf is a per-app TLS leaf ready for delivery: the command with its KeyPEM
// left empty, and the private key beside it as a secret.Value. deliverLeaf
// joins the two at the bus and nowhere earlier (ADR-0009).
type Leaf struct {
	Cmd proto.AppLeafCmd
	Key secret.Value
}

// LeafRotator re-mints an app's per-app TLS leaf against its on-disk copy. It
// returns the leaf to deliver, whether a fresh leaf was minted this sweep
// (renewed==true → the leaf entered its renew window or its SANs drifted and
// must be re-shipped), and a commit closure the caller invokes ONLY after the
// node accepts the fresh leaf — so an offline node retries on the next sweep
// instead of the on-disk leaf silently advancing past what the node holds. nil
// disables rotation (no CA / dev).
//
// The caller owns the returned Leaf's Key and destroys it on every outcome,
// after commit when there is one.
type LeafRotator func(app *App) (leaf Leaf, renewed bool, commit func() error, err error)

// RotateLeavesWorkflow is the timer half of the per-app leaf lifecycle
// (ADR-0004 §6): it periodically re-mints per-app TLS leaves before they expire
// and re-ships the fresh leaf to the app's node, which hot-reloads its proxy.
// Mint-on-deploy and teardown-on-delete are the saga's job; this closes the
// "leaves must not expire" gap. Like the reconcile sweep it never fails as a
// whole — per-app errors are logged and counted, not fatal.
//
// The route it asserts is the ROW's — published port and scheme — whatever the
// node is running, and that holds after a compose change too (#411):
//
//   - A pull that failed wrote nothing, so the row still names the compose the
//     node runs, and the route it asserts is the one already in place.
//   - An `up` that failed after its pull leaves the row on the new compose (it
//     is never reverted automatically), so this asserts the new compose's
//     route, and the change's own leaf step — which never ran — is in effect
//     applied by the next sweep. That is right whenever the new containers
//     are what is up. The one case it is not is an `up` that failed before it
//     reached the web service, whose OLD container keeps listening on the old
//     port: the app's name stops reaching it at the next sweep. The row says
//     failed, and stays failed — the reconcile sweep does not read an
//     outdated survivor as a recovery (isRealDrift) — so the name going quiet
//     agrees with what the owner is shown. Both ways out leave a coherent
//     route: re-applying the previous compose swaps its port back onto the
//     row and re-routes, and a retried deploy converges the containers onto
//     the port the row already names. Asserting a route from anything but
//     the row would mean guessing which compose is listening, and #197 is
//     what guessing costs.
func RotateLeavesWorkflow(store *Store, inv *inventory.Store, nc *nats.Conn, rotate LeafRotator) jobs.Workflow {
	return jobs.Workflow{
		Kind: "apps.leaf_rotate",
		Steps: []jobs.WorkflowStep{
			{Name: "rotate", Timeout: 90 * time.Second, Do: rotateLeavesSweep(store, inv, nc, rotate)},
		},
	}
}

func rotateLeavesSweep(store *Store, inv *inventory.Store, nc *nats.Conn, rotate LeafRotator) jobs.DoFn {
	return func(sc *jobs.StepCtx) (json.RawMessage, error) {
		if rotate == nil {
			return nil, nil
		}
		all, err := store.List(sc.Ctx)
		if err != nil {
			return nil, fmt.Errorf("list apps: %w", err)
		}

		// delivered counts apps whose desired state reached their node this
		// sweep; rotated counts the subset that also needed a fresh cert. In a
		// steady state delivered == checked and rotated == 0 — that is the sweep
		// working, not the sweep being noisy.
		var checked, rotated, delivered, skipped, failed int
		for _, app := range all {
			if app.PublishedPort == 0 {
				continue // headless app: no proxy, no leaf
			}
			checked++
			out := RotateAppLeaf(sc.Ctx, inv, nc, rotate, app)
			for _, m := range out.Log {
				sc.Log(m.Level, m.Text)
			}
			noteUpstream(sc.Ctx, store, nc, app, app.LastStatus, out.UpstreamDetail, time.Now().UTC(), sc.Log)
			if out.Renewed {
				rotated++
			}
			switch out.Outcome {
			case LeafSkipped:
			case LeafShipped:
				delivered++
			case LeafNodeOffline:
				skipped++
			case LeafFailed:
				failed++
			}
		}

		sc.Log("info", fmt.Sprintf("checked=%d rotated=%d delivered=%d skipped=%d failed=%d",
			checked, rotated, delivered, skipped, failed))
		return json.Marshal(map[string]int{
			"checked": checked, "rotated": rotated, "delivered": delivered,
			"skipped": skipped, "failed": failed,
		})
	}
}

// --- one app's leaf, shared by the sweep and the exposure toggle ------------

// LeafOutcome is what happened to one app's leaf.
type LeafOutcome string

const (
	LeafSkipped     LeafOutcome = "skipped"      // nothing to deliver: no rotator, or a headless app
	LeafShipped     LeafOutcome = "shipped"      // desired state delivered (and a fresh leaf persisted, if there was one)
	LeafNodeOffline LeafOutcome = "node-offline" // not delivered; retried next sweep
	LeafFailed      LeafOutcome = "failed"
)

// LeafLog is one line the caller decides how to surface: the sweep writes it to
// its job log, the PATCH handler discards all but the error.
type LeafLog struct {
	Level string
	Text  string
}

// LeafResult is the outcome of RotateAppLeaf.
type LeafResult struct {
	Outcome LeafOutcome
	Renewed bool
	Err     error
	Log     []LeafLog
	// UpstreamDetail is the node's reason the app's declared HTTPS upstream
	// cannot be reached (AppLeafAck.UpstreamDetail), "" for none. The sweeps
	// pass it to noteUpstream; the exposure PATCH ignores it.
	UpstreamDetail string
}

// RotateAppLeaf re-mints ONE app's TLS leaf if it needs it and ships it to the
// app's node.
//
// It ASSERTS desired state rather than detecting change: whenever the node is
// online it delivers the app's current cert, route hosts and upstream port,
// whether or not any of them differ from last time. Delivery is idempotent all
// the way down — the agent writes the leaf into its store and re-renders the
// node's whole Caddy config from that store, and Caddy no-ops an unchanged
// config — so the cost of an unnecessary delivery is one bus round-trip, and
// the sweep runs daily. A renewed leaf is NOT an unchanged config: the render
// carries each leaf's content digest, so new bytes at the same path reload
// Caddy and the same bytes do not (geekdojo-brain#611).
//
// That is deliberate and it is the lesson of #197. Exposure used to reach a
// node only as a SIDE EFFECT of the leaf's SAN set drifting, so a revoke that
// drifted nothing shipped nothing, and the node kept its LAN route for ten
// months while the UI said the app had left the LAN. Any change detector can
// have that bug; asserting desired state has nothing to miss. Bryce, 2026-08-30:
// "why aren't we just regenerating everything, every time, from the ground up
// so that it matches desired state?"
//
// So renewed no longer gates delivery. It gates only the COMMIT — a fresh leaf
// is persisted after the node accepts it, an unchanged one is already on disk.
//
// Extracted from the rotation sweep for #197, which needs the same body to run
// for one app NOW rather than at the next sweep. Sharing it rather than copying
// is the point: two paths would differ in exactly the place that matters, which
// is what happens when the node is offline.
//
// Never returns an error for an offline node. A fresh leaf is deliberately NOT
// committed in that case, so the sweep re-mints and retries — an app's leaf
// cannot quietly expire on a node that was down, and an exposure change made
// while a node is offline lands when it comes back.
func RotateAppLeaf(ctx context.Context, inv *inventory.Store, nc *nats.Conn, rotate LeafRotator, app *App) LeafResult {
	if rotate == nil || app.PublishedPort == 0 {
		return LeafResult{Outcome: LeafSkipped}
	}
	leaf, renewed, commit, err := rotate(app)
	// Destroyed on every outcome: offline, refused, delivered, committed.
	defer leaf.Key.Destroy()
	if err != nil {
		return LeafResult{Outcome: LeafFailed, Err: fmt.Errorf("re-mint leaf: %w", err),
			Log: []LeafLog{{"warn", fmt.Sprintf("%s: re-mint leaf: %v", app.Name, err)}}}
	}

	node, err := inv.Get(ctx, app.TargetNode)
	if err != nil || node == nil || computeNodeStatus(node.LastSeen) != proto.StatusOnline {
		return LeafResult{Outcome: LeafNodeOffline, Renewed: renewed,
			Log: []LeafLog{{"info", fmt.Sprintf("%s: node %s offline — redelivering next sweep", app.Name, app.TargetNode)}}}
	}

	dctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	ack, derr := deliverLeaf(dctx, nc, app.TargetNode, leaf)
	cancel()
	if derr != nil {
		return LeafResult{Outcome: LeafFailed, Renewed: renewed, Err: fmt.Errorf("deliver leaf: %w", derr),
			Log: []LeafLog{{"warn", fmt.Sprintf("%s: deliver rotated leaf: %v", app.Name, derr)}}}
	}
	if !ack.OK {
		return LeafResult{Outcome: LeafFailed, Renewed: renewed, Err: fmt.Errorf("node rejected leaf: %s", ack.Detail),
			Log: []LeafLog{{"warn", fmt.Sprintf("%s: node rejected rotated leaf: %s", app.Name, ack.Detail)}}}
	}

	res := LeafResult{Outcome: LeafShipped, Renewed: renewed, UpstreamDetail: ack.UpstreamDetail}
	if !renewed {
		// The common case: the app's existing leaf and its current route
		// re-asserted. Not worth a log line per app per sweep.
		return res
	}
	res.Log = []LeafLog{{"info", fmt.Sprintf("%s: rotated + delivered fresh TLS leaf", app.Name)}}
	if err := commit(); err != nil {
		// Delivered but not persisted: harmless (the next sweep re-mints and
		// re-ships an equivalent leaf), but worth surfacing.
		res.Log = append(res.Log, LeafLog{"warn", fmt.Sprintf("%s: persist rotated leaf: %v", app.Name, err)})
	}
	return res
}

func reconcileList(store *Store) jobs.DoFn {
	return func(sc *jobs.StepCtx) (json.RawMessage, error) {
		all, err := store.List(sc.Ctx)
		if err != nil {
			return nil, fmt.Errorf("list apps: %w", err)
		}
		sc.Log("info", fmt.Sprintf("reconciling %d app(s)", len(all)))
		return json.Marshal(map[string]int{"count": len(all)})
	}
}

// isRealDrift decides whether an observed container state is news worth
// overwriting the stored status with.
//
// The sweep exists for one symptom — "the api says running but it isn't" — and
// it used to treat ANY difference as drift. That is wrong twice over, because
// not every stored status is a belief about containers that an observation can
// simply correct.
//
//	IN FLIGHT (deploying, stopping). An operation owns the record while it
//	runs. Mid-deploy the containers legitimately do not exist yet, so the agent
//	answers "stopped" and the old code helpfully reset the row — clobbering a
//	deploy that was still pulling. This was survivable while a deploy was
//	capped at 60s; with the default budget at 300s (and a heavy tile allowed to
//	declare more) and this sweep on a 5-minute timer, a long first pull and a
//	sweep now overlap by design. The window below is the app's OWN budget, so a
//	tile that asked for fifteen minutes gets fifteen minutes of grace and a tile
//	that asked for ninety seconds is corrected in ninety.
//
//	A VERDICT (failed). "failed" records what an operation concluded, not what
//	is running. A failed deploy leaves no containers, so the agent reports
//	"stopped" — which CONFIRMS the failure rather than contradicting it. The old
//	code overwrote the verdict and its error detail with a bare "stopped", so
//	the row read as merely un-deployed and the reason was gone. Observed on
//	e3bench 2026-08-23: rows flipped to "reconcile: was failed, observed
//	stopped" about a minute after failing, and the operator was left with no
//	trace of why. Only "running" is genuine news — the app recovered.
//
//	And only when what is running is the compose the row names. outdated says
//	at least one running container was created from a different definition
//	than the node's compose file (proto.AppServiceStatus.Outdated). A compose
//	change whose `up` failed before it reached a service leaves that
//	service's OLD container running under the new file (#411; measured with a
//	network the new compose could not create). That is not a recovery: the
//	change did not apply, and reading it as one would clear the failure and
//	its reason, and route the proxy to where the new compose listens while
//	the old one answers somewhere else.
//
// Anything else is ordinary drift and is recorded as before.
func isRealDrift(app *App, observed proto.AppStatus, outdated bool, now time.Time) bool {
	if observed == app.LastStatus {
		return false
	}
	switch app.LastStatus {
	case proto.AppStatusDeploying, proto.AppStatusStopping:
		// Leave it alone only while the operation could plausibly still be
		// running. Past that the row is stale, not busy, and refusing to
		// correct it would strand the app in a transitional state forever.
		return now.Sub(app.UpdatedAt) > proto.AppDeployRPCFor(app.DeployBudgetSeconds)
	case proto.AppStatusFailed:
		return observed == proto.AppStatusRunning && !outdated
	}
	return true
}

// anyOutdated reports whether any container the agent reported was created
// from a definition other than the node's compose file.
func anyOutdated(services []proto.AppServiceStatus) bool {
	for _, s := range services {
		if s.Outdated {
			return true
		}
	}
	return false
}

func reconcileSweep(store *Store, inv *inventory.Store, nc *nats.Conn, rotate LeafRotator) jobs.DoFn {
	return func(sc *jobs.StepCtx) (json.RawMessage, error) {
		all, err := store.List(sc.Ctx)
		if err != nil {
			return nil, fmt.Errorf("list apps: %w", err)
		}

		var (
			checked   int
			drifted   int
			skipped   int
			failed    int
			recovered int
		)

		for _, app := range all {
			node, err := inv.Get(sc.Ctx, app.TargetNode)
			if err != nil || node == nil {
				skipped++
				continue
			}
			// Skip if not online — the agent won't answer. We don't change
			// lastStatus to "unknown" here because the heartbeat-driven
			// status tracking already conveys that the node is offline.
			if computeNodeStatus(node.LastSeen) != proto.StatusOnline {
				skipped++
				continue
			}

			cmd, _ := json.Marshal(proto.AppStatusCmd{AppID: app.ID})
			// Short timeout per app — the sweep step's own deadline is the
			// hard ceiling; a single hung agent shouldn't block the rest.
			ctx, cancel := context.WithTimeout(sc.Ctx, 5*time.Second)
			msg, err := nc.RequestWithContext(ctx, proto.AppStatusSubject(app.TargetNode), cmd)
			cancel()
			if err != nil {
				failed++
				sc.Log("warn", fmt.Sprintf("%s: status rpc on %s: %v", app.Name, app.TargetNode, err))
				continue
			}
			var ack proto.AppStatusAck
			if err := json.Unmarshal(msg.Data, &ack); err != nil {
				failed++
				continue
			}
			checked++
			if !isRealDrift(app, ack.Status, anyOutdated(ack.Services), time.Now().UTC()) {
				if ack.Status == proto.AppStatusRunning && app.LastStatus == proto.AppStatusRunning && app.WebTLS && app.PublishedPort > 0 {
					reassertTLSLeaf(sc, store, inv, nc, rotate, app)
				}
				continue
			}
			// Drift detected — update store + publish.
			wasFailed := app.LastStatus == proto.AppStatusFailed
			now := time.Now().UTC()
			detail := fmt.Sprintf("reconcile: was %s, observed %s", app.LastStatus, ack.Status)
			_ = store.RecordStatus(sc.Ctx, app.ID, ack.Status, detail, now)
			change := proto.AppDeployed
			if ack.Status == proto.AppStatusStopped {
				change = proto.AppStopped
			} else if ack.Status == proto.AppStatusFailed {
				change = proto.AppFailed
			}
			emitChange(nc, app.ID, change, ack.Status, detail, now)
			drifted++
			sc.Log("warn", fmt.Sprintf("%s drifted: %s → %s", app.Name, app.LastStatus, ack.Status))

			// A failed→running app came up AFTER its deploy gave up, which means
			// the saga aborted at "push" and its "leaf" step never ran: no TLS
			// cert, no proxy route, no name. Nothing else ever provisions one,
			// so the app sits there running and permanently unreachable — and
			// now that this sweep reports it RUNNING, it looks healthy while
			// being unusable, which is worse than the failure it replaced.
			// Observed on e3bench 2026-08-23: uptime-kuma answered on its node
			// port while its .lan name did not resolve at all.
			//
			// This is the moment we learn the app is up without a route, so it
			// is the moment to mint one. Best-effort by design: a container that
			// is running must not be rolled back over a proxy hiccup, and the
			// next sweep tries again.
			if wasFailed && ack.Status == proto.AppStatusRunning {
				ok, leafDetail, upstream := provisionAppLeaf(sc.Ctx, nc, rotate, app)
				if ok {
					recovered++
					sc.Log("info", fmt.Sprintf("%s recovered after a timed-out deploy: %s", app.Name, leafDetail))
					// The row is now running with the drift detail, so the
					// reason is noted against the post-drift status (ledger
					// F-1153-07).
					noteUpstream(sc.Ctx, store, nc, app, ack.Status, upstream, time.Now().UTC(), sc.Log)
				} else {
					sc.Log("warn", fmt.Sprintf("%s is running but unrouted: %s — retrying next sweep", app.Name, leafDetail))
				}
			}
		}

		sc.Log("info", fmt.Sprintf("checked=%d drifted=%d recovered=%d skipped=%d failed=%d",
			checked, drifted, recovered, skipped, failed))
		return json.Marshal(map[string]int{
			"checked": checked, "drifted": drifted, "recovered": recovered,
			"skipped": skipped, "failed": failed,
		})
	}
}

// reassertTLSLeaf re-delivers a running app's leaf when its web port is
// declared HTTPS, so an app that starts answering only after its deploy's
// leaf step still gets the plain-HTTP reason on its status at the next
// reconcile tick (geekdojo/geekdojo-brain#1153, ledger F-1153-01). It uses
// RotateAppLeaf, which asserts desired state; an unchanged leaf renders a
// byte-identical Caddy config, so Caddy does nothing. Plain-HTTP apps are
// never re-asserted here.
//
// The row is re-read first (ledger F-1153-09): the sweep's snapshot is from
// its start, and an edit that turned HTTPS off since then must not have its
// route re-delivered from the old row.
func reassertTLSLeaf(sc *jobs.StepCtx, store *Store, inv *inventory.Store, nc *nats.Conn, rotate LeafRotator, snap *App) {
	app, err := store.Get(sc.Ctx, snap.ID)
	if err != nil {
		sc.Log("warn", fmt.Sprintf("%s: re-read before re-asserting its HTTPS route: %v", snap.Name, err))
		return
	}
	if app == nil || !app.WebTLS || app.PublishedPort == 0 || app.LastStatus != proto.AppStatusRunning {
		return
	}
	out := RotateAppLeaf(sc.Ctx, inv, nc, rotate, app)
	for _, m := range out.Log {
		sc.Log(m.Level, m.Text)
	}
	noteUpstream(sc.Ctx, store, nc, app, app.LastStatus, out.UpstreamDetail, time.Now().UTC(), sc.Log)
}

// computeNodeStatus mirrors the api package's helper — duplicated here to
// avoid an import cycle. 30s/2m thresholds match.
func computeNodeStatus(lastSeen time.Time) proto.NodeStatus {
	gap := time.Since(lastSeen)
	switch {
	case gap < 30*time.Second:
		return proto.StatusOnline
	case gap < 2*time.Minute:
		return proto.StatusStale
	default:
		return proto.StatusOffline
	}
}

func parseSpec(raw json.RawMessage) (*DeploySpec, error) {
	var spec DeploySpec
	if err := decodeStrict(raw, &spec); err != nil {
		return nil, err
	}
	if err := checkSpecAppID(spec.AppID); err != nil {
		return nil, err
	}
	return &spec, nil
}

// parseDeleteSpec decodes an app.delete spec. Strict for the same reason the
// HTTP layer is: the spec is persisted and rendered, and the one field that
// destroys data must be the one this saga declared, spelled the way it
// declared it — a misspelled `deleteVolume` is refused, not silently false.
//
// The id must be shaped like an app id. A spec arrives from the jobs endpoint
// as submitted, and this saga keys removals by it, so it is checked here,
// before any step runs, rather than trusted to name a row.
func parseDeleteSpec(raw json.RawMessage) (*DeleteSpec, error) {
	var spec DeleteSpec
	if err := decodeStrict(raw, &spec); err != nil {
		return nil, err
	}
	if err := checkSpecAppID(spec.AppID); err != nil {
		return nil, err
	}
	if err := ValidateAppDeleteVolumeNames(spec.AppID, spec.DeleteVolumes); err != nil {
		return nil, err
	}
	return &spec, nil
}

// checkSpecAppID is the appId check every app.* spec parser makes. A spec
// arrives from the jobs endpoint as submitted, and each saga validates its
// own spec as if the HTTP handler did not exist, so the id is checked to be
// shaped like an app id before any step uses it.
func checkSpecAppID(id string) error {
	if id == "" {
		return errors.New("appId is required")
	}
	if !proto.ValidAppID(id) {
		return errors.New("appId must be an app id (a 26-character ULID)")
	}
	return nil
}

// decodeStrict unmarshals raw into v refusing unknown fields.
func decodeStrict(raw json.RawMessage, v any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("invalid spec: %w", err)
	}
	return nil
}

// loadApp is the deploy/stop sagas' loader: a STRICT DeploySpec, then the app
// and its node. Strict because this is where an app.stop spec smuggling
// app.delete's deleteVolumes is refused — the field means nothing to a stop,
// and "means nothing" has to be "is refused", not "is quietly dropped".
func loadApp(sc *jobs.StepCtx, store *Store, inv *inventory.Store) (*App, error) {
	return loadAppFor(sc, store, inv, deploySpecAppID)
}

// specAppID reads a job spec in the one shape a saga kind declares, strictly,
// and returns the app id it names. The steps a kind shares with the deploy
// saga (pull, push, leaf) take one, so a kind whose spec carries more than
// appId (app.revert's target hash) is still decoded strictly, and a
// DeploySpec kind is never loosened to accept that field.
type specAppID func(raw json.RawMessage) (string, error)

func deploySpecAppID(raw json.RawMessage) (string, error) {
	spec, err := parseSpec(raw)
	if err != nil {
		return "", err
	}
	return spec.AppID, nil
}

// loadAppFor is loadApp for a spec in appID's shape.
func loadAppFor(sc *jobs.StepCtx, store *Store, inv *inventory.Store, appID specAppID) (*App, error) {
	id, err := appID(sc.Spec)
	if err != nil {
		return nil, err
	}
	return loadAppByID(sc, store, inv, id)
}

// loadAppByID loads an app and validates its target node. The kind-specific
// parser has already run; this is the half every saga shares.
func loadAppByID(sc *jobs.StepCtx, store *Store, inv *inventory.Store, appID string) (*App, error) {
	app, err := store.Get(sc.Ctx, appID)
	if err != nil {
		return nil, fmt.Errorf("get app: %w", err)
	}
	if app == nil {
		return nil, fmt.Errorf("app %q not found", appID)
	}
	node, err := inv.Get(sc.Ctx, app.TargetNode)
	if err != nil {
		return nil, fmt.Errorf("get node: %w", err)
	}
	if node == nil {
		return nil, fmt.Errorf("target node %q not registered", app.TargetNode)
	}
	if !proto.AcceptsApps(node.Role) {
		return nil, fmt.Errorf("target node %q has role %q; apps run on compute nodes only",
			app.TargetNode, node.Role)
	}
	return app, nil
}

func deployLoad(store *Store, inv *inventory.Store) jobs.DoFn {
	return func(sc *jobs.StepCtx) (json.RawMessage, error) {
		app, err := loadApp(sc, store, inv)
		if err != nil {
			return nil, err
		}
		sc.Log("info", fmt.Sprintf("deploying %q to %s", app.Name, app.TargetNode))
		return json.Marshal(map[string]string{"appId": app.ID, "targetNode": app.TargetNode})
	}
}

// deployCommand builds the AppDeployCmd bytes for app with its resolved
// compose and the values its references name. It is where the compose and
// each value leave their secret.Value, into the bus command to the target
// agent and nothing else (ADR-0006 D11a, ADR-0009): the compose as text
// holding references only, the values in the typed SecretEnv map beside it
// (geekdojo/geekdojo-brain#776). An empty env sends no map. relay is whether
// the app was issued its runtime identity (geekdojo/geekdojo-brain#1081);
// false sends no field, so an app that is not granted gets the bytes it got
// before the field existed. penv is the app's platform values
// (geekdojo/geekdojo-brain#1026); nil sends no field, likewise.
func deployCommand(app *App, compose secret.Value, env map[string]secret.Value, relay bool, penv proto.AppPlatformEnv) ([]byte, error) {
	var secretEnv proto.AppSecretEnv
	if len(env) > 0 {
		secretEnv = make(proto.AppSecretEnv, len(env))
		for k, v := range env {
			secretEnv[k] = string(v.Reveal())
		}
	}
	cmd, err := json.Marshal(proto.AppDeployCmd{
		AppID:             app.ID,
		Name:              app.Name,
		ComposeYAML:       string(compose.Reveal()),
		WorkBudgetSeconds: app.DeployBudgetSeconds,
		SecretEnv:         secretEnv,
		Relay:             relay,
		PlatformEnv:       penv,
	})
	if err != nil {
		return nil, fmt.Errorf("encode deploy command: %w", err)
	}
	return cmd, nil
}

func deployPush(store *Store, inv *inventory.Store, nc *nats.Conn, secrets SecretSource, identity AppIdentity, platform platformSource) jobs.DoFn {
	return pushStep(store, inv, nc, deploySpecAppID, secrets, identity, platform)
}

// pushStep is deployPush for a saga whose spec has its own shape.
func pushStep(store *Store, inv *inventory.Store, nc *nats.Conn, appID specAppID, secrets SecretSource, identity AppIdentity, platform platformSource) jobs.DoFn {
	return func(sc *jobs.StepCtx) (json.RawMessage, error) {
		app, err := loadAppFor(sc, store, inv, appID)
		if err != nil {
			return nil, err
		}

		// THE one substitution site (ADR-0006 Decision 11a, #520). Resolved
		// here, on the way out, and nowhere upstream: the row this compose came
		// from still holds `${secret:<name>}`, because the control plane's
		// SQLite has no encryption at rest and resolving before the store would
		// write plaintext credentials into apps.compose_yaml permanently — and
		// would show them in the UI's compose preview, which reads the row.
		//
		// Before the status flips to DEPLOYING: a compose whose token cannot be
		// resolved is a refusal, and refusing before anything was announced
		// leaves the app where it was instead of stranding it in DEPLOYING with
		// nothing on the node having changed.
		//
		// The ctx carries the job's id, so a source that refuses can log the
		// refusal under the id of the job it failed (geekdojo/geekdojo-brain#760).
		compose, env, err := secrets.ResolveCompose(jobs.ContextWithJobID(sc.Ctx, sc.JobID), app.ID, app.ComposeYAML)
		if err != nil {
			return nil, resolveError(app.ID, err)
		}
		defer compose.Destroy()
		defer func() {
			for _, v := range env {
				v.Destroy()
			}
		}()

		// A compose with secrets goes out on its own verb, with the values
		// beside it (#776), and only to an agent that answers it. Refused here,
		// before DEPLOYING, so nothing is announced or published. This is the
		// only check on a plain deploy; a compose change was checked by its
		// pull step already, before the change was persisted.
		//
		// An app that signs people in with the cluster's account goes out on
		// docker.deploy_platform with its platform values, checked here and
		// only to an agent at that verb's floor (#1026). That floor is above
		// the secrets floor, so it is the one check for such an app with
		// secrets too. Refused here, before DEPLOYING, like the secrets check.
		subject := proto.AppDeploySubject(app.TargetNode)
		penv, err := checkPlatform(sc.Ctx, inv, platform, app, app.SSO)
		if err != nil {
			return nil, err
		}
		switch {
		case penv != nil:
			subject = proto.AppDeployPlatformSubject(app.TargetNode)
		case len(env) > 0:
			if err := refuseAgentWithoutSecrets(sc.Ctx, inv, app); err != nil {
				return nil, err
			}
			subject = proto.AppDeploySecretsSubject(app.TargetNode)
		}

		// The app-identity switch (geekdojo/geekdojo-brain#1080): an app granted
		// an identity is issued it here, before its deploy command is built
		// and sent, so a failed issue refuses the push and nothing reaches the
		// node. With the switch off, the shipped wiring, this does nothing.
		//
		// On a plain deploy the refusal also comes before DEPLOYING is recorded
		// or announced, so the app is left where it was. On a revert, edit or
		// upgrade it is not: their pull step has already marked the app
		// DEPLOYING, and that status is left as the pull set it.
		//
		// A granted app's command carries Relay, so its agent mounts the relay
		// socket the issue just opened (geekdojo/geekdojo-brain#1081).
		relay, err := identity.issue(jobs.ContextWithJobID(sc.Ctx, sc.JobID), app)
		if err != nil {
			return nil, fmt.Errorf("apps: issue the identity of %s: %w", app.ID, err)
		}
		cmd, err := deployCommand(app, compose, env, relay, penv)
		if err != nil {
			return nil, err
		}

		// Mark deploying before we send the rpc so the UI shows the
		// transition immediately (event → WS refresh → yellow DEPLOYING badge),
		// rather than looking unresponsive while the image pull / up runs.
		now := time.Now().UTC()
		_ = store.RecordStatus(sc.Ctx, app.ID, proto.AppStatusDeploying, "", now)
		emitChange(nc, app.ID, proto.AppDeploying, proto.AppStatusDeploying, "", now)

		// The deadline is this app's, not the catalog's. The agent gets the same
		// budget in the command and answers first; we wait the slack longer so
		// the reply we surface is the agent's real error and not our own
		// "context deadline exceeded". The step's own timeout is a backstop far
		// above this — see DeployWorkflow.
		ctx, cancel := context.WithTimeout(sc.Ctx, proto.AppDeployRPCFor(app.DeployBudgetSeconds))
		defer cancel()

		msg, err := nc.RequestWithContext(ctx, subject, cmd)
		if err != nil {
			fctx, cancel := detachCtx(sc.Ctx)
			now := time.Now().UTC()
			_ = store.RecordStatus(fctx, app.ID, proto.AppStatusFailed, "deploy rpc: "+err.Error(), now)
			cancel()
			emitChange(nc, app.ID, proto.AppFailed, proto.AppStatusFailed, "deploy rpc failed", now)
			return nil, fmt.Errorf("deploy rpc: %w", err)
		}
		var ack proto.AppDeployAck
		if err := json.Unmarshal(msg.Data, &ack); err != nil {
			return nil, fmt.Errorf("decode ack: %w", err)
		}

		now = time.Now().UTC()
		_ = store.RecordStatus(sc.Ctx, app.ID, ack.Status, ack.Detail, now)
		change := proto.AppDeployed
		if !ack.OK || ack.Status == proto.AppStatusFailed {
			change = proto.AppFailed
		}
		emitChange(nc, app.ID, change, ack.Status, ack.Detail, now)

		if !ack.OK {
			detail := ack.Detail
			if detail == "" {
				detail = "agent reported deploy failed"
			}
			return nil, errors.New(detail)
		}

		// The CA the node now runs with, for the reconcile's platform_ca
		// step: "" when no values went. A failed write costs one redeploy at
		// the next reconcile, so it is logged and the deploy still counts.
		if err := store.RecordPlatformCA(sc.Ctx, app.ID, proto.TrustFingerprint([]byte(penv[tileschema.PlatformCAPEMKey]))); err != nil {
			sc.Log("warn", fmt.Sprintf("%s: record the cluster CA it was deployed with: %v", app.Name, err))
		}

		sc.Log("info", fmt.Sprintf("status=%s", ack.Status))
		return json.Marshal(ack)
	}
}

func stopLoad(store *Store, inv *inventory.Store) jobs.DoFn {
	return func(sc *jobs.StepCtx) (json.RawMessage, error) {
		app, err := loadApp(sc, store, inv)
		if err != nil {
			return nil, err
		}
		sc.Log("info", fmt.Sprintf("stopping %q on %s", app.Name, app.TargetNode))
		return json.Marshal(map[string]string{"appId": app.ID, "targetNode": app.TargetNode})
	}
}

func stopPush(store *Store, inv *inventory.Store, nc *nats.Conn) jobs.DoFn {
	return func(sc *jobs.StepCtx) (json.RawMessage, error) {
		app, err := loadApp(sc, store, inv)
		if err != nil {
			return nil, err
		}

		// Show STOPPING immediately — docker compose down can take a few
		// seconds and the button otherwise looks like it did nothing.
		now := time.Now().UTC()
		_ = store.RecordStatus(sc.Ctx, app.ID, proto.AppStatusStopping, "", now)
		emitChange(nc, app.ID, proto.AppStopping, proto.AppStatusStopping, "", now)

		cmd, _ := json.Marshal(proto.AppStopCmd{AppID: app.ID})
		msg, err := nc.RequestWithContext(sc.Ctx, proto.AppStopSubject(app.TargetNode), cmd)
		if err != nil {
			fctx, cancel := detachCtx(sc.Ctx)
			now := time.Now().UTC()
			_ = store.RecordStatus(fctx, app.ID, proto.AppStatusFailed, "stop rpc: "+err.Error(), now)
			cancel()
			emitChange(nc, app.ID, proto.AppFailed, proto.AppStatusFailed, "stop rpc failed", now)
			return nil, fmt.Errorf("stop rpc: %w", err)
		}
		var ack proto.AppStopAck
		if err := json.Unmarshal(msg.Data, &ack); err != nil {
			return nil, fmt.Errorf("decode ack: %w", err)
		}

		now = time.Now().UTC()
		_ = store.RecordStatus(sc.Ctx, app.ID, ack.Status, ack.Detail, now)
		emitChange(nc, app.ID, proto.AppStopped, ack.Status, ack.Detail, now)

		if !ack.OK {
			detail := ack.Detail
			if detail == "" {
				detail = "agent reported stop failed"
			}
			return nil, errors.New(detail)
		}

		sc.Log("info", fmt.Sprintf("status=%s", ack.Status))
		return json.Marshal(ack)
	}
}

// deleteStop stops the deployment before its record is removed. It reuses the
// same docker.stop RPC as app.stop. On a reachable node the stop must succeed;
// on an unreachable one it warns and lets the delete proceed (best-effort).
func deleteStop(store *Store, inv *inventory.Store, nc *nats.Conn, st SecretStoreState) jobs.DoFn {
	return func(sc *jobs.StepCtx) (json.RawMessage, error) {
		spec, err := parseDeleteSpec(sc.Spec)
		if err != nil {
			return nil, err
		}
		app, err := store.Get(sc.Ctx, spec.AppID)
		if err != nil {
			return nil, fmt.Errorf("get app: %w", err)
		}
		if app == nil {
			// Already gone — idempotent success (the saga may have retried
			// after remove already ran).
			sc.Log("info", "app already removed")
			return json.Marshal(map[string]string{"appId": spec.AppID, "stop": "already-gone"})
		}

		node, _ := inv.Get(sc.Ctx, app.TargetNode)
		online := node != nil && computeNodeStatus(node.LastSeen) == proto.StatusOnline
		deleting := len(spec.DeleteVolumes) > 0
		if !online && deleting {
			// The operator asked for the data to go, and the node holding
			// it cannot be reached. Removing the row anyway would leave the
			// volumes behind as orphans while the operator believes they
			// were deleted — the one thing #399 exists to prevent. Refuse,
			// name the node, keep the row: uninstall without deleting
			// volumes is still available, and so is retrying later.
			return nil, fmt.Errorf("node %q is unreachable, so its volumes cannot be deleted; uninstall without deleting volumes, or retry when the node is back", app.TargetNode)
		}
		// Every delete destroys the app's secrets, so nothing is stopped or
		// removed until the store can take those deletes (F-783-04, F-783-05).
		if err := deleteSecretsPreflight(sc.Ctx, store, st, app); err != nil {
			return nil, err
		}
		if !online {
			// Can't reach the node to stop it. Delete should still work (a user
			// expects "delete" to remove the record), but warn loudly: if that
			// node returns, its container may reappear until reconciled.
			sc.Log("warn", fmt.Sprintf("node %q is unreachable — removing the record WITHOUT stopping; its container may reappear if the node returns", app.TargetNode))
			return json.Marshal(map[string]string{"appId": app.ID, "stop": "skipped-unreachable"})
		}
		if deleting {
			sc.Log("info", fmt.Sprintf("stopping %q on %s before delete; then deleting the %d volume(s) the operator named: %s",
				app.Name, app.TargetNode, len(spec.DeleteVolumes), strings.Join(spec.DeleteVolumes, ", ")))
		} else {
			sc.Log("info", fmt.Sprintf("stopping %q on %s before delete (volumes kept)", app.Name, app.TargetNode))
		}
		now := time.Now().UTC()
		_ = store.RecordStatus(sc.Ctx, app.ID, proto.AppStatusStopping, "", now)
		emitChange(nc, app.ID, proto.AppStopping, proto.AppStatusStopping, "", now)

		// A plain `down` first, deleting nothing, in both cases. For a delete
		// with data it is what makes the listing below final: no container
		// of the app is left to create a volume, and the agent records every
		// anonymous volume the containers mounted before it removes them.
		//
		// With the volumes kept this is the only stop, and the agent removes
		// the app's compose file and config-hash record after it (#783).
		if _, err := deleteStopRPC(sc, store, nc, app, false, !deleting); err != nil {
			return nil, err
		}
		if !deleting {
			sc.Log("info", "stopped; volumes kept; the app's compose file was removed from the node")
			return json.Marshal(map[string]string{"appId": app.ID, "stop": "ok", "volumes": "kept"})
		}

		// Re-derive at commit: the volumes the node holds for the app now,
		// against the names the operator confirmed. Any difference ends the
		// saga with the containers down and every volume still on the node.
		onNode, err := AppVolumesOnNode(sc.Ctx, inv, nc, app.TargetNode, app.ID)
		if err != nil {
			return nil, deleteKeptVolumes(sc, store, nc, app, "stopped, but the app's volumes could not be listed, so none were deleted: "+err.Error())
		}
		if err := CompareDeleteVolumes(app.ID, spec.DeleteVolumes, onNode); err != nil {
			return nil, deleteKeptVolumes(sc, store, nc, app, "stopped, but no volume was deleted: "+err.Error())
		}

		ack, err := deleteStopRPC(sc, store, nc, app, true, false)
		if err != nil {
			return nil, err
		}
		// The agent names any volume beyond what the current compose
		// declares — a renamed-away key, a dropped service's, an anonymous
		// one — so the job log says what actually went.
		sc.Log("info", "stopped; volumes deleted: "+ack.Detail)
		return json.Marshal(map[string]string{"appId": app.ID, "stop": "ok", "volumes": "deleted"})
	}
}

// deleteKeptVolumes ends a delete with data that stopped the app but deleted
// nothing: the row stays, says stopped with the reason, and the error the step
// fails with is that reason.
func deleteKeptVolumes(sc *jobs.StepCtx, store *Store, nc *nats.Conn, app *App, detail string) error {
	now := time.Now().UTC()
	_ = store.RecordStatus(sc.Ctx, app.ID, proto.AppStatusStopped, detail, now)
	emitChange(nc, app.ID, proto.AppStopped, proto.AppStatusStopped, detail, now)
	return errors.New(detail)
}

// deleteStopRPC sends one docker.stop for app, deleting its volumes or not,
// and removing its compose file or not, and records a failure on the row. A
// failed ack is an error carrying the agent's detail.
func deleteStopRPC(sc *jobs.StepCtx, store *Store, nc *nats.Conn, app *App, deleteVolumes, removeCompose bool) (*proto.AppStopAck, error) {
	cmd, _ := json.Marshal(proto.AppStopCmd{AppID: app.ID, DeleteVolumes: deleteVolumes, RemoveCompose: removeCompose})
	msg, err := nc.RequestWithContext(sc.Ctx, proto.AppStopSubject(app.TargetNode), cmd)
	if err != nil {
		fctx, cancel := detachCtx(sc.Ctx)
		now := time.Now().UTC()
		_ = store.RecordStatus(fctx, app.ID, proto.AppStatusFailed, "stop rpc: "+err.Error(), now)
		cancel()
		emitChange(nc, app.ID, proto.AppFailed, proto.AppStatusFailed, "stop rpc failed", now)
		return nil, fmt.Errorf("stop rpc: %w", err)
	}
	var ack proto.AppStopAck
	if err := json.Unmarshal(msg.Data, &ack); err != nil {
		return nil, fmt.Errorf("decode stop ack: %w", err)
	}
	if !ack.OK {
		detail := ack.Detail
		if detail == "" {
			detail = "agent reported stop failed"
		}
		now := time.Now().UTC()
		_ = store.RecordStatus(sc.Ctx, app.ID, proto.AppStatusFailed, detail, now)
		return nil, errors.New(detail)
	}
	return &ack, nil
}

// deleteRemove drops the ledger row and emits the deleted event. Idempotent:
// a missing row is treated as already-removed. Its result names the secrets
// the row had (names, never values), which destroy_secrets reads.
func deleteRemove(store *Store, nc *nats.Conn) jobs.DoFn {
	return func(sc *jobs.StepCtx) (json.RawMessage, error) {
		spec, err := parseDeleteSpec(sc.Spec)
		if err != nil {
			return nil, err
		}
		names, runtimeNames, transitKeys, err := store.DeleteWithSecretNames(sc.Ctx, spec.AppID)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			emitChange(nc, spec.AppID, proto.AppDeleted, proto.AppStatusStopped, "deleted", time.Now().UTC())
			sc.Log("info", "app already removed")
			return json.Marshal(removeResult{AppID: spec.AppID, Deleted: "already-removed", SecretNames: []string{}})
		case err != nil:
			return nil, fmt.Errorf("delete app: %w", err)
		}
		if names == nil {
			names = []string{}
		}
		emitChange(nc, spec.AppID, proto.AppDeleted, proto.AppStatusStopped, "deleted", time.Now().UTC())
		sc.Log("info", "removed from the app list")
		return json.Marshal(removeResult{AppID: spec.AppID, Deleted: "true", SecretNames: names, RuntimeNames: runtimeNames, TransitKeys: transitKeys})
	}
}

// detachCtx returns a context that survives the cancellation/deadline of the
// request context — which is often the very reason an RPC failed — so a
// terminal-status write still lands. Without this, recording "failed" on an
// already-expired sc.Ctx is a silent no-op (ExecContext returns
// context.DeadlineExceeded and writes nothing), leaving the app stuck showing a
// transitional state (deploying/stopping) forever. Values from sc.Ctx are
// preserved; only the cancellation is dropped, then bounded by a fresh timeout.
func detachCtx(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
}

func emitChange(nc *nats.Conn, appID string, change proto.AppChangeType, status proto.AppStatus, detail string, ts time.Time) {
	ev := proto.AppChangeEvt{
		AppID:  appID,
		Change: change,
		Status: status,
		Detail: detail,
		Ts:     ts,
	}
	payload, err := json.Marshal(ev)
	if err != nil {
		return
	}
	if err := nc.Publish(proto.AppChangeSubject(appID, change), payload); err != nil {
		log.Printf("apps: publish change %s: %v", appID, err)
	}
}
