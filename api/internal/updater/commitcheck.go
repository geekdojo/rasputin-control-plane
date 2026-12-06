package updater

import (
	"context"
	"time"

	"github.com/geekdojo/rasputin-control-plane/proto"
)

// CommitCheck is one of a control plane's own gates on the commit of its own
// update (geekdojo/geekdojo-brain#767, #1008): the secret store's
// (SelfStoreCheck) and the identity service's (SelfIdentityCheck). Step 8
// and the self-update reconciler ask each in list order once diag.health has
// passed; the first that does not pass marks the update bad with its
// sentence. Each is told after the agent accepted mark-good, and only then.
type CommitCheck interface {
	// Pass waits for the check's verdict. window is the self-update window
	// the post-reboot finish shares; a check with a bound of its own reads
	// ctx instead. It returns true to commit, or false and the sentence the
	// mark-bad records. A non-nil error means ctx ended before a verdict:
	// nothing is committed and nothing is marked bad, so the next api start
	// resumes the job.
	Pass(ctx, window context.Context, nodeID, jobID string, note func(string)) (bool, string, error)
	// Committed is told the agent accepted mark-good for jobID.
	Committed(ctx context.Context, jobID string)
}

// markGoodBound bounds the mark-good RPC on its own context from ctx: a
// commit can come after an identity wait far longer than the self-update
// window, so the RPC never rides the window. The agent's mark-good handler
// is bounded by the same 10s, as markBadBound is.
const markGoodBound = 10 * time.Second

// noteFunc is what a check calls to show why the commit waits: it writes
// note on the in-progress row and publishes it as a waiting event, so a
// person watching the Updates page sees the reason and the minutes so far
// move without reloading (geekdojo/geekdojo-brain#1008, F-1008-06). A
// failure of either is logged and otherwise ignored: the note is for a
// watcher, and the commit gate does not rest on it.
func noteFunc(ctx context.Context, store *Store, pub publisher, nodeID, bundleSHA, jobID string, lg logFn) func(string) {
	return func(note string) {
		if store != nil {
			if err := store.SetNodeUpdateNote(ctx, jobID, note); err != nil {
				lg.log("warn", "the update's waiting note was not written: "+err.Error())
			}
		}
		if pub == nil {
			return
		}
		if err := publishChangeErr(pub, updateWaitingEvt(nodeID, jobID, bundleSHA, note)); err != nil {
			lg.log("warn", "the update's waiting note was not published: "+err.Error())
		}
	}
}

// updateWaitingEvt is the waiting event for note.
func updateWaitingEvt(nodeID, jobID, bundleSHA, note string) proto.UpdateChangeEvt {
	return proto.UpdateChangeEvt{NodeID: nodeID, JobID: jobID, BundleID: bundleSHA, Change: proto.UpdateWaiting,
		Reason: note, Ts: time.Now().UTC()}
}
