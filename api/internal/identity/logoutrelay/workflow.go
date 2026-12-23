package logoutrelay

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/apps"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/flows"
	"github.com/geekdojo/rasputin-control-plane/api/internal/inventory"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/nats-io/nats.go"
)

// KindBackchannelLogout is the relay's job kind: a System workflow, so no
// person starts it (authz's kind table holds it system-only).
const KindBackchannelLogout = "app.backchannel_logout"

// stepDeliver is the relay's one step.
const stepDeliver = "deliver"

// The step's fixed sentences (ERR-MESSAGE): each is the job's error and the
// job-failed alert's detail.
const (
	sentenceGone     = "The sign-out was not delivered because the app is no longer installed."
	sentenceRestart  = "The sign-out was not delivered because the control plane restarted before sending it."
	sentenceReadFail = "The sign-out was not delivered because the app's record could not be read."
)

func sentenceOffline(app, node string) string {
	return fmt.Sprintf("%s's sign-out could not be delivered because its node, %s, is offline.", app, node)
}

func sentenceRefused(app, node string, status int) string {
	return fmt.Sprintf("%s on node %s refused the sign-out (HTTP %d).", app, node, status)
}

func sentenceNoAnswer(app, node string) string {
	return fmt.Sprintf("%s on node %s did not answer the sign-out.", app, node)
}

func sentenceTooOld(app, node string) string {
	return fmt.Sprintf("%s's sign-out could not be delivered because the agent on %s is too old to deliver sign-outs. Update the node.", app, node)
}

// Workflow is app.backchannel_logout: one deliver step, and a terminal hook
// that drops the held token and closes the relay's handle with its result.
func (r *Relay) Workflow() jobs.Workflow {
	return jobs.Workflow{
		Kind:       KindBackchannelLogout,
		System:     true,
		Steps:      []jobs.WorkflowStep{{Name: stepDeliver, Timeout: relayStepTimeout, Do: r.deliver}},
		OnTerminal: r.onTerminal,
	}
}

// onTerminal drops whatever is still held for the job and closes its handle.
func (r *Relay) onTerminal(_ context.Context, jobID string, _ bool, _ string) {
	r.d.Held.Drop(jobID)
	r.d.Reg.finish(jobID, accounts.Unreachable)
}

// delivery is one deliver step's outcome: the result the handle records,
// and the sentence the job fails with ("" for delivered).
type delivery struct {
	result   accounts.Result
	outcome  string
	status   int
	sentence string
}

// deliver takes the token, re-reads the target, sends the redacting command
// to the agent on the app's node and maps its answer.
func (r *Relay) deliver(sc *jobs.StepCtx) (json.RawMessage, error) {
	var spec Spec
	if err := json.Unmarshal(sc.Spec, &spec); err != nil || !proto.ValidAppID(spec.AppID) {
		return r.fail(sc, spec.AppID, "", delivery{result: accounts.Unreachable, outcome: "spec", sentence: sentenceGone})
	}
	raw, ok := r.d.Held.Take(sc.JobID)
	if !ok {
		return r.fail(sc, spec.AppID, "", delivery{result: accounts.Unreachable, outcome: "not_held", sentence: sentenceRestart})
	}
	defer raw.Destroy()
	target, found, err := r.d.Targets.BackchannelTarget(sc.Ctx, flows.AppClientID(spec.AppID))
	switch {
	case err != nil:
		return r.fail(sc, spec.AppID, "", delivery{result: accounts.Unreachable, outcome: "read_failed", sentence: sentenceReadFail})
	case !found:
		return r.fail(sc, spec.AppID, "", delivery{result: accounts.Unreachable, outcome: "gone", sentence: sentenceGone})
	}
	// The one Reveal in this package: the token goes into the redacting
	// wire type, to the agent on the app's node over the bus's TLS.
	payload, err := json.Marshal(proto.AppLogoutCmd{AppID: target.AppID, Port: target.Port, Path: target.Path,
		Token: proto.LogoutToken(raw.Reveal())})
	if err != nil {
		return r.fail(sc, target.AppID, target.Node, delivery{result: accounts.Unreachable, outcome: "encode", sentence: sentenceNoAnswer(target.Name, target.Node)})
	}
	d := r.send(sc.Ctx, target, payload)
	clear(payload)
	if d.result != accounts.Delivered {
		return r.fail(sc, target.AppID, target.Node, d)
	}
	r.d.Reg.record(sc.JobID, accounts.Delivered)
	jobs.LogStep(r.log, sc, slog.LevelInfo, "deliver: delivered",
		"event", "app.logout_relay", "app_id", target.AppID, "node", target.Node, "outcome", proto.LogoutDelivered, "status", d.status)
	return json.Marshal(map[string]string{"outcome": proto.LogoutDelivered, "appId": target.AppID, "node": target.Node})
}

// send makes the bus request and maps its answer.
func (r *Relay) send(ctx context.Context, t apps.Target, payload []byte) delivery {
	subject := proto.AppLogoutSubject(t.Node)
	rctx, cancel := context.WithTimeout(ctx, logoutRelayRequestTimeout)
	defer cancel()
	msg, err := r.d.Bus.RequestWithContext(rctx, subject, payload)
	switch {
	case errors.Is(err, nats.ErrNoResponders):
		ictx, icancel := context.WithTimeout(context.WithoutCancel(ctx), logoutRelayRequestTimeout)
		defer icancel()
		n := r.d.Silence.ExplainNoResponder(ictx, subject)
		switch {
		case n.Err == nil && (n.Kind == inventory.SilenceOffline || n.Kind == inventory.SilenceNodeUnknown):
			return delivery{result: accounts.Offline, outcome: "offline", sentence: sentenceOffline(t.Name, t.Node)}
		case n.Kind == inventory.SilenceOldAgent:
			return delivery{result: accounts.Unreachable, outcome: "agent_too_old", sentence: sentenceTooOld(t.Name, t.Node)}
		}
		return delivery{result: accounts.Unreachable, outcome: "no_answer", sentence: sentenceNoAnswer(t.Name, t.Node)}
	case err != nil:
		return delivery{result: accounts.Unreachable, outcome: "no_answer", sentence: sentenceNoAnswer(t.Name, t.Node)}
	}
	var ack proto.AppLogoutAck
	if err := json.Unmarshal(msg.Data, &ack); err != nil {
		return delivery{result: accounts.Unreachable, outcome: "no_answer", sentence: sentenceNoAnswer(t.Name, t.Node)}
	}
	switch ack.Outcome {
	case proto.LogoutDelivered:
		return delivery{result: accounts.Delivered, outcome: ack.Outcome, status: ack.Status}
	case proto.LogoutRefused:
		return delivery{result: accounts.Refused, outcome: ack.Outcome, status: ack.Status, sentence: sentenceRefused(t.Name, t.Node, ack.Status)}
	}
	return delivery{result: accounts.Unreachable, outcome: proto.LogoutUnreachable, sentence: sentenceNoAnswer(t.Name, t.Node)}
}

// fail records d's result on the job's handle, writes the step's WARN and
// fails the step with d's sentence.
func (r *Relay) fail(sc *jobs.StepCtx, appID, node string, d delivery) (json.RawMessage, error) {
	r.d.Reg.record(sc.JobID, d.result)
	jobs.LogStep(r.log, sc, slog.LevelWarn, d.sentence,
		"event", "app.logout_relay", "app_id", appID, "node", node, "outcome", d.outcome, "status", d.status)
	return nil, errors.New(d.sentence)
}
