package outside

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/secretstore"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

// The outside apps' job kinds, in the kind table under iam (authz/kinds.go).
const (
	KindAdd    = "identity.clients.add"
	KindEdit   = "identity.clients.edit"
	KindRemove = "identity.clients.remove"
)

// stepError is a failure sentence a person reads: the runner stores a failed
// step's err.Error() as the job's error.
type stepError string

func (e stepError) Error() string { return string(e) }

// The step failures (ERR-MESSAGE).
const (
	errSave      = stepError("The outside app could not be saved in the sign-in service. Run it again.")
	errSecret    = stepError("Its client secret could not be stored, so nothing was added.")
	errNotHeld   = stepError("The value for this change is no longer held. Start it again.")
	errSpec      = stepError("This job's settings can't be read, so nothing was changed.")
	errGone      = stepError("There's no outside app or device with this id.")
	errEditFault = stepError("Rasputin can't read this app's settings, so it can't be changed. Remove it and add it again.")
)

// The stages a step failure names.
const (
	stageRow     = "row"
	stageSecret  = "secret"
	stageVault   = "vault"
	stageClient  = "client"
	stageGroups  = "groups"
	stageRemoval = "remove"
)

// Workflows are the three outside-app workflows, each one step whose stages
// are each idempotent, so a re-run after a failure at any stage finishes
// with one client and one row. stepTimeout only marks a run gone far outside
// normal as dead. None is System: an iam operator submits them.
func (s *Service) Workflows(stepTimeout time.Duration) []jobs.Workflow {
	step := func(do jobs.DoFn) []jobs.WorkflowStep {
		return []jobs.WorkflowStep{{Name: "apply", Timeout: stepTimeout, Retries: 1, Do: do}}
	}
	return []jobs.Workflow{
		{Kind: KindAdd, OnTerminal: s.terminal, Steps: step(s.add)},
		{Kind: KindEdit, OnTerminal: s.terminal, Steps: step(s.edit)},
		{Kind: KindRemove, Steps: step(s.remove)},
	}
}

// terminal drops whatever the job still holds.
func (s *Service) terminal(_ context.Context, jobID string, _ bool, _ string) { s.d.Held.Drop(jobID) }

// failed logs a stage's failure at WARN and returns its sentence.
func (s *Service) failed(sc *jobs.StepCtx, clientID, stage string, err error, sentence stepError) error {
	s.log.LogAttrs(sc.Ctx, slog.LevelWarn, "An outside app's job step failed.",
		slog.String("event", "identity.outside.step_failed"), slog.String("job_id", sc.JobID),
		slog.String("client_id", clientID), slog.String("stage", stage), slog.String("err", err.Error()))
	return sentence
}

// done logs the job's one INFO record and returns its result.
func (s *Service) done(sc *jobs.StepCtx, event string, r Row) (json.RawMessage, error) {
	s.log.LogAttrs(sc.Ctx, slog.LevelInfo, "An outside app was changed.",
		slog.String("event", event), slog.String("job_id", sc.JobID), slog.String("client_id", r.ClientID),
		slog.String("kind", r.Kind), slog.String("protocol", r.Protocol))
	return json.Marshal(map[string]string{"id": r.ID(), "clientId": r.ClientID})
}

// begin decodes an add's or an edit's spec, re-checks its fields with the
// routes' own checks (a job submitted through POST /api/jobs never passed
// them), and takes its held secret, if it holds one. A refused spec fails
// with the check's sentence before anything is written. On a failure the
// caller puts the secret back (keep), so a re-run can finish.
func (s *Service) begin(sc *jobs.StepCtx) (JobSpec, secret.Value, error) {
	var spec JobSpec
	if err := json.Unmarshal(sc.Spec, &spec); err != nil {
		return JobSpec{}, secret.Value{}, errSpec
	}
	checked, ref := checkFields(Input{Kind: spec.Kind, Protocol: spec.Protocol, Shape: spec.Shape, Spec: spec.Spec})
	if ref != nil {
		return JobSpec{}, secret.Value{}, stepError(ref.Sentence)
	}
	spec.Kind, spec.Protocol, spec.Shape, spec.Spec = checked.Kind, checked.Protocol, checked.Shape, checked.Spec
	if !spec.SecretHeld {
		return spec, secret.Value{}, nil
	}
	v, ok := s.d.Held.Take(sc.JobID)
	if !ok {
		return JobSpec{}, secret.Value{}, errNotHeld
	}
	return spec, v, nil
}

// putSecret writes v at clientID's reference: Create, or Replace when an
// entry is already there (a re-run, or an edit of a confidential client).
func (s *Service) putSecret(ctx context.Context, clientID string, v secret.Value, exists bool) error {
	ref, err := secretRef(clientID)
	if err != nil {
		return err
	}
	if exists {
		_, err = s.d.Secrets.Replace(ctx, actor, ref, v)
		if errors.Is(err, secretstore.ErrNotFound) {
			_, err = s.d.Secrets.Create(ctx, actor, ref, v)
		}
		return err
	}
	_, err = s.d.Secrets.Create(ctx, actor, ref, v)
	if errors.Is(err, secretstore.ErrCASMismatch) {
		_, err = s.d.Secrets.Replace(ctx, actor, ref, v)
	}
	return err
}

// add inserts the row as adding (or finds this job's row on a re-run), then
// for a confidential client creates the held secret and writes the vault
// entry, then writes the client, marks the row ready and, for a groups
// client, makes the group sync due.
func (s *Service) add(sc *jobs.StepCtx) (out json.RawMessage, err error) {
	spec, held, err := s.begin(sc)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil && held.Len() > 0 {
			s.d.Held.Put(sc.JobID, held)
			return
		}
		held.Destroy()
	}()
	body, _ := json.Marshal(spec.Spec)
	row, err := s.d.Store.ByJob(sc.Ctx, sc.JobID)
	if errors.Is(err, ErrNotFound) {
		row, err = s.d.Store.Insert(sc.Ctx, Row{ClientID: spec.Spec.EntityID, Name: spec.Spec.Name, Kind: spec.Kind,
			Protocol: spec.Protocol, Shape: spec.Shape, State: StateAdding, Spec: string(body), SecretSet: spec.SecretHeld, JobID: sc.JobID})
	}
	if err != nil {
		return nil, s.failed(sc, spec.Spec.EntityID, stageRow, err, errSave)
	}
	a, fault := classify(row)
	if fault != "" {
		return nil, s.failed(sc, row.ClientID, stageRow, errors.New("the row is unreadable: "+fault), errSave)
	}
	if a.confidential() {
		if held.Len() == 0 {
			return nil, errNotHeld
		}
		if err := s.putSecret(sc.Ctx, row.ClientID, held, false); err != nil {
			if derr := s.d.Store.Delete(sc.Ctx, row.Seq); derr != nil {
				err = errors.Join(err, derr)
			}
			return nil, s.failed(sc, row.ClientID, stageSecret, err, errSecret)
		}
		if err := s.d.Vault.PutClient(row.ClientID, held); err != nil {
			return nil, s.failed(sc, row.ClientID, stageVault, err, errSave)
		}
	}
	if _, err := s.d.Clients.EnsureClientRules(sc.Ctx, a.rules()); err != nil {
		return nil, s.failed(sc, row.ClientID, stageClient, err, errSave)
	}
	if err := s.d.Store.SetState(sc.Ctx, row.Seq, StateReady); err != nil {
		return nil, s.failed(sc, row.ClientID, stageRow, err, errSave)
	}
	if row.Shape == ShapeGroups {
		s.d.GroupApps.GroupsClientCreated(sc.Ctx, row.ClientID)
	}
	return s.done(sc, "identity.outside.added", row)
}

// edit writes a held secret (Replace, or Create for a client that had none)
// and its vault entry, then the client, then the row. An edit to PKCE writes
// the public client first, then removes the vault entry and the secret, then
// records secret_set=0.
func (s *Service) edit(sc *jobs.StepCtx) (out json.RawMessage, err error) {
	spec, held, err := s.begin(sc)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil && held.Len() > 0 {
			s.d.Held.Put(sc.JobID, held)
			return
		}
		held.Destroy()
	}()
	seq, ok := SeqOf(spec.ID)
	if !ok {
		return nil, errSpec
	}
	row, err := s.d.Store.Get(sc.Ctx, seq)
	switch {
	case errors.Is(err, ErrNotFound):
		return nil, errGone
	case err != nil:
		return nil, s.failed(sc, spec.ID, stageRow, err, errSave)
	}
	if _, fault := classify(row); fault != "" || row.Kind != spec.Kind || row.Protocol != spec.Protocol {
		return nil, errEditFault
	}
	body, _ := json.Marshal(spec.Spec)
	next := row
	next.Name, next.Shape, next.Spec = spec.Spec.Name, spec.Shape, string(body)
	if spec.SecretHeld {
		if err := s.putSecret(sc.Ctx, row.ClientID, held, row.SecretSet); err != nil {
			return nil, s.failed(sc, row.ClientID, stageSecret, err, errSave)
		}
		if err := s.d.Vault.PutClient(row.ClientID, held); err != nil {
			return nil, s.failed(sc, row.ClientID, stageVault, err, errSave)
		}
		next.SecretSet = true
	}
	a, fault := classify(next)
	if fault != "" {
		return nil, errEditFault
	}
	if _, err := s.d.Clients.EnsureClientRules(sc.Ctx, a.rules()); err != nil {
		return nil, s.failed(sc, row.ClientID, stageClient, err, errSave)
	}
	if spec.DropSecret {
		if err := s.dropSecret(sc.Ctx, row.ClientID); err != nil {
			return nil, s.failed(sc, row.ClientID, stageSecret, err, errSave)
		}
		next.SecretSet = false
	}
	if err := s.d.Store.Update(sc.Ctx, next); err != nil {
		return nil, s.failed(sc, row.ClientID, stageRow, err, errSave)
	}
	return s.done(sc, "identity.outside.edited", next)
}

// dropSecret removes clientID's vault entry, then its secret.
func (s *Service) dropSecret(ctx context.Context, clientID string) error {
	if err := s.d.Vault.RemoveClient(clientID); err != nil {
		return err
	}
	ref, err := secretRef(clientID)
	if err != nil {
		return err
	}
	return s.d.Secrets.Delete(ctx, actor, ref)
}

// remove marks the row removing, then deletes the client, its group-app
// rows, its vault entry and secret, then the row. It needs only the row's
// seq and client id, so it removes a row fault too. A client id that is not
// this release's form (ext-<n>, or a URI holding ':') is never sent to the
// identity service or the group record, so a row fault can never remove an
// installed app's client. An absent row is done.
func (s *Service) remove(sc *jobs.StepCtx) (json.RawMessage, error) {
	var spec RemoveSpec
	if err := json.Unmarshal(sc.Spec, &spec); err != nil {
		return nil, errSpec
	}
	seq, ok := SeqOf(spec.ID)
	if !ok {
		return nil, errSpec
	}
	row, err := s.d.Store.Get(sc.Ctx, seq)
	switch {
	case errors.Is(err, ErrNotFound):
		return json.Marshal(map[string]string{"id": spec.ID})
	case err != nil:
		return nil, s.failed(sc, spec.ID, stageRow, err, errSave)
	}
	if err := s.d.Store.SetState(sc.Ctx, seq, StateRemoving); err != nil {
		return nil, s.failed(sc, row.ClientID, stageRow, err, errSave)
	}
	ours := row.ClientID == row.ID() || strings.Contains(row.ClientID, ":")
	if ours {
		if err := s.d.Clients.RemoveAppClient(sc.Ctx, row.ClientID); err != nil {
			return nil, s.failed(sc, row.ClientID, stageClient, err, errSave)
		}
		if err := s.d.GroupApps.RemoveClient(sc.Ctx, row.ClientID); err != nil {
			return nil, s.failed(sc, row.ClientID, stageGroups, err, errSave)
		}
	}
	if row.ClientID == row.ID() {
		if err := s.dropSecret(sc.Ctx, row.ClientID); err != nil {
			return nil, s.failed(sc, row.ClientID, stageSecret, err, errSave)
		}
	}
	if err := s.d.Store.Delete(sc.Ctx, seq); err != nil {
		return nil, s.failed(sc, row.ClientID, stageRemoval, err, errSave)
	}
	return s.done(sc, "identity.outside.removed", row)
}
