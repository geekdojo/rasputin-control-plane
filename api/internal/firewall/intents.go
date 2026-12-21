package firewall

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/geekdojo/rasputin-control-plane/api/internal/audit"
	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/proto"
)

// Intent writes and their history (geekdojo/geekdojo-brain#324; audit-record.md
// §4.2 (e)). Every write to a firewall intent goes through the Service, which
// writes one firewall-intent entry per intent it changes: a started record
// with the intent before and after, before the write, and an outcome that
// follows it, after. No write is made while its started record cannot be
// (AR §4.4, ERR-CLOSED).

// IntentHistory writes one audit record (*audit.Recorder).
type IntentHistory interface {
	Record(ctx context.Context, r audit.Record) error
}

// IntentWriter is the Service's intent writes, for a caller that changes
// intents (the seed, the dns_forward upkeep). *Service satisfies it.
type IntentWriter interface {
	CreateIntent(ctx context.Context, ch Change, i *Intent) error
	CreateIntentMarked(ctx context.Context, ch Change, i *Intent, markerKey string) error
	UpdateIntent(ctx context.Context, ch Change, i *Intent) error
	DeleteIntent(ctx context.Context, ch Change, id string) (*Intent, error)
}

// Change is who makes an intent write. Ref is the job id a system write runs
// under; it is used only when ctx carries no audit.Request, whose correlation
// id is the ref of a write made for a request.
type Change struct {
	Actor string
	Ref   string
}

// ErrIntentNotFound is an update or delete of an intent that does not exist.
// Nothing is written and nothing is recorded.
var ErrIntentNotFound = errors.New("firewall: the intent does not exist")

// ErrUnrecorded is a write that was not made because its history could not be
// recorded. It wraps the history's error.
var ErrUnrecorded = errors.New("firewall: the change could not be recorded, so it was not made")

// The operations an intent's history names, as firewall.intent.<op>.
const (
	opCreate  = "create"
	opUpdate  = "update"
	opDelete  = "delete"
	opDisable = "disable"
)

// CreateIntent stores i, recording it; an enabled wan_config also disables
// every other enabled wan_config (firewall-integration.md §13), each recorded
// as its own disable. i is updated in place to the reader's form.
func (s *Service) CreateIntent(ctx context.Context, ch Change, i *Intent) error {
	after, typed, err := stateOf(i)
	if err != nil {
		return err
	}
	return s.write(ctx, ch, i, intentRecord(ctx, ch, opCreate, i.ID, audit.IntentChange(nil, after, typed...)),
		func() error { return s.store.CreateIntent(ctx, i) })
}

// CreateIntentMarked is CreateIntent that also sets the store marker
// markerKey in the intent's own transaction (the seed's created marker), so
// the intent is never stored without its marker, nor the marker without it.
// Its history is CreateIntent's.
func (s *Service) CreateIntentMarked(ctx context.Context, ch Change, i *Intent, markerKey string) error {
	after, typed, err := stateOf(i)
	if err != nil {
		return err
	}
	return s.write(ctx, ch, i, intentRecord(ctx, ch, opCreate, i.ID, audit.IntentChange(nil, after, typed...)),
		func() error { return s.store.CreateIntentMarked(ctx, i, markerKey) })
}

// UpdateIntent overwrites the stored intent with i, recording the stored row
// as the before. A wan_config enabled by it disables its enabled siblings, as
// CreateIntent does. It returns ErrIntentNotFound, recording nothing, when no
// intent has i's id.
func (s *Service) UpdateIntent(ctx context.Context, ch Change, i *Intent) error {
	stored, err := s.store.GetIntent(ctx, i.ID)
	if err != nil {
		return fmt.Errorf("firewall: read the intent: %w", err)
	}
	if stored == nil {
		return ErrIntentNotFound
	}
	before, _, err := stateOf(stored)
	if err != nil {
		return err
	}
	after, typed, err := stateOf(i)
	if err != nil {
		return err
	}
	return s.write(ctx, ch, i, intentRecord(ctx, ch, opUpdate, i.ID, audit.IntentChange(before, after, typed...)),
		func() error { return notFound(s.store.UpdateIntent(ctx, i)) })
}

// DeleteIntent removes the intent id, recording it, and returns it as it was.
// It returns ErrIntentNotFound, recording nothing, when there is none.
func (s *Service) DeleteIntent(ctx context.Context, ch Change, id string) (*Intent, error) {
	prior, err := s.store.GetIntent(ctx, id)
	if err != nil {
		return nil, fmt.Errorf("firewall: read the intent: %w", err)
	}
	if prior == nil {
		return nil, ErrIntentNotFound
	}
	before, _, err := stateOf(prior)
	if err != nil {
		return nil, err
	}
	rec := intentRecord(ctx, ch, opDelete, id, audit.IntentChange(before, nil))
	if err := s.begin(ctx, []audit.Record{rec}); err != nil {
		return nil, err
	}
	err = notFound(s.store.DeleteIntent(ctx, id))
	s.finish(ctx, []audit.Record{rec}, err)
	if err != nil {
		return nil, err
	}
	return prior, nil
}

// write records own and the sibling disables i's write causes, makes the
// write, then the disables, and records each outcome. A store error is
// returned wrapped; ErrIntentNotFound as is.
func (s *Service) write(ctx context.Context, ch Change, i *Intent, own audit.Record, store func() error) error {
	siblings, err := s.enabledSiblings(ctx, i)
	if err != nil {
		return err
	}
	disables := make([]audit.Record, 0, len(siblings))
	for _, sib := range siblings {
		before, _, err := stateOf(sib)
		if err != nil {
			return err
		}
		after := *before
		after.Enabled = false
		disables = append(disables, intentRecord(ctx, ch, opDisable, sib.ID, audit.IntentChange(before, &after)))
	}
	if err := s.begin(ctx, append([]audit.Record{own}, disables...)); err != nil {
		return err
	}
	err = store()
	s.finish(ctx, []audit.Record{own}, err)
	if err != nil {
		s.finish(ctx, disables, err)
		if errors.Is(err, ErrIntentNotFound) {
			return err
		}
		return fmt.Errorf("firewall: write the intent: %w", err)
	}
	if len(siblings) == 0 {
		return nil
	}
	_, err = s.store.DisableOtherWANConfigs(ctx, i.ID)
	s.finish(ctx, disables, err)
	if err != nil {
		return fmt.Errorf("firewall: disable the other wan_configs: %w", err)
	}
	return nil
}

// enabledSiblings is every enabled wan_config other than i, when i is an
// enabled wan_config, and none otherwise.
func (s *Service) enabledSiblings(ctx context.Context, i *Intent) ([]*Intent, error) {
	if proto.FirewallIntentKind(i.Kind) != proto.IntentWANConfig || !i.Enabled {
		return nil, nil
	}
	all, err := s.store.ListIntents(ctx)
	if err != nil {
		return nil, fmt.Errorf("firewall: list the intents: %w", err)
	}
	var out []*Intent
	for _, in := range all {
		if in.ID != i.ID && in.Enabled && proto.FirewallIntentKind(in.Kind) == proto.IntentWANConfig {
			out = append(out, in)
		}
	}
	return out, nil
}

// begin writes each started record in turn. When one cannot be written, the
// ones already written get a failed outcome and the error wraps ErrUnrecorded.
func (s *Service) begin(ctx context.Context, recs []audit.Record) error {
	for n, rec := range recs {
		if err := s.history.Record(ctx, rec); err != nil {
			s.finish(ctx, recs[:n], err)
			return fmt.Errorf("%w: %w", ErrUnrecorded, err)
		}
	}
	return nil
}

// finish writes each started record's outcome: succeeded when err is nil,
// failed otherwise. An outcome that cannot be written is dropped; the
// Recorder has logged it (AR §4.4).
func (s *Service) finish(ctx context.Context, recs []audit.Record, err error) {
	ctx = context.WithoutCancel(ctx)
	for _, rec := range recs {
		out := rec
		out.ID, out.Follows, out.Detail = rec.ID[:len(rec.ID)-len(":started")]+":outcome", rec.ID, nil
		out.Outcome = audit.OutcomeSucceeded
		if err != nil {
			out.Outcome = audit.OutcomeFailed
		}
		_ = s.history.Record(ctx, out) // best effort; the Recorder logged a failure
	}
}

// intentRecord is the started record of op on intent id: under the request
// ctx carries when it carries one, else under ch.Ref. Its id is built from
// the source alone, so a retried write never doubles (AR §4.6).
func intentRecord(ctx context.Context, ch Change, op, id string, d audit.FirewallIntentDetail) audit.Record {
	rec := audit.Record{
		Class: audit.ClassFirewallIntent, Outcome: audit.OutcomeStarted, Actor: ch.Actor, Ref: ch.Ref,
		TargetKind: string(audit.ClassFirewallIntent), TargetID: id, Action: "firewall.intent." + op,
		Capability: string(authz.Firewall), Detail: d,
	}
	if req, ok := audit.RequestFrom(ctx); ok {
		rec.Via, rec.Source = req.Via, req.Source
		if req.Ref != "" {
			rec.Ref = req.Ref
		}
	}
	rec.ID = "fwi:" + rec.Ref + ":" + id + ":" + op + ":started"
	return rec
}

// stateOf is i as its history shows it, with the secret and its read-side
// marker taken out of the spec, and ["spec.secret"] when a secret was typed.
func stateOf(i *Intent) (*audit.IntentState, []string, error) {
	spec, secret, err := splitSecret(i.Kind, i.Spec)
	if err != nil {
		return nil, nil, fmt.Errorf("firewall: read the intent's spec: %w", err)
	}
	var typed []string
	if secret != "" {
		typed = []string{"spec." + secretField}
	}
	return &audit.IntentState{Kind: i.Kind, Name: i.Name, Enabled: i.Enabled, Spec: spec}, typed, nil
}

// notFound is err, with the store's no-rows answer as ErrIntentNotFound.
func notFound(err error) error {
	if errors.Is(err, sql.ErrNoRows) {
		return ErrIntentNotFound
	}
	return err
}
