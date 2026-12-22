package history

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/audit"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/events"
	"github.com/geekdojo/rasputin-control-plane/api/internal/profile"
)

// typeUpdateMethod is the one type a stored or changed credential records.
const typeUpdateMethod = "UPDATE_CREDENTIAL"

// userClasses maps each recorded user event type to its class.
// UPDATE_CREDENTIAL is password-changed for a password and credential-added
// for any other type.
var userClasses = map[string]audit.Class{
	"LOGIN":                              audit.ClassSignIn,
	"LOGIN_ERROR":                        audit.ClassSignInFailed,
	"LOGOUT":                             audit.ClassSignOut,
	"REGISTER":                           audit.ClassAccountCreated,
	typeUpdateMethod:                     audit.ClassMethodAdded,
	"REMOVE_CREDENTIAL":                  audit.ClassMethodRemoved,
	"REMOVE_TOTP":                        audit.ClassMethodRemoved,
	"USER_DISABLED_BY_TEMPORARY_LOCKOUT": audit.ClassAccountLocked,
	"USER_DISABLED_BY_PERMANENT_LOCKOUT": audit.ClassAccountLocked,
	"USER_SESSION_DELETED":               audit.ClassSessionEnded,
	"UPDATE_CREDENTIAL_ERROR":            audit.ClassMethodFailed,
}

// Skipped are the stored types that are never recorded: each is a copy of an
// UPDATE_CREDENTIAL stored for the same change (Keycloak 26.8.2's
// UpdatePassword, UpdateTotp and LoginActionsService).
var Skipped = []string{"UPDATE_PASSWORD", "UPDATE_TOTP", "RESET_PASSWORD"}

// Mapped reports whether a user event of type t is recorded.
func Mapped(t string) bool {
	_, ok := userClasses[t]
	return ok
}

// maxPath bounds an identity-change's detail path, well inside the detail's
// 1 KiB.
const maxPath = 512

// Recorder writes one audit record (*audit.Recorder).
type Recorder interface {
	Record(ctx context.Context, r audit.Record) error
}

// WriteMatcher finds the api write that made an admin event (*Writes).
type WriteMatcher interface {
	Match(resourcePath string, at time.Time) (Write, bool)
}

// SinkDeps are the Sink's collaborators. NewSink refuses a nil one.
type SinkDeps struct {
	Recorder Recorder
	Writes   WriteMatcher
}

// Sink is the drain's record sink (events.RecordSink).
type Sink struct{ d SinkDeps }

// NewSink checks d. It does no I/O.
func NewSink(d SinkDeps) (*Sink, error) {
	switch {
	case d.Recorder == nil:
		return nil, errors.New("history: NewSink: the recorder is nil")
	case d.Writes == nil:
		return nil, errors.New("history: NewSink: the writes are nil")
	}
	return &Sink{d: d}, nil
}

// RecordUser records e as its class, or nothing for a type not recorded.
func (s *Sink) RecordUser(ctx context.Context, e events.UserEvent) error {
	class, ok := userClasses[e.Type]
	if !ok {
		return nil
	}
	if e.Type == typeUpdateMethod && e.CredentialType == "password" {
		class = audit.ClassPasswordChanged
	}
	out := audit.OutcomeSucceeded
	if class == audit.ClassSignInFailed || class == audit.ClassMethodFailed {
		out = audit.OutcomeFailed
	}
	var d audit.Detail
	if sd := (audit.SignInDetail{CredentialType: profile.KindOf[e.CredentialType], Error: e.Error}); sd != (audit.SignInDetail{}) {
		d = sd
	}
	return s.record(ctx, audit.Record{
		ID: "kc:user:" + e.ID, Class: class, Outcome: out, At: e.Time, Actor: e.UserID, Subject: e.UserID,
		Via: e.ClientID, Source: e.IP, Detail: d,
	})
}

// RecordAdmin records e as an identity-change: joined to the Job or route
// whose write made it, the api's own when the api made it outside both, and
// unattributed (no actor, the actions budget) when the api did not make it.
func (s *Sink) RecordAdmin(ctx context.Context, e events.AdminEvent) error {
	r := audit.Record{
		ID: "kc:admin:" + e.ID, Class: audit.ClassIdentityChange, Outcome: audit.OutcomeSucceeded, At: e.Time,
		Action: e.ResourceType + "." + e.OperationType,
	}
	if e.ResourcePath != "" {
		p := e.ResourcePath
		if len(p) > maxPath {
			p = p[:maxPath]
		}
		r.Detail = audit.AdminDetail{Path: p}
	}
	if id, _, ok := events.UserPath(e.ResourcePath); ok {
		r.Subject, r.TargetKind, r.TargetID = id, "account", id
	}
	w, ok := s.d.Writes.Match(e.ResourcePath, e.Time)
	switch {
	case !ok:
		r.Capability = audit.CapabilityIdentityService
	case w.Kind == KindJob:
		r.Actor, r.Ref, r.Join, r.Capability = audit.ActorSystem, w.Ref, w.Ref, audit.CapabilityIdentityService
	case w.Kind == KindRoute:
		r.Actor, r.Ref, r.Join = audit.ActorSystem, w.Ref, w.Ref
	default:
		r.Actor = audit.ActorSystem
	}
	return s.record(ctx, r)
}

// record writes r. A record the Recorder refuses as built was logged there
// and is dropped, so one bad event cannot hold the drain; one it could not
// write stops the pass.
func (s *Sink) record(ctx context.Context, r audit.Record) error {
	err := s.d.Recorder.Record(ctx, r)
	switch {
	case err == nil, errors.Is(err, audit.ErrInvalid):
		return nil
	}
	return fmt.Errorf("history: %w", err)
}
