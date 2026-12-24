package accounts

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
)

// Acknowledgements (geekdojo/geekdojo-brain#1020; ui.md §2.2): a
// destructive account change first answers a consequence sentence and a
// token bound to the account's state, and runs only when the request
// carries that token back. A confirmation that exists only in the UI is
// not a control (auth-methodology am:244), so every person-facing path asks
// Acks: POST /api/accounts/jobs, single or batched (Requests), and the
// password reset's route. POST /api/jobs refuses these kinds outright.

// acknowledgedKinds always need an acknowledgement; delete_group needs one
// while the group has members (confirmGroup, geekdojo/geekdojo-brain#1021).
// set_group_apps needs one when it adds an app to a group carrying a
// privileged role (confirmGroupApps, geekdojo/geekdojo-brain#1196).
var acknowledgedKinds = []string{KindRevokeAccess, KindDisable, KindDelete, KindDecline, KindSetEmail, KindRemoveSecondSteps, ResetKind,
	KindDeleteGroup, KindRemoveCredential, KindSetGroupApps, KindRemoveMeshDevice}

// loweringKinds need one when the change lowers the account's access.
var loweringKinds = []string{KindSetRoles, KindGrantAccess}

// Acknowledged reports whether kind can need an acknowledgement on some
// path: the kinds that always do, and the grants, which do when they lower
// access on the facts read at the time.
func Acknowledged(kind string) bool {
	return slices.Contains(acknowledgedKinds, kind) || slices.Contains(loweringKinds, kind)
}

// Confirmation is what an acknowledged change answers before it runs: the
// consequence sentence and the token the confirmed request carries back.
type Confirmation struct {
	Sentence string
	Token    string
}

// AcksDeps are an Acks' collaborators.
type AcksDeps struct {
	// Facts reads the target's state (RoleAccounts).
	Facts FactsReader
	// Apps names the apps that keep their own session (NoAppSignIns).
	Apps AppSignIns
	// Groups reads a group's members, for deleting a group
	// (geekdojo/geekdojo-brain#1021). Optional: nil makes every
	// delete_group an error wrapping ErrIdentityUnavailable, never "no
	// confirmation needed".
	Groups GroupMembersReader
	// GroupRoles reads a group's console roles and GroupAppRows the apps
	// each group lists, for adding an app to a group
	// (geekdojo/geekdojo-brain#1196). Optional: nil makes every
	// set_group_apps that adds an app an error wrapping
	// ErrIdentityUnavailable, never "no confirmation needed".
	GroupRoles   GroupRolesReader
	GroupAppRows GroupAppReader
	// Roles is the current role table, through which set_roles' lowering is
	// judged (geekdojo/geekdojo-brain#1287). Optional: nil reads the
	// built-in roles only, as For does over no table.
	Roles authz.RoleTables
}

// Acks decides the acknowledgements.
type Acks struct{ d AcksDeps }

// NewAcks checks d and returns Acks. It refuses a nil Facts or Apps, and
// does no I/O.
func NewAcks(d AcksDeps) (*Acks, error) {
	if d.Facts == nil || d.Apps == nil {
		return nil, errors.New("accounts: NewAcks: a collaborator is nil")
	}
	return &Acks{d: d}, nil
}

// ackSpec is the part of a change's spec Acks reads.
type ackSpec struct {
	AccountID string    `json:"accountId"`
	Roles     *[]string `json:"roles"`
	Level     *string   `json:"level"`
	// CredentialID is remove_credential's: its token is bound to the one
	// credential (geekdojo/geekdojo-brain#319).
	CredentialID string `json:"credentialId"`
	// DeviceID is remove_mesh_device's: its token is bound to the one device
	// (geekdojo/geekdojo-brain#1036).
	DeviceID string `json:"deviceId"`
}

// Confirm decides kind's change with spec, the change's JSON spec, given
// the token the request carried ("" for none). It answers nil when the
// change needs no acknowledgement or token is the account's current one,
// and a Confirmation otherwise. A facts read that fails is an error wrapping
// ErrIdentityUnavailable, never "not lowering" (ERR-CLOSED, F-1020-07). An
// account that does not exist needs none: the change's own checks refuse
// it.
func (a *Acks) Confirm(ctx context.Context, kind string, spec []byte, token string) (*Confirmation, error) {
	if !Acknowledged(kind) {
		return nil, nil
	}
	switch kind {
	case KindDeleteGroup:
		return a.confirmGroup(ctx, spec, token)
	case KindSetGroupApps:
		return a.confirmGroupApps(ctx, spec, token)
	}
	var s ackSpec
	if err := json.Unmarshal(spec, &s); err != nil {
		return nil, fmt.Errorf("accounts: acknowledgement: the spec: %w", err)
	}
	f, err := a.d.Facts.Facts(ctx, s.AccountID)
	switch {
	case errors.Is(err, authz.ErrNoAccount):
		return nil, nil
	case err != nil:
		return nil, fmt.Errorf("%w: acknowledgement: %w", ErrIdentityUnavailable, err)
	}
	switch {
	case kind == KindSetRoles && (s.Roles == nil || a.table().Covers(*s.Roles, f.Roles)):
		return nil, nil
	case kind == KindGrantAccess && (s.Level == nil || appRankOf(*s.Level) >= appRankOf(f.AppRole)):
		return nil, nil
	}
	// The one thing the change names. Only remove_mesh_device names a
	// device, so no other kind's token reads deviceId.
	named := s.CredentialID
	if kind == KindRemoveMeshDevice {
		named = s.DeviceID
	}
	want := factsToken(kind, f, named)
	if token != "" && subtle.ConstantTimeCompare([]byte(token), []byte(want)) == 1 {
		return nil, nil
	}
	sentence, err := a.sentence(ctx, kind)
	if err != nil {
		return nil, err
	}
	return &Confirmation{Sentence: sentence, Token: want}, nil
}

// factsToken is kind's token over the account's state: it changes when the
// sign-in name, the enabled state, the console roles or the app access do,
// and, for a change naming one credential, when the credential does
// (credentialID, "" for none).
func factsToken(kind string, f authz.AccountFacts, credentialID string) string {
	roles := slices.Clone(f.Roles)
	slices.Sort(roles)
	parts := []string{kind, f.Sub, f.Username, strconv.FormatBool(f.Enabled), strings.Join(roles, ","), f.AppRole}
	if credentialID != "" {
		parts = append(parts, credentialID)
	}
	return stateToken(parts...)
}

// stateToken is a confirmation token: the SHA-256 hex digest of parts, one
// per line. The repair reset's (repairToken) and a batch's (over each
// change's token, in order) are made the same way.
func stateToken(parts ...string) string {
	sum := sha256.Sum256([]byte(strings.Join(parts, "\n")))
	return hex.EncodeToString(sum[:])
}

// table is the role table now, nil (the built-in roles only) when no Roles
// is wired. A set_roles lowers access when the operations of its roles
// don't cover those of the roles held now: a set comparison, which for one
// built-in role against another is the old rank's answer, since the
// built-in roles nest.
func (a *Acks) table() *authz.RoleTable {
	if a.d.Roles == nil {
		return nil
	}
	return a.d.Roles.Current()
}

// appRankOf is an app access level's rank, 0 for none or unknown.
func appRankOf(level string) int {
	r, _ := appRank(AppLevel(level))
	return r
}

// The consequence sentences (ui.md §2.2).
const (
	sentenceRevokeAccess = "This removes the person's access to apps and devices and ends their Rasputin sessions."
	sentenceDisable      = "This turns the account off and ends the person's Rasputin sessions."
	sentenceDelete       = "This deletes the account and ends the person's Rasputin sessions. Their data inside apps stays in those apps."
	sentenceDecline      = "This declines the sign-up and deletes the account."
	sentenceSetEmail     = "Apps link accounts by email. Check this person's app accounts first."
	sentenceRemoveSteps  = "This removes the account's passkeys, security keys, authenticator apps and recovery codes."
	sentenceReset        = "This replaces the person's password, so the old one stops working."
	sentenceLowerRole    = "This lowers the person's Rasputin role, so they lose what the higher role allowed."
	sentenceLowerApps    = "This lowers the person's access to apps and devices from administrator to user."
	// sentenceRemoveCredential is Profile's REMOVE (geekdojo/geekdojo-brain#319).
	sentenceRemoveCredential = "This sign-in method will be removed. You'll sign in again first, and it's removed when you do."
	// sentenceRemoveMeshDevice is a device's REMOVE (geekdojo/geekdojo-brain#1036).
	sentenceRemoveMeshDevice = "This removes the device from the private network. To use it there again, sign in on it again."
)

var sentences = map[string]string{
	KindRevokeAccess: sentenceRevokeAccess, KindDisable: sentenceDisable, KindDelete: sentenceDelete, KindDecline: sentenceDecline,
	KindSetEmail: sentenceSetEmail, KindRemoveSecondSteps: sentenceRemoveSteps, ResetKind: sentenceReset,
	KindSetRoles: sentenceLowerRole, KindGrantAccess: sentenceLowerApps, KindRemoveCredential: sentenceRemoveCredential,
	KindRemoveMeshDevice: sentenceRemoveMeshDevice,
}

// sessionKinds are the changes whose sentence names the apps that keep
// their own session (C4).
var sessionKinds = []string{KindRevokeAccess, KindDisable, KindDelete}

// sentence is kind's consequence sentence. A failed read of the apps is an
// error wrapping ErrIdentityUnavailable.
func (a *Acks) sentence(ctx context.Context, kind string) (string, error) {
	s := sentences[kind]
	if !slices.Contains(sessionKinds, kind) {
		return s, nil
	}
	apps, err := a.d.Apps.KeepSessions(ctx)
	if err != nil {
		return "", fmt.Errorf("%w: acknowledgement: the apps: %w", ErrIdentityUnavailable, err)
	}
	if len(apps) == 0 {
		return s, nil
	}
	verb := "keeps its"
	if len(apps) > 1 {
		verb = "keep their"
	}
	return s + " " + JoinNames(apps) + " " + verb + " own session until it ends there.", nil
}

// JoinNames is names as an English list: "A", "A and B", "A, B and C".
func JoinNames(names []string) string {
	switch len(names) {
	case 0:
		return ""
	case 1:
		return names[0]
	}
	return strings.Join(names[:len(names)-1], ", ") + " and " + names[len(names)-1]
}
