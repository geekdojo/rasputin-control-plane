package accounts

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
)

// mapFacts is a FactsReader over a map, or a read that fails.
type mapFacts struct {
	m   map[string]authz.AccountFacts
	err error
}

func (f *mapFacts) Facts(_ context.Context, sub string) (authz.AccountFacts, error) {
	if f.err != nil {
		return authz.AccountFacts{}, f.err
	}
	x, ok := f.m[sub]
	if !ok {
		return authz.AccountFacts{}, authz.ErrNoAccount
	}
	return x, nil
}

// someApps keeps sessions for the named apps.
type someApps struct {
	names []string
	err   error
}

func (a someApps) KeepSessions(context.Context) ([]string, error)       { return a.names, a.err }
func (a someApps) NeedConfirmedEmail(context.Context) ([]string, error) { return a.names, a.err }

func newAcksFor(t *testing.T, f *mapFacts, apps AppSignIns) *Acks {
	t.Helper()
	a, err := NewAcks(AcksDeps{Facts: f, Apps: apps})
	if err != nil {
		t.Fatal(err)
	}
	return a
}

const ackTarget = "t-sub"

func adminFacts() authz.AccountFacts {
	return authz.AccountFacts{Sub: ackTarget, Username: "maya", Roles: []string{"admin"}, Enabled: true, AppRole: "admin"}
}

// TC-1020-10: which kinds need an acknowledgement, and the token binds to
// the account's state.
func TestAcks_TC1020_10_KindsAndToken(t *testing.T) {
	f := &mapFacts{m: map[string]authz.AccountFacts{ackTarget: adminFacts()}}
	a := newAcksFor(t, f, NoAppSignIns{})
	acct := []byte(`{"accountId":"` + ackTarget + `"}`)
	for _, k := range []string{KindRevokeAccess, KindDisable, KindDelete, KindDecline, KindSetEmail, KindRemoveSecondSteps, ResetKind} {
		c, err := a.Confirm(t.Context(), k, acct, "")
		if err != nil || c == nil || c.Sentence == "" || len(c.Token) != 64 {
			t.Errorf("%s: %+v, %v, want a Confirmation", k, c, err)
		}
	}
	for _, c := range []struct {
		name, kind, spec string
		confirm          bool
	}{
		{"admin to viewer", KindSetRoles, `"roles":["viewer"]`, true},
		{"admin to none", KindSetRoles, `"roles":[]`, true},
		{"admin to admin", KindSetRoles, `"roles":["admin"]`, false},
		{"app admin to user", KindGrantAccess, `"level":"user"`, true},
		{"app admin to admin", KindGrantAccess, `"level":"admin"`, false},
	} {
		got, err := a.Confirm(t.Context(), c.kind, []byte(`{"accountId":"`+ackTarget+`",`+c.spec+`}`), "")
		if err != nil || (got != nil) != c.confirm {
			t.Errorf("%s: %+v, %v, want confirm %v", c.name, got, err, c.confirm)
		}
	}
	// Raising changes don't confirm.
	f.m[ackTarget] = authz.AccountFacts{Sub: ackTarget, Username: "maya", Roles: []string{"viewer"}, Enabled: true, AppRole: "user"}
	for _, spec := range []string{`"roles":["operator"]`, `"roles":["viewer"]`} {
		if got, err := a.Confirm(t.Context(), KindSetRoles, []byte(`{"accountId":"`+ackTarget+`",`+spec+`}`), ""); err != nil || got != nil {
			t.Errorf("set_roles %s: %+v, %v, want none", spec, got, err)
		}
	}
	if got, err := a.Confirm(t.Context(), KindGrantAccess, []byte(`{"accountId":"`+ackTarget+`","level":"admin"}`), ""); err != nil || got != nil {
		t.Errorf("a raising grant_access: %+v, %v", got, err)
	}
	for _, k := range []string{KindRevokeAccess, KindDisable, KindDelete, KindDecline, KindSetEmail, KindRemoveSecondSteps, ResetKind, KindSetRoles, KindGrantAccess} {
		if !Acknowledged(k) {
			t.Errorf("Acknowledged(%s) = false", k)
		}
	}
	for _, k := range []string{KindRenameCredential, KindEnable, KindUnlock} {
		if Acknowledged(k) {
			t.Errorf("Acknowledged(%s) = true", k)
		}
		if got, err := a.Confirm(t.Context(), k, acct, ""); err != nil || got != nil {
			t.Errorf("%s confirmed: %+v, %v", k, got, err)
		}
	}
	// The token: identical for unchanged state, different when any bound
	// fact changes, and the matching token passes.
	f.m[ackTarget] = adminFacts()
	first, _ := a.Confirm(t.Context(), KindDelete, acct, "")
	again, _ := a.Confirm(t.Context(), KindDelete, acct, "")
	if first.Token != again.Token {
		t.Error("the token changed with the state unchanged")
	}
	if got, err := a.Confirm(t.Context(), KindDelete, acct, first.Token); err != nil || got != nil {
		t.Errorf("the matching token: %+v, %v", got, err)
	}
	if got, _ := a.Confirm(t.Context(), KindDelete, acct, "wrong"); got == nil || got.Token != first.Token {
		t.Errorf("a wrong token: %+v", got)
	}
	for name, change := range map[string]func(*authz.AccountFacts){
		"enabled":  func(x *authz.AccountFacts) { x.Enabled = false },
		"role":     func(x *authz.AccountFacts) { x.Roles = []string{"viewer"} },
		"app role": func(x *authz.AccountFacts) { x.AppRole = "user" },
		"username": func(x *authz.AccountFacts) { x.Username = "maya2" },
	} {
		x := adminFacts()
		change(&x)
		f.m[ackTarget] = x
		got, _ := a.Confirm(t.Context(), KindDelete, acct, first.Token)
		if got == nil || got.Token == first.Token {
			t.Errorf("%s changed and the old token still passes: %+v", name, got)
		}
	}
	f.m[ackTarget] = adminFacts()
	c, _ := a.Confirm(t.Context(), KindSetEmail, acct, "")
	if !strings.Contains(c.Sentence, "Apps link accounts by email. Check this person's app accounts first.") {
		t.Errorf("set_email's sentence: %q", c.Sentence)
	}
	c, _ = a.Confirm(t.Context(), KindDelete, acct, "")
	if strings.Contains(c.Sentence, "own session") {
		t.Errorf("with no app declaring sign-in, the sentence names a session: %q", c.Sentence)
	}
	// An account that does not exist needs none: its own checks refuse it.
	if got, err := a.Confirm(t.Context(), KindDelete, []byte(`{"accountId":"gone"}`), ""); err != nil || got != nil {
		t.Errorf("a missing account: %+v, %v", got, err)
	}
}

// TC-1020-03 (the service's part): the session-ending sentences name the
// apps that keep their own session, and DELETE's says app data stays.
func TestAcks_TC1020_03_NamesTheApps(t *testing.T) {
	f := &mapFacts{m: map[string]authz.AccountFacts{ackTarget: adminFacts()}}
	a := newAcksFor(t, f, someApps{names: []string{"Immich", "Mealie"}})
	acct := []byte(`{"accountId":"` + ackTarget + `"}`)
	c, err := a.Confirm(t.Context(), KindDelete, acct, "")
	if err != nil || !strings.Contains(c.Sentence, "Immich and Mealie keep their own session") ||
		!strings.Contains(c.Sentence, "Their data inside apps stays in those apps.") {
		t.Errorf("delete: %+v, %v", c, err)
	}
	for _, k := range []string{KindRevokeAccess, KindDisable} {
		if c, _ := a.Confirm(t.Context(), k, acct, ""); !strings.Contains(c.Sentence, "Immich and Mealie") {
			t.Errorf("%s: %q", k, c.Sentence)
		}
	}
	if c, _ := a.Confirm(t.Context(), KindSetEmail, acct, ""); strings.Contains(c.Sentence, "Immich") {
		t.Errorf("set_email names the apps: %q", c.Sentence)
	}
	one := newAcksFor(t, f, someApps{names: []string{"Immich"}})
	if c, _ := one.Confirm(t.Context(), KindDisable, acct, ""); !strings.Contains(c.Sentence, "Immich keeps its own session") {
		t.Errorf("one app: %q", c.Sentence)
	}
	if got := JoinNames([]string{"A", "B", "C"}); got != "A, B and C" {
		t.Errorf("JoinNames = %q", got)
	}
	if JoinNames(nil) != "" {
		t.Error("JoinNames(nil) is not empty")
	}
}

// TC-1020-12 (the service's part): a facts read that fails, or an apps
// read that fails, is an error wrapping ErrIdentityUnavailable, never "not
// lowering".
func TestAcks_TC1020_12_FailsClosed(t *testing.T) {
	f := &mapFacts{err: errors.New("down")}
	a := newAcksFor(t, f, NoAppSignIns{})
	for _, c := range []struct{ kind, spec string }{
		{KindSetRoles, `{"accountId":"x","roles":["viewer"]}`},
		{KindGrantAccess, `{"accountId":"x","level":"user"}`},
		{ResetKind, `{"accountId":"x"}`},
	} {
		got, err := a.Confirm(t.Context(), c.kind, []byte(c.spec), "")
		if !errors.Is(err, ErrIdentityUnavailable) || got != nil {
			t.Errorf("%s: %+v, %v", c.kind, got, err)
		}
	}
	f.err = nil
	f.m = map[string]authz.AccountFacts{ackTarget: adminFacts()}
	b := newAcksFor(t, f, someApps{err: errors.New("down")})
	if _, err := b.Confirm(t.Context(), KindDelete, []byte(`{"accountId":"`+ackTarget+`"}`), ""); !errors.Is(err, ErrIdentityUnavailable) {
		t.Errorf("an apps read that fails: %v", err)
	}
	if _, err := a.Confirm(t.Context(), KindDelete, []byte(`{`), ""); err == nil {
		t.Error("a malformed spec was accepted")
	}
	if _, err := NewAcks(AcksDeps{}); err == nil {
		t.Error("NewAcks accepted no collaborators")
	}
}

// TC-319-15: remove_credential is acknowledged with Profile's sentence, and
// its token is bound to its credential: X's token sent to remove Y, or sent
// after the account's facts change, answers a new confirmation; X's token for
// X with nothing changed passes.
func TestAcks_TC319_15_RemoveCredentialToken(t *testing.T) {
	f := &mapFacts{m: map[string]authz.AccountFacts{ackTarget: adminFacts()}}
	a := newAcksFor(t, f, NoAppSignIns{})
	spec := func(id string) []byte {
		return []byte(`{"accountId":"` + ackTarget + `","credentialId":"` + id + `"}`)
	}
	if !Acknowledged(KindRemoveCredential) {
		t.Fatal("remove_credential is not acknowledged")
	}
	x, err := a.Confirm(t.Context(), KindRemoveCredential, spec("X"), "")
	if err != nil || x == nil || len(x.Token) != 64 ||
		x.Sentence != "This sign-in method will be removed. You'll sign in again first, and it's removed when you do." {
		t.Fatalf("X: %+v, %v", x, err)
	}
	if got, err := a.Confirm(t.Context(), KindRemoveCredential, spec("X"), x.Token); err != nil || got != nil {
		t.Errorf("X's token for X: %+v, %v, want it to pass", got, err)
	}
	y, err := a.Confirm(t.Context(), KindRemoveCredential, spec("Y"), x.Token)
	if err != nil || y == nil || y.Token == x.Token {
		t.Errorf("X's token for Y: %+v, %v, want a new confirmation", y, err)
	}
	changed := adminFacts()
	changed.Enabled = false
	f.m[ackTarget] = changed
	if got, err := a.Confirm(t.Context(), KindRemoveCredential, spec("X"), x.Token); err != nil || got == nil || got.Token == x.Token {
		t.Errorf("X's token after the facts changed: %+v, %v, want a new confirmation", got, err)
	}
}

// The confirmation of remove_second_steps says what the change does: the
// second steps go and the recovery codes stay (TC-994-02).
func TestAcks_RemoveSecondStepsSentence(t *testing.T) {
	const want = "This removes the account's passkeys, security keys and authenticator apps. Its recovery codes are kept."
	got, err := (&Acks{}).sentence(t.Context(), KindRemoveSecondSteps)
	if err != nil || got != want {
		t.Errorf("the sentence = %q, %v; want %q", got, err, want)
	}
}
