package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/flows"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/pwpolicy"
)

// TC-1021-12: every field of the policy the wiring builds is its source's:
// the realm's password policy as the checker parsed it (15 to 128, not the
// username, not the email, the deny list on), the door's three free
// failures and 60 to 900 second waits, the 100-failure backstop, the
// seven-day session and the waiting cap of 20; a second step is required of
// nobody and anyone can require it for their own account.
func TestAccountsPolicy_TC1021_12_FromSources(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, flows.DenylistFile), []byte("password\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	checker, err := pwpolicy.New(dir, flows.PasswordPolicy)
	if err != nil {
		t.Fatal(err)
	}
	want := accounts.SignInPolicy{
		SecondStep:     accounts.SecondStepPolicy{RequiredForAll: false, PersonCanRequire: true},
		Password:       accounts.PasswordPolicy{Min: 15, Max: 128, NotUsername: true, NotEmail: true, DenyList: true},
		FailedSignIns:  accounts.FailedSignInsPolicy{FreeFailures: 3, MinWaitSeconds: 60, MaxWaitSeconds: 900, AccountHoldAfter: 100},
		NewAccounts:    accounts.NewAccountsPolicy{HomeNetworkOnly: true, MaxWaiting: 20},
		SessionSeconds: 7 * 24 * 60 * 60,
	}
	if got := accountsPolicy(checker); got != want {
		t.Errorf("accountsPolicy = %+v\nwant %+v", got, want)
	}
}
