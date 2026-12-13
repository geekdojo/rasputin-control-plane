package main

import (
	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/api/door/policy"
	"github.com/geekdojo/rasputin-control-plane/api/internal/auth"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/flows"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/pwpolicy"
)

// accountsPolicy is the SIGN-IN POLICY tab's rules
// (geekdojo/geekdojo-brain#1021), each read from the code that enforces
// it: the password policy as checker parsed it, the door's per-source
// waits, the identity service's per-account backstop, the console
// session's lifetime and the waiting cap. Since ADR-0013's 2026-11-30
// amendments a second step is required of nobody by role, and anyone may
// require it for their own account.
func accountsPolicy(checker *pwpolicy.Checker) accounts.SignInPolicy {
	pw := checker.Summary()
	free, minWait, maxWait := policy.SourceWaits()
	return accounts.SignInPolicy{
		SecondStep: accounts.SecondStepPolicy{RequiredForAll: false, PersonCanRequire: true},
		Password:   accounts.PasswordPolicy{Min: pw.Min, Max: pw.Max, NotUsername: pw.NotUsername, NotEmail: pw.NotEmail, DenyList: pw.DenyList},
		FailedSignIns: accounts.FailedSignInsPolicy{FreeFailures: free, MinWaitSeconds: int64(minWait.Seconds()),
			MaxWaitSeconds: int64(maxWait.Seconds()), AccountHoldAfter: flows.BackstopFailures()},
		NewAccounts:    accounts.NewAccountsPolicy{HomeNetworkOnly: true, MaxWaiting: accounts.WaitingCap},
		SessionSeconds: int64(auth.SessionLifetime.Seconds()),
	}
}
