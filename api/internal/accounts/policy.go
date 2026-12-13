package accounts

// The SIGN-IN POLICY tab's rules (geekdojo/geekdojo-brain#1021, ui.md
// §2.4): what the api and the identity service enforce, each number read
// from the code that enforces it in the composition root. Nothing here is
// a switch.

// SignInPolicy is the sign-in policy.
type SignInPolicy struct {
	SecondStep    SecondStepPolicy    `json:"secondStep"`
	Password      PasswordPolicy      `json:"password"`
	FailedSignIns FailedSignInsPolicy `json:"failedSignIns"`
	NewAccounts   NewAccountsPolicy   `json:"newAccounts"`
	// SessionSeconds is how long a Rasputin sign-in lasts.
	SessionSeconds int64 `json:"sessionSeconds"`
}

// SecondStepPolicy is who must use a second sign-in step: since ADR-0013's
// 2026-11-30 amendments, nobody by role, and anyone who requires it for
// their own account.
type SecondStepPolicy struct {
	RequiredForAll   bool `json:"requiredForAll"`
	PersonCanRequire bool `json:"personCanRequire"`
}

// PasswordPolicy is the password rules.
type PasswordPolicy struct {
	Min         int  `json:"min"`
	Max         int  `json:"max"`
	NotUsername bool `json:"notUsername"`
	NotEmail    bool `json:"notEmail"`
	DenyList    bool `json:"denyList"`
}

// FailedSignInsPolicy is the per-source waits and the per-account backstop.
type FailedSignInsPolicy struct {
	FreeFailures     int   `json:"freeFailures"`
	MinWaitSeconds   int64 `json:"minWaitSeconds"`
	MaxWaitSeconds   int64 `json:"maxWaitSeconds"`
	AccountHoldAfter int   `json:"accountHoldAfter"`
}

// NewAccountsPolicy is who can create an account, and how many may wait
// for access.
type NewAccountsPolicy struct {
	HomeNetworkOnly bool `json:"homeNetworkOnly"`
	MaxWaiting      int  `json:"maxWaiting"`
}
