package flows

// BackstopFailures is how many failed sign-ins hold an account, the
// identity service's backstop behind the per-source waits (realm.go). The
// Accounts page's SIGN-IN POLICY tab states it
// (geekdojo/geekdojo-brain#1021).
func BackstopFailures() int { return failureFactor }
