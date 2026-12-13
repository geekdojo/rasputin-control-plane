package policy

import "time"

// SourceWaits is the per-source guessing bounds the throttle enforces
// (throttle.go): how many failed sign-ins a source makes before it waits,
// and its shortest and longest wait. The Accounts page's SIGN-IN POLICY tab
// states them (geekdojo/geekdojo-brain#1021).
func SourceWaits() (freeFailures int, minWait, maxWait time.Duration) {
	return guessFreeFailures, sourceWaitMinLifetime, sourceWaitMaxLifetime
}
