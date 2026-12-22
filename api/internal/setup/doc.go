// Package setup hosts the first-run wizard's backend. The wizard is the
// operator's "first hour" experience — the administrator account, naming
// the installation, the deployment mode, the console root password, PKI
// trust verification.
//
// Design choice: **the wizard's step state is derived, not stored.** Each
// step's "done" status is computed by looking at the relevant subsystem
// (is first run over? is a console root password set? PKI has a trust root?).
// This makes the wizard idempotent and re-runnable. The operator can
// revisit /setup any time and see the current state.
//
// The only stored state is:
//   - `install_name` (operator-chosen label for this Rasputin instance)
//   - `wizard_completed_at` (set when the operator clicks Finish; gates
//     the "Finish setup" banner on other pages)
//   - `install_report` (the first-install report prompt: "pending" from the
//     first Finish until an administrator reports or skips; see
//     installreport.go)
//
// All live in a small key/value `settings` table; this package owns it.
package setup
