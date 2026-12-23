// Package logoutrelay relays the identity service's back-channel logout to
// the apps that sign people in with their Rasputin account
// (geekdojo/geekdojo-brain#1029, Identity 7.5; app-sso.md §7.2; register rows
// C74, C120).
//
// When a person's identity session ends, the identity service posts a signed
// logout token for each app client to https://127.0.0.1/api/identity/
// backchannel/app-<id>. The layers (ARCH-BL):
//
//   - Handler is the endpoint: loopback peers only, a known declaring app,
//     one logout token; it hands the token to the Relay.
//   - Relay verifies the token for the path's client and submits one
//     app.backchannel_logout system job per token, whose spec holds only the
//     app id. The token itself waits in memory beside the job (accounts.Held)
//     and is revealed once, by the job's one step, into the redacting bus
//     command to the agent on the app's node.
//   - Register, Recording and AppsHook tell the revocation that ended the
//     sessions which apps were told and what each made of it: Recording
//     opens the person's entry before each session end, the relay attributes
//     its job to it, and the hook waits on each relay's terminal fact.
//
// No token, sub or sid is ever logged, put in an error, a spec, a step
// result, a job event or an alert.
package logoutrelay
