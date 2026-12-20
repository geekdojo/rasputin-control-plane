package identitytest

// This file is test-only, so the table and its check are compiled only into
// the package's tests. CI-R1 to CI-R12 (radius.md §14, geekdojo/geekdojo-brain#1041): network
// sign-in's CI cases, written before the server is configured. Each is
// pending: it must fail today for its written reason, want, and
// checkPending enforces that. A pending case that passes fails ("remove the
// mark"), and so does one that fails for any other reason. The item that
// owns a case rewrites its body and removes its mark when its code lands.
// CI-R13 lands with Identity 9.3 (geekdojo/geekdojo-brain#1044) and CI-R14
// with Identity 9.7 (geekdojo/geekdojo-brain#1048).

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/proto"
)

// RunCIRCases runs ciRCases against rig as parallel subtests, each through
// checkPending. The functional test (radius_functional_test.go, in the
// external test package so it shares the package's TestMain) calls it after
// rig.ProveDelivery.
func RunCIRCases(t *testing.T, rig *RadiusRig) {
	t.Helper()
	for _, c := range ciRCases {
		t.Run(c.id, func(t *testing.T) {
			t.Parallel()
			checkPending(t, t.Context(), c, rig)
		})
	}
}

// The owners, from each issue's own CI-R list.
const (
	ownerIdentity91 = "geekdojo/geekdojo-brain#1042" // Identity 9.1
	ownerIdentity92 = "geekdojo/geekdojo-brain#1043" // Identity 9.2
	ownerIdentity94 = "geekdojo/geekdojo-brain#1045" // Identity 9.4
	ownerIdentity95 = "geekdojo/geekdojo-brain#1046" // Identity 9.5
)

// errNoRadiusPurpose is CI-R11's reason while the node listener knows no
// radius key purpose (proto/nodekeys.go; Identity 9.2 adds it).
var errNoRadiusPurpose = errors.New("there is no radius node key purpose yet (proto.ValidNodeKeyPurpose)")

// radiusPurpose is the purpose Identity 9.2 adds.
const radiusPurpose = proto.NodeKeyPurpose("radius")

// ciRCase is one CI-R case.
type ciRCase struct {
	id      string
	proves  string // radius.md §14
	owner   string // the issue that turns it green
	pending bool
	want    error // the reason a pending case fails today
	body    func(ctx context.Context, r *RadiusRig) error
}

// pendingTB is the slice of testing.TB checkPending uses.
type pendingTB interface {
	Helper()
	Logf(format string, args ...any)
	Errorf(format string, args ...any)
}

// checkPending runs c's body and judges it. A pending case passes only when
// the body's error wraps c.want.
func checkPending(tb pendingTB, ctx context.Context, c ciRCase, r *RadiusRig) {
	tb.Helper()
	err := c.body(ctx, r)
	switch {
	case !c.pending:
		if err != nil {
			tb.Errorf("%s: %v", c.id, err)
		}
	case err == nil:
		tb.Errorf("%s passes but is still marked pending (owner %s): remove the mark", c.id, c.owner)
	case errors.Is(err, c.want):
		tb.Logf("%s pending (owner %s): fails today for its written reason, %v: %v", c.id, c.owner, c.want, err)
	default:
		tb.Errorf("%s is pending on %q (owner %s) but failed for another reason: %v", c.id, c.want, c.owner, err)
	}
}

// The probes' configurations and requests. Every secret and password is
// synthetic.
const (
	nasSecret = "identitytest-nas-secret"

	tlsConf = `network={
	key_mgmt=WPA-EAP
	eap=TLS
	identity="identitytest-device"
}
`
	ttlsConf = `network={
	key_mgmt=WPA-EAP
	eap=TTLS
	identity="identitytest-user"
	anonymous_identity="anonymous"
	password="identitytest-network-password"
	phase2="auth=PAP"
}
`
)

func papRequest(user, password string, extra ...string) RadiusRequest {
	return RadiusRequest{Code: "auth", Secret: nasSecret, Attrs: append([]string{
		`User-Name = "` + user + `"`, `User-Password = "` + password + `"`,
	}, extra...)}
}

// radclientBody sends req from a sibling container; an answer is nil.
func radclientBody(what string, req RadiusRequest) func(context.Context, *RadiusRig) error {
	return func(ctx context.Context, r *RadiusRig) error {
		if _, err := r.Radclient(ctx, req); err != nil {
			return fmt.Errorf("%s: %w", what, err)
		}
		return nil
	}
}

// eapolBody runs eapol_test; only SUCCESS is nil.
func eapolBody(what string, run EapolRun) func(context.Context, *RadiusRig) error {
	return func(ctx context.Context, r *RadiusRig) error {
		v, err := r.EapolTest(ctx, run)
		if err != nil {
			return fmt.Errorf("%s: %w", what, err)
		}
		if v != EapolSuccess {
			return fmt.Errorf("%s: eapol_test reported FAILURE", what)
		}
		return nil
	}
}

// ciR11Body is CI-R11 while the purpose is missing: once
// proto.ValidNodeKeyPurpose knows radius, it returns another error, so the
// row fails until Identity 9.2 writes the case and removes its mark.
func ciR11Body(_ context.Context, r *RadiusRig) error {
	valid := r.validPurpose
	if valid == nil {
		valid = proto.ValidNodeKeyPurpose
	}
	if !valid(radiusPurpose) {
		return errNoRadiusPurpose
	}
	return errors.New("the radius node key purpose exists, so the node listener's refusals can be tested: write CI-R11 and remove its mark")
}

// ciRCases is CI-R1 to CI-R12. Every probe but the loopback one comes from
// a source the stock server does not know, so today the server ignores it.
var ciRCases = []ciRCase{
	{
		id:     "CI-R1",
		proves: "PAP: the Standard attributes per level; one identical Reject for a wrong password, a disabled account, no grant, an unknown user and PAP from an access-only device",
		owner:  ownerIdentity92, pending: true, want: ErrNoReply,
		body: radclientBody("a registered device's PAP request", papRequest("identitytest-user", "identitytest-network-password")),
	},
	{
		id:     "CI-R2",
		proves: "no Message-Authenticator → no reply; an unregistered source → no reply, counted",
		owner:  ownerIdentity91, pending: true, want: ErrNoReply,
		body: radclientBody("the positive twin, a registered device's request is answered", papRequest("identitytest-user", "identitytest-network-password")),
	},
	{
		id:     "CI-R3",
		proves: "the api or Keycloak stopped → no reply, never Accept or Reject",
		owner:  ownerIdentity92, pending: true, want: ErrNoReply,
		body: radclientBody("the positive twin, a registered device's request is answered", papRequest("identitytest-user", "identitytest-network-password")),
	},
	{
		id:     "CI-R4",
		proves: "EAP-TLS accepts; rejects after revocation, after a disable, on a serial mismatch and for a gear certificate",
		owner:  ownerIdentity92, pending: true, want: ErrEapolTimedOut,
		body: eapolBody("EAP-TLS with a device certificate", EapolRun{Conf: tlsConf, Secret: nasSecret}),
	},
	{
		id:     "CI-R5",
		proves: "EAP-TTLS refused while password Wi-Fi is off, accepted when on",
		owner:  ownerIdentity92, pending: true, want: ErrEapolTimedOut,
		body: func(ctx context.Context, r *RadiusRig) error {
			if err := eapolBody("the TLS twin, EAP-TLS is answered", EapolRun{Conf: tlsConf, Secret: nasSecret})(ctx, r); err != nil {
				return err
			}
			return eapolBody("EAP-TTLS with password Wi-Fi on", EapolRun{Conf: ttlsConf, Secret: nasSecret})(ctx, r)
		},
	},
	{
		id:     "CI-R6",
		proves: "a mapped %{User-Password} arrives literally",
		owner:  ownerIdentity92, pending: true, want: ErrNoReply,
		body: radclientBody("a PAP request whose password holds %{…}", papRequest("identitytest-user", "identitytest-%{User-Name}-literal")),
	},
	{
		id:     "CI-R7",
		proves: "no captured body or container log holds the test password",
		owner:  ownerIdentity92, pending: true, want: ErrNoReply,
		body: radclientBody("a PAP request carrying the needle password", papRequest("identitytest-user", "identitytest-needle-password")),
	},
	{
		id:     "CI-R8",
		proves: "100 failures clear the verifier and raise the warning",
		owner:  ownerIdentity92, pending: true, want: ErrNoReply,
		body: radclientBody("a wrong-password PAP request", papRequest("identitytest-user", "identitytest-wrong-password")),
	},
	{
		id:     "CI-R9",
		proves: "a recreated container answers a client with a fixed source port; an absent mount refuses to start; a registry change re-renders (the re-render part: " + ownerIdentity94 + ")",
		owner:  ownerIdentity91, pending: true, want: ErrNoReply,
		body: radclientBody("a request from a fixed source port", papRequest("identitytest-user", "identitytest-network-password", "Packet-Src-Port = 41812")),
	},
	{
		id:     "CI-R10",
		proves: "a Disconnect ACK from a FreeRADIUS DAE responder is recorded",
		owner:  ownerIdentity95, pending: true, want: ErrNoReply,
		body: radclientBody("a Disconnect-Request to the server's 3799", RadiusRequest{Code: "disconnect", Port: 3799, Secret: nasSecret,
			Attrs: []string{`User-Name = "identitytest-user"`}}),
	},
	{
		id:     "CI-R11",
		proves: "the node listener refuses another purpose or another node's radius key",
		owner:  ownerIdentity92, pending: true, want: errNoRadiusPurpose,
		body: ciR11Body,
	},
	{
		id:     "CI-R12",
		proves: "the RadSec binding",
		owner:  ownerIdentity94, pending: true, want: ErrRadSecFailed,
		body: eapolBody("EAP-TLS over RadSec to the published 2083", EapolRun{Conf: tlsConf, RadSec: true}),
	},
}
