package identitytest

// Identity 9.2's CI cases (geekdojo/geekdojo-brain#1043): CI-R1, CI-R3 to
// CI-R8 and CI-R11 on the rendered server and the bridge rig
// (radius_bridge_test.go). Each function is one test case, named by its
// TC-1043 ID, and RunCIRCases runs it as a subtest of that ID under its
// CI-R row. Every account, password and certificate is synthetic.

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/api/internal/radius"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
	"github.com/geekdojo/rasputin-control-plane/proto"
)

// tcCase is one test case a CI-R row runs.
type tcCase struct {
	id   string
	body func(ctx context.Context, b *bridgeRig, s *RenderedServer) error
}

// The routes the api's records name.
const (
	routePassword    = "POST /radius/v1/password"
	routeCertificate = "POST /radius/v1/certificate"
)

// The Standard and session attributes an accept carries, as radclient
// prints them.
const (
	attrNASPrompt     = "Service-Type = NAS-Prompt-User"
	attrSession       = "Session-Timeout = 604800"
	attrTermination   = "Termination-Action"
	attrCustomLiteral = `Reply-Message = "%{User-Password}"`
)

// pap sends a PAP request for user and password from a registered device:
// from "" is the runner's own address (renderedHostDevice), anything else
// an address on the server's bridge. It returns the answer and its dump.
func pap(ctx context.Context, s *RenderedServer, from, user, password string, extra ...string) (RadiusReply, replyDump, error) {
	req := RadiusRequest{Code: "auth", Secret: nasSecret, Attrs: append([]string{
		`User-Name = "` + user + `"`, `User-Password = "` + password + `"`}, extra...)}
	var (
		reply RadiusReply
		out   string
		err   error
	)
	if from == "" {
		reply, out, err = s.RadclientHost(ctx, req)
	} else {
		reply, out, err = s.RadclientFrom(ctx, from, req)
	}
	if err != nil {
		return 0, replyDump{}, err
	}
	d, err := parseReply(out)
	return reply, d, err
}

// want is pap that must end in reply.
func want(ctx context.Context, s *RenderedServer, reply RadiusReply, what, from, user, password string, extra ...string) (replyDump, error) {
	got, d, err := pap(ctx, s, from, user, password, extra...)
	if err != nil || got != reply {
		return d, fmt.Errorf("%s: answer %v, %v; want %v (%s)", what, got, err, reply, d.key())
	}
	return d, nil
}

// silent is pap that must get no reply.
func silent(ctx context.Context, s *RenderedServer, what, from, user, password string) error {
	if got, d, err := pap(ctx, s, from, user, password); !errors.Is(err, ErrNoReply) {
		return fmt.Errorf("%s: answer %v, %v (%s); want no reply", what, got, err, d.key())
	}
	return nil
}

// sameReject fails unless every dump equals the first.
func sameReject(what string, dumps map[string]replyDump, first string) error {
	base := dumps[first]
	for name, d := range dumps {
		if d.key() != base.key() {
			return fmt.Errorf("%s: the %s reject differs from the %s reject:\n%s\nvs\n%s", what, name, first, d.key(), base.key())
		}
	}
	return nil
}

// eapol runs run from the runner and returns the verdict and output.
func eapol(ctx context.Context, s *RenderedServer, conf string) (EapolVerdict, string, error) {
	return s.EapolTest(ctx, EapolRun{Conf: conf, Secret: nasSecret})
}

// eapolWant is eapol that must end in verdict.
func eapolWant(ctx context.Context, s *RenderedServer, verdict EapolVerdict, what, conf string) (string, error) {
	v, out, err := eapol(ctx, s, conf)
	if err != nil || v != verdict {
		return out, fmt.Errorf("%s: eapol_test %v, %v; want %v: %s", what, v, err, verdict, tail([]byte(out), 30))
	}
	return out, nil
}

// eapolSilent is eapol that must time out: no Accept and no Reject.
func eapolSilent(ctx context.Context, s *RenderedServer, what, conf string) error {
	if v, out, err := eapol(ctx, s, conf); !errors.Is(err, ErrEapolTimedOut) {
		return fmt.Errorf("%s: eapol_test %v, %v; want a timeout: %s", what, v, err, tail([]byte(out), 30))
	}
	return nil
}

// sessionAccept fails unless an eapol_test Access-Accept carries
// Session-Timeout 604800 and Termination-Action RADIUS-Request (1).
func sessionAccept(what, out string) error {
	attrs, ok := eapolAccept(out)
	if !ok {
		return fmt.Errorf("%s: eapol_test dumped no Access-Accept: %s", what, tail([]byte(out), 30))
	}
	if attrs["Session-Timeout"] != "604800" || attrs["Termination-Action"] != "1" {
		return fmt.Errorf("%s: the Access-Accept's Session-Timeout %q and Termination-Action %q; want 604800 and 1 (RADIUS-Request): %v",
			what, attrs["Session-Timeout"], attrs["Termination-Action"], attrs)
	}
	return nil
}

// TC-1043-03 (CI-R1): PAP's Standard and Custom accepts, and one identical
// reject for a wrong password, a disabled account, no grant, an unknown
// user and an access-only device; each bridge call inside its timeout.
func tc1043_03(ctx context.Context, b *bridgeRig, s *RenderedServer) error {
	const pw = "identitytest-r1-password"
	reader, err := b.account(ctx, "r1", fixtureSpec{grants: []radius.Level{radius.LevelGearRead}, password: pw})
	if err != nil {
		return err
	}
	disabled, err := b.account(ctx, "r1off", fixtureSpec{grants: []radius.Level{radius.LevelGearRead}, password: pw, disabled: true})
	if err != nil {
		return err
	}
	nogrant, err := b.account(ctx, "r1none", fixtureSpec{grants: []radius.Level{radius.LevelJoin}, password: pw})
	if err != nil {
		return err
	}
	from := b.exchangeCount()
	std, err := want(ctx, s, AccessAccept, "gear-read at the Standard device", "", reader.name, pw)
	if err != nil {
		return err
	}
	custom, err := want(ctx, s, AccessAccept, "gear-read at the Custom device", renderedCustomIP, reader.name, pw)
	if err != nil {
		return err
	}
	for name, d := range map[string]replyDump{"Standard": std, "Custom": custom} {
		if !d.has(attrNASPrompt) || !d.has(attrSession) || d.hasName(attrTermination) {
			return fmt.Errorf("the %s accept is %q; want %s and %s and no %s", name, d.attrs, attrNASPrompt, attrSession, attrTermination)
		}
	}
	if !custom.has(attrCustomLiteral) {
		return fmt.Errorf("the Custom accept is %q; want its %s", custom.attrs, attrCustomLiteral)
	}
	rejects := map[string]replyDump{}
	for _, c := range []struct{ name, from, user, password string }{
		{"wrong password", "", reader.name, "identitytest-r1-wrong"},
		{"disabled account", "", disabled.name, pw},
		{"no grant", "", nogrant.name, pw},
		{"unknown user", "", "radius-r1-nobody", pw},
		{"access-only device", renderedAccessIP, reader.name, pw},
	} {
		if rejects[c.name], err = want(ctx, s, AccessReject, c.name, c.from, c.user, c.password); err != nil {
			return err
		}
	}
	if err := sameReject("TC-1043-03", rejects, "wrong password"); err != nil {
		return err
	}
	ex := b.exchangesSince(from)
	if len(ex) != 7 {
		return fmt.Errorf("the bridge served %d requests for 7 PAP requests", len(ex))
	}
	for _, e := range ex {
		if e.took >= bridgeRequestBound {
			return fmt.Errorf("a bridge call to %s took %s, at or over rlm_rest's %s", e.path, e.took, bridgeRequestBound)
		}
	}
	return nil
}

// TC-1043-04, rewritten by TC-1292-18 (geekdojo/geekdojo-brain#1292): with
// gear-admin stored and no sweep run, gear-admin alone gets the
// wrong-password reject with the api's reason no_grant, and gear-admin with
// gear-read is a read-level accept, never Administrative-User.
func tc1043_04(ctx context.Context, b *bridgeRig, s *RenderedServer) error {
	const pw = "identitytest-r1-admin-password"
	retired := radius.Level(authz.RetiredNetworkGrant)
	admin, err := b.account(ctx, "adm", fixtureSpec{grants: []radius.Level{retired}, password: pw})
	if err != nil {
		return err
	}
	both, err := b.account(ctx, "admrd", fixtureSpec{grants: []radius.Level{retired, radius.LevelGearRead}, password: pw})
	if err != nil {
		return err
	}
	rejects := map[string]replyDump{}
	if rejects["wrong password"], err = want(ctx, s, AccessReject, "a wrong password", "", admin.name, "identitytest-admin-wrong"); err != nil {
		return err
	}
	n := len(b.rec.Records())
	if rejects["gear-admin"], err = want(ctx, s, AccessReject, "gear-admin with the right password", "", admin.name, pw); err != nil {
		return err
	}
	rec, err := b.lastRecord(n)
	if err != nil {
		return err
	}
	if rec.reason != "no_grant" {
		return fmt.Errorf("gear-admin: the api's record has reason %q, want no_grant", rec.reason)
	}
	d, err := want(ctx, s, AccessAccept, "gear-admin and gear-read with the right password", "", both.name, pw)
	if err != nil {
		return err
	}
	if !d.has(attrNASPrompt) || d.has("Service-Type = Administrative-User") {
		return fmt.Errorf("gear-admin and gear-read: the accept is %q; want %s", d.attrs, attrNASPrompt)
	}
	return sameReject("TC-1043-04", rejects, "wrong password")
}

// TC-1043-29: nothing in User-Name, Calling-Station-Id or a certificate's
// CommonName reaches the bridge's form as a field: each is refused for
// itself, under the sending device's own id.
func tc1043_29(ctx context.Context, b *bridgeRig, s *RenderedServer) error {
	const inject = "x&inner=1&device=other"
	unknown, err := want(ctx, s, AccessReject, "an unknown user", "", "radius-r1-unknown", "identitytest-pw")
	if err != nil {
		return err
	}
	n := len(b.rec.Records())
	injected, err := want(ctx, s, AccessReject, "an injected User-Name", "", inject, "identitytest-pw", `Calling-Station-Id = "`+inject+`"`)
	if err != nil {
		return err
	}
	if err := sameReject("TC-1043-29", map[string]replyDump{"unknown user": unknown, "injected name": injected}, "unknown user"); err != nil {
		return err
	}
	rec, err := b.lastRecord(n)
	if err != nil {
		return err
	}
	if rec.route != routePassword || rec.reason != "invalid_username" || rec.device != renderedHostDevice {
		return fmt.Errorf("the injected PAP's record is %+v; want route %q, reason invalid_username, device %s", rec, routePassword, renderedHostDevice)
	}
	owner, err := b.account(ctx, "inj", fixtureSpec{grants: []radius.Level{radius.LevelJoin}})
	if err != nil {
		return err
	}
	cert, err := b.deviceCert(owner.id + ".ci-phone&inner=1&device=other")
	if err != nil {
		return err
	}
	n = len(b.rec.Records())
	if _, err := eapolWant(ctx, s, EapolFailure, "EAP-TLS with an injected CommonName", tlsConfFor(cert)); err != nil {
		return err
	}
	if rec, err = b.lastRecord(n); err != nil {
		return err
	}
	if rec.route != routeCertificate || rec.reason != "bad_cn" || rec.device != renderedHostDevice {
		return fmt.Errorf("the injected certificate's record is %+v; want route %q, reason bad_cn, device %s", rec, routeCertificate, renderedHostDevice)
	}
	return nil
}

// TC-1043-07 (CI-R6): a password holding %{…} reaches the api unexpanded,
// and a Custom value %{User-Password} reaches the Access-Accept literally.
func tc1043_07(ctx context.Context, b *bridgeRig, s *RenderedServer) error {
	const literal = "identitytest-%{User-Name}-literal"
	f, err := b.account(ctx, "r6", fixtureSpec{grants: []radius.Level{radius.LevelGearRead}, password: literal})
	if err != nil {
		return err
	}
	d, err := want(ctx, s, AccessAccept, "PAP with the literal password", renderedCustomIP, f.name, literal)
	if err != nil {
		return err
	}
	if !d.has(attrCustomLiteral) {
		return fmt.Errorf("the accept is %q; want the literal %s", d.attrs, attrCustomLiteral)
	}
	return nil
}

// TC-1043-08 (CI-R3): with the api's listener closed before the container
// starts, the server starts and answers Status-Server, and PAP and EAP-TLS
// get no reply; reopened, the twin is accepted.
func tc1043_08(ctx context.Context, b *bridgeRig, s *RenderedServer) error {
	const pw = "identitytest-r3-password"
	f, cert, err := b.joinWithDevice(ctx, "r3", pw)
	if err != nil {
		return err
	}
	b.bridge.close()
	defer func() { _ = b.bridge.open() }()
	if err := restart(ctx, s); err != nil {
		return err
	}
	if reply, out, err := s.RadclientHost(ctx, statusProbe()); err != nil || reply != AccessAccept {
		return fmt.Errorf("with the api down, Status-Server = %v, %v; want answered: %s", reply, err, out)
	}
	before, err := s.Stats(ctx)
	if err != nil {
		return err
	}
	if err := silent(ctx, s, "PAP with the api down", "", f.name, pw); err != nil {
		return err
	}
	if err := eapolSilent(ctx, s, "EAP-TLS with the api down", tlsConfFor(cert)); err != nil {
		return err
	}
	if err := delivered(ctx, s, before, 2); err != nil {
		return err
	}
	if err := b.bridge.open(); err != nil {
		return err
	}
	_, err = want(ctx, s, AccessAccept, "the twin after the listener reopened", "", f.name, pw)
	return err
}

// TC-1043-09 (CI-R3): with the identity service unreachable, PAP, EAP-TLS
// and EAP-TTLS get no reply; the api logs WARN identity unavailable with a
// correlation id and no sign-in name; reconnected, the twin is accepted.
func tc1043_09(ctx context.Context, b *bridgeRig, s *RenderedServer) error {
	const pw = "identitytest-r3-idp-password"
	f, cert, err := b.joinWithDevice(ctx, "r3idp", pw)
	if err != nil {
		return err
	}
	if err := s.SetPasswordWiFi(ctx, true); err != nil {
		return err
	}
	n := len(b.rec.Records())
	b.idp.close()
	defer func() { _ = b.idp.open() }()
	if err := silent(ctx, s, "PAP with the identity service down", "", f.name, pw); err != nil {
		return err
	}
	if err := eapolSilent(ctx, s, "EAP-TLS with the identity service down", tlsConfFor(cert)); err != nil {
		return err
	}
	if err := eapolSilent(ctx, s, "EAP-TTLS with the identity service down", ttlsConfFor(f)); err != nil {
		return err
	}
	warns := 0
	for _, r := range b.rec.Records()[n:] {
		if r.Message != "radius: identity unavailable" {
			continue
		}
		warns++
		id, _ := logkittest.Attr(r, "correlation_id")
		cause, _ := logkittest.Attr(r, "err")
		if r.Level != slog.LevelWarn || id == "" || strings.Contains(cause, f.name) {
			return fmt.Errorf("the identity-unavailable record is level %s, correlation id %q, err %q; want WARN with an id and no sign-in name", r.Level, id, cause)
		}
	}
	if warns < 3 {
		return fmt.Errorf("the api wrote %d identity-unavailable records for three requests", warns)
	}
	if err := b.idp.open(); err != nil {
		return err
	}
	_, err = want(ctx, s, AccessAccept, "the twin after the identity service is back", "", f.name, pw)
	return err
}

// TC-1043-10 (CI-R3, FR-REST-CAINFO): a listener leaf for the same name
// from another CA gets no reply. The evidence is the listener's side:
// FreeRADIUS completed a handshake with that leaf and sent no request over
// it. FreeRADIUS logs rlm_rest's curl error only under -X ("Server returned
// no data" otherwise), and curl checks the chain after the handshake, so
// the listener logs no handshake error either.
func tc1043_10(ctx context.Context, b *bridgeRig, s *RenderedServer) error {
	const pw = "identitytest-r3-ca-password"
	f, err := b.account(ctx, "r3ca", fixtureSpec{grants: []radius.Level{radius.LevelGearRead}, password: pw})
	if err != nil {
		return err
	}
	from := b.exchangeCount()
	handshakes := b.foreignHandshakes.Load()
	b.bridge.setTarget(b.foreignAddr)
	defer b.bridge.setTarget(b.goodAddr)
	before, err := s.Stats(ctx)
	if err != nil {
		return err
	}
	if err := silent(ctx, s, "PAP to a listener with a foreign-CA leaf", "", f.name, pw); err != nil {
		return err
	}
	if err := delivered(ctx, s, before, 1); err != nil {
		return err
	}
	if ex := b.exchangesSince(from); len(ex) != 0 {
		return fmt.Errorf("the api served %d requests through a leaf FreeRADIUS must refuse", len(ex))
	}
	// FreeRADIUS reached the foreign leaf and sent nothing over it: curl
	// checks the chain after the handshake and closes on a failure.
	n := b.foreignHandshakes.Load() - handshakes
	if n == 0 {
		logs, _ := s.Logs(ctx)
		return fmt.Errorf("FreeRADIUS never completed a handshake with the foreign-CA leaf, so its refusal is unproven; the server's log: %s", tail(logs, 20))
	}
	b.rig.log.Info("TC-1043-10 the server refused the foreign-CA leaf", "handshakes", n, "requests", 0)
	b.bridge.setTarget(b.goodAddr)
	_, err = want(ctx, s, AccessAccept, "the twin with the controlplane CA's leaf", "", f.name, pw)
	return err
}

// TC-1043-33: an Accounting-Request Start gets an Accounting-Response from
// the bridge's 204; with the listener closed it gets none.
func tc1043_33(ctx context.Context, b *bridgeRig, s *RenderedServer) error {
	req := RadiusRequest{Code: "acct", Port: 1813, Secret: nasSecret, Attrs: []string{
		`User-Name = "radius-acct"`, "Acct-Status-Type = Start", `Acct-Session-Id = "identitytest-acct-1"`}}
	from := b.exchangeCount()
	if reply, out, err := s.RadclientHost(ctx, req); err != nil || reply != AccountingResponse {
		return fmt.Errorf("Accounting-Request Start = %v, %v; want Accounting-Response: %s", reply, err, out)
	}
	ex := b.exchangesSince(from)
	if len(ex) != 1 || ex[0].path != "/radius/v1/accounting" || ex[0].status != http.StatusNoContent {
		return fmt.Errorf("the bridge's exchanges for the Start: %+v; want one 204 at /radius/v1/accounting", ex)
	}
	b.bridge.close()
	defer func() { _ = b.bridge.open() }()
	if reply, out, err := s.RadclientHost(ctx, req); !errors.Is(err, ErrNoReply) {
		return fmt.Errorf("Accounting-Request with the listener closed = %v, %v; want no reply: %s", reply, err, out)
	}
	return nil
}

// TC-1043-19 (CI-R4): EAP-TLS accepts a recorded device certificate with
// the session attributes, and refuses it once the record is gone, the
// account disabled, the serial different, or the certificate a gear one.
func tc1043_19(ctx context.Context, b *bridgeRig, s *RenderedServer) error {
	f, cert, err := b.joinWithDevice(ctx, "r4", "")
	if err != nil {
		return err
	}
	out, err := eapolWant(ctx, s, EapolSuccess, "EAP-TLS with a recorded device certificate", tlsConfFor(cert))
	if err != nil {
		return err
	}
	if err := sessionAccept("EAP-TLS", out); err != nil {
		return err
	}
	setDevices := func(values ...string) error {
		return b.update(ctx, f, func(_, attrs map[string]any) { attrs[radius.AttrNetworkDevices] = values })
	}
	refused := func(what string) error {
		out, err := eapolWant(ctx, s, EapolFailure, what, tlsConfFor(cert))
		if err == nil && !strings.Contains(out, "RADIUS message: code=3 ") {
			err = fmt.Errorf("%s: no Access-Reject in eapol_test's output: %s", what, tail([]byte(out), 30))
		}
		return err
	}
	if err := setDevices(deviceRecord("ci-phone", new(big.Int).Add(cert.serial, big.NewInt(1)))); err != nil {
		return err
	}
	if err := refused("a serial mismatch"); err != nil {
		return err
	}
	if err := b.update(ctx, f, func(_, attrs map[string]any) { delete(attrs, radius.AttrNetworkDevices) }); err != nil {
		return err
	}
	if err := refused("the record removed"); err != nil {
		return err
	}
	if err := setDevices(deviceRecord("ci-phone", cert.serial)); err != nil {
		return err
	}
	if err := b.update(ctx, f, func(rep, _ map[string]any) { rep["enabled"] = false }); err != nil {
		return err
	}
	if err := refused("the account disabled"); err != nil {
		return err
	}
	gear, err := b.deviceCert("nas.identitytest-switch")
	if err != nil {
		return err
	}
	n := len(b.rec.Records())
	if _, err := eapolWant(ctx, s, EapolFailure, "a nas. gear certificate", tlsConfFor(gear)); err != nil {
		return err
	}
	rec, err := b.lastRecord(n)
	if err == nil && rec.reason != "gear_cert" {
		err = fmt.Errorf("the gear certificate's record has reason %q, want gear_cert", rec.reason)
	}
	return err
}

// TC-1043-20 (CI-R5, FR-SESSION-STATE): EAP-TTLS/PAP is refused while
// password Wi-Fi is off; on, an account holding join is accepted with the
// session attributes from outer.session-state:, and one without join is
// refused.
func tc1043_20(ctx context.Context, b *bridgeRig, s *RenderedServer) error {
	const pw = "identitytest-r5-password"
	join, err := b.account(ctx, "r5", fixtureSpec{grants: []radius.Level{radius.LevelJoin}, password: pw})
	if err != nil {
		return err
	}
	nojoin, err := b.account(ctx, "r5none", fixtureSpec{grants: []radius.Level{radius.LevelGearRead}, password: pw})
	if err != nil {
		return err
	}
	if err := s.SetPasswordWiFi(ctx, false); err != nil {
		return err
	}
	if _, err := eapolWant(ctx, s, EapolFailure, "EAP-TTLS with password Wi-Fi off", ttlsConfFor(join)); err != nil {
		return err
	}
	if err := s.SetPasswordWiFi(ctx, true); err != nil {
		return err
	}
	out, err := eapolWant(ctx, s, EapolSuccess, "EAP-TTLS for an account holding join", ttlsConfFor(join))
	if err != nil {
		return err
	}
	if err := sessionAccept("EAP-TTLS", out); err != nil {
		return err
	}
	_, err = eapolWant(ctx, s, EapolFailure, "EAP-TTLS for an account without join", ttlsConfFor(nojoin))
	return err
}

// TC-1043-21 (CI-R7): no password, Basic credentials, verifier or sign-in
// name reaches the bridge's bodies, the api's log at DEBUG, the server's
// log or the SQLite files, through an accept, a reject and the identity
// service down; the name reaches no logged Admin API path.
func tc1043_21(ctx context.Context, b *bridgeRig, s *RenderedServer) error {
	salt, err := randomHex(b.rig.cfg.Rand, 6)
	if err != nil {
		return err
	}
	pw := "identitytest-needle-" + salt
	f, err := b.account(ctx, "ndl", fixtureSpec{grants: []radius.Level{radius.LevelGearRead}, password: pw})
	if err != nil {
		return err
	}
	from := b.exchangeCount()
	if _, err := want(ctx, s, AccessAccept, "the needle account's accept", "", f.name, pw); err != nil {
		return err
	}
	if _, err := want(ctx, s, AccessReject, "the needle account's reject", "", f.name, pw+"-wrong"); err != nil {
		return err
	}
	b.idp.close()
	err = silent(ctx, s, "the needle account with the identity service down", "", f.name, pw)
	if oerr := b.idp.open(); err == nil {
		err = oerr
	}
	if err != nil {
		return err
	}
	needles := map[string]string{
		"the password": pw, "the Basic credentials": base64.StdEncoding.EncodeToString([]byte(f.name + ":" + pw)),
		"the verifier": f.verifier, "the sign-in name": f.name,
	}
	surfaces := map[string][]byte{}
	var bodies bytes.Buffer
	for _, e := range b.exchangesSince(from) {
		bodies.Write(e.request)
		bodies.WriteByte('\n')
		bodies.Write(e.answer)
		bodies.WriteByte('\n')
	}
	surfaces["the bridge's request and answer bodies"] = bodies.Bytes()
	// Every record the api, the decider and the identity client wrote
	// since the rig started, at every level.
	surfaces["the api's log at DEBUG"] = []byte(b.rec.Text())
	logs, err := s.Logs(ctx)
	if err != nil {
		return err
	}
	surfaces["the server's log"] = logs
	files, _ := filepath.Glob(filepath.Join(s.root, "rasputin.db*"))
	invFiles, _ := filepath.Glob(b.invPath + "*")
	for _, p := range append(files, invFiles...) {
		raw, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		surfaces["the SQLite file "+filepath.Base(p)] = raw
	}
	if len(files) == 0 {
		return fmt.Errorf("no SQLite file under %s to scan", s.root)
	}
	if len(b.exchangesSince(from)) < 2 || !strings.Contains(string(surfaces["the api's log at DEBUG"]), "radius bridge") {
		return errors.New("the census saw no bridge traffic: the surfaces are empty, not clean")
	}
	var hits []string
	for sname, surface := range surfaces {
		for nname, needle := range needles {
			if needle != "" && bytes.Contains(surface, []byte(needle)) {
				hits = append(hits, nname+" in "+sname)
			}
		}
	}
	if len(hits) > 0 {
		return fmt.Errorf("leaks: %s", strings.Join(hits, "; "))
	}
	b.rig.log.Info("TC-1043-21 leak census: zero hits", "surfaces", len(surfaces), "needles", len(needles))
	return nil
}

// TC-1043-17 (CI-R8): the growing waits and the clear after 100 checked
// failures, through FreeRADIUS, with the decider's clock stepped past each
// wait.
func tc1043_17(ctx context.Context, b *bridgeRig, s *RenderedServer) error {
	const pw = "identitytest-r8-password"
	f, err := b.account(ctx, "r8", fixtureSpec{grants: []radius.Level{radius.LevelGearRead}, password: pw})
	if err != nil {
		return err
	}
	wrong := func(i int) string { return fmt.Sprintf("identitytest-r8-wrong-%d", i) }
	rejects := map[string]replyDump{}
	for i := 1; i <= 5; i++ {
		d, err := want(ctx, s, AccessReject, fmt.Sprintf("wrong password %d", i), "", f.name, wrong(i))
		if err != nil {
			return err
		}
		rejects["wrong password"] = d
	}
	n := len(b.rec.Records())
	if rejects["right password in the wait"], err = want(ctx, s, AccessReject, "the right password during the 5th failure's wait", "", f.name, pw); err != nil {
		return err
	}
	if rec, err := b.lastRecord(n); err != nil || rec.reason != "waiting" {
		return fmt.Errorf("the right password during the wait: record %+v, %v; want reason waiting", rec, err)
	}
	if err := sameReject("TC-1043-17 waiting", rejects, "wrong password"); err != nil {
		return err
	}
	// Misses 6 to 99 straight to the bridge route with the radius key,
	// stepping the clock past each wait, and ten attempts during waits.
	c, err := b.bridgeKeyClient(s)
	if err != nil {
		return err
	}
	direct := func(what, password, reason string) error {
		n := len(b.rec.Records())
		status, err := b.post(ctx, c, "/radius/v1/password", "device="+renderedHostDevice, f.name, password)
		if err != nil || status != http.StatusUnauthorized {
			return fmt.Errorf("%s: status %d, %v; want 401", what, status, err)
		}
		rec, err := b.lastRecord(n)
		if err == nil && rec.reason != reason {
			err = fmt.Errorf("%s: reason %q, want %q", what, rec.reason, reason)
		}
		return err
	}
	during := 0
	for count := 5; count < 99; count++ {
		if during < 10 {
			guess := wrong(1000 + count)
			if during%2 == 0 {
				guess = pw
			}
			if err := direct(fmt.Sprintf("an attempt during the wait after %d", count), guess, "waiting"); err != nil {
				return err
			}
			during++
		}
		b.clock.step(ciWaitFor(count) + time.Second)
		if err := direct(fmt.Sprintf("checked miss %d", count+1), wrong(count+1), "wrong_password"); err != nil {
			return err
		}
	}
	if ok, err := b.hasVerifier(ctx, f); err != nil || !ok {
		return fmt.Errorf("after 99 checked misses and 10 attempts during waits the verifier is present %v (%v); want present", ok, err)
	}
	b.clock.step(ciWaitFor(99) + time.Second)
	if rejects["100th miss"], err = want(ctx, s, AccessReject, "the 100th checked miss", "", f.name, wrong(100)); err != nil {
		return err
	}
	if ok, err := b.hasVerifier(ctx, f); err != nil || ok {
		return fmt.Errorf("after the 100th checked miss the verifier is present %v (%v); want absent", ok, err)
	}
	found := false
	for _, a := range s.Alerts(b.dec.Alerts)(ctx, b.clock.Now()) {
		found = found || a.ID == "radius:password-cleared:"+f.id
	}
	if !found {
		return fmt.Errorf("the alert list holds no radius:password-cleared:%s warning", f.id)
	}
	if rejects["old password after the clear"], err = want(ctx, s, AccessReject, "the old right password after the clear", "", f.name, pw); err != nil {
		return err
	}
	return sameReject("TC-1043-17", rejects, "wrong password")
}

// ciWaitFor is the ratified schedule (Bryce, 2026-12-21): the wait the nth
// consecutive failure sets, 30 s from the 5th, doubling to 1 h.
func ciWaitFor(n int) time.Duration {
	if n < 5 {
		return 0
	}
	if n-5 >= 7 {
		return time.Hour
	}
	return min(30*time.Second<<(n-5), time.Hour)
}

// TC-1043-23 (CI-R11): the node listener admits the control plane's own
// radius key and refuses its collector and agent keys and another node's
// radius key; with the rendered key unregistered, PAP gets no reply.
func tc1043_23(ctx context.Context, b *bridgeRig, s *RenderedServer) error {
	self, err := b.bridgeKeyClient(s)
	if err != nil {
		return err
	}
	const form = "device=" + renderedHostDevice
	if status, err := b.post(ctx, self, "/radius/v1/accounting", form, "", ""); err != nil || status != http.StatusNoContent {
		return fmt.Errorf("the self node's radius key: %d, %v; want 204", status, err)
	}
	for name, cert := range map[string]tls.Certificate{"the collector key": b.selfCollector, "the agent key": b.selfAgent, "another node's radius key": b.otherRadius} {
		c := b.directClient(cert)
		if status, err := b.post(ctx, c, "/radius/v1/accounting", form, "", ""); err != nil || status != http.StatusForbidden {
			return fmt.Errorf("%s: %d, %v; want 403", name, status, err)
		}
	}
	const pw = "identitytest-r11-password"
	f, err := b.account(ctx, "r11", fixtureSpec{grants: []radius.Level{radius.LevelGearRead}, password: pw})
	if err != nil {
		return err
	}
	// Another key takes the radius purpose, so the rendered key is
	// registered nowhere, and the converger does not register it again.
	b.unregistered.Store(true)
	defer b.unregistered.Store(false)
	if _, err := b.inv.SetNodeKeys(ctx, bridgeSelfNode, proto.NodeKeys{proto.NodeKeyRadius: b.decoySPKI}); err != nil {
		return err
	}
	if err := s.Converge(ctx); err != nil {
		return err
	}
	if err := silent(ctx, s, "PAP with the rendered key unregistered", "", f.name, pw); err != nil {
		return err
	}
	b.unregistered.Store(false)
	if err := s.Converge(ctx); err != nil {
		return err
	}
	_, err = want(ctx, s, AccessAccept, "the twin once the key is registered again", "", f.name, pw)
	return err
}

// joinWithDevice is an account holding join (and gear-read, with a
// verifier when password is set) with one device record, ci-phone, and that
// device's certificate.
func (b *bridgeRig) joinWithDevice(ctx context.Context, prefix, password string) (fixture, deviceCert, error) {
	f, err := b.account(ctx, prefix, fixtureSpec{grants: []radius.Level{radius.LevelJoin, radius.LevelGearRead}, password: password})
	if err != nil {
		return fixture{}, deviceCert{}, err
	}
	cert, err := b.deviceCert(f.id + ".ci-phone")
	if err != nil {
		return fixture{}, deviceCert{}, err
	}
	err = b.update(ctx, f, func(_, attrs map[string]any) {
		attrs[radius.AttrNetworkDevices] = []string{deviceRecord("ci-phone", cert.serial)}
	})
	return f, cert, err
}

// restart recreates the server container, as a boot does: disable, then
// enable and converge.
func restart(ctx context.Context, s *RenderedServer) error {
	if err := s.Disable(ctx); err != nil {
		return err
	}
	if err := s.Store().SetEnabled(ctx, true); err != nil {
		return err
	}
	if err := s.Converge(ctx); err != nil {
		logs, _ := s.Logs(ctx)
		return fmt.Errorf("converge after the restart: %w; its log: %s", err, tail(logs, 20))
	}
	return nil
}

// delivered fails unless the server counted at least n more
// Access-Requests than before: the silence was the server's, not a lost
// packet.
func delivered(ctx context.Context, s *RenderedServer, before map[string]int, n int) error {
	const requests = "FreeRADIUS-Total-Access-Requests"
	after, err := s.Stats(ctx)
	if err != nil {
		return err
	}
	if after[requests] < before[requests]+n {
		return fmt.Errorf("%s went from %d to %d; want at least %d more: the requests did not reach the server", requests, before[requests], after[requests], n)
	}
	return nil
}
