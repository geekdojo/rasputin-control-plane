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
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/radius"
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

// CI-R2 and CI-R9 run against the rendered server (radius_rendered.go): the
// product's own converger and configuration (geekdojo/geekdojo-brain#1042).
// Their bodies are ciR2Body and ciR9Body, below the table.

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
		owner:  ownerIdentity91,
		body:   ciR2Body,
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
		owner:  ownerIdentity91,
		body:   ciR9Body,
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

// msgAuthType is Message-Authenticator's attribute type (RFC 3579).
const msgAuthType = 0x50

// statusProbe is a Status-Server from the registered device. Message-
// Authenticator = 0x00 asks radclient to compute it, as the stock usage
// does; radclient adds one to Status-Server anyway.
func statusProbe(extra ...string) RadiusRequest {
	return RadiusRequest{Code: "status", Secret: nasSecret, Attrs: append([]string{"Message-Authenticator = 0x00"}, extra...)}
}

// ciR2Body is CI-R2 (TC-1042-24) on the rendered server:
//   - a Status-Server from the registered host is answered, so the path
//     and the secret are right;
//   - an Access-Request with Message-Authenticator (seen in the sent bytes)
//     gets no reply, and the malformed counter does not move;
//   - one without it (absent from the sent bytes) gets no reply, and the
//     counter rises by one;
//   - a container on the server's bridge, at an address no device holds,
//     gets no reply; Total-Access-Requests rises and the server logs the
//     unknown-client line naming that address.
func ciR2Body(ctx context.Context, r *RadiusRig) error {
	s, release, err := r.Rendered(ctx, nasSecret)
	defer release()
	if err != nil {
		return err
	}
	if reply, out, err := s.RadclientHost(ctx, statusProbe()); err != nil || reply != AccessAccept {
		return fmt.Errorf("CI-R2: the registered host's Status-Server = %v, %v; want Access-Accept: %s", reply, err, out)
	}
	const malformed, requests = "FreeRADIUS-Total-Auth-Malformed-Requests", "FreeRADIUS-Total-Access-Requests"
	before, err := s.Stats(ctx)
	if err != nil {
		return err
	}
	req := papRequest("identitytest-user", "identitytest-network-password")
	_, out, err := s.RadclientHost(ctx, req, "-x", "-x")
	if !errors.Is(err, ErrNoReply) {
		return fmt.Errorf("CI-R2: an Access-Request with Message-Authenticator = %v, want no reply", err)
	}
	if types := SentAttributeTypes(out); !containsInt(types, msgAuthType) {
		return fmt.Errorf("CI-R2: the control request's dump shows no Message-Authenticator (types %v): %s", types, out)
	}
	mid, err := s.Stats(ctx)
	if err != nil {
		return err
	}
	if mid[malformed] != before[malformed] {
		return fmt.Errorf("CI-R2: %s moved from %d to %d on a request that carried Message-Authenticator", malformed, before[malformed], mid[malformed])
	}
	bare := papRequest("identitytest-user", "identitytest-network-password", "Message-Authenticator !* ANY")
	_, out, err = s.RadclientHost(ctx, bare, "-x", "-x")
	if !errors.Is(err, ErrNoReply) {
		return fmt.Errorf("CI-R2: an Access-Request without Message-Authenticator = %v, want no reply", err)
	}
	types := SentAttributeTypes(out)
	if len(types) == 0 || containsInt(types, msgAuthType) {
		return fmt.Errorf("CI-R2: the sent bytes do not show Message-Authenticator absent (types %v): %s", types, out)
	}
	after, err := s.Stats(ctx)
	if err != nil {
		return err
	}
	if after[malformed] != mid[malformed]+1 {
		return fmt.Errorf("CI-R2: %s went from %d to %d, want +1 for the request without Message-Authenticator", malformed, mid[malformed], after[malformed])
	}
	if _, _, err := s.RadclientSibling(ctx, req); !errors.Is(err, ErrNoReply) {
		return fmt.Errorf("CI-R2: the unregistered sibling's request = %v, want no reply", err)
	}
	last, err := s.Stats(ctx)
	if err != nil {
		return err
	}
	if last[requests] <= after[requests] {
		return fmt.Errorf("CI-R2: %s did not rise for the unregistered source (%d, then %d)", requests, after[requests], last[requests])
	}
	logs, err := s.Logs(ctx)
	if err != nil {
		return err
	}
	for _, m := range unknownClientLine.FindAllSubmatch(logs, -1) {
		if string(m[1]) == renderedSiblingIP {
			r.log.Info("CI-R2 passed", "unknown_client", string(m[0]), "malformed", after[malformed], "access_requests", last[requests])
			return nil
		}
	}
	return fmt.Errorf("CI-R2: the server logged no unknown-client line naming %s: %s", renderedSiblingIP, strings.TrimSpace(string(logs)))
}

// ciR9Body is CI-R9 (TC-1042-25, -26, -27, -42) on the rendered server.
func ciR9Body(ctx context.Context, r *RadiusRig) error {
	s, release, err := r.Rendered(ctx, nasSecret)
	defer release()
	if err != nil {
		return err
	}
	fixedPort := statusProbe("Packet-Src-Port = 41812")
	probe := func(what string) error {
		if reply, out, err := s.RadclientHost(ctx, fixedPort); err != nil || reply != AccessAccept {
			return fmt.Errorf("CI-R9: %s: Status-Server from source port 41812 = %v, %v; want Access-Accept: %s", what, reply, err, out)
		}
		return nil
	}
	if err := probe("before the recreate"); err != nil {
		return err
	}
	first, err := s.State(ctx)
	if err != nil {
		return err
	}
	// TC-1042-25: a changed fact recreates the container, which serves.
	if err := s.SetPasswordWiFi(ctx, true); err != nil {
		logs, _ := s.Logs(ctx)
		return fmt.Errorf("CI-R9: turn password Wi-Fi on: %w; its log: %s", err, strings.TrimSpace(string(logs)))
	}
	second, err := s.State(ctx)
	if err != nil {
		return err
	}
	if !second.Running || second.ID == first.ID || second.Label == first.Label || second.Label == "" {
		return fmt.Errorf("CI-R9: after password Wi-Fi on, container %+v, before %+v; want a new running container with a new label", second, first)
	}
	logs, err := s.Logs(ctx)
	if err != nil {
		return err
	}
	if !bytes.Contains(logs, []byte("Loaded virtual server inner-tunnel")) {
		return fmt.Errorf("CI-R9: the recreated server did not load inner-tunnel: %s", strings.TrimSpace(string(logs)))
	}
	if err := probe("after the recreate"); err != nil {
		return err
	}
	if err := s.Converge(ctx); err != nil {
		return err
	}
	if third, err := s.State(ctx); err != nil || third.ID != second.ID {
		return fmt.Errorf("CI-R9: a converge with no fact change gave container %+v (%v), want %s kept", third, err, second.ID)
	}
	// TC-1042-27: the container as built.
	if err := checkBuilt(ctx, s); err != nil {
		return err
	}
	// TC-1042-42: the measured peaks, under the limits.
	mem, pids, err := s.CgroupPeaks(ctx)
	if err != nil {
		return err
	}
	r.log.Info("CI-R9 RADIUS cgroup peaks", "memory_peak_bytes", mem, "pids_peak", pids,
		"memory_limit_bytes", radius.MemoryLimit, "pids_limit", radius.PIDsLimit)
	if mem >= radius.MemoryLimit || pids >= radius.PIDsLimit {
		return fmt.Errorf("CI-R9: cgroup peaks memory %d (limit %d), pids %d (limit %d): a peak at or over its limit", mem, radius.MemoryLimit, pids, radius.PIDsLimit)
	}
	// TC-1042-26: an absent bind source refuses to start; a converge brings
	// it back.
	gen, err := s.Generation(ctx)
	if err != nil {
		return err
	}
	if err := s.RemoveGeneration(ctx); err != nil {
		return err
	}
	out, rerr := s.Restart(ctx)
	down, err := s.State(ctx)
	if err != nil {
		return err
	}
	if down.Running || !(strings.Contains(down.Error, gen) || strings.Contains(string(out), gen)) {
		return fmt.Errorf("CI-R9: restart with the generation gone: running %v, error %q, restart %v %q; want stopped, naming %s", down.Running, down.Error, rerr, strings.TrimSpace(string(out)), gen)
	}
	r.log.Info("CI-R9 absent mount refused", "error", down.Error, "restart", strings.TrimSpace(string(out)))
	if err := s.Converge(ctx); err != nil {
		logs, _ := s.Logs(ctx)
		return fmt.Errorf("CI-R9: converge after the absent mount: %w; its log: %s", err, strings.TrimSpace(string(logs)))
	}
	if back, err := s.State(ctx); err != nil || !back.Running {
		return fmt.Errorf("CI-R9: after the converge, container %+v (%v), want running", back, err)
	}
	if err := probe("after the absent mount"); err != nil {
		return err
	}
	// Disable leaves no container and no listener on the LAN IP.
	if err := s.Disable(ctx); err != nil {
		return fmt.Errorf("CI-R9: disable: %w", err)
	}
	if gone, err := s.State(ctx); err != nil || gone.Exists {
		return fmt.Errorf("CI-R9: after disable, container %+v (%v), want none", gone, err)
	}
	ss, err := s.UDPListeners(ctx)
	if err != nil {
		return err
	}
	if strings.Contains(ss, s.HostIP.String()+":1812") {
		return fmt.Errorf("CI-R9: after disable, a UDP listener on %s:1812 remains: %s", s.HostIP, ss)
	}
	return nil
}

// checkBuilt is TC-1042-27 on the running container's inspect JSON.
func checkBuilt(ctx context.Context, s *RenderedServer) error {
	obj, err := s.Inspect(ctx)
	if err != nil {
		return err
	}
	var c struct {
		Config struct {
			User       string
			Entrypoint []string
			Labels     map[string]string
		}
		Args       []string
		HostConfig struct {
			ReadonlyRootfs bool
			CapDrop        []string
			SecurityOpt    []string
			Memory         int64
			PidsLimit      int64
			PortBindings   map[string][]struct{ HostIp, HostPort string }
		}
		Mounts []struct {
			Type string
			RW   bool
		}
	}
	b, _ := json.Marshal(obj)
	if err := json.Unmarshal(b, &c); err != nil {
		return err
	}
	var problems []string
	if c.Config.User == "" || strings.HasPrefix(c.Config.User, "0:") || c.Config.User == "0" || c.Config.User == "root" {
		problems = append(problems, "User "+strconv.Quote(c.Config.User))
	}
	if !c.HostConfig.ReadonlyRootfs {
		problems = append(problems, "ReadonlyRootfs false")
	}
	if len(c.HostConfig.CapDrop) != 1 || !strings.EqualFold(c.HostConfig.CapDrop[0], "ALL") {
		problems = append(problems, fmt.Sprintf("CapDrop %v", c.HostConfig.CapDrop))
	}
	if !containsString(c.HostConfig.SecurityOpt, "no-new-privileges") && !containsString(c.HostConfig.SecurityOpt, "no-new-privileges:true") {
		problems = append(problems, fmt.Sprintf("SecurityOpt %v", c.HostConfig.SecurityOpt))
	}
	if c.HostConfig.Memory != radius.MemoryLimit || c.HostConfig.PidsLimit != radius.PIDsLimit {
		problems = append(problems, fmt.Sprintf("Memory %d PidsLimit %d", c.HostConfig.Memory, c.HostConfig.PidsLimit))
	}
	if len(c.HostConfig.PortBindings) == 0 {
		problems = append(problems, "no PortBindings")
	}
	for port, binds := range c.HostConfig.PortBindings {
		for _, pb := range binds {
			if pb.HostIp != s.HostIP.String() {
				problems = append(problems, fmt.Sprintf("%s bound on %q", port, pb.HostIp))
			}
		}
	}
	if len(c.Mounts) != 1 || c.Mounts[0].Type != "bind" || c.Mounts[0].RW {
		problems = append(problems, fmt.Sprintf("Mounts %+v", c.Mounts))
	}
	if len(c.Config.Entrypoint) != 1 || c.Config.Entrypoint[0] != "/opt/sbin/radiusd" {
		problems = append(problems, fmt.Sprintf("Entrypoint %v", c.Config.Entrypoint))
	}
	if containsString(c.Args, "-X") || containsString(c.Args, "-x") {
		problems = append(problems, fmt.Sprintf("Args %v", c.Args))
	}
	n := 0
	for k := range c.Config.Labels {
		if k == radius.GenerationLabel {
			n++
		}
	}
	if n != 1 {
		problems = append(problems, fmt.Sprintf("%d %s labels", n, radius.GenerationLabel))
	}
	if len(problems) > 0 {
		return fmt.Errorf("CI-R9: the running container as built: %s", strings.Join(problems, "; "))
	}
	return nil
}

func containsInt(list []int, v int) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}
