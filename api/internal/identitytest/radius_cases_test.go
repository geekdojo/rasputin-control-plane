package identitytest

// This file is test-only, so the table and its check are compiled only into
// the package's tests. CI-R1 to CI-R12 (radius.md §14, geekdojo/geekdojo-brain#1041): RADIUS's
// CI cases, written before the server was configured. A pending case must
// fail today for its written reason, want, and checkPending enforces that.
// A pending case that passes fails ("remove the mark"), and so does one
// that fails for any other reason. The item that owns a case rewrites it
// and removes its mark when its code lands: Identity 9.1
// (geekdojo/geekdojo-brain#1042) wrote CI-R2 and CI-R9, and Identity 9.2
// (geekdojo/geekdojo-brain#1043) wrote CI-R1, CI-R3 to CI-R8 and CI-R11 as
// the test cases in radius_decider_cases_test.go.
// CI-R13 lands with Identity 9.3 (geekdojo/geekdojo-brain#1044) and CI-R14
// with Identity 9.7 (geekdojo/geekdojo-brain#1048).

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/auth"
	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/flows"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/pwpolicy"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/radius"
	"github.com/geekdojo/rasputin-control-plane/api/internal/secrets"
	"github.com/geekdojo/rasputin-control-plane/api/internal/secretstore"
	"github.com/geekdojo/rasputin-control-plane/api/internal/secretstore/storepolicy"
	"github.com/geekdojo/rasputin-control-plane/api/internal/secretstore/storesession"
	"github.com/geekdojo/rasputin-control-plane/api/internal/secretstore/storestate"
	"github.com/geekdojo/rasputin-control-plane/api/internal/secretstoretest"
	"github.com/geekdojo/rasputin-control-plane/api/internal/tlsca"
	"github.com/geekdojo/rasputin-control-plane/secret"
	pkcs12 "software.sslmate.com/src/go-pkcs12"
)

// RunCIRCases runs ciRCases against rig as parallel subtests: a row with
// test cases runs each as a subtest named by its TC ID, and a row with a
// body runs it through checkPending. The functional test
// (radius_functional_test.go, in the external test package so it shares the
// package's TestMain) calls it after rig.ProveDelivery, with the package's
// identity environment: Identity 9.2's cases need the real Keycloak behind
// the bridge rig (radius_bridge_test.go), which is built first, before the
// rendered server is.
func RunCIRCases(t *testing.T, rig *RadiusRig, env *Env) {
	t.Helper()
	b := newBridgeRig(t, rig, env)
	for _, c := range ciRCases {
		t.Run(c.id, func(t *testing.T) {
			t.Parallel()
			if len(c.tcs) == 0 {
				checkPending(t, t.Context(), c, rig)
				return
			}
			for _, tc := range c.tcs {
				t.Run(tc.id, func(t *testing.T) {
					s, release, err := rig.Rendered(t.Context(), nasSecret)
					defer release()
					if err == nil {
						err = errors.Join(tc.body(t.Context(), b, s), restorePasswordWiFi(t.Context(), s))
					}
					if err != nil {
						t.Errorf("%s %s: %v", c.id, tc.id, err)
					}
				})
			}
		})
	}
}

// restorePasswordWiFi turns password Wi-Fi back off after a case that
// turned it on: the rendered server is shared, and CI-R9 starts from off.
func restorePasswordWiFi(ctx context.Context, s *RenderedServer) error {
	st, err := s.Store().Get(ctx)
	if err != nil || !st.PasswordWiFi {
		return err
	}
	if err := s.SetPasswordWiFi(ctx, false); err != nil {
		return fmt.Errorf("restore password Wi-Fi off: %w", err)
	}
	return nil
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

// ciRCase is one CI-R case: a body, judged by checkPending, or, once its
// owner wrote it, the test cases that prove it.
type ciRCase struct {
	id      string
	proves  string // radius.md §14
	owner   string // the issue that turns it green
	pending bool
	want    error // the reason a pending case fails today
	body    func(ctx context.Context, r *RadiusRig) error
	tcs     []tcCase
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
const nasSecret = "identitytest-nas-secret"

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

// ciRCases is CI-R1 to CI-R12. The pending rows probe the stock server from
// a source it does not know, so today it ignores them.
var ciRCases = []ciRCase{
	{
		id:     "CI-R1",
		proves: "PAP: the Standard attributes per level; one identical Reject for a wrong password, a disabled account, no grant, an unknown user and PAP from an access-only device",
		owner:  ownerIdentity92,
		tcs:    []tcCase{{"TC-1043-03", tc1043_03}, {"TC-1043-04", tc1043_04}, {"TC-1043-29", tc1043_29}},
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
		owner:  ownerIdentity92,
		tcs:    []tcCase{{"TC-1043-08", tc1043_08}, {"TC-1043-09", tc1043_09}, {"TC-1043-10", tc1043_10}, {"TC-1043-33", tc1043_33}},
	},
	{
		id:     "CI-R4",
		proves: "EAP-TLS accepts; rejects after revocation, after a disable, on a serial mismatch and for a gear certificate",
		owner:  ownerIdentity92,
		// TC-1044-30 and -31 (geekdojo/geekdojo-brain#1044): an issued
		// certificate, joined, revoked and not brought back by a re-grant.
		tcs: []tcCase{{"TC-1043-19", tc1043_19}, {"TC-1044-30", tc1044_30}, {"TC-1044-31", tc1044_31}},
	},
	{
		id:     "CI-R5",
		proves: "EAP-TTLS refused while password Wi-Fi is off, accepted when on",
		owner:  ownerIdentity92,
		tcs:    []tcCase{{"TC-1043-20", tc1043_20}},
	},
	{
		id:     "CI-R6",
		proves: "a mapped %{User-Password} arrives literally",
		owner:  ownerIdentity92,
		tcs:    []tcCase{{"TC-1043-07", tc1043_07}},
	},
	{
		id:     "CI-R7",
		proves: "no captured body or container log holds the test password",
		owner:  ownerIdentity92,
		tcs:    []tcCase{{"TC-1043-21", tc1043_21}},
	},
	{
		id:     "CI-R8",
		proves: "100 failures clear the verifier and raise the warning",
		owner:  ownerIdentity92,
		tcs:    []tcCase{{"TC-1043-17", tc1043_17}},
	},
	{
		id:     "CI-R9",
		proves: "a recreated container answers a client with a fixed source port; an absent mount refuses to start; a registry change re-renders (the re-render part: " + ownerIdentity94 + ")",
		owner:  ownerIdentity91,
		// Identity 9.1's cases, then the registry's re-render
		// (geekdojo/geekdojo-brain#1045).
		tcs: []tcCase{{"TC-1042-25", ciR9Case}, {"TC-1045-24", tc1045_24}, {"TC-1045-25", tc1045_25}},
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
		owner:  ownerIdentity92,
		tcs:    []tcCase{{"TC-1043-23", tc1043_23}},
	},
	{
		id:     "CI-R12",
		proves: "the RadSec binding",
		owner:  ownerIdentity94,
		tcs: []tcCase{{"TC-1045-26", tc1045_26}, {"TC-1045-27", tc1045_27}, {"TC-1045-28", tc1045_28},
			{"TC-1045-29", tc1045_29}, {"TC-1045-30", tc1045_30}},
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
//     is decided (an unknown user's Access-Reject, since Identity 9.2), and
//     the malformed counter does not move;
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
	// Since Identity 9.2 the api decides it: an unknown user, refused.
	reply, out, err := s.RadclientHost(ctx, req, "-x", "-x")
	if err != nil || reply != AccessReject {
		return fmt.Errorf("CI-R2: an Access-Request with Message-Authenticator = %v, %v; want Access-Reject (an unknown user)", reply, err)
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

// ciR9Case is CI-R9 (TC-1042-25, -26, -27, -42) on the rendered server,
// whose lock the case runner holds.
func ciR9Case(ctx context.Context, _ *bridgeRig, s *RenderedServer) error {
	r := s.rig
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

// The CI-R9 registry cases (geekdojo/geekdojo-brain#1045): the product's
// Registry, Store and secrets.Service over the real pinned OpenBao under the
// shipped rasputin-api policy, registering devices on the rendered server's
// bridge through the add and remove workflows on the real job runner.

const (
	// renderedProbeIP is the registry cases' probe source on the server's
	// bridge (10.255.18.0/29): no fixed device holds it.
	renderedProbeIP = "10.255.18.4"
	// The registry cases' synthetic shared secrets.
	registrySecret   = "identitytest-shared-1045"
	registrySecret24 = "IdtRadRange24Vt7Lm3"
	// registryStoreCallTimeout bounds one store call on loopback; it decides
	// no state.
	registryStoreCallTimeout = 10 * time.Second
)

// registryAdmin is the administrator the registry cases submit as.
var registryAdmin = auth.Principal{Sub: "identitytest-radius-admin", Name: "admin", Roles: []string{"admin"},
	Session: auth.SessionRef{SID: "identitytest-radius-admin"}}

// renderedRegistry is the device registry a case set on the rendered
// server, with what it was built over.
type renderedRegistry struct {
	s      *RenderedServer
	reg    *radius.Registry
	runner *jobs.Runner
	ledger *jobs.Store
	dir    string
	close  func()
	cp     *tlsca.CA
}

// noChildren records nothing: the case runs the converge the child would.
type noChildren struct{}

func (noChildren) SubmitChild(context.Context, string, any, string, string) (*jobs.Job, error) {
	return &jobs.Job{ID: "identitytest-converge"}, nil
}

// newRenderedRegistry starts the real store and sets a Registry over it on
// s. done removes every device it registered, unsets it, converges, and
// stops the store.
func newRenderedRegistry(ctx context.Context, s *RenderedServer) (*renderedRegistry, func() error, error) {
	bin := os.Getenv("RASPUTIN_SECRETSTORE_BIN")
	if bin == "" {
		return nil, nil, errors.New("RASPUTIN_SECRETSTORE_BIN is not set, so there is no secret store binary for the registry cases")
	}
	log := s.rig.log
	dir, err := os.MkdirTemp(s.rig.root, "registry-")
	if err != nil {
		return nil, nil, err
	}
	var closers []func()
	closeAll := func() {
		for i := len(closers) - 1; i >= 0; i-- {
			closers[i]()
		}
	}
	fail := func(err error) (*renderedRegistry, func() error, error) {
		closeAll()
		return nil, nil, err
	}
	apiPolicy, err := storepolicy.Text(storepolicy.APIPolicy)
	if err != nil {
		return fail(err)
	}
	h, err := secretstoretest.New(secretstoretest.Config{BinaryPath: bin, TempParent: dir, Logger: log, Now: time.Now, Rand: rand.Reader})
	if err != nil {
		return fail(err)
	}
	st, err := h.StartWith(ctx, secretstoretest.Bootstrap{Mount: storepolicy.Mount, Roles: []secretstoretest.Role{
		{Name: storepolicy.APIPolicy, Policy: storepolicy.APIPolicy, PolicyText: apiPolicy},
	}})
	if err != nil {
		return fail(err)
	}
	closers = append(closers, func() { _ = st.Close(context.Background()) })
	tc, err := st.ClientTLSFor(storepolicy.APIPolicy)
	if err != nil {
		return fail(err)
	}
	u, err := url.Parse(st.URL())
	if err != nil {
		return fail(err)
	}
	client, err := secretstore.New(secretstore.Config{Addr: u, TLS: tc, CallTimeout: registryStoreCallTimeout, Logger: log})
	if err != nil {
		return fail(err)
	}
	closers = append(closers, client.CloseIdleConnections)
	monitor, err := storestate.New(storestate.Deps{Store: client, Now: time.Now, Log: log,
		JobRunning: func(context.Context, string) (bool, error) { return false, nil },
		Blank:      func(context.Context) (bool, error) { return false, nil },
	})
	if err != nil {
		return fail(err)
	}
	observed, err := storestate.NewObservedStore(client, monitor)
	if err != nil {
		return fail(err)
	}
	sess, err := storesession.New(storesession.Config{Role: storepolicy.APIPolicy, Login: client, Store: observed, Observer: monitor, Log: log})
	if err != nil {
		return fail(err)
	}
	repo, err := secrets.NewRepository(sess)
	if err != nil {
		return fail(err)
	}
	svc, err := secrets.NewService(secrets.Deps{Repo: repo, Transit: secretstoretest.NoTransit{}, Apps: noAppTargets{},
		Switch: noSwitch{}, Log: log})
	if err != nil {
		return fail(err)
	}
	ledger, err := jobs.OpenStore(ctx, filepath.Join(dir, "jobs.db"))
	if err != nil {
		return fail(err)
	}
	closers = append(closers, func() { _ = ledger.Close() })
	kp, err := authz.NewKindPolicy(resetApps{})
	if err != nil {
		return fail(err)
	}
	runner, err := jobs.NewAuthorizedRunner(ledger, nil, kp)
	if err != nil {
		return fail(err)
	}
	lists := filepath.Join(dir, "lists")
	if err := os.MkdirAll(lists, 0o700); err != nil {
		return fail(err)
	}
	if err := os.WriteFile(filepath.Join(lists, flows.DenylistFile), []byte("password\n"), 0o600); err != nil {
		return fail(err)
	}
	deny, err := pwpolicy.New(lists, "passwordBlacklist("+flows.DenylistFile+")")
	if err != nil {
		return fail(err)
	}
	caDeps := tlsca.Deps{Now: s.rig.cfg.Now, Rand: s.rig.cfg.Rand, Log: log}
	cp, err := tlsca.Load(tlsca.ControlplaneConfig(), s.rig.renderedCADir(), caDeps)
	if err != nil {
		return fail(err)
	}
	reg, err := radius.NewRegistry(radius.RegistryDeps{
		Store: s.store, Secrets: svc, Deny: deny, Runner: runner, Jobs: noChildren{}, Downloads: radius.NewDownloads(),
		NetworkCA: func() (*tlsca.CA, error) {
			return tlsca.Load(tlsca.NetworkAccessConfig(), s.rig.renderedTrustDir(), caDeps)
		},
		ControlplaneCA: cp, LAN: s.LAN, Rand: rand.Reader, Now: time.Now, Log: log,
	})
	if err != nil {
		return fail(err)
	}
	for _, wf := range reg.Workflows() {
		runner.Register(wf)
	}
	rr := &renderedRegistry{s: s, reg: reg, runner: runner, ledger: ledger, dir: dir, close: closeAll, cp: cp}
	s.SetRegistry(reg)
	done := func() error {
		var errs []error
		_, rows, err := s.store.ListDevices(context.Background())
		errs = append(errs, err)
		for _, row := range rows {
			if _, err := rr.remove(context.Background(), row.ID); err != nil {
				errs = append(errs, err)
			}
		}
		s.SetRegistry(nil)
		errs = append(errs, s.Converge(context.Background()))
		runner.Wait()
		closeAll()
		return errors.Join(errs...)
	}
	return rr, done, nil
}

// noAppTargets holds no app: the registry cases touch device refs only.
type noAppTargets struct{}

func (noAppTargets) TargetNode(context.Context, string) (string, bool, error) { return "", false, nil }

// noSwitch is the store switch: no device write marks it.
type noSwitch struct{}

func (noSwitch) MarkSwitched(context.Context) error {
	return errors.New("identitytest: a device secret write marked the store switch")
}

// finished is job id's ledger row once the runner has run it.
func (rr *renderedRegistry) finished(ctx context.Context, id string) (*jobs.Job, error) {
	rr.runner.Wait()
	return rr.ledger.GetJob(ctx, id)
}

// add registers a UDP gear device at address with sec through the add
// workflow and converges, as its converge child does. It returns the id.
func (rr *renderedRegistry) add(ctx context.Context, address, sec string) (string, error) {
	pl, err := rr.reg.CheckAdd(ctx, registryAdmin, radius.DeviceInput{Name: "identitytest device " + address, Address: address,
		Uses: radius.Uses{Gear: true}, Transport: string(radius.TransportUDP), Secret: secret.New([]byte(sec))})
	if err != nil {
		return "", fmt.Errorf("check the add of %s: %w", address, err)
	}
	j, err := rr.reg.Submit(ctx, registryAdmin, radius.KindDeviceAdd, pl)
	if err != nil {
		return "", fmt.Errorf("submit the add of %s: %w", address, err)
	}
	if j, err = rr.finished(ctx, j.ID); err != nil || j.Status != jobs.StatusSucceeded {
		return "", fmt.Errorf("the add of %s: %v %v", address, j, err)
	}
	var out struct {
		DeviceID string `json:"deviceId"`
	}
	steps, err := rr.ledger.ListSteps(ctx, j.ID)
	if err != nil || len(steps) == 0 || json.Unmarshal(steps[len(steps)-1].Result, &out) != nil || out.DeviceID == "" {
		return "", fmt.Errorf("the add of %s: no deviceId in its output (%v)", address, err)
	}
	return out.DeviceID, rr.s.Converge(ctx)
}

// remove removes id through the remove workflow, as POST /api/jobs does,
// and converges. It returns the job.
func (rr *renderedRegistry) remove(ctx context.Context, id string) (*jobs.Job, error) {
	j, err := rr.runner.SubmitFor(ctx, registryAdmin.Submitter(), radius.KindDeviceRemove, radius.DeviceRemoveSpec{DeviceID: id}, nil)
	if err != nil {
		return nil, err
	}
	if j, err = rr.finished(ctx, j.ID); err != nil || j.Status != jobs.StatusSucceeded {
		return j, fmt.Errorf("the remove of %s: %v %v", id, j, err)
	}
	return j, rr.s.Converge(ctx)
}

// probeFrom is a Status-Server from ip on the bridge with sec.
func probeFrom(ctx context.Context, s *RenderedServer, ip, sec string) (RadiusReply, string, error) {
	return s.RadclientFrom(ctx, ip, RadiusRequest{Code: "status", Secret: sec, Attrs: []string{"Message-Authenticator = 0x00"}})
}

// filesHold reports whether any of paths (and its -wal) holds needle.
func filesHold(needle string, paths ...string) (bool, error) {
	for _, p := range paths {
		for _, f := range []string{p, p + "-wal"} {
			b, err := os.ReadFile(f)
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err != nil {
				return false, err
			}
			if bytes.Contains(b, []byte(needle)) {
				return true, nil
			}
		}
	}
	return false, nil
}

// tc1045_24 is TC-1045-24 (CI-R9 re-render; TC-01 end to end): a device
// added at the probe address re-renders the server, which answers it; the
// secret is in no SQLite page and no job row; removed, it is unknown again.
func tc1045_24(ctx context.Context, _ *bridgeRig, s *RenderedServer) error {
	rr, done, err := newRenderedRegistry(ctx, s)
	if err != nil {
		return err
	}
	err = func() error {
		before, err := s.State(ctx)
		if err != nil {
			return err
		}
		id, err := rr.add(ctx, renderedProbeIP, registrySecret)
		if err != nil {
			return err
		}
		after, err := s.State(ctx)
		if err != nil || !after.Running || after.Label == before.Label {
			return fmt.Errorf("after the add, container %+v (%v), before %+v; want running with a new label", after, err, before)
		}
		gen, err := s.Generation(ctx)
		if err != nil {
			return err
		}
		conf, err := os.ReadFile(filepath.Join(gen, "clients.conf"))
		if err != nil || !strings.Contains(string(conf), "client "+id+" {") || !strings.Contains(string(conf), "ipaddr = "+renderedProbeIP) {
			return fmt.Errorf("the new generation's clients.conf does not name %s at %s (%v): %s", id, renderedProbeIP, err, conf)
		}
		if reply, out, err := probeFrom(ctx, s, renderedProbeIP, registrySecret); err != nil || reply != AccessAccept {
			return fmt.Errorf("a Status-Server from the registered %s = %v, %v; want Access-Accept: %s", renderedProbeIP, reply, err, out)
		}
		if held, err := filesHold(registrySecret, s.StorePath(), filepath.Join(rr.dir, "jobs.db")); err != nil || held {
			return fmt.Errorf("the shared secret is in a SQLite page or a job row: %v %v", held, err)
		}
		if _, err := rr.remove(ctx, id); err != nil {
			return err
		}
		if _, _, err := probeFrom(ctx, s, renderedProbeIP, registrySecret); !errors.Is(err, ErrNoReply) {
			return fmt.Errorf("a Status-Server from %s after the remove = %v, want no reply", renderedProbeIP, err)
		}
		logs, err := s.Logs(ctx)
		if err != nil {
			return err
		}
		for _, m := range unknownClientLine.FindAllSubmatch(logs, -1) {
			if string(m[1]) == renderedProbeIP {
				s.rig.log.Info("TC-1045-24 passed", "device_id", id, "unknown_client", string(m[0]))
				return nil
			}
		}
		return fmt.Errorf("after the remove, the server logged no unknown-client line naming %s", renderedProbeIP)
	}()
	return errors.Join(err, done())
}

// tc1045_25 is TC-1045-25: a /24 containing the probe source answers with
// its secret; with a /32 for the probe beside it, only the /32's secret is
// answered, and the /24's gets no reply.
func tc1045_25(ctx context.Context, _ *bridgeRig, s *RenderedServer) error {
	rr, done, err := newRenderedRegistry(ctx, s)
	if err != nil {
		return err
	}
	err = func() error {
		if _, err := rr.add(ctx, "10.255.18.0/24", registrySecret24); err != nil {
			return err
		}
		if st, err := s.State(ctx); err != nil || !st.Running {
			return fmt.Errorf("the container with a /24 client: %+v (%v), want running (the CIDR form loads)", st, err)
		}
		if reply, out, err := probeFrom(ctx, s, renderedProbeIP, registrySecret24); err != nil || reply != AccessAccept {
			return fmt.Errorf("a Status-Server from %s under the /24 = %v, %v; want Access-Accept: %s", renderedProbeIP, reply, err, out)
		}
		if _, err := rr.add(ctx, renderedProbeIP, registrySecret); err != nil {
			return err
		}
		if reply, out, err := probeFrom(ctx, s, renderedProbeIP, registrySecret); err != nil || reply != AccessAccept {
			return fmt.Errorf("a Status-Server from %s with the /32's secret = %v, %v; want Access-Accept: %s", renderedProbeIP, reply, err, out)
		}
		if _, _, err := probeFrom(ctx, s, renderedProbeIP, registrySecret24); !errors.Is(err, ErrNoReply) {
			return fmt.Errorf("a Status-Server from %s with the /24's secret beside the /32 = %v, want no reply", renderedProbeIP, err)
		}
		return nil
	}()
	return errors.Join(err, done())
}

// CI-R12, the RadSec binding (geekdojo/geekdojo-brain#1045, FR-RADSEC-CN):
// a RadSec device registered at the runner's own address, whose gear
// certificate (CN nas.<id>, from the network-access CA) is the RadSec client
// certificate eapol_test presents from that address.

// registryImportPassword is the gear files' synthetic import password.
const registryImportPassword = "identitytest-import-1045"

// radsecClient is a RadSec client certificate and key as files, and the
// controlplane CA that verifies the server.
type radsecClient struct{ ca, cert, key string }

// addRadSec registers a RadSec device at address through the add workflow,
// converges, and decodes its one-time gear file into PEM files.
func (rr *renderedRegistry) addRadSec(ctx context.Context, address string) (string, radsecClient, error) {
	pl, err := rr.reg.CheckAdd(ctx, registryAdmin, radius.DeviceInput{Name: "identitytest radsec " + address, Address: address,
		Uses: radius.Uses{Access: true}, Transport: string(radius.TransportRadSec), ImportPassword: secret.New([]byte(registryImportPassword))})
	if err != nil {
		return "", radsecClient{}, fmt.Errorf("check the RadSec add of %s: %w", address, err)
	}
	j, err := rr.reg.Submit(ctx, registryAdmin, radius.KindDeviceAdd, pl)
	if err != nil {
		return "", radsecClient{}, err
	}
	if j, err = rr.finished(ctx, j.ID); err != nil || j.Status != jobs.StatusSucceeded {
		return "", radsecClient{}, fmt.Errorf("the RadSec add of %s: %v %v", address, j, err)
	}
	f, ok := rr.reg.TakeDownload(j.ID, registryAdmin.Sub, registryAdmin.Session)
	if !ok {
		return "", radsecClient{}, fmt.Errorf("the RadSec add of %s left no gear file", address)
	}
	key, leaf, _, err := pkcs12.DecodeChain(f.Body, registryImportPassword)
	if err != nil {
		return "", radsecClient{}, fmt.Errorf("decode the gear file: %w", err)
	}
	id := strings.TrimPrefix(leaf.Subject.CommonName, "nas.")
	files, err := rr.clientFiles("gear-"+id, leaf, key)
	if err != nil {
		return "", radsecClient{}, err
	}
	return id, files, rr.s.Converge(ctx)
}

// clientFiles writes leaf and key as PEM, beside the controlplane CA.
func (rr *renderedRegistry) clientFiles(name string, leaf *x509.Certificate, key any) (radsecClient, error) {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return radsecClient{}, err
	}
	c := radsecClient{ca: filepath.Join(rr.dir, "cp-ca.pem"), cert: filepath.Join(rr.dir, name+".pem"), key: filepath.Join(rr.dir, name+".key")}
	for path, blk := range map[string]*pem.Block{
		c.ca: {Type: "CERTIFICATE", Bytes: rr.cp.Cert.Raw}, c.cert: {Type: "CERTIFICATE", Bytes: leaf.Raw},
		c.key: {Type: "PRIVATE KEY", Bytes: der},
	} {
		if err := os.WriteFile(path, pem.EncodeToMemory(blk), 0o600); err != nil {
			return radsecClient{}, err
		}
	}
	return c, nil
}

// radsecEapol is EAP-TLS for person over RadSec, presenting c.
func radsecEapol(ctx context.Context, s *RenderedServer, person deviceCert, c radsecClient) (EapolVerdict, string, error) {
	return s.EapolTestRadSec(ctx, tlsConfFor(person), c.ca, c.cert, c.key)
}

// withRadSec registers a RadSec device at the runner's own address and a
// person with a recorded Wi-Fi certificate, runs body, and removes it all.
func withRadSec(ctx context.Context, b *bridgeRig, s *RenderedServer, prefix string,
	body func(rr *renderedRegistry, gear radsecClient, person deviceCert) error) error {
	rr, done, err := newRenderedRegistry(ctx, s)
	if err != nil {
		return err
	}
	err = func() error {
		_, gear, err := rr.addRadSec(ctx, s.HostIP.String())
		if err != nil {
			return err
		}
		_, person, err := b.joinWithDevice(ctx, prefix, "")
		if err != nil {
			return err
		}
		return body(rr, gear, person)
	}()
	return errors.Join(err, done())
}

// silentButReceived fails unless run gets no reply at all while the server
// counts the request it received (the control).
func silentButReceived(ctx context.Context, s *RenderedServer, what string, run func() (EapolVerdict, string, error)) error {
	const requests = "FreeRADIUS-Total-Access-Requests"
	before, err := s.Stats(ctx)
	if err != nil {
		return err
	}
	if v, out, err := run(); !errors.Is(err, ErrEapolTimedOut) {
		return fmt.Errorf("%s: eapol_test %v, %v; want no reply: %s", what, v, err, tail([]byte(out), 30))
	}
	after, err := s.Stats(ctx)
	if err != nil {
		return err
	}
	if after[requests] <= before[requests] {
		return fmt.Errorf("%s: %s did not rise (%d, then %d), so no packet reached the server", what, requests, before[requests], after[requests])
	}
	return nil
}

// tc1045_26 is TC-1045-26 (CI-R12 1): the registered gear certificate, from
// its own address, carries a person's EAP-TLS to SUCCESS.
func tc1045_26(ctx context.Context, b *bridgeRig, s *RenderedServer) error {
	return withRadSec(ctx, b, s, "r12a", func(_ *renderedRegistry, gear radsecClient, person deviceCert) error {
		if v, out, err := radsecEapol(ctx, s, person, gear); err != nil || v != EapolSuccess {
			return fmt.Errorf("EAP-TLS over RadSec with the registered gear certificate: %v, %v; want SUCCESS: %s", v, err, tail([]byte(out), 30))
		}
		return nil
	})
}

// tc1045_27 is TC-1045-27 (CI-R12 2): another registered device's gear
// certificate, from the first device's address, gets no reply.
func tc1045_27(ctx context.Context, b *bridgeRig, s *RenderedServer) error {
	return withRadSec(ctx, b, s, "r12b", func(rr *renderedRegistry, _ radsecClient, person deviceCert) error {
		_, other, err := rr.addRadSec(ctx, renderedProbeIP)
		if err != nil {
			return err
		}
		return silentButReceived(ctx, s, "another device's gear certificate from the first device's address",
			func() (EapolVerdict, string, error) { return radsecEapol(ctx, s, person, other) })
	})
}

// tc1045_28 is TC-1045-28 (CI-R12 3): a person's Wi-Fi certificate as the
// RadSec client certificate gets no reply.
func tc1045_28(ctx context.Context, b *bridgeRig, s *RenderedServer) error {
	return withRadSec(ctx, b, s, "r12c", func(_ *renderedRegistry, gear radsecClient, person deviceCert) error {
		as := radsecClient{ca: gear.ca, cert: person.cert, key: person.key}
		return silentButReceived(ctx, s, "a person's Wi-Fi certificate as the RadSec client",
			func() (EapolVerdict, string, error) { return radsecEapol(ctx, s, person, as) })
	})
}

// tc1045_29 is TC-1045-29 (CI-R12 4): a client certificate named for the
// registered device, from its address, but signed by a CA other than the
// cluster's network-access CA, fails the TLS handshake, and no RADIUS packet
// is processed. The foreign CA is a test-only network-access CA with its own
// key: the same subject and usages as the real one, so only the signature
// differs. (The controlplane CA the case first named issues server leaves
// only, so it cannot sign a client certificate at all.)
func tc1045_29(ctx context.Context, b *bridgeRig, s *RenderedServer) error {
	return withRadSec(ctx, b, s, "r12d", func(rr *renderedRegistry, gear radsecClient, person deviceCert) error {
		id := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(gear.cert), "gear-"), ".pem")
		dir, err := os.MkdirTemp(rr.dir, "foreign-")
		if err != nil {
			return err
		}
		deps := tlsca.Deps{Now: b.rig.cfg.Now, Rand: b.rig.cfg.Rand, Log: b.rig.cfg.Logger}
		foreign, err := tlsca.Ensure(tlsca.NetworkAccessConfig(), filepath.Join(dir, "ca"), "identitytest", deps)
		if err != nil {
			return err
		}
		leaf, err := foreign.MintLeafToDisk(dir, tlsca.LeafSpec{Usage: tlsca.UsageClient, CommonName: "nas." + id})
		if err != nil {
			return err
		}
		const requests = "FreeRADIUS-Total-Access-Requests"
		before, err := s.Stats(ctx)
		if err != nil {
			return err
		}
		v, out, err := radsecEapol(ctx, s, person, radsecClient{ca: gear.ca, cert: leaf.CertPath, key: leaf.KeyPath})
		refusal := handshakeRefusal(out)
		if !errors.Is(err, ErrEapolTimedOut) || refusal == "" {
			return fmt.Errorf("a foreign CA's nas.%s certificate: eapol_test %v, %v; want the TLS handshake to fail: %s", id, v, err, tail([]byte(out), 30))
		}
		after, err := s.Stats(ctx)
		if err != nil {
			return err
		}
		if after[requests] != before[requests] {
			return fmt.Errorf("a foreign CA's certificate: %s moved from %d to %d; want no packet processed", requests, before[requests], after[requests])
		}
		s.rig.log.Info("TC-1045-29 handshake refused", "line", refusal)
		return nil
	})
}

// handshakeRefusal is the line of eapol_test's RadSec client log that shows
// the server refused the TLS handshake, or "" when it shows none or the
// handshake completed. hostapd's radius_client.c logs "RADIUS: TLS
// handshake failed" when it reads the server's alert, and "RADIUS: No TCP
// data available" when the server closes the connection; a handshake that
// completes logs "RADIUS: TLS connection established" first, so a close
// after that is not a refusal.
func handshakeRefusal(out string) string {
	if strings.Contains(out, "RADIUS: TLS connection established") {
		return ""
	}
	for _, line := range []string{"RADIUS: TLS handshake failed", "RADIUS: No TCP data available"} {
		if strings.Contains(out, line) {
			return line
		}
	}
	return ""
}

// tc1045_30 is TC-1045-30 (CI-R12 5): after the first TLS connection
// closes, a second one is answered too.
func tc1045_30(ctx context.Context, b *bridgeRig, s *RenderedServer) error {
	return withRadSec(ctx, b, s, "r12e", func(_ *renderedRegistry, gear radsecClient, person deviceCert) error {
		for i := 1; i <= 2; i++ {
			if v, out, err := radsecEapol(ctx, s, person, gear); err != nil || v != EapolSuccess {
				return fmt.Errorf("connection %d: EAP-TLS over RadSec %v, %v; want SUCCESS: %s", i, v, err, tail([]byte(out), 30))
			}
		}
		return nil
	})
}
