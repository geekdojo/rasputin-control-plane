package identitytest

// The RADIUS bridge rig for Identity 9.2's CI cases
// (geekdojo/geekdojo-brain#1043, the plan's CI harness): the rendered
// FreeRADIUS server asks the real api bridge (apipkg.NewRadiusBridgeServer,
// the production handlers and node admission) on a real TLS 1.3 listener
// that requires a client key, reached from the container through
// host-gateway. Behind it are a real inventory.Store holding the control
// plane's own radius key, and the real radius.Decider over the rendered
// server's own store and the real Keycloak, with the baseline realm and the
// product's user profile. The rig owns two relays it can close: one in
// front of the bridge listener (the api down) and one between the decider
// and Keycloak (the identity service down). The decider's clock is the
// rig's, which a case steps past each wait (CI-R8); it is a collaborator,
// not a mock.

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	apipkg "github.com/geekdojo/rasputin-control-plane/api/internal/api"
	idclient "github.com/geekdojo/rasputin-control-plane/api/internal/identity/client"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/flows"
	"github.com/geekdojo/rasputin-control-plane/api/internal/inventory"
	"github.com/geekdojo/rasputin-control-plane/api/internal/looptls"
	"github.com/geekdojo/rasputin-control-plane/api/internal/radius"
	"github.com/geekdojo/rasputin-control-plane/api/internal/tlsca"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

// The rig's nodes: the control plane itself, the only caller the decider
// answers, and another member.
const (
	bridgeSelfNode  = "identitytest-cp"
	bridgeOtherNode = "identitytest-node2"
)

// bridgeRequestBound is FreeRADIUS's rlm_rest timeout for one bridge call
// (bridgeRequestTimeout, mods/rest's timeout = 4): each decision must end
// inside it (TC-1043-03).
const bridgeRequestBound = 4 * time.Second

// tcpRelay forwards TCP connections from a fixed listen address to a
// target. close refuses new connections and ends every open one; open
// listens again on the same address.
type tcpRelay struct {
	mu     sync.Mutex
	addr   string // the listen address; its port is fixed after the first open
	target string
	ln     net.Listener
	conns  map[net.Conn]struct{}
}

func newRelay(listen, target string) (*tcpRelay, error) {
	r := &tcpRelay{addr: listen, target: target, conns: map[net.Conn]struct{}{}}
	if err := r.open(); err != nil {
		return nil, err
	}
	return r, nil
}

// port is the relay's listen port.
func (r *tcpRelay) port() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	_, p, _ := net.SplitHostPort(r.addr)
	n, _ := strconv.Atoi(p)
	return n
}

func (r *tcpRelay) open() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.ln != nil {
		return nil
	}
	ln, err := net.Listen("tcp", r.addr)
	if err != nil {
		return fmt.Errorf("identitytest: relay listen %s: %w", r.addr, err)
	}
	r.ln, r.addr = ln, ln.Addr().String()
	go r.serve(ln)
	return nil
}

func (r *tcpRelay) serve(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go r.forward(c)
	}
}

func (r *tcpRelay) forward(in net.Conn) {
	r.mu.Lock()
	target, open := r.target, r.ln != nil
	r.mu.Unlock()
	if !open || target == "" {
		_ = in.Close()
		return
	}
	out, err := net.Dial("tcp", target)
	if err != nil {
		_ = in.Close()
		return
	}
	r.mu.Lock()
	if r.ln == nil {
		r.mu.Unlock()
		_ = in.Close()
		_ = out.Close()
		return
	}
	r.conns[in], r.conns[out] = struct{}{}, struct{}{}
	r.mu.Unlock()
	done := make(chan struct{}, 2)
	pipe := func(dst, src net.Conn) {
		_, _ = io.Copy(dst, src)
		_ = dst.Close()
		_ = src.Close()
		done <- struct{}{}
	}
	go pipe(out, in)
	go pipe(in, out)
	<-done
	<-done
	r.mu.Lock()
	delete(r.conns, in)
	delete(r.conns, out)
	r.mu.Unlock()
}

// dropConns ends every forwarded connection, so the next request makes a
// new one (and, through a TLS listener, a new handshake).
func (r *tcpRelay) dropConns() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for c := range r.conns {
		_ = c.Close()
	}
}

func (r *tcpRelay) close() {
	r.mu.Lock()
	ln := r.ln
	r.ln = nil
	r.mu.Unlock()
	if ln != nil {
		_ = ln.Close()
	}
	r.dropConns()
}

func (r *tcpRelay) setTarget(target string) {
	r.mu.Lock()
	r.target = target
	r.mu.Unlock()
	r.dropConns()
}

// rigClock is the decider's clock: the real time plus an offset a case
// steps.
type rigClock struct{ off atomic.Int64 }

func (c *rigClock) Now() time.Time       { return time.Now().Add(time.Duration(c.off.Load())) }
func (c *rigClock) step(d time.Duration) { c.off.Add(int64(d)) }

// bridgeExchange is one request the bridge served: its route, the request
// and answer bodies, the status and how long the decision took.
type bridgeExchange struct {
	path      string
	request   []byte
	status    int
	answer    []byte
	took      time.Duration
	startedAt int // the recorder's record count when it arrived
}

// captureWriter records the answer the handler writes.
type captureWriter struct {
	http.ResponseWriter
	status int
	body   bytes.Buffer
}

func (w *captureWriter) WriteHeader(code int) { w.status = code; w.ResponseWriter.WriteHeader(code) }
func (w *captureWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	w.body.Write(b)
	return w.ResponseWriter.Write(b)
}

// lineLog collects the lines a log.Logger writes: the listener's TLS
// handshake errors.
type lineLog struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *lineLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lineLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// bridgeRig is the api side of the rendered server.
type bridgeRig struct {
	rig   *RadiusRig
	env   *Env
	clock *rigClock
	inv   *inventory.Store
	dec   *radius.Decider
	log   *slog.Logger
	rec   *logkittest.Recorder

	// fixtures is a session straight to Keycloak, for the cases' accounts:
	// it never goes through idp, so closing idp leaves it working.
	fixtures *idclient.Session
	idp      *tcpRelay // the decider's path to Keycloak
	bridge   *tcpRelay // FreeRADIUS's path to the api
	cpRoots  *x509.CertPool
	tlsErrs  *lineLog // the listeners' error log, kept off stderr
	// good and foreign are the two listeners' leaves.
	good, foreign tls.Certificate

	// goodAddr is the api's listener; foreignAddr serves the same handler
	// under a foreign CA's leaf for the same name, with session ticket keys
	// of its own, as another server would (TC-1043-10).
	goodAddr, foreignAddr string
	// foreignHandshakes counts the foreign listener's completed handshakes.
	foreignHandshakes atomic.Int64
	// unregistered makes the converger's registration of the bridge key a
	// no-op (TC-1043-23).
	unregistered atomic.Bool

	// keys a case presents straight to the listener, and a radius key
	// that is not the rendered server's (TC-1043-23).
	selfCollector, selfAgent, otherRadius tls.Certificate
	decoySPKI                             string
	invPath                               string

	mu        sync.Mutex
	exchanges []bridgeExchange
	n         atomic.Int64 // fixture name counter
}

// newBridgeRig builds the rig and attaches it to rig before the rendered
// server is first made, then makes it, so the decider reads the server's
// own store.
func newBridgeRig(t *testing.T, rig *RadiusRig, env *Env) *bridgeRig {
	t.Helper()
	ctx := t.Context()
	importBaseline(t, env)
	recLog, rec := logkittest.New()
	b := &bridgeRig{rig: rig, env: env, clock: &rigClock{}, rec: rec, tlsErrs: &lineLog{},
		log: slog.New(slog.NewMultiHandler(rig.cfg.Logger.Handler(), recLog.Handler()))}

	// Keycloak: the fixture session straight to it, the decider's through
	// the relay.
	apiLeaf, err := env.CA().MintLeafToDisk(t.TempDir(), tlsca.LeafSpec{Usage: tlsca.UsageClient, CommonName: "rasputin-api"})
	if err != nil {
		t.Fatal(err)
	}
	kc, err := url.Parse(env.KeycloakURL())
	if err != nil {
		t.Fatal(err)
	}
	b.fixtures = bridgeSession(t, env, apiLeaf, env.KeycloakURL(), env.log)
	if b.idp, err = newRelay("127.0.0.1:0", kc.Host); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(b.idp.close)
	deciderSession := bridgeSession(t, env, apiLeaf, "https://127.0.0.1:"+strconv.Itoa(b.idp.port()), b.log)
	if err := b.applyProfile(ctx); err != nil {
		t.Fatal(err)
	}

	// The node registry: both nodes members with live tokens.
	b.invPath = filepath.Join(t.TempDir(), "inventory.db")
	b.inv, err = inventory.OpenStore(ctx, b.invPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = b.inv.Close() })
	for _, id := range []string{bridgeSelfNode, bridgeOtherNode} {
		if err := b.inv.Insert(ctx, &proto.Node{ID: id, Role: proto.RoleCompute, Hostname: id}); err != nil {
			t.Fatal(err)
		}
	}
	b.inv.Registry().ReplaceLiveTokens(map[string][]string{bridgeSelfNode: {"tok-cp"}, bridgeOtherNode: {"tok-node2"}})
	var collectorSPKI, agentSPKI, otherSPKI string
	b.selfCollector, collectorSPKI = bridgeTestKey(t, rig)
	b.selfAgent, agentSPKI = bridgeTestKey(t, rig)
	b.otherRadius, otherSPKI = bridgeTestKey(t, rig)
	_, b.decoySPKI = bridgeTestKey(t, rig)
	if _, err := b.inv.SetNodeKeys(ctx, bridgeSelfNode, proto.NodeKeys{proto.NodeKeyCollector: collectorSPKI, proto.NodeKeyAgent: agentSPKI}); err != nil {
		t.Fatal(err)
	}
	if _, err := b.inv.SetNodeKeys(ctx, bridgeOtherNode, proto.NodeKeys{proto.NodeKeyRadius: otherSPKI}); err != nil {
		t.Fatal(err)
	}

	// The bridge listener's leaves: the controlplane CA's, which FreeRADIUS
	// trusts, and a foreign CA's for the same name (TC-1043-10).
	deps := tlsca.Deps{Now: rig.cfg.Now, Rand: rig.cfg.Rand, Log: rig.cfg.Logger}
	cp, err := tlsca.Ensure(tlsca.ControlplaneConfig(), rig.renderedCADir(), "identitytest", deps)
	if err != nil {
		t.Fatal(err)
	}
	b.cpRoots = x509.NewCertPool()
	b.cpRoots.AddCert(cp.Cert)
	foreignCA, err := tlsca.Ensure(tlsca.ControlplaneConfig(), filepath.Join(t.TempDir(), "foreign"), "identitytest", deps)
	if err != nil {
		t.Fatal(err)
	}
	b.good, b.foreign = bridgeServerLeaf(t, cp), bridgeServerLeaf(t, foreignCA)

	// FreeRADIUS reaches the bridge through host-gateway, so its relay
	// listens on every address; the api's listener itself is on loopback.
	if b.bridge, err = newRelay("0.0.0.0:0", ""); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(b.bridge.close)
	rig.bridge = &renderedBridge{
		url:      "https://" + renderedBridgeHost + ":" + strconv.Itoa(b.bridge.port()),
		register: b.registerBridgeKey,
	}
	s, release, err := rig.Rendered(ctx, nasSecret)
	release()
	if err != nil {
		t.Fatal(err)
	}

	// The decider and the api over them.
	keycloak, err := radius.NewKeycloakAccounts(deciderSession, baselineRealm, rig.cfg.Rand)
	if err != nil {
		t.Fatal(err)
	}
	users, err := accounts.NewUsers(accounts.UsersDeps{Admin: deciderSession, Realm: baselineRealm, ConsoleClient: baselineConsole})
	if err != nil {
		t.Fatal(err)
	}
	b.dec, err = radius.NewDecider(radius.DeciderDeps{
		Accounts: keycloak, Clearer: users, Checker: radius.Argon2Checker{},
		// The fixed devices, and a case's registry beside them (#1045).
		Devices: s.Lookup(), Failures: s.Store(), State: s.Store(), Sessions: s.Store(), Now: b.clock.Now,
		SelfNodeID: bridgeSelfNode, Cap: radius.CheckCap, Rand: rig.cfg.Rand, Log: b.log,
	})
	if err != nil {
		t.Fatal(err)
	}
	ids := func() string { id, _ := randomHex(rig.cfg.Rand, 8); return id }
	api, err := apipkg.NewRadiusBridgeServer(b.dec, b.log, ids)
	if err != nil {
		t.Fatal(err)
	}
	handler := b.capture(api.RadiusBridgeHandler())
	newListener := func(leaf tls.Certificate) (*http.Server, net.Listener) {
		hs := &http.Server{
			Handler: handler,
			TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAnyClientCert,
				Certificates: []tls.Certificate{leaf}},
			ErrorLog:          log.New(b.tlsErrs, "", 0),
			ReadHeaderTimeout: radiusCallBound,
		}
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = hs.Close() })
		return hs, ln
	}
	hs, ln := newListener(b.good)
	if err := api.WireObsIngest(hs, b.inv.Registry()); err != nil {
		t.Fatal(err)
	}
	go func() { _ = hs.ServeTLS(ln, "", "") }()
	foreignHS, foreignLn := newListener(b.foreign)
	// curl verifies the server's certificate after the handshake
	// (SSL_VERIFY_NONE, then SSL_get_verify_result) and closes without a
	// request, so a refused leaf is a completed handshake that serves
	// nothing, not a handshake error.
	foreignHS.TLSConfig.VerifyConnection = func(tls.ConnectionState) error {
		b.foreignHandshakes.Add(1)
		return nil
	}
	go func() { _ = foreignHS.ServeTLS(foreignLn, "", "") }()
	b.goodAddr, b.foreignAddr = ln.Addr().String(), foreignLn.Addr().String()
	b.bridge.setTarget(b.goodAddr)
	return b
}

// bridgeSession is an Admin API session as rasputin-admin over base.
func bridgeSession(t *testing.T, env *Env, leaf tlsca.LeafPaths, base string, log *slog.Logger) *idclient.Session {
	t.Helper()
	cfg, err := looptls.NewClientTLS(env.CA().CertPEM, leaf.CertPath, leaf.KeyPath)
	if err != nil {
		t.Fatal(err)
	}
	addr, err := url.Parse(base)
	if err != nil {
		t.Fatal(err)
	}
	mgmt, err := url.Parse(env.ManagementURL())
	if err != nil {
		t.Fatal(err)
	}
	c, err := idclient.New(idclient.Config{Addr: addr, MgmtAddr: mgmt, TLS: cfg, CallTimeout: 30 * time.Second, Logger: log})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.CloseIdleConnections)
	s, err := idclient.NewSession(idclient.SessionConfig{Login: c, Admin: c, Realm: baselineRealm, ClientID: baselineAdminClient, Log: log})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// bridgeTestKey is a fresh node key in its self-signed wrapper, and its
// SPKI hash: made as the bridge key is made.
func bridgeTestKey(t *testing.T, rig *RadiusRig) (tls.Certificate, string) {
	t.Helper()
	k, err := radius.EnsureBridgeKey(filepath.Join(t.TempDir(), "key"), rig.cfg.Rand)
	if err != nil {
		t.Fatal(err)
	}
	defer k.Key.Destroy()
	pair, err := tls.X509KeyPair(k.CertPEM, k.Key.Reveal())
	if err != nil {
		t.Fatal(err)
	}
	return pair, k.SPKI
}

// bridgeServerLeaf is a server leaf from ca for renderedBridgeHost.
func bridgeServerLeaf(t *testing.T, ca *tlsca.CA) tls.Certificate {
	t.Helper()
	certPEM, keyPEM, err := ca.MintLeaf(tlsca.LeafSpec{Usage: tlsca.UsageServer, CommonName: renderedBridgeHost, DNSNames: []string{renderedBridgeHost}})
	if err != nil {
		t.Fatal(err)
	}
	defer keyPEM.Destroy()
	pair, err := tls.X509KeyPair(certPEM, keyPEM.Reveal())
	if err != nil {
		t.Fatal(err)
	}
	return pair
}

// registerBridgeKey is the converger's RegisterBridgeKey: the composition
// root's inv.SetNodeKeys for the self node, unless a case turned it off.
func (b *bridgeRig) registerBridgeKey(ctx context.Context, spki string) error {
	if b.unregistered.Load() {
		return nil
	}
	_, err := b.inv.SetNodeKeys(ctx, bridgeSelfNode, proto.NodeKeys{proto.NodeKeyRadius: spki})
	return err
}

// capture records each exchange, then serves it.
func (b *bridgeRig) capture(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<16))
		r.Body = io.NopCloser(bytes.NewReader(body))
		cw := &captureWriter{ResponseWriter: w}
		since := len(b.rec.Records())
		start := time.Now()
		next.ServeHTTP(cw, r)
		ex := bridgeExchange{path: r.URL.Path, request: body, status: cw.status, answer: cw.body.Bytes(), took: time.Since(start), startedAt: since}
		b.mu.Lock()
		b.exchanges = append(b.exchanges, ex)
		b.mu.Unlock()
	})
}

// exchangesSince are the exchanges after the first n.
func (b *bridgeRig) exchangesSince(n int) []bridgeExchange {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]bridgeExchange(nil), b.exchanges[min(n, len(b.exchanges)):]...)
}

func (b *bridgeRig) exchangeCount() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.exchanges)
}

// bridgeRecord is one of the api's "radius bridge" INFO records.
type bridgeRecord struct{ correlationID, route, outcome, reason, device, account string }

// bridgeRecordsSince are the api's "radius bridge" records after the
// recorder's first n.
func (b *bridgeRig) bridgeRecordsSince(n int) []bridgeRecord {
	var out []bridgeRecord
	all := b.rec.Records()
	for _, r := range all[min(n, len(all)):] {
		if r.Level != slog.LevelInfo || r.Message != "radius bridge" {
			continue
		}
		a := func(k string) string { v, _ := logkittest.Attr(r, k); return v }
		out = append(out, bridgeRecord{a("correlation_id"), a("route"), a("outcome"), a("reason"), a("device_id"), a("account_id")})
	}
	return out
}

// lastReason is the reason of the one bridge record since n, failing
// unless there is exactly one.
func (b *bridgeRig) lastRecord(n int) (bridgeRecord, error) {
	recs := b.bridgeRecordsSince(n)
	if len(recs) != 1 {
		return bridgeRecord{}, fmt.Errorf("the api wrote %d radius bridge records, want 1: %+v", len(recs), recs)
	}
	return recs[0], nil
}

// applyProfile writes the product's user profile to the realm, as the
// identity converger does, so the network attributes are declared and
// admin-only.
func (b *bridgeRig) applyProfile(ctx context.Context) error {
	path := "/admin/realms/" + baselineRealm + "/users/profile"
	var raw json.RawMessage
	if _, err := b.fixtures.Admin(ctx, http.MethodGet, path, nil, &raw); err != nil {
		return fmt.Errorf("identitytest: read the user profile: %w", err)
	}
	p, _, err := flows.ApplyProfile(raw)
	if err != nil {
		return err
	}
	if _, err := b.fixtures.Admin(ctx, http.MethodPut, path, p, nil); err != nil {
		return fmt.Errorf("identitytest: write the user profile: %w", err)
	}
	return nil
}

// fixture is a test account at Keycloak.
type fixture struct {
	id, name string
	password string // synthetic test data
	verifier string // its PHC string; "" for none
}

// fixtureSpec is what a test account holds.
type fixtureSpec struct {
	grants   []radius.Level
	password string // "" sets no verifier
	disabled bool
	devices  []string // rasputin_network_devices values
}

// account creates a test account under a fresh name with prefix.
func (b *bridgeRig) account(ctx context.Context, prefix string, spec fixtureSpec) (fixture, error) {
	suffix, err := randomHex(b.rig.cfg.Rand, 3)
	if err != nil {
		return fixture{}, err
	}
	f := fixture{name: fmt.Sprintf("radius-%s-%s%d", prefix, suffix, b.n.Add(1)), password: spec.password}
	attrs := map[string][]string{}
	for _, g := range spec.grants {
		attrs[radius.AttrNetworkGrants] = append(attrs[radius.AttrNetworkGrants], string(g))
	}
	if spec.password != "" {
		v, err := radius.NewVerifier(secret.New([]byte(spec.password)), b.rig.cfg.Rand)
		if err != nil {
			return fixture{}, err
		}
		f.verifier = string(v.Reveal())
		v.Destroy()
		attrs[radius.AttrNetworkVerifier] = []string{f.verifier}
	}
	if len(spec.devices) > 0 {
		attrs[radius.AttrNetworkDevices] = spec.devices
	}
	body := map[string]any{"username": f.name, "enabled": !spec.disabled, "email": f.name + "@radius.invalid",
		"emailVerified": true, "firstName": "Radius", "attributes": attrs}
	resp, err := b.fixtures.Admin(ctx, http.MethodPost, "/admin/realms/"+baselineRealm+"/users", body, nil)
	if err != nil {
		return fixture{}, fmt.Errorf("identitytest: create account %s: %w", f.name, err)
	}
	f.id = resp.Location[strings.LastIndex(resp.Location, "/")+1:]
	return f, nil
}

// update reads the account, lets change edit its representation, and
// writes it back.
func (b *bridgeRig) update(ctx context.Context, f fixture, change func(rep map[string]any, attrs map[string]any)) error {
	path := "/admin/realms/" + baselineRealm + "/users/" + url.PathEscape(f.id)
	var rep map[string]any
	if _, err := b.fixtures.Admin(ctx, http.MethodGet, path, nil, &rep); err != nil {
		return fmt.Errorf("identitytest: read account %s: %w", f.name, err)
	}
	attrs, _ := rep["attributes"].(map[string]any)
	if attrs == nil {
		attrs = map[string]any{}
	}
	change(rep, attrs)
	rep["attributes"] = attrs
	if _, err := b.fixtures.Admin(ctx, http.MethodPut, path, rep, nil); err != nil {
		return fmt.Errorf("identitytest: write account %s: %w", f.name, err)
	}
	return nil
}

// hasVerifier reports whether Keycloak holds the account's network
// password verifier.
func (b *bridgeRig) hasVerifier(ctx context.Context, f fixture) (bool, error) {
	var rep struct {
		Attributes map[string][]string `json:"attributes"`
	}
	if _, err := b.fixtures.Admin(ctx, http.MethodGet, "/admin/realms/"+baselineRealm+"/users/"+url.PathEscape(f.id), nil, &rep); err != nil {
		return false, fmt.Errorf("identitytest: read account %s: %w", f.name, err)
	}
	return len(rep.Attributes[radius.AttrNetworkVerifier]) > 0, nil
}

// deviceCert is a device certificate from the rendered server's
// network-access CA, its files and its serial.
type deviceCert struct {
	cert, key string
	serial    *big.Int
}

func (b *bridgeRig) deviceCert(cn string) (deviceCert, error) {
	deps := tlsca.Deps{Now: b.rig.cfg.Now, Rand: b.rig.cfg.Rand, Log: b.rig.cfg.Logger}
	ca, err := tlsca.Load(tlsca.NetworkAccessConfig(), b.rig.renderedTrustDir(), deps)
	if err != nil {
		return deviceCert{}, fmt.Errorf("identitytest: the network-access CA: %w", err)
	}
	dir, err := os.MkdirTemp(b.rig.root, "device-")
	if err != nil {
		return deviceCert{}, err
	}
	leaf, err := ca.MintLeafToDisk(dir, tlsca.LeafSpec{Usage: tlsca.UsageClient, CommonName: cn})
	if err != nil {
		return deviceCert{}, fmt.Errorf("identitytest: mint the device certificate %q: %w", cn, err)
	}
	raw, err := os.ReadFile(leaf.CertPath)
	if err != nil {
		return deviceCert{}, err
	}
	blk, _ := pem.Decode(raw)
	if blk == nil {
		return deviceCert{}, errors.New("identitytest: the device certificate is not PEM")
	}
	c, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return deviceCert{}, err
	}
	return deviceCert{cert: leaf.CertPath, key: leaf.KeyPath, serial: c.SerialNumber}, nil
}

// deviceRecord is a rasputin_network_devices value for device with serial.
func deviceRecord(device string, serial *big.Int) string {
	return fmt.Sprintf("%s:%x:linux:1766275200:CI device", device, serial)
}

// tlsConfFor is eapol_test's EAP-TLS network block for c.
func tlsConfFor(c deviceCert) string {
	return fmt.Sprintf("network={\n\tkey_mgmt=WPA-EAP\n\teap=TLS\n\tidentity=\"identitytest-device\"\n\tclient_cert=%q\n\tprivate_key=%q\n}\n", c.cert, c.key)
}

// ttlsConfFor is eapol_test's EAP-TTLS/PAP network block for f.
func ttlsConfFor(f fixture) string {
	return fmt.Sprintf("network={\n\tkey_mgmt=WPA-EAP\n\teap=TTLS\n\tidentity=%q\n\tanonymous_identity=\"anonymous\"\n\tpassword=%q\n\tphase2=\"auth=PAP\"\n}\n", f.name, f.password)
}

// directClient presents cert to the bridge listener, through its relay,
// verifying the listener by the controlplane CA.
func (b *bridgeRig) directClient(cert tls.Certificate) *http.Client {
	tr := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: b.cpRoots,
		ServerName: renderedBridgeHost, Certificates: []tls.Certificate{cert}}}
	return &http.Client{Timeout: radiusCallBound, Transport: tr}
}

// post sends form to the bridge route path with c, and Basic credentials
// when user is set. It returns the status, or an error when no HTTP answer
// came.
func (b *bridgeRig) post(ctx context.Context, c *http.Client, path, form, user, password string) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://127.0.0.1:"+strconv.Itoa(b.bridge.port())+path, strings.NewReader(form))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if user != "" {
		req.SetBasicAuth(user, password)
	}
	resp, err := c.Do(req)
	if err != nil {
		return 0, err
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	return resp.StatusCode, nil
}

// bridgeKeyClient is directClient with the rendered server's own bridge
// key: what FreeRADIUS presents.
func (b *bridgeRig) bridgeKeyClient(s *RenderedServer) (*http.Client, error) {
	k, err := s.BridgeKey()
	if err != nil {
		return nil, err
	}
	defer k.Key.Destroy()
	pair, err := tls.X509KeyPair(k.CertPEM, k.Key.Reveal())
	if err != nil {
		return nil, err
	}
	return b.directClient(pair), nil
}

// replyDump is the answer in a radclient -x output: its code and length,
// and its attributes, one "Name = value" each, without
// Message-Authenticator, whose value differs per request by RFC 3579.
type replyDump struct {
	code, length string
	attrs        []string
}

// key is the dump with the request Identifier left out: two rejects are
// byte-identical (test-cases.md) when their keys are equal.
func (d replyDump) key() string {
	return d.code + " length " + d.length + "\n" + strings.Join(d.attrs, "\n")
}

func (d replyDump) has(attr string) bool {
	for _, a := range d.attrs {
		if a == attr {
			return true
		}
	}
	return false
}

func (d replyDump) hasName(name string) bool {
	for _, a := range d.attrs {
		if strings.HasPrefix(a, name+" = ") {
			return true
		}
	}
	return false
}

// parseReply reads the answer radclient -x printed: the "Received <code>
// Id N from … length L" line and the tab-indented attributes after it.
func parseReply(out string) (replyDump, error) {
	var d replyDump
	in := false
	for _, line := range strings.Split(out, "\n") {
		switch {
		case strings.HasPrefix(line, "Received "):
			f := strings.Fields(line)
			if len(f) < 2 {
				return d, fmt.Errorf("identitytest: radclient answer line %q", line)
			}
			d.code = f[1]
			if i := strings.LastIndex(line, " length "); i >= 0 {
				d.length = strings.TrimSpace(line[i+len(" length "):])
			}
			in = true
		case in && strings.HasPrefix(line, "\t") && strings.Contains(line, " = "):
			a := strings.TrimSpace(line)
			if !strings.HasPrefix(a, "Message-Authenticator = ") {
				d.attrs = append(d.attrs, a)
			}
		case in && !strings.HasPrefix(line, "\t"):
			in = false
		}
	}
	if d.code == "" {
		return d, fmt.Errorf("identitytest: radclient printed no answer: %s", out)
	}
	return d, nil
}

// eapolAccept is the Access-Accept's attribute dump in an eapol_test
// output (radius_msg_dump: "RADIUS message: code=2 …", then "   Attribute
// N (Name) length=L" and "      Value: v" lines), as name → value.
func eapolAccept(out string) (map[string]string, bool) {
	attrs := map[string]string{}
	in, found, name := false, false, ""
	for _, line := range strings.Split(out, "\n") {
		t := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(t, "RADIUS message: code="):
			in = strings.HasPrefix(t, "RADIUS message: code=2 ")
			found = found || in
			name = ""
		case in && strings.HasPrefix(t, "Attribute "):
			if i, j := strings.IndexByte(t, '('), strings.IndexByte(t, ')'); i >= 0 && j > i {
				name = t[i+1 : j]
				attrs[name] = ""
			}
		case in && name != "" && strings.HasPrefix(t, "Value: "):
			attrs[name] = strings.TrimPrefix(t, "Value: ")
		}
	}
	return attrs, found
}
