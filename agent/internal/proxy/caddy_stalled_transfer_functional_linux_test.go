//go:build linux

package proxy

// Functional test against a REAL Caddy binary: a transfer whose client stops
// for longer than Caddy's own idle limit still completes, in both directions.
//
// Caddy 2.11.6 and later abort a response whose client reads nothing for a
// minute, and a request whose client sends nothing for a minute. A paused
// download, a full video buffer and a phone that slept mid-upload all do that,
// so the config the agent renders turns both limits off (config.go
// httpServer). Whether a negative value does so is Caddy's behaviour, not
// ours, so only a real Caddy shows it.
//
// The test proves itself on every run. The config under test is the one the
// agent delivers and pushes, on 127.0.0.1:443. Beside it, in the same Caddy,
// runs a control server: a copy of that server with only the two settings
// removed, on another port. The same four transfers run on each, a download
// and an upload over HTTP/1.1 and HTTP/2, and every client stalls part-way.
//
//   - Every control transfer must be cut. That is the fact the test waits for,
//     seen at the app behind Caddy, rather than a guessed sleep: once it has
//     happened, the limit has passed. It also shows the test would fail
//     without the settings.
//   - The clients of the server under test, stalled since before the control's
//     were, then carry on, and each body must arrive whole.
//
// The limit is Caddy's default, one minute, which no setting changes without
// also being a setting under test, so the test takes a little over a minute.
//
// What it does not prove: the tailnet listener (the same httpServer renders
// it; TestRenderCaddyConfig_NoIdleLimitOnTransfers checks both), or a stall in
// a real app or browser.
//
// How to run it: root and RASPUTIN_CADDY_BIN, as the other real-Caddy tests;
// see caddy_websocket_functional_linux_test.go.

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/proto"
)

const (
	// stalledBody is far more than the sockets and HTTP/2 windows between the
	// app and a client that has stopped can hold, so the stall reaches Caddy.
	stalledBody = 64 << 20
	// beforeStall is how much of the body a client moves before it stops.
	beforeStall = 64 << 10
	// cutWithin bounds the wait for Caddy's one-minute limit on the control.
	cutWithin = 3 * time.Minute
	// cutMargin is how much longer the clients under test stay stalled.
	cutMargin = 5 * time.Second
)

// patternReader yields n deterministic bytes that repeat on no power of two,
// so a lost or repeated chunk changes the digest.
type patternReader struct{ off, n int64 }

func (p *patternReader) Read(b []byte) (int, error) {
	if p.off >= p.n {
		return 0, io.EOF
	}
	k := int(min(int64(len(b)), p.n-p.off))
	for i := range b[:k] {
		b[i] = byte((p.off + int64(i)) % 251)
	}
	p.off += int64(k)
	return k, nil
}

// digest reads r to its end and returns the length and SHA-256 of what came.
func digest(r io.Reader) (string, error) {
	h := sha256.New()
	n, err := io.Copy(h, r)
	return fmt.Sprintf("%d bytes, sha256 %s", n, hex.EncodeToString(h.Sum(nil))), err
}

// stallingReader reads r, but blocks after beforeStall bytes: it closes
// stalled, then waits for resume.
type stallingReader struct {
	r       io.Reader
	left    int
	stalled chan<- struct{}
	resume  <-chan struct{}
}

func (s *stallingReader) Read(b []byte) (int, error) {
	if s.left == 0 {
		s.left = -1
		close(s.stalled)
		<-s.resume
	}
	if s.left > 0 && len(b) > s.left {
		b = b[:s.left]
	}
	n, err := s.r.Read(b)
	if s.left > 0 {
		s.left -= n
	}
	return n, err
}

// stallApp is the app behind Caddy. GET answers stalledBody bytes; POST
// answers the digest of what it received. It records how each request ended
// from the app's side, by the X-Transfer name the client sent.
type stallApp struct {
	mu   sync.Mutex
	ends map[string]error
}

func (a *stallApp) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var err error
	if r.Method == http.MethodGet {
		w.Header().Set("Content-Length", strconv.Itoa(stalledBody))
		_, err = io.Copy(w, &patternReader{n: stalledBody})
	} else {
		var got string
		if got, err = digest(r.Body); err == nil {
			_, err = io.WriteString(w, got)
		}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.ends[r.Header.Get("X-Transfer")] = err
}

// ended reports whether the app saw the named transfer end, and with what.
func (a *stallApp) ended(name string) (err error, done bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	err, done = a.ends[name]
	return err, done
}

// transfer is one client's stalled download or upload.
type transfer struct {
	name    string
	stalled chan struct{}
	result  chan error
}

// startTransfer runs one transfer against addr and returns at once. The client
// stalls after beforeStall bytes until resume closes.
func startTransfer(ctx context.Context, name, method string, major int, addr, host string, roots *x509.CertPool, resume <-chan struct{}) *transfer {
	tr := &transfer{name: name, stalled: make(chan struct{}), result: make(chan error, 1)}
	want, _ := digest(&patternReader{n: stalledBody})
	next := "http/1.1"
	if major == 2 {
		next = "h2"
	}
	rt := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "tcp", addr)
		},
		TLSClientConfig:   &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12, NextProtos: []string{next}},
		ForceAttemptHTTP2: major == 2,
	}
	run := func() error {
		defer rt.CloseIdleConnections()
		stall := func(r io.Reader) io.Reader {
			return &stallingReader{r: r, left: beforeStall, stalled: tr.stalled, resume: resume}
		}
		var body io.Reader
		if method == http.MethodPost {
			body = stall(&patternReader{n: stalledBody})
		}
		req, err := http.NewRequestWithContext(ctx, method, "https://"+host+"/", body)
		if err != nil {
			return err
		}
		if body != nil {
			req.ContentLength = stalledBody
		}
		req.Header.Set("X-Transfer", name)
		resp, err := rt.RoundTrip(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK || resp.ProtoMajor != major {
			return fmt.Errorf("answered %d over %s, want 200 over HTTP/%d", resp.StatusCode, resp.Proto, major)
		}
		var got string
		if method == http.MethodPost {
			b, err := io.ReadAll(io.LimitReader(resp.Body, 512))
			if err != nil {
				return err
			}
			got = string(b)
		} else if got, err = digest(stall(resp.Body)); err != nil {
			return fmt.Errorf("body cut after %s: %w", got, err)
		}
		if got != want {
			return fmt.Errorf("body arrived as %s, want %s", got, want)
		}
		return nil
	}
	go func() { tr.result <- run() }()
	return tr
}

// controlConfig is the live config plus a "control" server on addr: the lan
// server without the two settings under test.
func controlConfig(t *testing.T, live, addr string) []byte {
	t.Helper()
	var cfg map[string]any
	if err := json.Unmarshal([]byte(live), &cfg); err != nil {
		t.Fatal(err)
	}
	srv := servers(t, cfg)
	control := map[string]any{}
	for k, v := range srv["lan"].(map[string]any) {
		control[k] = v
	}
	for _, key := range []string{"read_idle_timeout", "write_idle_timeout"} {
		if _, ok := control[key]; !ok {
			t.Fatalf("caddy's live config lacks %s on the lan server", key)
		}
		delete(control, key)
	}
	control["listen"] = []string{addr}
	srv["control"] = control
	return mustJSON(t, cfg)
}

func TestCaddyKeepsStalledTransfers_RealCaddy(t *testing.T) {
	caddyBin := requireFunctional(t)

	base, err := os.MkdirTemp("", "cst")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(base, "xdg-config"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(base, "xdg-data"))

	ca := newTestCA(t)
	roots := x509.NewCertPool()
	roots.AddCert(ca.cert)

	app := &stallApp{ends: map[string]error{}}
	up := httptest.NewServer(app)
	t.Cleanup(up.Close)

	const nodeID, host = "node-stall", "photos.lan.bench.internal"
	store := NewLeafStore(filepath.Join(base, "leaves"))
	sock := filepath.Join(base, "caddy", "admin.sock")
	r := NewReconciler(store, sock, func() string { return "" }, func() string { return "127.0.0.1" })
	r.legacyAdmin = ""

	nc := startNATS(t)
	sub, err := RegisterHandlers(nc, nodeID, store, r.Reconcile, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sub.Unsubscribe() })
	leaf := ca.leaf(t, host)
	ack := requestLeaf(t, nc, nodeID, proto.AppLeafCmd{
		AppID: "photos", Name: "photos", CertPEM: leaf.certPEM, KeyPEM: leaf.keyPEM,
		TailnetFQDN: "photos.bench.internal", LANFQDN: host,
		UpstreamPort: mustAtoi(t, up.URL[strings.LastIndexByte(up.URL, ':')+1:]),
	})
	if !ack.OK {
		t.Fatalf("deliver the app's leaf: agent refused: %s", ack.Detail)
	}

	stop := superviseCaddy(t, r, caddyBin)
	defer stop()
	waitFor(t, convergeWithin, "caddy serving "+host+"'s leaf on 127.0.0.1:443", func() bool {
		serial, err := servedSerial(roots, host)
		return err == nil && serial == leaf.serial
	})
	controlAddr := freeLoopbackAddr(t)
	if err := pushConfig(r.client, sock, controlConfig(t, adminConfig(t, sock), controlAddr)); err != nil {
		t.Fatalf("add the control server: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), cutWithin+time.Minute)
	defer cancel()
	resume := make(chan struct{})
	resumeOnce := sync.OnceFunc(func() { close(resume) })
	defer resumeOnce()

	// start runs the four transfers and returns once every client has stalled.
	start := func(server, addr string) []*transfer {
		t.Helper()
		var trs []*transfer
		for _, major := range []int{1, 2} {
			for _, method := range []string{http.MethodGet, http.MethodPost} {
				name := fmt.Sprintf("%s HTTP/%d %s", server, major, method)
				trs = append(trs, startTransfer(ctx, name, method, major, addr, host, roots, resume))
			}
		}
		for _, tr := range trs {
			select {
			case <-tr.stalled:
			case err := <-tr.result:
				t.Fatalf("%s ended before its client stalled: %v", tr.name, err)
			case <-ctx.Done():
				t.Fatalf("%s never moved its first %d bytes", tr.name, beforeStall)
			}
		}
		return trs
	}
	// The server under test first, so its clients have stalled for longer than
	// the control's when the control is cut.
	kept := start("agent", "127.0.0.1:"+strconv.Itoa(certPort))
	began := time.Now()
	control := start("control", controlAddr)

	for _, tr := range control {
		waitFor(t, cutWithin, "caddy cutting "+tr.name+", which has no setting against its idle limit", func() bool {
			_, done := app.ended(tr.name)
			return done
		})
		if err, _ := app.ended(tr.name); err == nil {
			t.Errorf("%s: the app saw it complete while its client was stalled", tr.name)
		}
	}
	// The server under test's clients stalled moments before the control's, so
	// were they subject to the limit they would be cut by now as well. The
	// margin keeps a cut in flight from being missed.
	time.Sleep(cutMargin)
	t.Logf("caddy cut all %d control transfers within %s of the stall", len(control), time.Since(began).Round(time.Second))
	for _, tr := range kept {
		if err, done := app.ended(tr.name); done {
			t.Errorf("%s ended at the app while its client was stalled: %v", tr.name, err)
		}
	}

	resumeOnce()
	for _, tr := range kept {
		if err := <-tr.result; err != nil {
			t.Errorf("%s did not survive a stall longer than caddy's idle limit: %v", tr.name, err)
		}
	}
	for _, tr := range control {
		if err := <-tr.result; err == nil {
			t.Errorf("%s arrived whole, so this test no longer shows that the settings matter", tr.name)
		}
	}
}
