package identitytest

// The device id reaches the api on every bridge call, whatever the server's
// memory holds. FreeRADIUS 3.2.11 expands %{client:shortname} into an
// uncleared 2048-byte buffer. Nested in another expansion, the whole buffer
// is parsed, not just the name, and a stray backslash at its end empties
// the value. The api then refuses the request and the sign-in goes
// unanswered. That took chance: about one call in a few hundred to a few
// thousand. testdata/stale-buffer.c puts the backslash there every time.
//
// The server is the pinned image with the product's rendered configuration.
// Behind it is a stand-in api that records each request and answers a device
// it knows, so a probe is answered only when the device id arrived.

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/functest"
	"github.com/geekdojo/rasputin-control-plane/api/internal/radius"
	"github.com/geekdojo/rasputin-control-plane/api/internal/tlsca"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

// The two devices: radclient runs in the server's container, from loopback;
// eapol_test runs on the host, and reaches it from the network's gateway.
const (
	deviceIDLoopback = "0a1b2c3d4e5f6071"
	deviceIDGateway  = "f0e1d2c3b4a59687"
)

// The rendered device field, and the form that could arrive empty.
const (
	deviceFieldBare   = "device=%{client:shortname}"
	deviceFieldNested = "device=%{urlquote:%{client:shortname}}"
)

// standInAPI records the bridge requests' forms and answers as the api does:
// 400 without a device, else a refusal, or 204 for accounting.
type standInAPI struct {
	mu    sync.Mutex
	forms map[string][]url.Values // by path
}

func (a *standInAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "not a form", http.StatusBadRequest)
		return
	}
	a.mu.Lock()
	a.forms[r.URL.Path] = append(a.forms[r.URL.Path], r.PostForm)
	a.mu.Unlock()
	switch {
	case !radius.ValidDeviceID(r.PostForm.Get("device")):
		w.WriteHeader(http.StatusBadRequest)
	case r.URL.Path == "/radius/v1/accounting":
		w.WriteHeader(http.StatusNoContent)
	default:
		w.WriteHeader(http.StatusUnauthorized)
	}
}

// take returns and clears the forms path received.
func (a *standInAPI) take(path string) []url.Values {
	a.mu.Lock()
	defer a.mu.Unlock()
	f := a.forms[path]
	delete(a.forms, path)
	return f
}

// RunDeviceID runs the bridge's four calls against the rendered
// configuration, and against the same one with the device field nested
// again, which must lose the device on every call: the proof that the
// provocation still provokes.
func RunDeviceID(t *testing.T, rig *RadiusRig) {
	t.Helper()
	preload := buildStaleBuffer(t, rig)
	t.Run("rendered", func(t *testing.T) {
		t.Parallel()
		startDeviceIDServer(t, rig, preload, func(rest string) string { return rest }).probe(t, true)
	})
	t.Run("nested control", func(t *testing.T) {
		t.Parallel()
		startDeviceIDServer(t, rig, preload, func(rest string) string {
			if n := strings.Count(rest, deviceFieldBare); n != 4 {
				t.Errorf("mods/rest sends %q on %d calls, want 4", deviceFieldBare, n)
			}
			return strings.ReplaceAll(rest, deviceFieldBare, deviceFieldNested)
		}).probe(t, false)
	})
}

// buildStaleBuffer compiles testdata/stale-buffer.c with the host's C
// compiler, which eapol_test's own build already needs.
func buildStaleBuffer(t *testing.T, rig *RadiusRig) string {
	t.Helper()
	out := filepath.Join(t.TempDir(), "stale-buffer.so")
	msg, err := rig.cfg.Run(t.Context(), "cc", "-shared", "-fPIC", "-O1", "-nostdlib", "-ffreestanding",
		"-fno-stack-protector", "-o", out, filepath.Join("testdata", "stale-buffer.c"))
	if err != nil {
		functest.SkipOrFail(t, SwitchEnv, "cc cannot build testdata/stale-buffer.c: %v: %s", err, msg)
	}
	return out
}

// deviceIDServer is one running server and the stand-in api behind it.
type deviceIDServer struct {
	rig       *RadiusRig
	api       *standInAPI
	container string
	port      int
	cert      deviceCert
}

func startDeviceIDServer(t *testing.T, rig *RadiusRig, preload string, edit func(rest string) string) *deviceIDServer {
	t.Helper()
	dir := t.TempDir()
	deps := tlsca.Deps{Now: rig.cfg.Now, Rand: rig.cfg.Rand, Log: rig.cfg.Logger}
	cp, err := tlsca.Ensure(tlsca.ControlplaneConfig(), filepath.Join(dir, "cp"), "identitytest", deps)
	if err != nil {
		t.Fatal(err)
	}
	netCA, err := tlsca.Ensure(tlsca.NetworkAccessConfig(), filepath.Join(dir, "trust"), "identitytest", deps)
	if err != nil {
		t.Fatal(err)
	}
	s := &deviceIDServer{rig: rig, api: &standInAPI{forms: map[string][]url.Values{}}}
	person, err := netCA.MintLeafToDisk(filepath.Join(dir, "person"), tlsca.LeafSpec{Usage: tlsca.UsageClient, CommonName: "identitytest-person"})
	if err != nil {
		t.Fatal(err)
	}
	s.cert = deviceCert{cert: person.CertPath, key: person.KeyPath}

	ln, err := net.Listen("tcp", "0.0.0.0:0") // the container comes in through host-gateway
	if err != nil {
		t.Fatal(err)
	}
	hs := &http.Server{Handler: s.api, ReadHeaderTimeout: radiusCallBound, ErrorLog: log.New(io.Discard, "", 0),
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAnyClientCert,
			Certificates: []tls.Certificate{bridgeServerLeaf(t, cp)}}}
	t.Cleanup(func() { _ = hs.Close() })
	go func() { _ = hs.ServeTLS(ln, "", "") }()

	gen := renderDeviceIDConfig(t, rig, dir, cp, netCA, ln.Addr().(*net.TCPAddr).Port, edit)
	s.container, err = rig.docker.runDetached(t.Context(), "--label", rig.label, "--network", rig.name,
		"-p", "127.0.0.1::1812/udp", "--add-host", renderedBridgeHost+":host-gateway",
		"--mount", "type=bind,source="+gen+",target=/etc/rasputin-radius,readonly",
		"--mount", "type=bind,source="+preload+",target=/stale-buffer.so,readonly",
		"--env", "LD_PRELOAD=/stale-buffer.so",
		"--user", strconv.Itoa(os.Getuid())+":"+strconv.Itoa(os.Getgid()),
		"--entrypoint", "/opt/sbin/radiusd", FreeRADIUSImage, "-f", "-l", "stdout", "-d", "/etc/rasputin-radius")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := rig.docker.rm(context.WithoutCancel(t.Context()), s.container); err != nil {
			t.Errorf("remove the server: %v", err)
		}
	})
	ready := &RadiusRig{cfg: rig.cfg, docker: rig.docker, log: rig.log, containerID: s.container}
	ctx, cancel := context.WithTimeout(t.Context(), 4*radiusCallBound)
	defer cancel()
	if err := ready.awaitReady(ctx); err != nil {
		t.Fatal(err)
	}
	if s.port, err = rig.docker.loopbackPort(t.Context(), s.container, "1812/udp"); err != nil {
		t.Fatal(err)
	}
	return s
}

// renderDeviceIDConfig writes the product's rendered generation, with
// password Wi-Fi on so all four calls are in it, and returns its directory.
// The listeners bind every address, because this container is on the rig's
// network and not at the product's own; edit changes mods/rest.
func renderDeviceIDConfig(t *testing.T, rig *RadiusRig, dir string, cp, netCA *tlsca.CA, port int, edit func(string) string) string {
	t.Helper()
	leaf, err := cp.MintLeafToDisk(filepath.Join(dir, "server"), radius.ServerLeafSpec("identitytest"))
	if err != nil {
		t.Fatal(err)
	}
	cert, err := os.ReadFile(leaf.CertPath)
	if err != nil {
		t.Fatal(err)
	}
	key, err := os.ReadFile(leaf.KeyPath)
	if err != nil {
		t.Fatal(err)
	}
	bridge, err := radius.EnsureBridgeKey(filepath.Join(dir, "bridge"), rig.cfg.Rand)
	if err != nil {
		t.Fatal(err)
	}
	gateway, _ := netip.AddrFromSlice(rig.gateway.To4())
	client := func(id string, a netip.Addr) radius.Client {
		return radius.Client{Device: radius.Device{ID: id, Uses: radius.Uses{Gear: true, Access: true}},
			Addr: netip.PrefixFrom(a, 32), Secret: secret.New([]byte(nasSecret))}
	}
	g, err := radius.Render(radius.RenderInput{
		Facts: radius.Facts{Enabled: true, PasswordWiFi: true, BridgeURL: "https://" + renderedBridgeHost + ":" + strconv.Itoa(port),
			Devices: []radius.Client{client(deviceIDLoopback, netip.MustParseAddr("127.0.0.1")), client(deviceIDGateway, gateway)}},
		ServerCert: cert, ServerKey: secret.New(key), NetworkCA: netCA.Cert,
		BridgeCert: bridge.CertPEM, BridgeKey: bridge.Key,
		ControlplaneCA: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cp.Cert.Raw}),
	}, rig.cfg.Rand)
	if err != nil {
		t.Fatal(err)
	}
	defer g.Destroy()
	const productBind = "ipaddr = 10.255.18.2\n"
	if !bytes.Contains(g.Files["sites/default"], []byte(productBind)) {
		t.Fatalf("sites/default does not bind %q", productBind)
	}
	g.Files["sites/default"] = bytes.ReplaceAll(g.Files["sites/default"], []byte(productBind), []byte("ipaddr = *\n"))
	g.Files["mods/rest"] = []byte(edit(string(g.Files["mods/rest"])))
	gen := filepath.Join(dir, "gen")
	write := func(rel string, b []byte) {
		p := filepath.Join(gen, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for rel, b := range g.Files {
		write(rel, b)
	}
	for rel, v := range g.Secrets {
		write(rel, v.Reveal())
	}
	return gen
}

// probe makes each of the four calls once. With arrives, the call is
// answered and carried the device's id; without, the device arrived empty
// and the probe got no reply.
func (s *deviceIDServer) probe(t *testing.T, arrives bool) {
	t.Helper()
	check := func(what, path, device string, err error, noReply error) url.Values {
		t.Helper()
		forms := s.api.take(path)
		if len(forms) != 1 {
			t.Errorf("%s: the api got %d requests at %s, want 1 (probe: %v)", what, len(forms), path, err)
			return nil
		}
		got := forms[0]["device"]
		switch {
		case len(got) != 1:
			t.Errorf("%s: the form holds %d device fields", what, len(got))
		case arrives && (got[0] != device || err != nil):
			t.Errorf("%s: device %q, probe error %v; want %q and an answer", what, got[0], err, device)
		case !arrives && (got[0] != "" || !errors.Is(err, noReply)):
			t.Errorf("%s: device %q, probe error %v; the nested control must lose the device and get no reply", what, got[0], err)
		}
		return forms[0]
	}
	send := func(req RadiusRequest) (RadiusReply, error) {
		ctx, cancel := context.WithTimeout(t.Context(), radiusCallBound)
		defer cancel()
		out, err := s.rig.docker.exec(ctx, s.container, radclientArgs("127.0.0.1", req)...)
		return classifyRadclient(out, err)
	}

	_, err := s.eapol(t, tlsConfFor(s.cert))
	form := check("a certificate sign-in", "/radius/v1/certificate", deviceIDGateway, err, ErrEapolTimedOut)
	if form != nil && (form.Get("cn") != "identitytest-person" || form.Get("serial") != certSerial(t, s.cert.cert)) {
		t.Errorf("a certificate sign-in: cn %q, serial %q", form.Get("cn"), form.Get("serial"))
	}

	_, err = send(papRequest("identitytest-person", "identitytest-password"))
	check("a password sign-in", "/radius/v1/password", deviceIDLoopback, err, ErrNoReply)

	_, err = s.eapol(t, ttlsConfFor(fixture{name: "identitytest-person", password: "identitytest-password"}))
	form = check("a password Wi-Fi sign-in", "/radius/v1/password", deviceIDGateway, err, ErrEapolTimedOut)
	if form != nil && form.Get("inner") != "1" {
		t.Errorf("a password Wi-Fi sign-in: inner %q", form.Get("inner"))
	}

	// The attributes keep their quoting: values that end in a backslash or
	// hold form syntax arrive whole, over the same dirty memory.
	_, err = send(RadiusRequest{Code: "acct", Port: 1813, Secret: nasSecret, Attrs: []string{
		`Acct-Status-Type = Start`, `Acct-Session-Id = "s&device=x\\"`, `User-Name = "a b%41+\"é\\"`,
		`Calling-Station-Id = "02-00-00-00-00-01\\"`, `Class = 0x5c`,
	}})
	form = check("session accounting", "/radius/v1/accounting", deviceIDLoopback, err, ErrNoReply)
	for name, want := range map[string]string{"status": "Start", "session": `s&device=x\`, "user": `a b%41+"é\`,
		"station": `02-00-00-00-00-01\`, "class": "0x5c", "src": "127.0.0.1"} {
		if form != nil && form.Get(name) != want {
			t.Errorf("session accounting: %s = %q, want %q", name, form.Get(name), want)
		}
	}
}

func (s *deviceIDServer) eapol(t *testing.T, conf string) (EapolVerdict, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "eapol.conf")
	if err := os.WriteFile(path, []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), radiusCallBound)
	defer cancel()
	out, err := s.rig.cfg.Run(ctx, s.rig.cfg.EapolTestPath, "-c", path, "-a", "127.0.0.1", "-p", strconv.Itoa(s.port),
		"-s", nasSecret, "-t", strconv.Itoa(radiusToolTimeout))
	return classifyEapol(out, err)
}

// certSerial is the certificate's serial as FreeRADIUS prints it.
func certSerial(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	blk, _ := pem.Decode(raw)
	if blk == nil {
		t.Fatal("the certificate is not PEM")
	}
	c, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("%x", c.SerialNumber.Bytes())
}
