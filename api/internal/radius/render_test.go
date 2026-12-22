package radius

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"flag"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/tlsca"
	"github.com/geekdojo/rasputin-control-plane/api/internal/tlsca/tlscatest"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

var update = flag.Bool("update", false, "rewrite the render goldens")

// zeroRand is a deterministic status-secret source.
type zeroRand struct{}

func (zeroRand) Read(p []byte) (int, error) { clear(p); return len(p), nil }

// fixedCA is a network-access CA whose subject names cluster "home1", so the
// goldens' check_cert_issuer is stable.
func fixedCA(t *testing.T) *x509.Certificate {
	t.Helper()
	ca, err := tlsca.Ensure(tlsca.NetworkAccessConfig(), t.TempDir(), "home1", tlscatest.Deps())
	if err != nil {
		t.Fatal(err)
	}
	return ca.Cert
}

func renderSet(t *testing.T, f Facts) Generation {
	t.Helper()
	g, err := Render(withBridge(RenderInput{
		Facts: f, ServerCert: []byte("-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n"),
		ServerKey: secret.New([]byte("server-key-bytes")), NetworkCA: fixedCA(t),
	}), zeroRand{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(g.Destroy)
	return g
}

// testBridgeURL is the goldens' bridge: the api's node listener under
// home1.local.
const testBridgeURL = "https://home1.local:8443"

// withBridge is in with a bridge key, the controlplane CA and the bridge URL.
func withBridge(in RenderInput) RenderInput {
	in.BridgeCert = []byte("-----BEGIN CERTIFICATE-----\nAQ==\n-----END CERTIFICATE-----\n")
	in.BridgeKey = secret.New([]byte("bridge-key-bytes"))
	in.ControlplaneCA = []byte("-----BEGIN CERTIFICATE-----\nAg==\n-----END CERTIFICATE-----\n")
	if in.Facts.BridgeURL == "" {
		in.Facts.BridgeURL = testBridgeURL
	}
	return in
}

var (
	radsecDevice = Client{Device: Device{ID: "0f1e2d3c4b5a6978", Uses: Uses{Access: true}}, Addr: netip.MustParsePrefix("192.168.1.30/32"),
		Transport: TransportRadSec}
	oneDevice = []Client{{Device: Device{ID: "switch-1", Uses: Uses{Gear: true, Access: true}},
		Addr: netip.MustParsePrefix("192.168.1.20/32"), Secret: secret.New([]byte("device-shared-secret-1"))}}
	renderSets = map[string]Facts{
		"tls-only": {Enabled: true, LANIPs: []netip.Addr{netip.MustParseAddr("192.168.1.10")}, Devices: oneDevice},
		"ttls-on":  {Enabled: true, PasswordWiFi: true, LANIPs: []netip.Addr{netip.MustParseAddr("192.168.1.10")}, Devices: oneDevice},
		"two-lan": {Enabled: true, LANIPs: []netip.Addr{netip.MustParseAddr("192.168.1.10"), netip.MustParseAddr("10.0.0.5")},
			Devices: oneDevice},
		// TC-1045-17 (RadSec): the TLS listener and its one client beside
		// the UDP device.
		"radsec": {Enabled: true, LANIPs: []netip.Addr{netip.MustParseAddr("192.168.1.10")}, RadSec: true, Devices: []Client{
			oneDevice[0], radsecDevice}},
		// TC-1045-17 (UDP): a /32 renders bare, a /24 as its range, and a
		// RadSec device is no clients.conf client.
		"registry": {Enabled: true, LANIPs: []netip.Addr{netip.MustParseAddr("192.168.1.10")}, Devices: []Client{
			oneDevice[0],
			{Device: Device{ID: "a1b2c3d4e5f60718", Uses: Uses{Gear: true}}, Addr: netip.MustParsePrefix("192.168.2.0/24"),
				Secret: secret.New([]byte("device-shared-secret-2"))},
			radsecDevice,
		}},
	}
)

// TC-1042-01, TC-1042-02, TC-1045-17 (UDP): the fact sets diff clean
// against their goldens, and each named property holds.
func TestRender_Goldens(t *testing.T) {
	for name, f := range renderSets {
		t.Run(name, func(t *testing.T) {
			g := renderSet(t, f)
			for _, rel := range sortedKeys(g.Files) {
				if strings.HasPrefix(rel, "tls/") {
					continue // key material and certificates: not text to pin
				}
				golden := filepath.Join("testdata", "render", name, filepath.FromSlash(rel))
				if *update {
					if err := os.MkdirAll(filepath.Dir(golden), 0o755); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(golden, g.Files[rel], 0o644); err != nil {
						t.Fatal(err)
					}
					continue
				}
				want, err := os.ReadFile(golden)
				if err != nil {
					t.Fatalf("%s: %v (run with -update to create)", rel, err)
				}
				if !bytes.Equal(want, g.Files[rel]) {
					t.Errorf("%s differs from %s:\n%s", rel, golden, g.Files[rel])
				}
			}
			checkRendered(t, f, g)
		})
	}
}

// block is the text of the first `name {` section in s, braces balanced.
func block(t *testing.T, s, name string) string {
	t.Helper()
	i := strings.Index(s, name+" {")
	if i < 0 {
		t.Fatalf("no %q section in:\n%s", name, s)
	}
	depth := 0
	for j := i; j < len(s); j++ {
		switch s[j] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return s[i : j+1]
			}
		}
	}
	t.Fatalf("unbalanced %q section", name)
	return ""
}

func hasLine(s, line string) bool {
	return regexp.MustCompile(`(?m)^\s*` + regexp.QuoteMeta(line) + `\s*$`).MatchString(s)
}

func checkRendered(t *testing.T, f Facts, g Generation) {
	t.Helper()
	conf := string(g.Files[fileRadiusd])
	sec := block(t, conf, "security")
	for _, l := range []string{"require_message_authenticator = yes", "status_server = yes"} {
		if !hasLine(sec, l) {
			t.Errorf("security has no %q", l)
		}
	}
	logb := block(t, conf, "log")
	for _, l := range []string{"auth = no", "auth_badpass = no", "auth_goodpass = no"} {
		if !hasLine(logb, l) {
			t.Errorf("log has no %q", l)
		}
	}
	if !hasLine(conf, "proxy_requests = no") {
		t.Error("no proxy_requests = no")
	}
	if !hasLine(block(t, conf, "thread pool"), "max_servers = "+strconv.Itoa(radiusMaxServers)) {
		t.Error("max_servers is not radiusMaxServers")
	}
	// Listeners: status on 127.0.0.1 alone, every other on the bridge IP.
	status := string(g.Files[fileSiteStatus])
	if !hasLine(block(t, status, "listen"), "ipaddr = 127.0.0.1") {
		t.Error("the status listener does not bind 127.0.0.1")
	}
	def := string(g.Files[fileSiteDefault])
	listens := regexp.MustCompile(`(?s)listen \{.*?\}`).FindAllString(def, -1)
	if len(listens) != 2 {
		t.Fatalf("default has %d listeners, want 2", len(listens))
	}
	for _, l := range listens {
		if !hasLine(l, "ipaddr = "+containerIP) {
			t.Errorf("listener does not bind %s: %s", containerIP, l)
		}
	}
	for rel, b := range g.Files {
		if rel != fileSiteStatus && rel != fileClients && strings.Contains(string(b), "127.0.0.1") {
			t.Errorf("%s mentions 127.0.0.1", rel)
		}
	}
	clients := string(g.Files[fileClients])
	if strings.Contains(clients, "require_message_authenticator") {
		t.Error("a client entry carries require_message_authenticator")
	}
	udp := 0
	for _, d := range f.Devices {
		if !d.IsRadSec() {
			udp++
		}
	}
	if n := strings.Count(clients, "client "); n != udp {
		t.Errorf("%d clients, want %d", n, udp)
	}
	eap := string(g.Files[fileEAP])
	block(t, eap, "tls")
	_, hasInner := g.Files[fileSiteInner]
	if strings.Contains(eap, "ttls {") != f.PasswordWiFi || hasInner != f.PasswordWiFi {
		t.Errorf("ttls in eap %v, inner-tunnel rendered %v; want both %v", strings.Contains(eap, "ttls {"), hasInner, f.PasswordWiFi)
	}
	if f.PasswordWiFi {
		// TC-1042-02: the virtual server ttls names exists and drops.
		vs := regexp.MustCompile(`virtual_server = (\S+)`).FindAllStringSubmatch(block(t, eap, "ttls"), -1)
		if len(vs) != 1 || !strings.Contains(string(g.Files[fileSiteInner]), "server "+vs[0][1]+" {") {
			t.Errorf("ttls virtual_server %v has no rendered server", vs)
		}
	}
	common := block(t, eap, "tls-config tls-common")
	issuer, err := opensslOneline(fixedCASubject(t, g))
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range []string{
		"ca_file = ${confdir}/tls/network-ca.pem", `check_cert_issuer = "` + issuer + `"`,
		`tls_min_version = "1.2"`, `tls_max_version = "1.2"`, "check_crl = no",
	} {
		if !hasLine(common, l) {
			t.Errorf("tls-common has no %q", l)
		}
	}
	if !strings.HasPrefix(issuer, "/O=Rasputin/CN=") {
		t.Errorf("issuer %q", issuer)
	}
	for _, sub := range []string{"cache", "ocsp"} {
		if !hasLine(block(t, common, sub), "enable = no") {
			t.Errorf("%s is not disabled", sub)
		}
	}
	if strings.Contains(common, "ca_path") {
		t.Error("tls-common names a ca_path beside the network CA")
	}
	if !hasLine(block(t, eap, "tls"), "virtual_server = check-eap-tls") {
		t.Error("tls does not check in check-eap-tls")
	}
	if !hasLine(eap, "timer_expire = "+strconv.Itoa(int(eapStateLifetime.Seconds()))) {
		t.Error("timer_expire is not eapStateLifetime")
	}
	// Every request path that cannot be decided ends in silence: the outer
	// server's own, or, inside a fake request, the outer request's
	// (geekdojo/geekdojo-brain#1043).
	for _, p := range []struct{ file, section, silence string }{
		{fileSiteDefault, "authorize", "do_not_respond"}, {fileSiteDefault, "Auth-Type rasputin-pap", "do_not_respond"},
		{fileSiteDefault, "accounting", "do_not_respond"}, {fileSiteCheckTLS, "authorize", "rasputin_silence_outer"},
		{fileSiteInner, "Auth-Type rasputin-ttls", "rasputin_silence_outer"},
	} {
		if p.file == fileSiteInner && !f.PasswordWiFi {
			continue
		}
		sec := block(t, string(g.Files[p.file]), p.section)
		if !strings.Contains(sec, p.silence) {
			t.Errorf("%s %s does not end in %s", p.file, p.section, p.silence)
		}
	}
	if !strings.Contains(string(g.Files[filePolicy]), "&Response-Packet-Type := Do-Not-Respond") {
		t.Error("do_not_respond sends a reply")
	}
}

// fixedCASubject recovers the CA subject the generation was rendered with.
func fixedCASubject(t *testing.T, g Generation) pkix.Name {
	t.Helper()
	b, _ := pem.Decode(g.Files[fileNetworkCA])
	if b == nil {
		t.Fatal("tls/network-ca.pem holds no PEM block")
	}
	cert, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return cert.Subject
}

// Render refuses a secret that a configuration string cannot carry, or that
// is too short, without echoing it.
func TestRender_RefusesBadSecret(t *testing.T) {
	for _, s := range []string{"tiny1", `has"quote-in-it`, "has\nnewline-in-it", `back\slash-in-it`, "dollar$sign-in-it"} {
		_, err := Render(withBridge(RenderInput{
			Facts: Facts{Devices: []Client{{Device: Device{ID: "switch-1"}, Addr: netip.MustParsePrefix("192.168.1.20/32"),
				Secret: secret.New([]byte(s))}}},
			ServerCert: []byte("x"), ServerKey: secret.New([]byte("k")), NetworkCA: fixedCA(t),
		}), zeroRand{})
		if err == nil {
			t.Errorf("secret %q accepted", s)
		} else if strings.Contains(err.Error(), s) {
			t.Errorf("error echoes the secret: %v", err)
		}
	}
}

// TC-1045-17 (RadSec): with RadSec on, the TLS listener and its client, and
// the binding called first; with it off, no listener, no binding.
func TestRender_RadSec_TC1045_17(t *testing.T) {
	on := renderSet(t, renderSets["radsec"])
	site := string(on.Files[fileSiteRadSec])
	listen := block(t, site, "listen")
	for _, line := range []string{"port = 2083", "proto = tcp", "type = auth+acct", "clients = radsec", "virtual_server = default"} {
		if !hasLine(listen, line) {
			t.Errorf("the RadSec listen has no %q", line)
		}
	}
	tlsBlk := block(t, listen, "tls")
	for _, line := range []string{"ca_file = ${confdir}/tls/network-ca.pem", "require_client_cert = yes", `tls_min_version = "1.2"`} {
		if !hasLine(tlsBlk, line) {
			t.Errorf("the RadSec tls has no %q", line)
		}
	}
	if !strings.Contains(tlsBlk, `check_cert_issuer = "`) || !hasLine(block(t, tlsBlk, "cache"), "enable = no") {
		t.Errorf("the RadSec tls lacks check_cert_issuer or cache off:\n%s", tlsBlk)
	}
	if strings.Contains(tlsBlk, "controlplane-ca") {
		t.Error("the RadSec tls trusts the controlplane CA")
	}
	client := block(t, block(t, site, "clients radsec"), "client "+radsecDevice.ID)
	if !hasLine(client, "proto = tls") || !hasLine(client, "ipaddr = 192.168.1.30") || strings.Contains(client, "$INCLUDE") {
		t.Errorf("the RadSec client:\n%s", client)
	}
	if _, ok := on.Secrets["secrets/"+radsecDevice.ID]; ok {
		t.Error("the RadSec device has a secret file")
	}
	if strings.Contains(string(on.Files[fileClients]), radsecDevice.ID) {
		t.Error("the RadSec device is in clients.conf")
	}
	const bind = `if ("%{listen:tls}" == "yes" && "%{listen:TLS-Client-Cert-Common-Name}" != "nas.%{client:shortname}") {`
	if !strings.Contains(string(on.Files[filePolicy]), bind) {
		t.Errorf("the binding's text is not pinned:\n%s", on.Files[filePolicy])
	}
	def := string(on.Files[fileSiteDefault])
	for _, sec := range []string{"authorize", "preacct"} {
		body := strings.TrimSpace(strings.SplitN(block(t, def, sec), "\n", 3)[1])
		if body != "rasputin_radsec_bind" {
			t.Errorf("%s's first line is %q, want rasputin_radsec_bind", sec, body)
		}
	}
	off := renderSet(t, renderSets["tls-only"])
	if _, ok := off.Files[fileSiteRadSec]; ok || strings.Contains(string(off.Files[filePolicy]), "rasputin_radsec_bind") ||
		strings.Contains(string(off.Files[fileSiteDefault]), "rasputin_radsec_bind") {
		t.Error("RadSec off renders the listener or the binding")
	}
}
