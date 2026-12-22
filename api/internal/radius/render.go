package radius

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"embed"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strings"
	"text/template"
	"time"

	"github.com/geekdojo/rasputin-control-plane/secret"
)

//go:embed templates/*.tmpl
var templateFS embed.FS

const (
	// radiusMaxServers is the thread pool's max_servers: the most requests
	// processed at once, and the pool part of radiusPIDsLimit.
	radiusMaxServers = 32
	// eapStateLifetime is how long an EAP conversation's state is kept
	// between its round trips (mods/eap timer_expire). The supplicant's
	// next message is the fact that continues it; this only bounds a
	// conversation the supplicant abandoned, far outside a normal exchange.
	eapStateLifetime = 60 * time.Second
	// statusPort is the statistics listener's port, on the container's own
	// loopback.
	statusPort = 18121
	// statusSecretBytes is the length of the status listener's secret,
	// drawn fresh for each generation.
	statusSecretBytes = 32
	// bridgeRequestTimeout bounds one bridge call from FreeRADIUS to the
	// api (rlm_rest's timeout): a decision takes one Argon2id check, so a
	// call still running at it is far outside normal bounds. It ends in
	// silence, never an answer.
	bridgeRequestTimeout = 4 * time.Second
)

// The generation's layout. Paths are relative to the generation directory,
// which the container sees at configMount.
const (
	fileRadiusd      = "radiusd.conf"
	fileClients      = "clients.conf"
	fileAlways       = "mods/always"
	fileEAP          = "mods/eap"
	fileRest         = "mods/rest"
	fileExpr         = "mods/expr"
	filePolicy       = "policy.d/rasputin"
	fileSiteDefault  = "sites/default"
	fileSiteStatus   = "sites/status"
	fileSiteCheckTLS = "sites/check-eap-tls"
	fileSiteInner    = "sites/inner-tunnel"
	fileSiteRadSec   = "sites/radsec"
	fileServerCert   = "tls/server.pem"
	fileServerKey    = "tls/server.key"
	fileNetworkCA    = "tls/network-ca.pem"
	fileBridgeCert   = "tls/bridge.pem"
	fileBridgeKey    = "tls/bridge.key"
	fileCPCA         = "tls/controlplane-ca.pem"
	// StatusSecretFile holds the status listener's secret line.
	StatusSecretFile = "secrets/status"
)

// RenderInput is what one generation is rendered from.
type RenderInput struct {
	Facts Facts
	// ServerCert and ServerKey are the server leaf's PEM files. The
	// generation Render returns holds ServerKey itself, and destroys it.
	ServerCert []byte
	ServerKey  secret.Value
	// NetworkCA is the network-access CA's certificate: EAP-TLS's only
	// trust anchor, and the issuer every device certificate must have.
	NetworkCA *x509.Certificate
	// BridgeCert and BridgeKey are the bridge key's PEM files (the key
	// FreeRADIUS presents to the api); the generation holds BridgeKey
	// itself, as it does ServerKey. ControlplaneCA is the PEM the api's
	// leaf is verified by.
	BridgeCert     []byte
	BridgeKey      secret.Value
	ControlplaneCA []byte
}

// Generation is one rendered configuration directory: Files are public,
// Secrets hold credential bytes. Both are keyed by relative path.
type Generation struct {
	Files   map[string][]byte
	Secrets map[string]secret.Value
}

// Destroy zeroes every secret in g.
func (g Generation) Destroy() {
	for _, v := range g.Secrets {
		v.Destroy()
	}
}

type tmplClient struct{ Name, IP string }

type tmplData struct {
	ConfDir         string
	BindIP          string
	StatusPort      int
	MaxServers      int
	TimerExpire     int
	PasswordWiFi    bool
	CheckCertIssuer string
	Clients         []tmplClient
	RadSec          bool
	RadSecClients   []tmplClient
	BridgeURL       string
	BridgeTimeout   int
}

var templates = template.Must(template.New("radius").Option("missingkey=error").ParseFS(templateFS, "templates/*.tmpl"))

// renderPlan maps each output file to its template. inner-tunnel is
// rendered only with password Wi-Fi on.
var renderPlan = []struct {
	file, tmpl string
	ttlsOnly   bool
	radsecOnly bool
}{
	{fileRadiusd, "radiusd.conf.tmpl", false, false},
	{fileClients, "clients.conf.tmpl", false, false},
	{fileAlways, "always.tmpl", false, false},
	{fileEAP, "eap.tmpl", false, false},
	{fileRest, "rest.tmpl", false, false},
	{fileExpr, "expr.tmpl", false, false},
	{filePolicy, "rasputin.policy.tmpl", false, false},
	{fileSiteDefault, "default.site.tmpl", false, false},
	{fileSiteStatus, "status.site.tmpl", false, false},
	{fileSiteCheckTLS, "check-eap-tls.site.tmpl", false, false},
	{fileSiteInner, "inner-tunnel.site.tmpl", true, false},
	{fileSiteRadSec, "radsec.site.tmpl", false, true},
}

// Render builds a generation from in. It is pure apart from rand, which
// draws the status listener's secret. It refuses a device whose secret
// cannot be written as a configuration string, and a CA subject it cannot
// name. No error carries a secret's bytes.
func Render(in RenderInput, rand io.Reader) (Generation, error) {
	if in.NetworkCA == nil {
		return Generation{}, errors.New("radius: render: no network-access CA")
	}
	if len(in.ServerCert) == 0 || in.ServerKey.Len() == 0 {
		return Generation{}, errors.New("radius: render: no server leaf")
	}
	if len(in.BridgeCert) == 0 || in.BridgeKey.Len() == 0 || len(in.ControlplaneCA) == 0 || in.Facts.BridgeURL == "" {
		return Generation{}, errors.New("radius: render: no bridge to the api")
	}
	issuer, err := opensslOneline(in.NetworkCA.Subject)
	if err != nil {
		return Generation{}, fmt.Errorf("radius: render: the network-access CA's subject: %w", err)
	}
	g := Generation{Files: map[string][]byte{}, Secrets: map[string]secret.Value{}}
	ok := false
	defer func() {
		if !ok {
			g.Destroy()
		}
	}()
	data := tmplData{
		ConfDir: configMount, BindIP: containerIP, StatusPort: statusPort, MaxServers: radiusMaxServers,
		TimerExpire: int(eapStateLifetime / time.Second), PasswordWiFi: in.Facts.PasswordWiFi, CheckCertIssuer: issuer,
		BridgeURL: in.Facts.BridgeURL, BridgeTimeout: int(bridgeRequestTimeout / time.Second),
		RadSec: in.Facts.RadSec,
	}
	seen := map[string]bool{}
	for i, c := range in.Facts.Devices {
		if seen[c.ID] {
			return Generation{}, fmt.Errorf("radius: render: device %d (%s) repeats device id %s", i, c.Addr, c.ID)
		}
		seen[c.ID] = true
		if !usableClientPrefix(c.Addr) {
			return Generation{}, fmt.Errorf("radius: render: device %d has no usable IPv4 source address or range (%s)", i, c.Addr)
		}
		if !ValidDeviceID(c.ID) {
			return Generation{}, fmt.Errorf("radius: render: device %d (%s) has no valid device id", i, c.Addr)
		}
		if c.IsRadSec() {
			// A RadSec client is the TLS listener's, never clients.conf's,
			// and has no shared secret of its own (RFC 6614's fixed radsec).
			data.RadSecClients = append(data.RadSecClients, tmplClient{Name: c.ID, IP: clientIPAddr(c.Addr)})
			continue
		}
		// The client is named by the device's id: its shortname, which every
		// bridge call sends as the device.
		name := c.ID
		line, err := secretLine(c.Secret)
		if err != nil {
			return Generation{}, fmt.Errorf("radius: render: device %d (%s): %w", i, c.Addr, err)
		}
		g.Secrets["secrets/"+name] = line
		data.Clients = append(data.Clients, tmplClient{Name: name, IP: clientIPAddr(c.Addr)})
	}
	raw := make([]byte, statusSecretBytes)
	if _, err := io.ReadFull(rand, raw); err != nil {
		return Generation{}, fmt.Errorf("radius: render: draw the status secret: %w", err)
	}
	status := secret.New([]byte(hex.EncodeToString(raw)))
	clear(raw)
	line, err := secretLine(status)
	status.Destroy()
	if err != nil {
		return Generation{}, fmt.Errorf("radius: render: status secret: %w", err)
	}
	g.Secrets[StatusSecretFile] = line
	for _, p := range renderPlan {
		if (p.ttlsOnly && !in.Facts.PasswordWiFi) || (p.radsecOnly && !in.Facts.RadSec) {
			continue
		}
		var buf bytes.Buffer
		if err := templates.ExecuteTemplate(&buf, p.tmpl, data); err != nil {
			return Generation{}, fmt.Errorf("radius: render %s: %w", p.file, err)
		}
		g.Files[p.file] = buf.Bytes()
	}
	g.Files[fileServerCert] = append([]byte(nil), in.ServerCert...)
	g.Files[fileNetworkCA] = append([]byte(nil), in.NetworkCAPEM()...)
	g.Files[fileBridgeCert] = append([]byte(nil), in.BridgeCert...)
	g.Files[fileCPCA] = append([]byte(nil), in.ControlplaneCA...)
	g.Secrets[fileBridgeKey] = in.BridgeKey
	// The generation holds the caller's key itself, not a copy: its
	// Destroy zeroes it, and so may the caller's own (Destroy is idempotent).
	g.Secrets[fileServerKey] = in.ServerKey
	ok = true
	return g, nil
}

// NetworkCAPEM is the CA certificate as PEM.
func (in RenderInput) NetworkCAPEM() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: in.NetworkCA.Raw})
}

// usableClientPrefix reports whether p can be a client's ipaddr: an IPv4
// address, or a range of up to 256 written as its masked prefix, /24 to
// /32, and never unspecified (geekdojo/geekdojo-brain#1045).
func usableClientPrefix(p netip.Prefix) bool {
	a := p.Addr()
	return p.IsValid() && a.Is4() && !a.IsUnspecified() && p.Bits() >= minClientPrefixBits && p == p.Masked()
}

// minClientPrefixBits is the widest client range: a /24, 256 addresses.
const minClientPrefixBits = 24

// clientIPAddr is a client's ipaddr: the bare address for a /32, which
// keeps the one-address goldens, and the prefix for a range, which
// FreeRADIUS reads as CIDR (raddb/clients.conf).
func clientIPAddr(p netip.Prefix) string {
	if p.IsSingleIP() {
		return p.Addr().String()
	}
	return p.String()
}

// sharedSecretByte reports whether a quoted configuration string carries b
// as it is: printable ASCII other than space, '"', '\\', '$' and '%'. It is
// the one character rule both secretLine and CheckSharedSecret apply.
func sharedSecretByte(b byte) bool {
	return b >= 0x21 && b <= 0x7e && b != '"' && b != '\\' && b != '$' && b != '%'
}

// secretLine is a client section's secret line holding v. A secret that a
// quoted configuration string cannot hold as it is, or one shorter than
// FreeRADIUS's 12-byte floor, is refused rather than rewritten.
func secretLine(v secret.Value) (secret.Value, error) {
	b := v.Reveal()
	if len(b) < 12 {
		return secret.Value{}, errors.New("the shared secret is shorter than 12 bytes")
	}
	for _, c := range b {
		if !sharedSecretByte(c) {
			return secret.Value{}, errors.New("the shared secret holds a character a configuration string cannot carry")
		}
	}
	out := make([]byte, 0, len(b)+16)
	out = append(out, `secret = "`...)
	out = append(out, b...)
	out = append(out, "\"\n"...)
	line := secret.New(out)
	clear(out)
	return line, nil
}

// shortNames are OpenSSL's short names for the attributes a CA subject
// here carries.
var shortNames = map[string]string{
	"2.5.4.6": "C", "2.5.4.8": "ST", "2.5.4.7": "L", "2.5.4.10": "O", "2.5.4.11": "OU", "2.5.4.3": "CN",
}

// opensslOneline is name as X509_NAME_oneline prints it, in DER order:
// "/O=Rasputin/CN=…", the form check_cert_issuer compares against.
func opensslOneline(name pkix.Name) (string, error) {
	var b strings.Builder
	for _, atv := range name.Names {
		short, ok := shortNames[atv.Type.String()]
		if !ok {
			return "", fmt.Errorf("attribute %s has no short name here", atv.Type)
		}
		v, ok := atv.Value.(string)
		if !ok || v == "" || strings.ContainsAny(v, "/\"\\$%\n") {
			return "", fmt.Errorf("attribute %s holds a value check_cert_issuer cannot carry", short)
		}
		b.WriteString("/" + short + "=" + v)
	}
	if b.Len() == 0 {
		return "", errors.New("the subject is empty")
	}
	return b.String(), nil
}
