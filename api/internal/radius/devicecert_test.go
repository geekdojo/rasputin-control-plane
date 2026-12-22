package radius

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"testing"

	pkcs12 "software.sslmate.com/src/go-pkcs12"

	"github.com/geekdojo/rasputin-control-plane/api/internal/tlsca"
	"github.com/geekdojo/rasputin-control-plane/api/internal/tlsca/tlscatest"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

// testLeaf is a device leaf and key signed by a fresh network-access CA.
func testLeaf(t *testing.T) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	ca, err := tlsca.Ensure(tlsca.NetworkAccessConfig(), t.TempDir(), credCID, tlscatest.Deps())
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	certPEM, err := ca.SignLeaf(DeviceLeafSpec(credAlice, "0123456789abcdef", ca.Cert.NotAfter), &key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := parseLeafPEM(certPEM)
	if err != nil {
		t.Fatal(err)
	}
	return leaf, key
}

// TC-1044-12: the Windows file decodes with the import password into the
// leaf and its key with no CA certificate, refuses a wrong password, and is
// built by deviceP12Encoder, which is pkcs12.Modern2023 at the plan's
// iteration constant. (Linux is TC-1044-11's; TC-1044-37 proves the
// encoding.)
func TestDeviceFile_PKCS12_TC1044_12(t *testing.T) {
	if !reflect.DeepEqual(*deviceP12Encoder, *pkcs12.Modern2023.WithIterations(deviceP12Iterations)) {
		t.Error("deviceP12Encoder is not pkcs12.Modern2023 at deviceP12Iterations")
	}
	leaf, key := testLeaf(t)
	f, err := buildDeviceFile(fileInput{platform: PlatformWindows, leaf: leaf, key: key, importPw: secret.New([]byte("import-pw-1")),
		rand: rand.Reader})
	if err != nil || f.ContentType != ContentTypePKCS12 || f.FileName != "rasputin-wifi.p12" {
		t.Fatalf("%+v %v", f.FileName, err)
	}
	k, c, cas, err := pkcs12.DecodeChain(f.Body, "import-pw-1")
	if err != nil || len(cas) != 0 || !c.Equal(leaf) || !k.(*ecdsa.PrivateKey).Equal(key) {
		t.Errorf("decode: %v, %d CAs, leaf %v", err, len(cas), c != nil && c.Equal(leaf))
	}
	if _, _, _, err := pkcs12.DecodeChain(f.Body, "import-pw-2"); err == nil {
		t.Error("a wrong password decoded the file")
	}
}

// plistValue decodes one plist value at d's next element: dict, array,
// string, integer, data, true and false.
func plistValue(d *xml.Decoder, start xml.StartElement) (any, error) {
	switch start.Name.Local {
	case "dict":
		m := map[string]any{}
		key := ""
		for {
			tok, err := d.Token()
			if err != nil {
				return nil, err
			}
			switch e := tok.(type) {
			case xml.StartElement:
				if e.Name.Local == "key" {
					var k string
					if err := d.DecodeElement(&k, &e); err != nil {
						return nil, err
					}
					key = k
					continue
				}
				v, err := plistValue(d, e)
				if err != nil {
					return nil, err
				}
				if _, dup := m[key]; dup {
					return nil, fmt.Errorf("duplicate key %q", key)
				}
				m[key] = v
			case xml.EndElement:
				return m, nil
			}
		}
	case "array":
		var a []any
		for {
			tok, err := d.Token()
			if err != nil {
				return nil, err
			}
			switch e := tok.(type) {
			case xml.StartElement:
				v, err := plistValue(d, e)
				if err != nil {
					return nil, err
				}
				a = append(a, v)
			case xml.EndElement:
				return a, nil
			}
		}
	case "true", "false":
		if err := d.Skip(); err != nil {
			return nil, err
		}
		return start.Name.Local == "true", nil
	}
	var s string
	if err := d.DecodeElement(&s, &start); err != nil {
		return nil, err
	}
	switch start.Name.Local {
	case "string":
		return s, nil
	case "integer":
		return strconv.Atoi(s)
	case "data":
		return base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	}
	return nil, fmt.Errorf("unknown plist element %q", start.Name.Local)
}

// parsePlist is the profile's top-level dict.
func parsePlist(t *testing.T, b []byte) map[string]any {
	t.Helper()
	d := xml.NewDecoder(bytes.NewReader(b))
	for {
		tok, err := d.Token()
		if err != nil {
			t.Fatalf("plist: %v", err)
		}
		if e, ok := tok.(xml.StartElement); ok && e.Name.Local == "dict" {
			v, err := plistValue(d, e)
			if err != nil {
				t.Fatalf("plist: %v", err)
			}
			return v.(map[string]any)
		}
	}
}

// profileFor builds the Apple profile for account on cluster with names.
func profileFor(t *testing.T, cluster, account string, names ...string) (map[string]any, []byte) {
	t.Helper()
	leaf, key := testLeaf(t)
	cp := tlscatest.Controlplane(t, t.TempDir())
	f, err := buildDeviceFile(fileInput{platform: PlatformApple, leaf: leaf, key: key, importPw: secret.New([]byte("import-pw-1")),
		clusterID: cluster, accountID: account, anchorDER: cp.Cert.Raw, wifiNames: names, rand: rand.Reader})
	if err != nil || f.ContentType != ContentTypeAppleProfile || f.FileName != "rasputin-wifi.mobileconfig" {
		t.Fatalf("%+v %v", f.FileName, err)
	}
	return parsePlist(t, f.Body), cp.Cert.Raw
}

// payloads is the profile's payload dicts by PayloadType; Wi-Fi ones are a
// list.
func payloads(t *testing.T, top map[string]any) (pk, root map[string]any, wifi []map[string]any) {
	t.Helper()
	for _, p := range top["PayloadContent"].([]any) {
		d := p.(map[string]any)
		switch d["PayloadType"] {
		case "com.apple.security.pkcs12":
			pk = d
		case "com.apple.security.root":
			root = d
		case "com.apple.wifi.managed":
			wifi = append(wifi, d)
		default:
			t.Errorf("unexpected payload %v", d["PayloadType"])
		}
	}
	return pk, root, wifi
}

// TC-1044-14: the profile's structure (F-1044-01, F-1044-13).
func TestAppleProfile_TC1044_14(t *testing.T) {
	const ssid = `Home & <Guests>`
	top, anchor := profileFor(t, credCID, credAlice, "HomeNet", ssid)
	want := "com.geekdojo.rasputin." + credCID + ".wifi." + credAlice
	if top["PayloadType"] != "Configuration" || top["PayloadVersion"] != 1 || top["PayloadIdentifier"] != want {
		t.Errorf("top %v %v %v", top["PayloadType"], top["PayloadVersion"], top["PayloadIdentifier"])
	}
	pk, root, wifi := payloads(t, top)
	if pk == nil || pk["PayloadIdentifier"] != want+".identity" {
		t.Fatalf("pkcs12 payload %v", pk)
	}
	if _, has := pk["Password"]; has {
		t.Error("the pkcs12 payload carries a Password")
	}
	if root == nil || root["PayloadIdentifier"] != want+".anchor" || !bytes.Equal(root["PayloadContent"].([]byte), anchor) {
		t.Errorf("root payload %v", root["PayloadIdentifier"])
	}
	if len(wifi) != 2 {
		t.Fatalf("%d Wi-Fi payloads", len(wifi))
	}
	seen := map[string]bool{}
	for _, w := range wifi {
		seen[w["SSID_STR"].(string)] = true
		eap := w["EAPClientConfiguration"].(map[string]any)
		if w["AutoJoin"] != true || w["EncryptionType"] != "WPA2" || w["PayloadCertificateUUID"] != pk["PayloadUUID"] ||
			!reflect.DeepEqual(eap["AcceptEAPTypes"], []any{13}) ||
			!reflect.DeepEqual(eap["TLSTrustedServerNames"], []any{proto.RadiusServerName(credCID)}) ||
			!reflect.DeepEqual(eap["PayloadCertificateAnchorUUID"], []any{root["PayloadUUID"]}) {
			t.Errorf("Wi-Fi payload %v", w)
		}
		if !strings.HasPrefix(w["PayloadIdentifier"].(string), want+".wifi.") {
			t.Errorf("Wi-Fi identifier %v", w["PayloadIdentifier"])
		}
	}
	if !seen["HomeNet"] || !seen[ssid] {
		t.Errorf("SSIDs %v", seen)
	}
	for _, d := range append([]map[string]any{top, pk, root}, wifi...) {
		for _, k := range []string{"PayloadType", "PayloadIdentifier", "PayloadUUID"} {
			if s, _ := d[k].(string); s == "" {
				t.Errorf("%v: no %s", d["PayloadType"], k)
			}
		}
		if d["PayloadVersion"] != 1 {
			t.Errorf("%v: PayloadVersion %v", d["PayloadType"], d["PayloadVersion"])
		}
	}
	none, _ := profileFor(t, credCID, credAlice)
	if pk, root, wifi := payloads(t, none); pk == nil || root == nil || len(wifi) != 0 || len(none["PayloadContent"].([]any)) != 2 {
		t.Errorf("no names: %d payloads", len(none["PayloadContent"].([]any)))
	}
}

var uuidV5 = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

// profileIDs is the top identifier and every UUID, in payload order.
func profileIDs(t *testing.T, top map[string]any) []string {
	t.Helper()
	ids := []string{top["PayloadIdentifier"].(string), top["PayloadUUID"].(string)}
	for _, p := range top["PayloadContent"].([]any) {
		ids = append(ids, p.(map[string]any)["PayloadUUID"].(string))
	}
	return ids
}

// TC-1044-36: two issues to A give the same identifier and UUIDs, which
// differ from B's and from A's on another cluster; every UUID is RFC 4122
// version 5.
func TestAppleProfile_StableIDs_TC1044_36(t *testing.T) {
	a1, _ := profileFor(t, credCID, credAlice, "HomeNet")
	a2, _ := profileFor(t, credCID, credAlice, "HomeNet")
	b, _ := profileFor(t, credCID, credBob, "HomeNet")
	other, _ := profileFor(t, "home2", credAlice, "HomeNet")
	ida, ida2, idb, ido := profileIDs(t, a1), profileIDs(t, a2), profileIDs(t, b), profileIDs(t, other)
	if !reflect.DeepEqual(ida, ida2) {
		t.Errorf("A's two profiles differ: %v %v", ida, ida2)
	}
	for i := range ida {
		if ida[i] == idb[i] || ida[i] == ido[i] {
			t.Errorf("id %d shared: A %s, B %s, other cluster %s", i, ida[i], idb[i], ido[i])
		}
	}
	for _, id := range append(append(ida[1:], idb[1:]...), ido[1:]...) {
		if !uuidV5.MatchString(id) {
			t.Errorf("%s is not a version 5 UUID", id)
		}
	}
}

// The OIDs TC-1044-37 looks for.
var (
	oidPBES2      = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 13}
	oidPBKDF2     = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 12}
	oidHMACSHA256 = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 9}
	oidAES256CBC  = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 42}
	oidSHA256     = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	oidData       = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
	oidEncrypted  = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 6}
	oidShrouded   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 10, 1, 2}
)

type p12ContentInfo struct {
	ContentType asn1.ObjectIdentifier
	Content     asn1.RawValue `asn1:"tag:0,explicit,optional"`
}

type p12PFX struct {
	Version  int
	AuthSafe p12ContentInfo
	MacData  struct {
		Mac struct {
			Algorithm pkix.AlgorithmIdentifier
			Digest    []byte
		}
		Salt       []byte
		Iterations int `asn1:"optional,default:1"`
	} `asn1:"optional"`
}

type p12SafeBag struct {
	ID         asn1.ObjectIdentifier
	Value      asn1.RawValue   `asn1:"tag:0,explicit"`
	Attributes []asn1.RawValue `asn1:"set,optional"`
}

type p12Encrypted struct {
	Version int
	Info    struct {
		ContentType asn1.ObjectIdentifier
		Algorithm   pkix.AlgorithmIdentifier
		Content     asn1.RawValue `asn1:"tag:0,optional"`
	}
}

type p12PBES2 struct {
	KDF struct {
		Algorithm asn1.ObjectIdentifier
		Params    struct {
			Salt       []byte
			Iterations int
			KeyLength  int                      `asn1:"optional"`
			PRF        pkix.AlgorithmIdentifier `asn1:"optional"`
		}
	}
	Scheme pkix.AlgorithmIdentifier
}

// unmarshalAll is asn1.Unmarshal that refuses trailing bytes.
func unmarshalAll(b []byte, v any) error {
	rest, err := asn1.Unmarshal(b, v)
	if err == nil && len(rest) != 0 {
		err = errors.New("trailing bytes")
	}
	return err
}

// p12Encoding is a PFX's MAC and its bags' encryption, read from its DER.
type p12Encoding struct {
	macDigest     asn1.ObjectIdentifier
	macIterations int
	bags          []pkix.AlgorithmIdentifier // each bag's encryption algorithm
}

func readP12Encoding(t *testing.T, der []byte) p12Encoding {
	t.Helper()
	var pfx p12PFX
	if err := unmarshalAll(der, &pfx); err != nil || !pfx.AuthSafe.ContentType.Equal(oidData) {
		t.Fatalf("PFX: %v", err)
	}
	enc := p12Encoding{macDigest: pfx.MacData.Mac.Algorithm.Algorithm, macIterations: pfx.MacData.Iterations}
	var authSafe []byte
	if err := unmarshalAll(pfx.AuthSafe.Content.Bytes, &authSafe); err != nil {
		t.Fatalf("authSafe: %v", err)
	}
	var infos []p12ContentInfo
	if err := unmarshalAll(authSafe, &infos); err != nil {
		t.Fatalf("AuthenticatedSafe: %v", err)
	}
	for _, ci := range infos {
		switch {
		case ci.ContentType.Equal(oidEncrypted):
			var ed p12Encrypted
			if err := unmarshalAll(ci.Content.Bytes, &ed); err != nil {
				t.Fatalf("EncryptedData: %v", err)
			}
			enc.bags = append(enc.bags, ed.Info.Algorithm)
		case ci.ContentType.Equal(oidData):
			var raw []byte
			if err := unmarshalAll(ci.Content.Bytes, &raw); err != nil {
				t.Fatalf("data: %v", err)
			}
			var bags []p12SafeBag
			if err := unmarshalAll(raw, &bags); err != nil {
				t.Fatalf("SafeContents: %v", err)
			}
			for _, b := range bags {
				if !b.ID.Equal(oidShrouded) {
					t.Errorf("a plaintext bag %v", b.ID)
					continue
				}
				var epki struct {
					Algorithm pkix.AlgorithmIdentifier
					Data      []byte
				}
				if err := unmarshalAll(b.Value.Bytes, &epki); err != nil {
					t.Fatalf("EncryptedPrivateKeyInfo: %v", err)
				}
				enc.bags = append(enc.bags, epki.Algorithm)
			}
		default:
			t.Errorf("content type %v", ci.ContentType)
		}
	}
	return enc
}

// oidDER is an OID's DER encoding, tag and length included, with its last
// arc dropped when prefix is set: every OID under it starts with the bytes.
func oidDER(t *testing.T, oid asn1.ObjectIdentifier, prefix bool) []byte {
	t.Helper()
	b, err := asn1.Marshal(oid)
	if err != nil {
		t.Fatal(err)
	}
	if prefix {
		// Drop the length and tag: the arcs' bytes of a parent OID begin
		// every child's.
		return b[2:]
	}
	return b
}

// TC-1044-37: the Windows file and the Apple profile's pkcs12 payload are
// PBES2 with PBKDF2-HMAC-SHA-256 and AES-256-CBC for both bags, under a
// SHA-256 MAC, at the iteration constant everywhere, with no PKCS#12 PBE
// (3DES, RC2) and no PBES1 OID anywhere in the DER.
func TestDeviceFile_ModernEncoding_TC1044_37(t *testing.T) {
	leaf, key := testLeaf(t)
	win, err := buildDeviceFile(fileInput{platform: PlatformWindows, leaf: leaf, key: key, importPw: secret.New([]byte("import-pw-1")),
		rand: rand.Reader})
	if err != nil {
		t.Fatal(err)
	}
	apple, _ := profileFor(t, credCID, credAlice, "HomeNet")
	pk, _, _ := payloads(t, apple)
	for name, der := range map[string][]byte{"windows": win.Body, "apple": pk["PayloadContent"].([]byte)} {
		enc := readP12Encoding(t, der)
		if !enc.macDigest.Equal(oidSHA256) || enc.macIterations != deviceP12Iterations {
			t.Errorf("%s: MAC %v at %d iterations", name, enc.macDigest, enc.macIterations)
		}
		if len(enc.bags) != 2 {
			t.Fatalf("%s: %d encrypted bags", name, len(enc.bags))
		}
		for _, alg := range enc.bags {
			var p p12PBES2
			if !alg.Algorithm.Equal(oidPBES2) || unmarshalAll(alg.Parameters.FullBytes, &p) != nil {
				t.Errorf("%s: bag algorithm %v", name, alg.Algorithm)
				continue
			}
			if !p.KDF.Algorithm.Equal(oidPBKDF2) || !p.KDF.Params.PRF.Algorithm.Equal(oidHMACSHA256) ||
				p.KDF.Params.Iterations != deviceP12Iterations || !p.Scheme.Algorithm.Equal(oidAES256CBC) {
				t.Errorf("%s: KDF %v PRF %v at %d, scheme %v", name, p.KDF.Algorithm, p.KDF.Params.PRF.Algorithm,
					p.KDF.Params.Iterations, p.Scheme.Algorithm)
			}
		}
		for _, bad := range []struct {
			oid    asn1.ObjectIdentifier
			prefix bool
		}{
			{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 1}, true},
			{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 3}, false},
			{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 10}, false},
			{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 11}, false},
		} {
			if bytes.Contains(der, oidDER(t, bad.oid, bad.prefix)) {
				t.Errorf("%s: carries %v", name, bad.oid)
			}
		}
	}
}

// TC-1044-37's probe: the reader reads a legacy file's 3DES as the absent
// OID, so the absence check above can fail.
func TestDeviceFile_ModernEncoding_ProbeSeesLegacy(t *testing.T) {
	leaf, key := testLeaf(t)
	legacy, err := pkcs12.LegacyDES.Encode(key, leaf, nil, "import-pw-1")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(legacy, oidDER(t, asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 1}, true)) {
		t.Error("the PKCS#12 PBE prefix is not found in a LegacyDES file")
	}
}
