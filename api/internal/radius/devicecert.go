package radius

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"math/big"
	"time"

	pkcs12 "software.sslmate.com/src/go-pkcs12"

	"github.com/geekdojo/rasputin-control-plane/api/internal/tlsca"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

// A person's device certificates (geekdojo/geekdojo-brain#1044, Identity
// 9.3): an ECDSA leaf from the network-access CA for one device, recorded
// on the account, and delivered once as a file the device imports.

// Platform is what a device certificate's file is built for.
type Platform string

// The platforms. Android is not offered yet.
const (
	// PlatformApple gets one unsigned configuration profile: the identity,
	// the controlplane CA as its anchor and a Wi-Fi payload per name.
	PlatformApple Platform = "apple"
	// PlatformWindows and PlatformLinux get a PKCS#12 file of the leaf and
	// its key.
	PlatformWindows Platform = "windows"
	PlatformLinux   Platform = "linux"
)

// ParsePlatform reads s as a platform; ok is false for any other value.
func ParsePlatform(s string) (Platform, bool) {
	switch p := Platform(s); p {
	case PlatformApple, PlatformWindows, PlatformLinux:
		return p, true
	}
	return "", false
}

// deviceP12Iterations is the PBKDF2 iteration count of every device file's
// MAC and both bags (F-1044-05, ruled by Bryce on 2026-12-21: 600,000
// iterations; one constant).
const deviceP12Iterations = 600000

// deviceP12Encoder encodes every device file: pkcs12.Modern2023 named
// explicitly, PBES2 with PBKDF2-HMAC-SHA-256 and AES-256-CBC for both bags
// under an HMAC-SHA-256 MAC, so a library bump that moves pkcs12.Modern
// cannot change the encoding (SEC-CRYPTO). Its randomness is the caller's
// (WithRand at each encode).
var deviceP12Encoder = pkcs12.Modern2023.WithIterations(deviceP12Iterations)

// deviceIDBytes is a device id's size: 16 lowercase hex characters.
const deviceIDBytes = 8

// newDeviceID draws a device id from rand.
func newDeviceID(rand io.Reader) (string, error) {
	b := make([]byte, deviceIDBytes)
	if _, err := io.ReadFull(rand, b); err != nil {
		return "", fmt.Errorf("radius: draw a device id: %w", err)
	}
	return hex.EncodeToString(b), nil
}

// DeviceLeafSpec is a device's client leaf under the network-access CA: CN
// <account>.<device>, which ParseCertCN reads back, and NotAfter the CA's.
func DeviceLeafSpec(accountID, deviceID string, caNotAfter time.Time) tlsca.LeafSpec {
	return tlsca.LeafSpec{Usage: tlsca.UsageClient, CommonName: accountID + "." + deviceID, NotAfter: caNotAfter}
}

// formatDeviceRecord is one rasputin_network_devices value,
// <id>:<serial hex>:<platform>:<unix seconds>:<name>, which
// parseDeviceRecord reads; the name may hold ':'.
func formatDeviceRecord(id string, serial *big.Int, p Platform, created time.Time, name string) string {
	return fmt.Sprintf("%s:%x:%s:%d:%s", id, serial, p, created.Unix(), name)
}

// DeviceFile is an issued device certificate's file, as the download
// serves it.
type DeviceFile struct {
	FileName    string
	ContentType string
	Body        []byte
}

// The content types the download serves.
const (
	ContentTypeAppleProfile = "application/x-apple-aspen-config"
	ContentTypePKCS12       = "application/x-pkcs12"
)

// fileInput is what a device file is built from.
type fileInput struct {
	platform  Platform
	leaf      *x509.Certificate
	key       *ecdsa.PrivateKey
	importPw  secret.Value
	clusterID string
	accountID string
	anchorDER []byte   // the controlplane CA, the RADIUS server's issuer
	wifiNames []string // the Wi-Fi payloads, Apple only
	rand      io.Reader
}

// buildDeviceFile builds in's file: a PKCS#12 of the leaf and its key, with
// no CA certificate (Windows would import the self-signed network-access CA
// as a trusted root), or for Apple the profile holding it.
func buildDeviceFile(in fileInput) (DeviceFile, error) {
	p12, err := encodeP12(in.key, in.leaf, nil, in.importPw, in.rand)
	if err != nil {
		return DeviceFile{}, err
	}
	switch in.platform {
	case PlatformWindows, PlatformLinux:
		return DeviceFile{FileName: "rasputin-wifi.p12", ContentType: ContentTypePKCS12, Body: p12}, nil
	case PlatformApple:
		return DeviceFile{FileName: "rasputin-wifi.mobileconfig", ContentType: ContentTypeAppleProfile,
			Body: appleProfile(in.clusterID, in.accountID, p12, in.anchorDER, in.wifiNames)}, nil
	}
	return DeviceFile{}, errors.New("radius: no device file for this platform")
}

// encodeP12 is the one device-file encoding (deviceP12Encoder): key and
// leaf, with cas beside them, under importPw. The key is never written
// unencrypted, and importPw goes nowhere else.
func encodeP12(key *ecdsa.PrivateKey, leaf *x509.Certificate, cas []*x509.Certificate, importPw secret.Value, rand io.Reader) ([]byte, error) {
	p12, err := deviceP12Encoder.WithRand(rand).Encode(key, leaf, cas, string(importPw.Reveal()))
	if err != nil {
		return nil, fmt.Errorf("radius: encode the device certificate: %w", err)
	}
	return p12, nil
}

// signClientLeaf signs pub into spec's client leaf under ca and parses it
// back: a person's device certificate and a RadSec gear certificate alike.
func signClientLeaf(ca *tlsca.CA, spec tlsca.LeafSpec, pub *ecdsa.PublicKey) (*x509.Certificate, error) {
	certPEM, err := ca.SignLeaf(spec, pub)
	if err != nil {
		return nil, err
	}
	return parseLeafPEM(certPEM)
}

// GearLeafSpec is a RadSec device's gear certificate under the
// network-access CA: CN nas.<id>, which the RadSec binding compares with
// the client's name and which never signs a device on to the network
// (ParseCertCN's gear_cert), client usage, and NotAfter the CA's.
func GearLeafSpec(deviceID string, caNotAfter time.Time) tlsca.LeafSpec {
	return tlsca.LeafSpec{Usage: tlsca.UsageClient, CommonName: gearCNPrefix + deviceID, NotAfter: caNotAfter}
}

// profileIdentifier is the Apple profile's PayloadIdentifier: one per person
// per cluster, so a re-issued profile replaces the installed one.
func profileIdentifier(clusterID, accountID string) string {
	return "com.geekdojo.rasputin." + clusterID + ".wifi." + accountID
}

// stableUUID is an RFC 4122 version 5 shaped UUID from the SHA-1 of prefix
// and parts, the approach of api's ios_profile.go (radius cannot import
// api, which imports it; F-1044-09). The same inputs give the same UUID,
// which is how a device replaces an installed payload.
func stableUUID(prefix string, parts ...string) string {
	h := sha1.New()
	h.Write([]byte(prefix))
	for _, p := range parts {
		h.Write([]byte(p))
		h.Write([]byte{0})
	}
	sum := h.Sum(nil)[:16]
	sum[6] = (sum[6] & 0x0f) | 0x50 // version 5
	sum[8] = (sum[8] & 0x3f) | 0x80 // RFC 4122 variant
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", sum[0:4], sum[4:6], sum[6:8], sum[8:10], sum[10:16])
}

// plist writes an Apple property list's XML.
type plist struct{ b bytes.Buffer }

func (p *plist) raw(s string) { p.b.WriteString(s) }

func (p *plist) key(k string) { p.raw("<key>" + k + "</key>") }

func (p *plist) str(k, v string) {
	p.key(k)
	p.raw("<string>")
	_ = xml.EscapeText(&p.b, []byte(v)) // a bytes.Buffer write never fails
	p.raw("</string>")
}

func (p *plist) integer(k string, v int) { p.key(k); p.raw(fmt.Sprintf("<integer>%d</integer>", v)) }

func (p *plist) boolean(k string, v bool) {
	p.key(k)
	if v {
		p.raw("<true/>")
	} else {
		p.raw("<false/>")
	}
}

func (p *plist) data(k string, v []byte) {
	p.key(k)
	p.raw("<data>" + base64.StdEncoding.EncodeToString(v) + "</data>")
}

func (p *plist) strings(k string, vs ...string) {
	p.key(k)
	p.raw("<array>")
	for _, v := range vs {
		p.raw("<string>")
		_ = xml.EscapeText(&p.b, []byte(v))
		p.raw("</string>")
	}
	p.raw("</array>")
}

// payloadHead writes the four keys every payload dict carries
// (F-1044-13: PayloadVersion 1 on each).
func (p *plist) payloadHead(typ, id, uuid, name string) {
	p.str("PayloadType", typ)
	p.integer("PayloadVersion", 1)
	p.str("PayloadIdentifier", id)
	p.str("PayloadUUID", uuid)
	p.str("PayloadDisplayName", name)
}

// appleProfile is the unsigned configuration profile for one person's
// device: the identity (no Password key, so the device asks for the import
// password), the controlplane CA as the anchor, and one Wi-Fi payload per
// name that presents the identity by EAP-TLS and trusts only
// radius.<cid>.internal under that anchor. Every identifier and UUID is
// derived from the cluster and the account (F-1044-01).
func appleProfile(clusterID, accountID string, p12, anchorDER []byte, wifiNames []string) []byte {
	top := profileIdentifier(clusterID, accountID)
	identityUUID := stableUUID("rasputin-wifi-identity:", clusterID, accountID)
	anchorUUID := stableUUID("rasputin-wifi-anchor:", clusterID, accountID)
	var p plist
	p.raw(`<?xml version="1.0" encoding="UTF-8"?>` + "\n" +
		`<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">` + "\n" +
		`<plist version="1.0"><dict>`)
	p.payloadHead("Configuration", top, stableUUID("rasputin-wifi:", clusterID, accountID), "Rasputin Wi-Fi")
	p.str("PayloadOrganization", "Rasputin")
	p.key("PayloadContent")
	p.raw("<array>")

	p.raw("<dict>")
	p.payloadHead("com.apple.security.pkcs12", top+".identity", identityUUID, "Rasputin Wi-Fi certificate")
	p.str("PayloadCertificateFileName", "rasputin-wifi.p12")
	p.data("PayloadContent", p12)
	p.raw("</dict>")

	p.raw("<dict>")
	p.payloadHead("com.apple.security.root", top+".anchor", anchorUUID, "Rasputin control plane CA")
	p.str("PayloadCertificateFileName", "rasputin-ca.cer")
	p.data("PayloadContent", anchorDER)
	p.raw("</dict>")

	server := proto.RadiusServerName(clusterID)
	for _, ssid := range wifiNames {
		sum := sha256.Sum256([]byte(ssid))
		p.raw("<dict>")
		p.payloadHead("com.apple.wifi.managed", top+".wifi."+hex.EncodeToString(sum[:])[:8],
			stableUUID("rasputin-wifi-ssid:", clusterID, accountID, ssid), "Wi-Fi: "+ssid)
		p.str("SSID_STR", ssid)
		p.boolean("AutoJoin", true)
		p.str("EncryptionType", "WPA2")
		p.str("PayloadCertificateUUID", identityUUID)
		p.key("EAPClientConfiguration")
		p.raw("<dict><key>AcceptEAPTypes</key><array><integer>13</integer></array>")
		p.strings("TLSTrustedServerNames", server)
		p.strings("PayloadCertificateAnchorUUID", anchorUUID)
		p.raw("</dict>")
		p.raw("</dict>")
	}
	p.raw("</array></dict></plist>\n")
	return p.b.Bytes()
}

// parseLeafPEM is the one certificate SignLeaf returned.
func parseLeafPEM(certPEM []byte) (*x509.Certificate, error) {
	blk, _ := pem.Decode(certPEM)
	if blk == nil || blk.Type != "CERTIFICATE" {
		return nil, errors.New("radius: the signed leaf is not a PEM certificate")
	}
	return x509.ParseCertificate(blk.Bytes)
}
