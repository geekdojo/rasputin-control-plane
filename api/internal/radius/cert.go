package radius

import (
	"errors"
	"math/big"
	"regexp"
	"strings"
)

// CertName is what an EAP-TLS device certificate's CommonName names: the
// account it belongs to and the device record on that account.
type CertName struct{ Account, Device string }

// The reasons a CommonName is refused.
const (
	reasonBadCN    = "bad_cn"
	reasonGearCert = "gear_cert"
)

// gearCNPrefix starts a gear certificate's CommonName (Identity 9.4's RadSec
// certificates), which never signs a device on to the network.
const gearCNPrefix = "nas."

// accountIDPattern is an account id: the identity service's UUID.
var accountIDPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// ParseCertCN reads "<account>.<device>". A gear certificate's "nas." name
// is refused as gear_cert; every other form, as bad_cn. The refusal is a
// fixed reason code, never the text.
func ParseCertCN(cn string) (CertName, string) {
	if strings.HasPrefix(cn, gearCNPrefix) {
		return CertName{}, reasonGearCert
	}
	account, device, ok := strings.Cut(cn, ".")
	if !ok || !accountIDPattern.MatchString(account) || !ValidDeviceID(device) {
		return CertName{}, reasonBadCN
	}
	return CertName{Account: account, Device: device}, ""
}

// maxSerialHexDigits is the longest serial FreeRADIUS can print: RFC 5280
// caps a serial at 20 octets.
const maxSerialHexDigits = 40

// ParseSerial reads a certificate serial written in hex, with or without
// leading zeros and with or without a 0x prefix, as an integer: FreeRADIUS
// prints each byte as %02x, so a first byte below 0x10 keeps a leading zero
// that Go's Text(16) drops, and only an integer comparison matches the two.
func ParseSerial(s string) (*big.Int, error) {
	s = strings.TrimPrefix(strings.TrimPrefix(s, "0x"), "0X")
	if s == "" || len(s) > maxSerialHexDigits {
		return nil, errors.New("radius: a serial is 1 to 40 hex digits")
	}
	n, ok := new(big.Int).SetString(s, 16)
	if !ok || n.Sign() < 0 || strings.ContainsAny(s, "+-_") {
		return nil, errors.New("radius: a serial is hex digits only")
	}
	return n, nil
}
