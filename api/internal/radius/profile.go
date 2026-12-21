package radius

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

// Level is a network grant (the rasputin_network attribute's values): what
// a person may do on the network.
type Level string

// The levels.
const (
	// LevelJoin puts a device on the network: EAP-TLS and EAP-TTLS.
	LevelJoin Level = "join"
	// LevelGearRead signs in to network gear, read-only.
	LevelGearRead Level = "gear-read"
	// LevelGearAdmin signs in to network gear as its administrator. Until
	// Identity 9.7 adds its authenticator code, the decider refuses it.
	LevelGearAdmin Level = "gear-admin"
)

// Attr is one RADIUS reply attribute and its value, as FreeRADIUS's
// dictionary names them.
type Attr struct{ Name, Value string }

// Uses are what a registered device asks RADIUS for.
type Uses struct {
	// Gear is a device people sign in to by PAP: a switch, a router.
	Gear bool
	// Access is a device that puts others on the network: an access point,
	// an 802.1X switch port.
	Access bool
}

// Profile is a device's privilege profile (radius.md §5.3). With no Custom
// attributes for a level, the Standard profile applies.
type Profile struct {
	Custom map[Level][]Attr
}

// Device is one registered device, as the decider reads it.
type Device struct {
	// ID is the device's id: its clients.conf shortname, and the device
	// FreeRADIUS names in every bridge call.
	ID      string
	Uses    Uses
	Profile Profile
}

// standardAttrs is the Standard profile (radius.md §5.3): the RFC 2865
// Service-Type NETGEAR switches read.
var standardAttrs = map[Level][]Attr{
	LevelGearAdmin: {{Name: "Service-Type", Value: "Administrative-User"}},
	LevelGearRead:  {{Name: "Service-Type", Value: "NAS-Prompt-User"}},
}

// attrsFor is the profile's attributes for level, each checked.
func (p Profile) attrsFor(level Level) ([]Attr, error) {
	attrs, ok := p.Custom[level]
	if !ok {
		return append([]Attr(nil), standardAttrs[level]...), nil
	}
	for _, a := range attrs {
		if err := CheckCustomAttr(a); err != nil {
			return nil, err
		}
	}
	return append([]Attr(nil), attrs...), nil
}

// deviceIDPattern is a device id: what clients.conf can name a client.
var deviceIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)

// ValidDeviceID reports whether id is a device id.
func ValidDeviceID(id string) bool { return deviceIDPattern.MatchString(id) }

// attrType is how a reply attribute's value is written.
type attrType int

const (
	attrString attrType = iota + 1
	attrInteger
	attrIPv4
)

// customAllowed are the RFC 2865 Access-Accept reply attributes a Custom
// profile may set, with their value types. Anything not named here is
// refused.
var customAllowed = map[string]attrType{
	"Service-Type":       attrInteger,
	"Framed-Protocol":    attrInteger,
	"Framed-IP-Address":  attrIPv4,
	"Framed-IP-Netmask":  attrIPv4,
	"Framed-Routing":     attrInteger,
	"Filter-Id":          attrString,
	"Framed-MTU":         attrInteger,
	"Framed-Compression": attrInteger,
	"Login-IP-Host":      attrIPv4,
	"Login-Service":      attrInteger,
	"Login-TCP-Port":     attrInteger,
	"Reply-Message":      attrString,
	"Callback-Number":    attrString,
	"Callback-Id":        attrString,
	"Framed-Route":       attrString,
	"Port-Limit":         attrInteger,
}

// customDenied are the reply attributes no profile may set: the EAP and
// session machinery, the keys, the attributes this server sets itself, and
// the clock attributes. They are refused by name so the refusal says why.
var customDenied = map[string]bool{
	"EAP-Message": true, "Message-Authenticator": true, "State": true, "Proxy-State": true,
	"Tunnel-Password": true, "Class": true, "Session-Timeout": true, "Termination-Action": true,
	"Idle-Timeout": true, "Acct-Interim-Interval": true, "Event-Timestamp": true,
}

// serviceTypes are Service-Type's named values (RFC 2865 §5.6).
var serviceTypes = map[string]bool{
	"Login-User": true, "Framed-User": true, "Callback-Login-User": true, "Callback-Framed-User": true,
	"Outbound-User": true, "Administrative-User": true, "NAS-Prompt-User": true, "Authenticate-Only": true,
	"Callback-NAS-Prompt": true, "Call-Check": true, "Callback-Administrative": true,
}

// maxStringValue is the longest string a RADIUS attribute holds (RFC 2865
// §5: 253 octets).
const maxStringValue = 253

// errDeniedAttr is the refusal of an attribute customDenied names.
var errDeniedAttr = errors.New("radius: this reply attribute is set by RADIUS itself or carries keys or a clock")

// CheckCustomAttr checks one Custom profile attribute: a name from the
// allowlist, never a denied one, with a value of its type.
func CheckCustomAttr(a Attr) error {
	if customDenied[a.Name] || strings.HasPrefix(a.Name, "MS-MPPE-") {
		return fmt.Errorf("%w: %s", errDeniedAttr, a.Name)
	}
	typ, ok := customAllowed[a.Name]
	if !ok {
		return fmt.Errorf("radius: %q is not a reply attribute a profile may set", a.Name)
	}
	switch typ {
	case attrInteger:
		if a.Name == "Service-Type" && serviceTypes[a.Value] {
			return nil
		}
		if n, err := strconv.ParseUint(a.Value, 10, 32); err != nil || strconv.FormatUint(n, 10) != a.Value {
			return fmt.Errorf("radius: %s takes a whole number", a.Name)
		}
	case attrIPv4:
		ip, err := netip.ParseAddr(a.Value)
		if err != nil || !ip.Is4() {
			return fmt.Errorf("radius: %s takes an IPv4 address", a.Name)
		}
	case attrString:
		if a.Value == "" || len(a.Value) > maxStringValue {
			return fmt.Errorf("radius: %s takes 1 to %d bytes", a.Name, maxStringValue)
		}
		for _, c := range []byte(a.Value) {
			if c < 0x20 || c == 0x7f {
				return fmt.Errorf("radius: %s holds a control character", a.Name)
			}
		}
	}
	return nil
}
