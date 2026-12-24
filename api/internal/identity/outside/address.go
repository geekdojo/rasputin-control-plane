package outside

import (
	"net"
	"net/url"
	"regexp"
	"strings"

	"github.com/geekdojo/rasputin-control-plane/tileschema"
)

// Field is a request field an address refusal names.
type Field string

// The address fields.
const (
	FieldRedirect   Field = "redirectUris"
	FieldPostLogout Field = "postLogoutRedirectUris"
	FieldACS        Field = "acs"
	FieldScheme     Field = "scheme"
)

// label is the field as a sentence names it.
func (f Field) label() string {
	switch f {
	case FieldPostLogout:
		return "A sign-out address"
	case FieldACS:
		return "An assertion consumer address"
	}
	return "A return address"
}

// Declared are the declarations an address is checked against: http on this
// computer's own address, and the app's own custom scheme ("" for none).
type Declared struct {
	Loopback bool
	Scheme   string
}

// Refusal is a request an outside app's check refuses: its code, the field it
// names ("" for none) and the sentence a person reads (ERR-MESSAGE).
type Refusal struct {
	Code     string
	Field    Field
	Sentence string
}

func (r *Refusal) Error() string { return r.Sentence }

// The refusal codes.
const (
	CodeInvalid        = "invalid_request"
	CodeInvalidAddress = "invalid_client_address"
	CodeNotFound       = "client_not_found"
)

// maxAddressLen bounds one address.
const maxAddressLen = 2048

const (
	sentenceWildcard = "Each address must be exact, so it can't hold a *."
	sentenceScheme   = "That scheme can't be declared: use the app's own custom scheme."
)

func addressRefusal(f Field, sentence string) *Refusal {
	return &Refusal{Code: CodeInvalidAddress, Field: f, Sentence: sentence}
}

// CheckAddress refuses raw as an exact address for field f under decl, in
// order: too long or not absolute, a *, a +, a # part, user information
// before the host, and a scheme other than https (http only on a loopback
// host with decl.Loopback; the declared custom scheme only when declared).
// It is pure.
func CheckAddress(f Field, raw string, decl Declared) *Refusal {
	u, err := url.Parse(raw)
	if len(raw) > maxAddressLen || err != nil || u.Scheme == "" || u.Host == "" || u.Opaque != "" {
		return addressRefusal(f, f.label()+" isn't a complete address.")
	}
	switch {
	case strings.Contains(raw, "*"):
		return addressRefusal(f, sentenceWildcard)
	case strings.Contains(raw, "+"):
		return addressRefusal(f, f.label()+" can't hold a +.")
	case strings.Contains(raw, "#"):
		return addressRefusal(f, f.label()+" can't have a # part.")
	case u.User != nil:
		return addressRefusal(f, f.label()+" can't hold a user name or password before the host.")
	}
	switch {
	case u.Scheme == "https":
		return nil
	case u.Scheme == "http" && decl.Loopback && loopbackHost(u.Hostname()):
		return nil
	case decl.Scheme != "" && u.Scheme == decl.Scheme && CheckScheme(decl.Scheme) == nil:
		return nil
	}
	return addressRefusal(f, f.label()+" must start with https:// (http:// only for this computer's own address, and only when you say the app signs in there).")
}

// loopbackHost is 127.0.0.0/8, ::1 or localhost.
func loopbackHost(h string) bool {
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// declarableScheme is a custom scheme's shape.
var declarableScheme = regexp.MustCompile(`^[a-z][a-z0-9.-]{0,31}$`)

// CheckScheme refuses declaring scheme s: it must be lowercase, at most 32
// characters, and not one tileschema denies a native redirect.
func CheckScheme(s string) *Refusal {
	if !declarableScheme.MatchString(s) || tileschema.DeniedNativeScheme(s) {
		return addressRefusal(FieldScheme, sentenceScheme)
	}
	return nil
}
