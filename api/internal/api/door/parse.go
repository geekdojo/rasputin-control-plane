package door

import (
	"bytes"
	"compress/flate"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"slices"
	"strings"

	"github.com/geekdojo/rasputin-control-plane/api/internal/api/door/policy"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/adminguard"
)

// The path shape refusals' sentences (SEC-INPUT, ERR-MESSAGE).
const (
	sentenceAbsoluteForm = "This request named a whole address where only a path belongs, so it was refused. Start signing in again."
	sentenceBadCharacter = "This address holds characters the sign-in pages never use, so it was refused. Start signing in again."
	sentenceBadSegment   = "This address holds an empty or relative part, so it was refused. Start signing in again."
)

// shapeError is the path shape check's refusal: its log reason and sentence.
type shapeError struct{ reason, sentence string }

// checkShape reads the raw request target before anything decodes it: an
// absolute-form target, and in the path a %, ;, backslash, empty segment or
// dot segment, are each refused. "/" alone is a path (the 404 page).
func checkShape(requestURI string) *shapeError {
	if !strings.HasPrefix(requestURI, "/") {
		return &shapeError{"absolute_form", sentenceAbsoluteForm}
	}
	p, _, _ := strings.Cut(requestURI, "?")
	if strings.ContainsAny(p, "%;\\") {
		return &shapeError{"path_character", sentenceBadCharacter}
	}
	if p == "/" {
		return nil
	}
	for _, seg := range strings.Split(p[1:], "/") {
		if seg == "" || seg == "." || seg == ".." {
			return &shapeError{"path_segment", sentenceBadSegment}
		}
	}
	return nil
}

// credentialFields are the form fields that carry a password, an
// authenticator code or a recovery code (a passkey's fields are none of
// these: ui/identity-theme/src/login/passkeys.ftl).
var credentialFields = []string{"password", "otp", "recoveryCodeInput"}

// parse turns r into the policy's typed request: the guard's reading of it,
// the client ids, the Basic user, each filtered parameter's values, whether a
// request object or a credential field is present, and the peer. A request
// the guard cannot read is still parsed, with GuardErr set, so the policy
// refuses it with its reason.
func parse(r *http.Request, door Kind, route policy.RouteKind) policy.Request {
	req := policy.Request{Door: door, Route: route, Method: r.Method, Params: map[string][]string{}}
	if ap, err := netip.ParseAddrPort(r.RemoteAddr); err == nil {
		req.Peer = ap.Addr()
	}
	in, err := adminguard.FromRequest(r)
	req.Guard, req.GuardErr = in, err
	if err != nil {
		return req
	}
	values := func(name string) []string {
		return append(append([]string(nil), in.Query[name]...), in.Form[name]...)
	}
	req.ClientIDs = values("client_id")
	if route == policy.RouteSAML {
		req.SAMLIssuer, req.SAMLErr = samlIssuer(in)
	}
	for _, name := range policy.Filtered {
		if v := values(name); len(v) > 0 {
			req.Params[name] = v
		}
	}
	req.RequestObject = len(values("request")) > 0 || len(values("request_uri")) > 0
	for _, f := range credentialFields {
		if _, ok := in.Form[f]; ok {
			req.Credential = true
		}
	}
	user, password, ok, err := adminguard.BasicCredentials(in.Authorization)
	if err != nil {
		req.GuardErr = err
		return req
	}
	req.BasicUser, req.HasBasic = user, ok
	// A client secret that is a vault placeholder, in the form or as the
	// Basic password, after decoding: only the fact is kept
	// (geekdojo/geekdojo-brain#1027).
	req.VaultSecret = vaultPlaceholder(password) || slices.ContainsFunc(in.Form["client_secret"], vaultPlaceholder) ||
		slices.ContainsFunc(in.Query["client_secret"], vaultPlaceholder)
	return req
}

// vaultPlaceholder reports whether a client secret is the identity service's
// vault reference syntax, which an app never holds.
func vaultPlaceholder(s string) bool { return strings.HasPrefix(strings.TrimSpace(s), "${vault.") }

// maxSAMLRequest bounds a SAMLRequest: its base64, its decoded bytes and its
// inflated XML are each read through a limit of this size.
const maxSAMLRequest = 64 << 10

// errSAMLRequest is a SAMLRequest the door can't read.
var errSAMLRequest = errors.New("door: the SAML request can't be read")

// samlAuthnRequest is the one field the door reads from an AuthnRequest.
type samlAuthnRequest struct {
	XMLName xml.Name
	Issuer  string `xml:"urn:oasis:names:tc:SAML:2.0:assertion Issuer"`
}

// samlIssuer is the Issuer of the request's one SAMLRequest: deflated and
// base64 in the query (the redirect binding), base64 in the form (the POST
// binding). No SAMLRequest, more than one, one over maxSAMLRequest at any
// stage, bad base64, bad deflate, XML that isn't an AuthnRequest, or no
// Issuer is errSAMLRequest (SEC-INPUT).
func samlIssuer(in adminguard.Input) (string, error) {
	q, f := in.Query["SAMLRequest"], in.Form["SAMLRequest"]
	if len(q)+len(f) != 1 {
		return "", errSAMLRequest
	}
	raw, deflated := "", len(q) == 1
	if deflated {
		raw = q[0]
	} else {
		raw = f[0]
	}
	raw = strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == ' ' || r == '\t' {
			return -1
		}
		return r
	}, raw)
	if len(raw) > base64.StdEncoding.EncodedLen(maxSAMLRequest) {
		return "", errSAMLRequest
	}
	b, err := base64.StdEncoding.DecodeString(raw)
	if err != nil {
		return "", errSAMLRequest
	}
	var src io.Reader = bytes.NewReader(b)
	if deflated {
		src = flate.NewReader(src)
	}
	x, err := io.ReadAll(io.LimitReader(src, maxSAMLRequest+1))
	if err != nil || len(x) > maxSAMLRequest {
		return "", errSAMLRequest
	}
	var ar samlAuthnRequest
	if err := xml.Unmarshal(x, &ar); err != nil || ar.XMLName.Local != "AuthnRequest" ||
		ar.XMLName.Space != "urn:oasis:names:tc:SAML:2.0:protocol" {
		return "", errSAMLRequest
	}
	issuer := strings.TrimSpace(ar.Issuer)
	if issuer == "" {
		return "", errSAMLRequest
	}
	return issuer, nil
}
