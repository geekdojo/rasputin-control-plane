package door

import (
	"bytes"
	"compress/flate"
	"encoding/base64"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/adminguard"
)

func deflated(x []byte) string {
	var b bytes.Buffer
	w, _ := flate.NewWriter(&b, flate.BestCompression)
	_, _ = w.Write(x)
	_ = w.Close()
	return base64.StdEncoding.EncodeToString(b.Bytes())
}

// TC-1032-14 (the parse half): both bindings yield the Issuer; a missing,
// oversized, bomb, bad-base64 or non-XML request is unreadable; at the door
// each is refused 400 and never forwarded, and a known issuer is forwarded.
func TestSAMLIssuer_TC1032_14(t *testing.T) {
	const issuer = "https://fw.example/saml"
	if got, err := samlIssuer(adminguard.Input{Query: url.Values{"SAMLRequest": {samlRequest(issuer, true)}}}); got != issuer || err != nil {
		t.Errorf("redirect binding: %q %v", got, err)
	}
	if got, err := samlIssuer(adminguard.Input{Form: url.Values{"SAMLRequest": {samlRequest(issuer, false)}}}); got != issuer || err != nil {
		t.Errorf("POST binding: %q %v", got, err)
	}
	big := `<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"><saml:Issuer>x</saml:Issuer>` +
		strings.Repeat("<!-- padding -->", 5000) + `</samlp:AuthnRequest>`
	if len(big) <= maxSAMLRequest {
		t.Fatal("the oversized request is not over 64 KiB")
	}
	bomb := deflated(bytes.Repeat([]byte("A"), 10<<20))
	unreadable := map[string]url.Values{
		"none":         {},
		"two":          {"SAMLRequest": {samlRequest(issuer, true), samlRequest(issuer, true)}},
		"oversized":    {"SAMLRequest": {deflated([]byte(big))}},
		"bomb":         {"SAMLRequest": {bomb}},
		"bad base64":   {"SAMLRequest": {"not*base64"}},
		"non-XML":      {"SAMLRequest": {deflated([]byte("hello"))}},
		"not Authn":    {"SAMLRequest": {deflated([]byte(`<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"/>`))}},
		"no Issuer":    {"SAMLRequest": {deflated([]byte(`<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"/>`))}},
		"bad deflate":  {"SAMLRequest": {base64.StdEncoding.EncodeToString([]byte("\xff\xff\xff\xff"))}},
		"over encoded": {"SAMLRequest": {strings.Repeat("A", base64.StdEncoding.EncodedLen(maxSAMLRequest)+4)}},
	}
	for name, q := range unreadable {
		if got, err := samlIssuer(adminguard.Input{Query: q}); err == nil {
			t.Errorf("%s: read %q", name, got)
		}
	}
	if _, err := samlIssuer(adminguard.Input{Form: url.Values{"SAMLRequest": {base64.StdEncoding.EncodeToString([]byte(big))}}}); err == nil {
		t.Error("an oversized POST-binding request was read")
	}

	f := newFixture(t)
	saml := realmPrefix + "protocol/saml"
	for name, q := range unreadable {
		before := f.up.count()
		w := f.do(App, req{method: http.MethodGet, target: saml + "?" + q.Encode()})
		f.wantRefused(w, http.StatusBadRequest, before, "unreadable "+name)
		if !strings.Contains(w.Body.String(), "This sign-in request can") {
			t.Errorf("%s: the body lacks the sentence", name)
		}
	}
	before := f.up.count()
	w := f.do(App, req{method: http.MethodGet, target: saml + "?" + url.Values{"SAMLRequest": {samlRequest("https://none.example/saml", true)}}.Encode()})
	f.wantRefused(w, http.StatusBadRequest, before, "an unknown issuer")
	before = f.up.count()
	f.wantForwarded(f.do(App, req{method: http.MethodGet, target: saml + "?" + url.Values{"SAMLRequest": {samlRequest("immich", true)}}.Encode()}),
		before, "a known issuer")
}
