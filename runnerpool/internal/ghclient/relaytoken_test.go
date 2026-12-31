package ghclient

import (
	"crypto/tls"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/proto"
)

const bodyNeedle = "body-needle-1223-never-echoed"

// TC-1223-25: the relay token source over a TLS 1.3 Unix socket: a 200
// decodes to an InstallationToken; another CA, another server name or a TLS
// 1.2 server is refused; malformed JSON is refused; an older agent's 404 or
// an older api's 400 names only the code and correlation id, with no body
// echoed and no fallback.
func TestRelayTokenSource_TC1223_25(t *testing.T) {
	ca := newTestCA(t)
	good := `{"token":"ghs_relaytoken","expiresAt":"2026-12-31T01:00:00Z","installationId":42,"generation":3}`
	var calls int
	answer := func(status int, body string) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls++
			b, _ := io.ReadAll(r.Body)
			if r.Method != http.MethodPost || r.URL.Path != "/v1/github/token" || len(b) != 0 {
				http.Error(w, "unexpected", http.StatusTeapot)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_, _ = io.WriteString(w, body)
		})
	}
	source := func(t *testing.T, dir string, h http.Handler, cert tls.Certificate, maxVersion uint16, trust *testCA) *RelayTokenSource {
		t.Helper()
		sock := serveSocket(t, dir, cert, maxVersion, h)
		s, err := NewRelayTokenSource(sock, trust.writeCA(t, dir), 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}

	t.Run("200", func(t *testing.T) {
		s := source(t, shortDir(t), answer(http.StatusOK, good), ca.leaf(t, proto.AppRelayServerName), 0, ca)
		tok, err := s.Token(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if string(tok.Token.Reveal()) != "ghs_relaytoken" || tok.InstallationID != 42 || tok.Generation != 3 || tok.ExpiresAt.IsZero() {
			t.Errorf("token %+v", tok)
		}
	})
	for name, c := range map[string]struct {
		cert       tls.Certificate
		maxVersion uint16
		trust      *testCA
	}{
		"another CA":          {newTestCA(t).leaf(t, proto.AppRelayServerName), 0, ca},
		"another server name": {ca.leaf(t, "evil.rasputin.internal"), 0, ca},
		"TLS 1.2 only":        {ca.leaf(t, proto.AppRelayServerName), tls.VersionTLS12, ca},
	} {
		t.Run(name, func(t *testing.T) {
			before := calls
			s := source(t, shortDir(t), answer(http.StatusOK, good), c.cert, c.maxVersion, c.trust)
			if _, err := s.Token(t.Context()); err == nil || strings.Contains(err.Error(), "ghs_") {
				t.Errorf("Token = %v, want a refusal", err)
			}
			if calls != before {
				t.Error("the request reached the server")
			}
		})
	}
	for name, c := range map[string]struct {
		status int
		body   string
		want   []string
	}{
		"malformed JSON":    {http.StatusOK, `{"token":` + bodyNeedle, nil},
		"unknown field":     {http.StatusOK, `{"token":"ghs_x","expiresAt":"2026-12-31T01:00:00Z","installationId":1,"generation":1,"extra":"` + bodyNeedle + `"}`, nil},
		"no token":          {http.StatusOK, `{"expiresAt":"2026-12-31T01:00:00Z","installationId":1}`, nil},
		"older agent (404)": {http.StatusNotFound, `{"code":"not_found","message":"` + bodyNeedle + `","correlationId":"CID1"}`, []string{`"not_found"`, `"CID1"`, "404"}},
		"older api (400)":   {http.StatusBadRequest, `{"code":"invalid","message":"` + bodyNeedle + `","correlationId":"CID2"}`, []string{`"invalid"`, `"CID2"`, "400"}},
		"not the relay's":   {http.StatusBadGateway, `{"code":"` + bodyNeedle + ` x","correlationId":"` + strings.Repeat("a", 80) + `"}`, []string{`"?"`}},
	} {
		t.Run(name, func(t *testing.T) {
			s := source(t, shortDir(t), answer(c.status, c.body), ca.leaf(t, proto.AppRelayServerName), 0, ca)
			before := calls
			_, err := s.Token(t.Context())
			if err == nil {
				t.Fatal("Token succeeded")
			}
			if strings.Contains(err.Error(), bodyNeedle) {
				t.Errorf("the body was echoed: %v", err)
			}
			for _, w := range c.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("%v does not name %s", err, w)
				}
			}
			if calls != before+1 {
				t.Errorf("%d calls, want one and no fallback", calls-before)
			}
		})
	}
	if _, err := NewRelayTokenSource("/nonexistent/relay.sock", "/nonexistent/ca.pem", time.Second); err == nil {
		t.Error("a missing CA was accepted")
	}
	dir := shortDir(t)
	if _, err := NewRelayTokenSource(dir+"/relay.sock", ca.writeCA(t, dir), 0); err == nil {
		t.Error("a zero timeout was accepted")
	}
}
