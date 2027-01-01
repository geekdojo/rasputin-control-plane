package ghclient

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/actions/scaleset"
	"github.com/google/uuid"
)

// redirectRig is GitHub Enterprise Server's REST API and the Actions
// service on one httptest TLS server, which answers one chosen route with a
// 307 to target; and a second TLS server, the redirect's other host, that
// counts every request it receives. Both certificates are trusted, so a
// followed redirect would reach the second server.
//
// The routes and bodies follow the scaleset v0.5.0 source the client runs:
// client.go getRunnerRegistrationToken (201 {token, expires_at}),
// getActionsServiceAdminConnection (POST /actions/runner-registration, 200
// {url, token}), session_client.go createMessageSession (200, a
// RunnerScaleSetSession from types.go) and getMessage (GET on the session's
// messageQueueUrl).
type redirectRig struct {
	main, other *httptest.Server
	otherHits   atomic.Int32
	redirect    string // the path answered with the 307
	target      func(main string) string
}

func newRedirectRig(t *testing.T, redirect string, target func(main string) string) *redirectRig {
	t.Helper()
	r := &redirectRig{redirect: redirect, target: target}
	r.other = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		r.otherHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(r.other.Close)
	r.main = httptest.NewTLSServer(http.HandlerFunc(r.serve))
	t.Cleanup(r.main.Close)
	return r
}

func (r *redirectRig) serve(w http.ResponseWriter, req *http.Request) {
	p := req.URL.Path
	if p == r.redirect {
		http.Redirect(w, req, r.target(r.main.URL)+"/landed", http.StatusTemporaryRedirect)
		return
	}
	reply := func(status int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(v)
	}
	switch {
	case p == "/api/v3/repos/acme/repo/actions/runners/registration-token":
		reply(http.StatusCreated, map[string]string{"token": "regtoken", "expires_at": time.Now().Add(time.Hour).Format(time.RFC3339)})
	case p == "/api/v3/actions/runner-registration":
		reply(http.StatusOK, map[string]string{"url": r.main.URL + "/actions/", "token": adminJWTHour()})
	case p == "/actions/_apis/runtime/runnerscalesets/1/sessions" && req.Method == http.MethodPost:
		reply(http.StatusOK, scaleset.RunnerScaleSetSession{SessionID: uuid.MustParse(sessionID), OwnerName: "pool",
			MessageQueueURL: r.main.URL + "/queue", MessageQueueAccessToken: "queuetoken",
			Statistics: &scaleset.RunnerScaleSetStatistic{}})
	case p == "/same-host/landed":
		reply(http.StatusCreated, map[string]string{"token": "regtoken", "expires_at": time.Now().Add(time.Hour).Format(time.RFC3339)})
	default:
		w.WriteHeader(http.StatusTeapot)
	}
}

// adminJWTHour is an admin JWT scaleset reads exp from, an hour out.
func adminJWTHour() string {
	enc := base64.RawURLEncoding
	return enc.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`)) + "." +
		enc.EncodeToString([]byte(fmt.Sprintf(`{"exp":%d}`, time.Now().Add(time.Hour).Unix()))) + ".c2ln"
}

// client is a NewClient over a base that trusts both servers, with no
// retries, so each refusal is one attempt.
func (r *redirectRig) client(t *testing.T) *scaleset.Client {
	t.Helper()
	pool := x509.NewCertPool()
	pool.AddCert(r.main.Certificate())
	pool.AddCert(r.other.Certificate())
	base := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}}
	c, err := NewClient(ClientConfig{GitHubConfigURL: r.main.URL + "/acme/repo", InstallationID: rigInstallID,
		SystemInfo: scaleset.SystemInfo{System: "test"}}, &fakeSource{installationID: rigInstallID}, base,
		scaleset.WithRetry(scaleset.RetryConfig{Max: 0}))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// TC-1225-30: a redirect to a second host, to a subdomain-style host, or to
// http:// on the same host is refused, for the token-carrying REST call and
// for a message session made from the client; the second server receives
// no request.
func TestNewClient_RefusesUnsafeRedirects_TC1225_30(t *testing.T) {
	targets := map[string]func(main string) string{
		"second host":     nil, // set per rig: the other server
		"subdomain host":  func(main string) string { return strings.Replace(main, "https://", "https://api.", 1) },
		"http, same host": func(main string) string { return strings.Replace(main, "https://", "http://", 1) },
	}
	routes := map[string]string{
		"registration token": "/api/v3/repos/acme/repo/actions/runners/registration-token",
		"session create":     "/actions/_apis/runtime/runnerscalesets/1/sessions",
		"message poll":       "/queue",
	}
	for tname, target := range targets {
		for rname, route := range routes {
			t.Run(tname+"/"+rname, func(t *testing.T) {
				var r *redirectRig
				tg := target
				if tg == nil {
					tg = func(string) string { return r.other.URL }
				}
				r = newRedirectRig(t, route, tg)
				c := r.client(t)
				sess, err := c.MessageSessionClient(t.Context(), 1, "pool")
				if route == "/queue" {
					if err != nil {
						t.Fatalf("session create = %v, want it to succeed before the poll", err)
					}
					_, err = sess.GetMessage(t.Context(), 0, 1)
				}
				if err == nil {
					t.Fatal("the call succeeded through an unsafe redirect")
				}
				if !strings.Contains(err.Error(), "refused a redirect") {
					t.Fatalf("error = %v, want the redirect refusal", err)
				}
				if n := r.otherHits.Load(); n != 0 {
					t.Fatalf("the second server received %d requests, want 0", n)
				}
			})
		}
	}
}

// TC-1225-30 (control): a same-host https redirect is still followed, so the
// rule refuses only what it must.
func TestNewClient_FollowsSameHostRedirect_TC1225_30(t *testing.T) {
	r := newRedirectRig(t, "/api/v3/repos/acme/repo/actions/runners/registration-token",
		func(main string) string { return main + "/same-host" })
	if _, err := r.client(t).MessageSessionClient(t.Context(), 1, "pool"); err != nil {
		t.Fatalf("a same-host https redirect was not followed: %v", err)
	}
}

// sameHostRedirect defers to the base's own policy once its rule passes,
// and keeps net/http's limit of 10 when the base has none.
func TestSameHostRedirect_ChainsAndLimits(t *testing.T) {
	mk := func(u string) *http.Request { req, _ := http.NewRequest(http.MethodGet, u, nil); return req }
	orig := mk("https://h.example/a")
	called := false
	rule := sameHostRedirect(func(*http.Request, []*http.Request) error { called = true; return nil })
	if err := rule(mk("https://h.example/b"), []*http.Request{orig}); err != nil || !called {
		t.Fatalf("rule = %v, called %v; want the base policy consulted", err, called)
	}
	via := make([]*http.Request, 10)
	for i := range via {
		via[i] = orig
	}
	if err := sameHostRedirect(nil)(mk("https://h.example/b"), via); err == nil {
		t.Fatal("an 11th redirect was allowed")
	}
	if err := sameHostRedirect(nil)(mk("https://h.example/b"), nil); err == nil {
		t.Fatal("a redirect with no original request was allowed")
	}
}
