package proto

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const logoutTestAppID = "01JAPPXD0000000000000000AB"

// logoutTestToken is a fake, JWT-shaped logout token. It is joined from its
// encoded parts at run time so no token-shaped literal sits in the source.
var logoutTestToken = strings.Join([]string{
	base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256"}`)),
	base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"t"}`)),
	base64.RawURLEncoding.EncodeToString([]byte("signature")),
}, ".")

func logoutCmd() AppLogoutCmd {
	return AppLogoutCmd{AppID: logoutTestAppID, Port: 8080, Path: "/api/oauth/backchannel", Token: LogoutToken(logoutTestToken)}
}

// TC-1029-17: the token renders "[redacted]" through every fmt verb,
// String, slog's JSON and text handlers and a wrapped error, while
// json.Marshal of the command carries it; Validate refuses each bad field and
// names the field, never the value.
func TestLogoutToken_TC1029_17_RedactionAndValidate(t *testing.T) {
	c := logoutCmd()
	var renders []string
	for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
		renders = append(renders, fmt.Sprintf(verb, c), fmt.Sprintf(verb, c.Token))
	}
	renders = append(renders, c.Token.String(), fmt.Errorf("wrapped: %v", c).Error(), fmt.Errorf("token %s", c.Token).Error())
	for _, h := range []func(io.Writer) slog.Handler{
		func(w io.Writer) slog.Handler { return slog.NewJSONHandler(w, nil) },
		func(w io.Writer) slog.Handler { return slog.NewTextHandler(w, nil) },
	} {
		var buf bytes.Buffer
		slog.New(h(&buf)).Info("cmd", "cmd", c, "token", c.Token)
		renders = append(renders, buf.String())
	}
	for _, r := range renders {
		if strings.Contains(r, logoutTestToken) {
			t.Errorf("a rendering holds the token: %s", r)
		}
	}
	if !strings.Contains(fmt.Sprint(c.Token), "[redacted]") {
		t.Errorf("String() = %q, want [redacted]", fmt.Sprint(c.Token))
	}
	b, err := json.Marshal(c)
	if err != nil || !bytes.Contains(b, []byte(logoutTestToken)) {
		t.Fatalf("json.Marshal = %s, %v; want the token on the wire", b, err)
	}

	if err := c.Validate(); err != nil {
		t.Fatalf("a valid command: %v", err)
	}
	for _, bad := range []struct {
		name, field string
		mut         func(*AppLogoutCmd)
	}{
		{"app id", "appId", func(c *AppLogoutCmd) { c.AppID = "not-an-app" }},
		{"port 0", "port", func(c *AppLogoutCmd) { c.Port = 0 }},
		{"port 65536", "port", func(c *AppLogoutCmd) { c.Port = 65536 }},
		{"dot-dot path", "path", func(c *AppLogoutCmd) { c.Path = "/a/../b" }},
		{"wildcard path", "path", func(c *AppLogoutCmd) { c.Path = "/cb*" }},
		{"double-slash path", "path", func(c *AppLogoutCmd) { c.Path = "//x" }},
		{"empty token", "token", func(c *AppLogoutCmd) { c.Token = "" }},
		{"64 KiB token", "token", func(c *AppLogoutCmd) { c.Token = LogoutToken(strings.Repeat("a", 64<<10)) }},
	} {
		t.Run(bad.name, func(t *testing.T) {
			c := logoutCmd()
			bad.mut(&c)
			err := c.Validate()
			if err == nil || !strings.Contains(err.Error(), bad.field) {
				t.Fatalf("Validate = %v, want a refusal naming %s", err, bad.field)
			}
			for _, v := range []string{"not-an-app", "/a/../b", "/cb*", "//x", "aaaa", logoutTestToken} {
				if strings.Contains(err.Error(), v) {
					t.Errorf("the refusal %q holds the value %q", err, v)
				}
			}
		})
	}
}

// listenerPort is the port of srv's 127.0.0.1 listener.
func listenerPort(t *testing.T, srv *httptest.Server) int {
	t.Helper()
	u, _ := url.Parse(srv.URL)
	p, err := strconv.Atoi(u.Port())
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// TC-1029-18: DeliverLogout posts exactly logout_token=T, form-encoded, at
// the path; 200 is delivered, 400 refused 400, a closed port and a timeout
// unreachable, and a 302 refused 302 without following it; a proxy in the
// environment is never used.
func TestDeliverLogout_TC1029_18(t *testing.T) {
	var proxyHits atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(proxy.Close)
	t.Setenv("HTTP_PROXY", proxy.URL)
	t.Setenv("http_proxy", proxy.URL)
	t.Setenv("NO_PROXY", "")
	t.Setenv("no_proxy", "")

	var otherHits atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { otherHits.Add(1) }))
	t.Cleanup(other.Close)

	type seen struct{ path, ctype, body string }
	got := make(chan seen, 8)
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got <- seen{r.URL.Path, r.Header.Get("Content-Type"), string(b)}
		switch r.URL.Path {
		case "/refuse":
			w.WriteHeader(http.StatusBadRequest)
		case "/redirect":
			http.Redirect(w, r, other.URL+"/landing", http.StatusFound)
		case "/slow":
			time.Sleep(500 * time.Millisecond)
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	t.Cleanup(app.Close)
	port := listenerPort(t, app)
	client := NewLogoutClient(200 * time.Millisecond)

	deliver := func(path string, port int) AppLogoutAck {
		c := logoutCmd()
		c.Path, c.Port = path, port
		return DeliverLogout(context.Background(), client, c)
	}
	if a := deliver("/api/oauth/backchannel", port); a.Outcome != LogoutDelivered {
		t.Errorf("200: %+v, want delivered", a)
	}
	s := <-got
	if s.path != "/api/oauth/backchannel" || s.ctype != "application/x-www-form-urlencoded" ||
		s.body != (url.Values{"logout_token": {logoutTestToken}}).Encode() {
		t.Errorf("the app received %+v", s)
	}
	if a := deliver("/refuse", port); a.Outcome != LogoutRefused || a.Status != http.StatusBadRequest {
		t.Errorf("400: %+v, want refused 400", a)
	}
	<-got
	if a := deliver("/redirect", port); a.Outcome != LogoutRefused || a.Status != http.StatusFound {
		t.Errorf("302: %+v, want refused 302", a)
	}
	<-got
	if a := deliver("/slow", port); a.Outcome != LogoutUnreachable {
		t.Errorf("timeout: %+v, want unreachable", a)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := l.Addr().(*net.TCPAddr).Port
	_ = l.Close()
	if a := deliver("/x", closed); a.Outcome != LogoutUnreachable {
		t.Errorf("closed port: %+v, want unreachable", a)
	}
	if n := otherHits.Load(); n != 0 {
		t.Errorf("the redirect target got %d requests, want 0", n)
	}
	if n := proxyHits.Load(); n != 0 {
		t.Errorf("the proxy got %d requests, want 0", n)
	}
	if !errors.Is(client.CheckRedirect(nil, nil), http.ErrUseLastResponse) {
		t.Error("the client follows redirects")
	}
}

// The subject is the node's cmd subject for the verb, and the verb has a
// floor, so silence from an old agent reads as one.
func TestAppLogoutSubjectAndFloor(t *testing.T) {
	if got := AppLogoutSubject("n1"); got != "rasputin.node.n1.cmd.app.backchannel_logout" {
		t.Errorf("subject %q", got)
	}
	if min, ok := VerbMinAgentVersion(AppLogoutVerb); !ok || min != "2026.12.1-dev.251" {
		t.Errorf("floor %q %v", min, ok)
	}
}
