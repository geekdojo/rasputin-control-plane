package ghclient

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

// recordingTransport records each request it is given and answers 200.
type recordingTransport struct{ reqs []*http.Request }

func (r *recordingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	r.reqs = append(r.reqs, req)
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("{}")), Header: http.Header{}, Request: req}, nil
}

func placeholderReq(t *testing.T, method, url string) *http.Request {
	t.Helper()
	req, err := http.NewRequest(method, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+placeholderJWT)
	return req
}

// TC-1223-24 (F-1223-02): the interceptor answers the bound installation's
// placeholder mint locally from the source, refuses every other
// placeholder request unsent, passes everything else through unchanged, and
// leaves the base client as it was.
func TestTokenRoundTripper_TC1223_24(t *testing.T) {
	next := &recordingTransport{}
	base := &http.Client{Transport: next, Timeout: 5 * time.Second}
	src := &fakeSource{installationID: 42}
	if _, err := NewClient(ClientConfig{GitHubConfigURL: "https://github.com/acme/repo", InstallationID: 42}, src, base); err != nil {
		t.Fatal(err)
	}
	if base.Transport != next || base.Timeout != 5*time.Second {
		t.Fatal("NewClient changed the base client")
	}
	rt := &tokenRoundTripper{next: next, source: src, installationID: 42}

	for _, u := range []string{"https://api.github.com/app/installations/42/access_tokens", "https://ghes.example/api/v3/app/installations/42/access_tokens"} {
		resp, err := rt.RoundTrip(placeholderReq(t, http.MethodPost, u))
		if err != nil {
			t.Fatalf("%s: %v", u, err)
		}
		var got struct {
			Token     string    `json:"token"`
			ExpiresAt time.Time `json:"expires_at"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&got)
		toks := src.tokens()
		if resp.StatusCode != http.StatusCreated || got.Token != toks[len(toks)-1] || got.ExpiresAt.IsZero() {
			t.Errorf("%s: %d %+v, want 201 with the source's token", u, resp.StatusCode, got)
		}
	}
	if len(next.reqs) != 0 {
		t.Fatalf("the mint reached the next transport: %d requests", len(next.reqs))
	}

	// (1) Any other placeholder request is refused and not sent.
	for _, c := range []struct{ method, url string }{
		{http.MethodGet, "https://api.github.com/app/installations/42/access_tokens"},
		{http.MethodPost, "https://api.github.com/app/installations/43/access_tokens"},
		{http.MethodPost, "https://api.github.com/app/installations"},
		{http.MethodPost, "https://api.github.com/repos/acme/repo/actions/runners/registration-token"},
		{http.MethodPost, "https://api.github.com/x/app/installations/42/access_tokens"},
	} {
		if _, err := rt.RoundTrip(placeholderReq(t, c.method, c.url)); err == nil {
			t.Errorf("%s %s with the placeholder was not refused", c.method, c.url)
		}
	}
	if len(next.reqs) != 0 {
		t.Fatalf("a placeholder request was sent: %d", len(next.reqs))
	}

	// (2) A request without the placeholder reaches next unchanged.
	req, _ := http.NewRequest(http.MethodPost, "https://api.github.com/repos/acme/repo/actions/runners/registration-token", nil)
	req.Header.Set("Authorization", "Bearer ghs_real")
	if _, err := rt.RoundTrip(req); err != nil || len(next.reqs) != 1 || next.reqs[0] != req || req.Header.Get("Authorization") != "Bearer ghs_real" {
		t.Errorf("a plain request did not pass through unchanged: %v", err)
	}

	// (3) A token for another installation is refused.
	other := &tokenRoundTripper{next: next, source: &fakeSource{installationID: 7}, installationID: 42}
	if _, err := other.RoundTrip(placeholderReq(t, http.MethodPost, "https://api.github.com/app/installations/42/access_tokens")); err == nil ||
		strings.Contains(err.Error(), "ghs_") {
		t.Errorf("another installation's token = %v, want a refusal with no token", err)
	}

	// (4) A source error names only the relay code and correlation id.
	failing := &tokenRoundTripper{next: next, source: &fakeSource{installationID: 42, failAt: 1}, installationID: 42}
	_, err := failing.RoundTrip(placeholderReq(t, http.MethodPost, "https://api.github.com/app/installations/42/access_tokens"))
	if err == nil || !strings.Contains(err.Error(), `"unavailable"`) || !strings.Contains(err.Error(), `"CID9"`) || strings.Contains(err.Error(), "ghs_") {
		t.Errorf("source failure = %v", err)
	}

	// (5) The base client is unchanged, and the copy keeps its Timeout and
	// wraps its Transport. (6) A nil base Transport falls through to
	// http.DefaultTransport.
	hc := interceptedClient(base, src, 42)
	if base.Transport != next || base.Timeout != 5*time.Second || hc.Timeout != 5*time.Second || hc.Transport.(*tokenRoundTripper).next != next {
		t.Error("the copy does not wrap the base client's transport, or the base changed")
	}
	nilBase := &http.Client{}
	if got := interceptedClient(nilBase, src, 42); got.Transport.(*tokenRoundTripper).next != http.DefaultTransport || nilBase.Transport != nil {
		t.Error("a nil base Transport does not fall through to http.DefaultTransport, or the base changed")
	}

	// NewClient refuses what it cannot work without.
	for name, f := range map[string]func() error{
		"no source":       func() error { _, err := NewClient(ClientConfig{InstallationID: 42}, nil, base); return err },
		"no base":         func() error { _, err := NewClient(ClientConfig{InstallationID: 42}, src, nil); return err },
		"no installation": func() error { _, err := NewClient(ClientConfig{}, src, base); return err },
	} {
		if err := f(); err == nil {
			t.Errorf("%s: NewClient accepted it", name)
		}
	}
}
