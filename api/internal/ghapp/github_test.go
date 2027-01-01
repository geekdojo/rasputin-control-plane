package ghapp

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/secret"
)

// F-1219-23: RunnerGroup looks the organization up by its login, and GitHub
// answers 301 when that login was renamed. With the api's client, which
// follows no redirect (ghapp_wiring.go), the lookup is a refusal that names
// the rename, and the redirect's target never sees the token: not on the same
// host, and not over plain http.
func TestRedirectIsAClearRefusal(t *testing.T) {
	var mu sync.Mutex
	var moved []string
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		moved = append(moved, r.URL.Path+" "+r.Header.Get("Authorization"))
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(plain.Close)
	for _, c := range []struct {
		name string
		to   func(self string) string
	}{
		{"renamed organization, same host", func(self string) string { return self + "/organizations/7/actions/runner-groups/11" }},
		{"https to http", func(string) string { return plain.URL + "/organizations/7/actions/runner-groups/11" }},
	} {
		t.Run(c.name, func(t *testing.T) {
			var first []string
			var ts *httptest.Server
			ts = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				first = append(first, r.URL.Path)
				mu.Unlock()
				if strings.HasPrefix(r.URL.Path, "/orgs/") {
					http.Redirect(w, r, c.to(ts.URL), http.StatusMovedPermanently)
					return
				}
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"id":11}`))
			}))
			t.Cleanup(ts.Close)
			client := ts.Client()
			client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
			base, _ := url.Parse(ts.URL)
			g, err := NewGitHub(client, base)
			if err != nil {
				t.Fatal(err)
			}
			tok := secret.New([]byte("ghs_SYNTHETIC1219"))
			defer tok.Destroy()
			before := len(moved)
			_, err = g.RunnerGroup(context.Background(), tok, "old-login", 11)
			var ge *GitHubError
			if !errors.As(err, &ge) || ge.Status != http.StatusMovedPermanently || !errors.Is(err, ErrRefused) || !errors.Is(err, errMoved) {
				t.Fatalf("RunnerGroup = %v, want a refusal naming the rename", err)
			}
			if !strings.Contains(err.Error(), "renamed") {
				t.Errorf("the error does not name the rename: %v", err)
			}
			if len(first) != 1 || first[0] != "/orgs/old-login/actions/runner-groups/11" {
				t.Errorf("the first server saw %q", first)
			}
			if len(moved) != before || strings.Contains(strings.Join(moved, ","), "SYNTHETIC1219") {
				t.Errorf("the redirect's target saw %q", moved[before:])
			}
		})
	}
}
