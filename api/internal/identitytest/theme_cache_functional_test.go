package identitytest

// The theme cache (geekdojo/geekdojo-brain#988, F-988-53; TC-988-65 and
// TC-988-66), a subtest of the theme walk on its Env. Keycloak keeps a gzip
// copy of each theme file it serves under
// <data>/tmp/kc-gzip-cache/<v>/<type>/<theme>/<path>.gz and serves an
// existing copy from disk with no freshness check (Keycloak 26.8.2,
// GzipResourceEncodingProvider). The tag <v> changes only when the identity
// database migrates, so before #988's fix an update that changed our CSS kept
// serving the old copy. The built theme now puts our files under a
// content-addressed directory <H>, so a change gives them new paths and new
// cache keys.
//
// TC-988-65 seeds a stale copy where the old layout's signin.css is cached
// and proves every stylesheet the page links is served as built. Its
// must-fail control asks for that old path directly and gets the seeded
// copy: what the page before the fix, which linked css/signin.css, received.
// TC-988-66 seeds a copy at the exact <H> path the page links, proving the
// seed location is live, then deletes it and gets the built file again.

import (
	"bytes"
	"compress/gzip"
	"crypto/tls"
	"html"
	"io"
	"net/http"
	"net/http/cookiejar"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// stylesheetLinkRE is a stylesheet link template.ftl writes, and
// themeTagRE the tag and the path below the theme in its href.
var (
	stylesheetLinkRE = regexp.MustCompile(`<link href="([^"]+)" rel="stylesheet"`)
	themeTagRE       = regexp.MustCompile(`/resources/([0-9a-z]{5})/login/rasputin/(.+)$`)
)

// themeCache runs TC-988-65 and TC-988-66. It writes into the running
// Keycloak's gzip cache, so it runs alone, never in parallel.
func (w *walk) themeCache(t *testing.T) {
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	c := &http.Client{Jar: jar, Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: w.env.Roots()}}}
	t.Cleanup(c.CloseIdleConnections)
	H := w.allow.Assets
	built := func(rel string) []byte {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(w.env.h.cfg.ThemeDir, "login", "resources", H, filepath.FromSlash(rel)))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}

	// The sign-in page and its stylesheets.
	resp, err := c.Get(w.authURL(w.via.signInClient, nil))
	if err != nil {
		t.Fatal(err)
	}
	page, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("the sign-in page answered %d: %v", resp.StatusCode, err)
	}
	var hrefs []string
	tag := ""
	for _, m := range stylesheetLinkRE.FindAllStringSubmatch(string(page), -1) {
		href := html.UnescapeString(m[1])
		tm := themeTagRE.FindStringSubmatch(href)
		if tm == nil {
			t.Fatalf("the stylesheet %s is not a login theme file", href)
		}
		if tag == "" {
			tag = tm[1]
		}
		if tm[1] != tag || !strings.HasPrefix(tm[2], H+"/") {
			t.Errorf("TC-988-65: the stylesheet %s is not under /resources/%s/login/rasputin/%s/", href, tag, H)
		}
		hrefs = append(hrefs, href)
	}
	if len(hrefs) == 0 || !strings.HasSuffix(hrefs[len(hrefs)-1], "/"+H+"/css/signin.css") {
		t.Fatalf("TC-988-65: the sign-in page links the stylesheets %q, want css/signin.css under %s last", hrefs, H)
	}
	cache := filepath.Join(w.env.kcHome, "data", "tmp", "kc-gzip-cache", tag, "login", "rasputin")
	signin := w.front + hrefs[len(hrefs)-1]
	if strings.HasPrefix(hrefs[len(hrefs)-1], "http") {
		signin = hrefs[len(hrefs)-1]
	}

	// TC-988-65: a stale copy where the old layout's signin.css is cached
	// (the bench's dev.407 entry) is never served to the page.
	stale := []byte("/* TC-988-65: a stale gzip copy from before the update */\n.rasp-card { display: none; }\n")
	oldPath := filepath.Join(cache, "css", "signin.css.gz")
	seedGzip(t, oldPath, stale)
	for _, href := range hrefs {
		u := href
		if !strings.HasPrefix(u, "http") {
			u = w.front + href
		}
		rel := themeTagRE.FindStringSubmatch(href)[2][len(H)+1:]
		body, enc := fetchGzip(t, c, u)
		if enc != "gzip" {
			t.Errorf("TC-988-65: %s answered Content-Encoding %q, want gzip", href, enc)
		}
		if !bytes.Equal(body, built(rel)) {
			t.Errorf("TC-988-65: %s answered %d bytes that are not the built login/resources/%s/%s (%d bytes); it begins %.80q", href, len(body), H, rel, len(built(rel)), body)
		}
	}
	// Must-fail control: the old layout's URL, which the page linked before
	// the fix, is answered with the stale copy. This is F-988-53.
	oldURL := w.front + "/resources/" + tag + "/login/rasputin/css/signin.css"
	if body, enc := fetchGzip(t, c, oldURL); enc != "gzip" || !bytes.Equal(body, stale) {
		t.Errorf("TC-988-65 control: the old path %s answered Content-Encoding %q and %.80q, want the seeded stale copy; the seed location is not where Keycloak reads", oldURL, enc, body)
	} else {
		t.Logf("TC-988-65 control: the old path css/signin.css answers the seeded stale copy, as before the fix; the page's %s/css/signin.css answers the built file", H)
	}
	removeSeed(t, oldPath)

	// TC-988-66: a stale copy at the exact path the page links is served,
	// so the seed location is live; once deleted, the built file is.
	newPath := filepath.Join(cache, H, "css", "signin.css.gz")
	seedGzip(t, newPath, stale)
	if body, enc := fetchGzip(t, c, signin); enc != "gzip" || !bytes.Equal(body, stale) {
		t.Errorf("TC-988-66: with a copy seeded at %s/css/signin.css.gz the page's stylesheet answered Content-Encoding %q and %.80q, want the seed", H, enc, body)
	}
	removeSeed(t, newPath)
	if body, enc := fetchGzip(t, c, signin); enc != "gzip" || !bytes.Equal(body, built("css/signin.css")) {
		t.Errorf("TC-988-66: with the seed deleted the page's stylesheet answered Content-Encoding %q and %.80q, want the built file", enc, body)
	} else {
		t.Logf("TC-988-66: a seed at %s/css/signin.css.gz is served, and once deleted the built file is", H)
	}
}

// seedGzip writes body, gzipped, at path, as Keycloak's cache would hold it,
// and removes it when the test ends.
func seedGzip(t *testing.T, path string, body []byte) {
	t.Helper()
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	if _, err := z.Write(body); err != nil {
		t.Fatal(err)
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			t.Errorf("remove the seed %s: %v", path, err)
		}
	})
}

// removeSeed deletes a seed and asserts it is gone.
func removeSeed(t *testing.T, path string) {
	t.Helper()
	if err := os.Remove(path); err != nil {
		t.Fatalf("remove the seed %s: %v", path, err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("the seed %s is still there: %v", path, err)
	}
}

// fetchGzip GETs u asking for gzip, as a browser does, and returns the
// decoded body and the Content-Encoding it was sent with.
func fetchGzip(t *testing.T, c *http.Client, u string) ([]byte, string) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, u, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Set by hand, so the transport leaves the body encoded.
	req.Header.Set("Accept-Encoding", "gzip")
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("%s answered %d", u, resp.StatusCode)
	}
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	enc := resp.Header.Get("Content-Encoding")
	if enc != "gzip" {
		return raw, enc
	}
	z, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("%s: the gzip body does not decode: %v", u, err)
	}
	body, err := io.ReadAll(z)
	if err != nil {
		t.Fatalf("%s: the gzip body does not decode: %v", u, err)
	}
	return body, enc
}
