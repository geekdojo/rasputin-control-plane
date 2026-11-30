package api

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"
)

// exportFS mimics the shape of a Next.js static export (out/).
func exportFS() fstest.MapFS {
	return fstest.MapFS{
		"index.html":                  {Data: []byte("<html>index</html>")},
		"login.html":                  {Data: []byte("<html>login</html>")},
		"login.txt":                   {Data: []byte("rsc-payload")},
		"404.html":                    {Data: []byte("<html>not found</html>")},
		"firewall/rules.html":         {Data: []byte("<html>rules</html>")},
		"_next/static/chunks/main.js": {Data: []byte("js")},
	}
}

func TestUIHandlerResolution(t *testing.T) {
	h := uiHandler{fsys: exportFS()}

	cases := []struct {
		path       string
		wantStatus int
		wantBody   string // substring
		wantCache  string // exact Cache-Control, "" = don't check
	}{
		// TC-1166-08: every route file is no-store; _next/static is unchanged.
		{"/", 200, "index", "no-store"},
		{"/login", 200, "login", "no-store"},
		{"/login.txt", 200, "rsc-payload", "no-store"},
		{"/firewall/rules", 200, "rules", "no-store"},
		{"/_next/static/chunks/main.js", 200, "js", "public, max-age=31536000, immutable"},
		{"/nope", 404, "not found", ""},
		{"/nope/deeper", 404, "not found", ""},
		// Traversal attempts must not escape (or 500): cleaned, then 404.
		{"/../../etc/passwd", 404, "", ""},
		{"/..%2f..%2fetc/passwd", 404, "", ""},
	}
	for _, tc := range cases {
		req := httptest.NewRequest(http.MethodGet, tc.path, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != tc.wantStatus {
			t.Errorf("%s: status = %d, want %d", tc.path, rec.Code, tc.wantStatus)
		}
		if tc.wantBody != "" && !strings.Contains(rec.Body.String(), tc.wantBody) {
			t.Errorf("%s: body %q does not contain %q", tc.path, rec.Body.String(), tc.wantBody)
		}
		if tc.wantCache != "" && rec.Header().Get("Cache-Control") != tc.wantCache {
			t.Errorf("%s: Cache-Control = %q, want %q", tc.path, rec.Header().Get("Cache-Control"), tc.wantCache)
		}
	}
}

// The UI is the mux *fallback*: API routes and /healthz must still win, and
// without SetUIDir the root must stay a 404 (headless dev mode).
func TestUIRoutingPrecedence(t *testing.T) {
	f := newAPIFixture(t)

	// Headless (no SetUIDir): / is a plain 404.
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	f.handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("headless GET / = %d, want 404", rec.Code)
	}

	// With a UI dir: / serves index.html, /healthz still answers, and an
	// /api path still requires a session (401, not the UI's 404 page).
	dir := t.TempDir()
	for name, body := range map[string]string{
		"index.html": "<html>ui-root</html>",
		"404.html":   "<html>ui-404</html>",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	f.srv.SetUIDir(dir)
	handler := f.srv.Handler()

	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "ui-root") {
		t.Fatalf("GET / = %d %q, want 200 ui-root", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /healthz = %d, want 200", rec.Code)
	}

	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/nodes", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("GET /api/nodes without session = %d, want 401", rec.Code)
	}
}

// uncachedModTime is a non-zero modtime for the fixture's files. MapFS
// defaults to a zero ModTime, against which ServeFileFS sends no
// Last-Modified, so a fixture without it would pass on the pre-#1166 code.
var uncachedModTime = time.Date(2026, 11, 22, 1, 2, 15, 0, time.UTC)

const (
	newerIMS = "Sat, 28 Nov 2026 10:00:00 GMT" // after uncachedModTime
	olderIMS = "Sat, 01 Nov 2026 10:00:00 GMT" // before it: the upgrade path
)

// uncachedExportFS is an export whose files all carry uncachedModTime.
func uncachedExportFS() fstest.MapFS {
	fsys := fstest.MapFS{}
	for name, body := range map[string]string{
		"index.html":                  "<html>index</html>",
		"login.html":                  "<html>login</html>",
		"setup.html":                  "<html>setup</html>",
		"login.txt":                   "rsc-payload",
		"404.html":                    "<html>not found</html>",
		"_next/static/chunks/main.js": "js",
	} {
		fsys[name] = &fstest.MapFile{Data: []byte(body), ModTime: uncachedModTime}
	}
	return fsys
}

// serveWith sends method path with the given request headers to h.
func serveWith(h http.Handler, method, path string, hdr map[string]string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, nil)
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

// assertUncached checks a response carries no-store and no validator.
func assertUncached(t *testing.T, label string, w *httptest.ResponseRecorder) {
	t.Helper()
	if got := w.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("%s: Cache-Control = %q, want no-store", label, got)
	}
	for _, k := range []string{"Last-Modified", "ETag"} {
		if got := w.Header().Get(k); got != "" {
			t.Errorf("%s: %s = %q, want none", label, k, got)
		}
	}
}

// TC-1166-01, TC-1166-02: no route page or RSC payload answers a conditional
// request with 304, whatever If-Modified-Since or If-None-Match it carries.
func TestUIHandler_RoutePagesNeverAnswer304(t *testing.T) {
	h := uiHandler{fsys: uncachedExportFS()}
	routes := []struct{ path, body, ctype string }{
		{"/", "<html>index</html>", "text/html; charset=utf-8"},
		{"/login", "<html>login</html>", "text/html; charset=utf-8"},
		{"/setup", "<html>setup</html>", "text/html; charset=utf-8"},
		{"/login.txt", "rsc-payload", "text/plain; charset=utf-8"},
	}
	conds := []map[string]string{
		{"If-Modified-Since": newerIMS}, // TC-1166-01
		{"If-Modified-Since": olderIMS}, // TC-1166-01, upgrade path
		{"If-None-Match": `"abc"`},      // TC-1166-02
		{"If-None-Match": "*"},          // TC-1166-02
	}
	for _, rt := range routes {
		for _, c := range conds {
			label := fmt.Sprintf("GET %s %v", rt.path, c)
			w := serveWith(h, http.MethodGet, rt.path, c)
			if w.Code != http.StatusOK {
				t.Errorf("%s: status = %d, want 200", label, w.Code)
			}
			if w.Body.String() != rt.body {
				t.Errorf("%s: body = %q, want %q", label, w.Body.String(), rt.body)
			}
			if got := w.Header().Get("Content-Type"); got != rt.ctype {
				t.Errorf("%s: Content-Type = %q, want %q", label, got, rt.ctype)
			}
			assertUncached(t, label, w)
		}
	}
}

// TC-1166-03: If-Match and If-Unmodified-Since never give a 412.
func TestUIHandler_RoutePagesNeverAnswer412(t *testing.T) {
	h := uiHandler{fsys: uncachedExportFS()}
	for _, c := range []map[string]string{
		{"If-Match": `"abc"`},
		{"If-Unmodified-Since": olderIMS},
	} {
		label := fmt.Sprintf("GET /login %v", c)
		w := serveWith(h, http.MethodGet, "/login", c)
		if w.Code != http.StatusOK || w.Body.String() != "<html>login</html>" {
			t.Errorf("%s: %d %q, want 200 with the full page", label, w.Code, w.Body.String())
		}
		if got := w.Header().Get("Cache-Control"); got != "no-store" {
			t.Errorf("%s: Cache-Control = %q, want no-store", label, got)
		}
	}
}

// TC-1166-04: HEAD answers 200 with GET's headers, no body and no validator.
func TestUIHandler_HeadRoutePageIsUncached(t *testing.T) {
	h := uiHandler{fsys: uncachedExportFS()}
	cond := map[string]string{"If-Modified-Since": newerIMS}
	head := serveWith(h, http.MethodHead, "/login", cond)
	get := serveWith(h, http.MethodGet, "/login", cond)
	if head.Code != http.StatusOK {
		t.Errorf("HEAD /login: status = %d, want 200", head.Code)
	}
	if n, _ := io.Copy(io.Discard, head.Body); n != 0 {
		t.Errorf("HEAD /login: %d body bytes, want none", n)
	}
	assertUncached(t, "HEAD /login", head)
	for _, k := range []string{"Content-Type", "Content-Security-Policy"} {
		if head.Header().Get(k) == "" || head.Header().Get(k) != get.Header().Get(k) {
			t.Errorf("HEAD /login: %s = %q, GET has %q", k, head.Header().Get(k), get.Header().Get(k))
		}
	}
}

// TC-1166-05: an unknown path, and a chunk the export lacks, get the 404 page
// with no-store and its own policy, never immutable.
func TestUIHandler_NotFoundPageIsUncached(t *testing.T) {
	fsys := uncachedExportFS()
	h := uiHandler{fsys: fsys}
	cond := map[string]string{"If-Modified-Since": newerIMS}
	for _, path := range []string{"/nope", "/_next/static/chunks/missing.js"} {
		w := serveWith(h, http.MethodGet, path, cond)
		if w.Code != http.StatusNotFound || w.Body.String() != "<html>not found</html>" {
			t.Errorf("%s: %d %q, want 404 with the 404 page", path, w.Code, w.Body.String())
		}
		assertUncached(t, path, w)
		want := pagePolicy(httptest.NewRequest(http.MethodGet, path, nil), fsys["404.html"].Data)
		if got := w.Header().Get("Content-Security-Policy"); got != want {
			t.Errorf("%s: policy = %q, want the 404 page's %q", path, got, want)
		}
	}
}

// TC-1166-09: /index.html serves the index page rather than redirecting.
func TestUIHandler_IndexHTMLServesIndex(t *testing.T) {
	w := serveWith(uiHandler{fsys: exportFS()}, http.MethodGet, "/index.html", nil)
	if w.Code != http.StatusOK || w.Body.String() != "<html>index</html>" {
		t.Errorf("GET /index.html: %d %q, want 200 with the index page", w.Code, w.Body.String())
	}
	if got := w.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("GET /index.html: Cache-Control = %q, want no-store", got)
	}
}
