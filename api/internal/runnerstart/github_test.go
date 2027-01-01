package runnerstart

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// F-1219-22: a fresh registration token refused with 401 or 403 is retried
// on the admin connection alone, with scaleset's waits, at most
// adminRetries times; every other answer and every other call is not.
func TestAdminConnectionRetry(t *testing.T) {
	refused := func(n, status int) []answer {
		out := make([]answer, n)
		for i := range out {
			out[i] = answer{status, ""}
		}
		return out
	}
	t.Run("two refusals, then the connection", func(t *testing.T) {
		r := newRig(t, orgScope())
		r.gh.seq[opAdminConnection] = append(refused(1, 401), refused(1, 403)...)
		if _, err := r.start(testRequest("group:11")); err != nil {
			t.Fatal(err)
		}
		if n := r.gh.count(opAdminConnection); n != 3 {
			t.Errorf("%d admin-connection calls, want 3", n)
		}
		if !slices.Equal(r.sleep.waits, []time.Duration{time.Second, 2 * time.Second}) {
			t.Errorf("waits %v", r.sleep.waits)
		}
		if recs := r.rec.Matching(slog.LevelInfo, "refused a fresh registration token"); len(recs) != 2 || attrs(recs[0])["status"] != "401" ||
			attrs(recs[0])["attempt"] != "1" || attrs(recs[1])["attempt"] != "2" {
			t.Errorf("retry records: %s", r.rec.Text())
		}
		r.noMarker()
		r.allDestroyed()
	})
	t.Run("refused on every attempt", func(t *testing.T) {
		r := newRig(t, orgScope())
		r.gh.override[opAdminConnection] = answer{403, ""}
		_, err := r.start(testRequest("group:11"))
		ref := wantCode(t, err, CodeGitHubUnavailable)
		if n := r.gh.count(opAdminConnection); n != adminRetries+1 {
			t.Errorf("%d admin-connection calls, want %d", n, adminRetries+1)
		}
		if !slices.Equal(r.sleep.waits, []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second}) {
			t.Errorf("waits %v", r.sleep.waits)
		}
		var le *LookupError
		if !errors.As(ref, &le) || le.Status != 403 || r.gh.count(opGenerateJIT) != 0 {
			t.Errorf("err %v, calls %v", err, r.gh.ops())
		}
		r.allDestroyed()
	})
	t.Run("the start's deadline ends the waits", func(t *testing.T) {
		r := newRig(t, orgScope())
		r.gh.override[opAdminConnection] = answer{401, ""}
		r.sleep.err = context.DeadlineExceeded
		_, err := r.start(testRequest("group:11"))
		wantCode(t, err, CodeGitHubUnavailable)
		if n := r.gh.count(opAdminConnection); n != 1 || len(r.sleep.waits) != 1 {
			t.Errorf("%d calls, waits %v", n, r.sleep.waits)
		}
	})
	for _, c := range []struct {
		name string
		op   string
		a    answer
	}{
		{"a 500 on the admin connection", opAdminConnection, answer{500, ""}},
		{"a 404 on the admin connection", opAdminConnection, answer{404, ""}},
		{"a 401 on the registration token", opRegistrationToken, answer{401, ""}},
		{"a 401 on the scale set lookup", opScaleSet, answer{401, ""}},
	} {
		t.Run(c.name+" is not retried", func(t *testing.T) {
			r := newRig(t, orgScope())
			r.gh.override[c.op] = c.a
			_, err := r.start(testRequest("group:11"))
			wantCode(t, err, CodeGitHubUnavailable)
			if r.gh.count(c.op) != 1 || len(r.sleep.waits) != 0 {
				t.Errorf("%d calls, waits %v", r.gh.count(c.op), r.sleep.waits)
			}
		})
	}
}

// SleepContext waits, and returns early with the context's error.
func TestSleepContext(t *testing.T) {
	if err := SleepContext(context.Background(), time.Millisecond); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := SleepContext(ctx, time.Hour); !errors.Is(err, context.Canceled) {
		t.Fatalf("a cancelled wait = %v", err)
	}
}

// seen records every request a server receives, with its Authorization.
type seen struct {
	mu   sync.Mutex
	reqs []string
}

func (s *seen) add(r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reqs = append(s.reqs, r.URL.Path+" "+r.Header.Get("Authorization"))
}

func (s *seen) all() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.reqs)
}

// F-1219-23: the Service's own client follows no redirect, so the token on a
// request never reaches a second URL: not on the same host, and not over
// plain http. The caller's client is left as it was.
func TestRedirectsRefused(t *testing.T) {
	second := &seen{}
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		second.add(r)
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"token":"reg-` + tMarker + `"}`))
	}))
	t.Cleanup(plain.Close)
	for _, c := range []struct {
		name   string
		status int
		to     func(self string) string
	}{
		{"same host", http.StatusTemporaryRedirect, func(self string) string { return self + "/elsewhere" }},
		{"https to http", http.StatusFound, func(string) string { return plain.URL + "/elsewhere" }},
		{"moved permanently", http.StatusMovedPermanently, func(self string) string { return self + "/repositories/7" }},
	} {
		t.Run(c.name, func(t *testing.T) {
			first := &seen{}
			var ts *httptest.Server
			ts = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				first.add(r)
				if strings.HasSuffix(r.URL.Path, "/registration-token") {
					http.Redirect(w, r, c.to(ts.URL), c.status)
					return
				}
				w.WriteHeader(http.StatusOK)
			}))
			t.Cleanup(ts.Close)
			before := len(second.all())
			r := newRig(t, orgScope())
			client := ts.Client()
			d := r.svc.d
			d.GitHub = client
			d.GitHubBase, _ = url.Parse(ts.URL)
			svc, err := New(d)
			if err != nil {
				t.Fatal(err)
			}
			if client.CheckRedirect != nil {
				t.Error("New changed the caller's client")
			}
			_, err = svc.Start(context.Background(), testRequest("group:11"))
			ref := wantCode(t, err, CodeGitHubUnavailable)
			var le *LookupError
			if !errors.As(ref, &le) || le.Op != opRegistrationToken || le.Status != c.status || !errors.Is(le, errRedirect) {
				t.Fatalf("err %v, want the redirect as a LookupError", err)
			}
			if got := first.all(); len(got) != 1 {
				t.Errorf("the first server saw %q, want only the one request", got)
			}
			if got := second.all(); len(got) != before {
				t.Errorf("the second server saw %q", got[before:])
			}
			r.noMarker(err.Error())
		})
	}
}

// G125: every URL path segment is escaped as one segment, and a dot segment,
// which JoinPath would clean into another path, is refused.
func TestJoinSegments(t *testing.T) {
	base := &url.URL{Scheme: "https", Host: "api.github.com"}
	u, err := joinSegments(base, "repos", "acme", "a b?c#d", "actions")
	if err != nil || u.EscapedPath() != "/repos/acme/a%20b%3Fc%23d/actions" || u.RawQuery != "" || u.Fragment != "" {
		t.Errorf("joinSegments = %v %v (%s)", u, err, u.EscapedPath())
	}
	for _, bad := range []string{"", ".", ".."} {
		if _, err := joinSegments(base, "repos", bad, "x"); err == nil {
			t.Errorf("segment %q was joined", bad)
		}
	}
	r := newRig(t, repoScope())
	r.tokens.scope.Repositories[1].FullName = "acme/.."
	_, err = r.start(testRequest("repo:102"))
	if err == nil || r.gh.count(opRegistrationToken) != 0 {
		t.Errorf("a dot segment reached GitHub: %v, %v", err, r.gh.ops())
	}
}

// failingSetRunner is the ledger with SetRunner failing.
type failingSetRunner struct{ RegistrationLedger }

func (failingSetRunner) SetRunner(context.Context, string, int64) error {
	return errors.New("sqlite: disk I/O error")
}

// F-1219-21: a runner GitHub registered but the api could not record is its
// own cause, at ERROR, and the runner is removed.
func TestStartNotRecorded(t *testing.T) {
	r := newRig(t, orgScope())
	r.svc.d.Ledger = failingSetRunner{r.ledger}
	_, err := r.start(testRequest("group:11"))
	ref := wantCode(t, err, CodeNotRecorded)
	if !strings.HasPrefix(ref.Message, sentences[CodeNotRecorded]) || !ref.Spent {
		t.Errorf("sentence %q", ref.Message)
	}
	if r.gh.count(opRemoveRunner) != 1 || len(r.bus.subj) != 0 {
		t.Errorf("calls %v, publishes %d", r.gh.ops(), len(r.bus.subj))
	}
	if r.level("runnerstart.refused") != slog.LevelError {
		t.Error("not ERROR")
	}
	r.allDestroyed()
}
