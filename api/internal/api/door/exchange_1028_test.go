package door

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
)

// recordingPolicy is the fixture's real policy, recording each Exchanged.
type recordingPolicy struct {
	Policy
	mu  sync.Mutex
	got []string
	err error
}

func (p *recordingPolicy) Exchanged(_ context.Context, client string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.got = append(p.got, client)
	return p.err
}

func (p *recordingPolicy) calls() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.got...)
}

// exchangeFixture is the fixture whose doors call rec, with the app client
// "app-x" held.
func exchangeFixture(t *testing.T, rec *recordingPolicy) *fixture {
	t.Helper()
	f := newFixture(t)
	f.apps.m["app-x"] = f.apps.m["immich"]
	rec.Policy = f.policySvc
	sh := f.shared(t)
	sh.Policy = rec
	home, app, err := Build(f.table, sh)
	if err != nil {
		t.Fatal(err)
	}
	f.home, f.app = home, app
	return f
}

// tokenBody is a token answer that carries a token, which must never reach
// a log.
const tokenBody = `{"access_token":"eyJ.secret-token-value.sig","token_type":"Bearer"}`

func codeExchange() req {
	return req{method: http.MethodPost, target: oidc("token"),
		form: url.Values{"client_id": {"app-x"}, "grant_type": {"authorization_code"}, "code": {"c"}, "client_secret": {"s"}}}
}

// TC-1028-10: the door reports an app client's code exchange only when the
// identity service answered 200, never on 400, 401 or 502, nor on a
// transport failure. A report that fails logs one WARN with the door, client
// id, correlation id and error, and the answer is relayed byte for byte; no
// record holds the body or a token.
func TestDoor_FirstExchange_TC1028_10(t *testing.T) {
	for _, status := range []int{http.StatusOK, http.StatusBadRequest, http.StatusUnauthorized, http.StatusBadGateway} {
		rec := &recordingPolicy{}
		f := exchangeFixture(t, rec)
		f.up.setHandler(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_, _ = w.Write([]byte(tokenBody))
		})
		w := f.do(App, codeExchange())
		want := 0
		if status == http.StatusOK {
			want = 1
		}
		if got := rec.calls(); len(got) != want || (want == 1 && got[0] != "app-x") {
			t.Errorf("upstream %d: Exchanged %v, want %d call(s) for app-x", status, got, want)
		}
		if w.Code != status || w.Body.String() != tokenBody {
			t.Errorf("upstream %d: relayed %d %q", status, w.Code, w.Body.String())
		}
	}

	rec := &recordingPolicy{}
	f := exchangeFixture(t, rec)
	f.up.srv.Close() // a transport failure
	if w := f.do(App, codeExchange()); w.Code != http.StatusBadGateway || len(rec.calls()) != 0 {
		t.Errorf("transport failure: %d, Exchanged %v", w.Code, rec.calls())
	}

	rec = &recordingPolicy{err: errors.New("database is locked")}
	f = exchangeFixture(t, rec)
	f.up.setHandler(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(tokenBody))
	})
	w := f.do(App, codeExchange())
	if w.Code != http.StatusOK || w.Body.String() != tokenBody {
		t.Errorf("a failed report changed the answer: %d %q", w.Code, w.Body.String())
	}
	warns := f.rec.Matching(slog.LevelWarn, "An app's first sign-in could not be recorded")
	if len(warns) != 1 {
		t.Fatalf("%d WARN records, want 1:\n%s", len(warns), f.rec.Text())
	}
	for k, want := range map[string]string{"event": "signin_door.first_exchange_unrecorded", "door": "app", "client_id": "app-x", "err": "database is locked"} {
		if got, _ := logkittest.Attr(warns[0], k); got != want {
			t.Errorf("%s = %q, want %q", k, got, want)
		}
	}
	if id, _ := logkittest.Attr(warns[0], "correlation_id"); !strings.HasPrefix(id, "corr-") {
		t.Errorf("correlation_id %q", id)
	}
	if text := f.rec.Text(); strings.Contains(text, "secret-token-value") || strings.Contains(text, "access_token") {
		t.Errorf("the token answer reached the log:\n%s", text)
	}
}
