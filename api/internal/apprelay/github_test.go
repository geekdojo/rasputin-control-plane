package apprelay

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/ghapp"
	"github.com/geekdojo/rasputin-control-plane/api/internal/secretstore"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
	"github.com/geekdojo/rasputin-control-plane/proto"
)

// tokenCall is a github.token call for appA from nodeN.
func tokenCall() Call { return Call{Node: nodeN, AppID: appA, Op: proto.AppGitHubTokenOp} }

// TC-1223-19 (F-1223-08): a github.token call parses only with the app id
// and the op; a name, a value or any field the call does not define is
// invalid with a sentence, and the service is never called.
func TestParseCall_GitHubTokenIsStrict_TC1223_19(t *testing.T) {
	good := `{"appId":"` + appA + `","op":"github.token"}`
	// The agent's own encoding carries an empty name; that parses too.
	agent := string(body(proto.AppGitHubTokenOp, appA, "", ""))
	for _, b := range []string{good, agent} {
		c, why := parseCall(nodeN, []byte(b))
		if why != "" || c.Op != proto.AppGitHubTokenOp || c.AppID != appA || c.Node != nodeN || c.Value.Len() != 0 {
			t.Errorf("%s: parsed %+v, %q; want the call", b, c, why)
		}
	}
	for name, b := range map[string]string{
		"a name":     `{"appId":"` + appA + `","op":"github.token","name":"x"}`,
		"a value":    `{"appId":"` + appA + `","op":"github.token","value":"x"}`,
		"claims":     `{"appId":"` + appA + `","op":"github.token","claims":{"iss":"x"}}`,
		"exp":        `{"appId":"` + appA + `","op":"github.token","exp":1}`,
		"payload":    `{"appId":"` + appA + `","op":"github.token","payload":"eyJ"}`,
		"bad app id": `{"appId":"nope","op":"github.token"}`,
	} {
		s := &stubCaller{}
		h, _ := newTestHandler(t, s)
		pub := &capture{}
		h.Handle(t.Context(), pub, proto.AppSecretCallSubject(nodeN), proto.AppSecretReplyPrefix(nodeN)+"t1", []byte(b))
		r := pub.reply(t)
		if r.Code != proto.AppSecretInvalid || !strings.HasPrefix(r.Message, "The call is not valid: ") || !strings.HasSuffix(r.Message, ".") {
			t.Errorf("%s: reply %+v, want invalid with a sentence", name, r)
		}
		if s.n != 0 {
			t.Errorf("%s: the service was called", name)
		}
	}
}

// TC-1223-20: github.token for an app that is missing, not identity-granted
// or called from another node is refused before Issue; a granted app on its
// own node passes its own row to Issue. TC-1224-18: Do answers Issued.Reply
// byte for byte.
func TestService_GitHubTokenScoping_TC1223_20(t *testing.T) {
	for _, tc := range []struct {
		name string
		s    *spy
		want error
	}{
		{"missing", &spy{granted: true}, ErrNoApp},
		{"not granted", &spy{app: appOn(appA, nodeN)}, ErrNotGranted},
		{"another node", &spy{app: appOn(appA, nodeM), granted: true}, ErrWrongNode},
	} {
		v, err := newSpyService(t, tc.s).Do(t.Context(), tokenCall())
		v.Destroy()
		if !errors.Is(err, tc.want) {
			t.Errorf("%s: Do = %v, want %v", tc.name, err, tc.want)
		}
		if got := tc.s.seen(); len(got) != 0 {
			t.Errorf("%s: calls %v, want none", tc.name, got)
		}
	}
	s := &spy{app: appOn(appA, nodeN), granted: true, token: `{"token":"t"}`}
	v, err := newSpyService(t, s).Do(t.Context(), tokenCall())
	if err != nil || string(v.Reveal()) != `{"token":"t"}` {
		t.Fatalf("Do = %q, %v", v.Reveal(), err)
	}
	if got := s.seen(); !slices.Equal(got, []string{"issue " + appA}) {
		t.Errorf("calls %v, want the issuer alone with A's row", got)
	}
}

// TC-1223-21: each issuer error maps to its code and sentence and its record;
// the value rides only an ok reply.
func TestHandler_GitHubTokenErrors_TC1223_21(t *testing.T) {
	pe := &ghapp.PermissionsError{Required: map[string]string{"administration": "write", "metadata": "read"},
		Differing: map[string]string{"contents": "read"}}
	sealed := fmt.Errorf("read: %w", &secretstore.Error{Op: "read", Kind: secretstore.ErrSealed})
	cases := []struct {
		name  string
		err   error
		code  string
		msg   string
		level slog.Level
		event string
	}{
		{"not granted", ghapp.ErrNotGranted, proto.AppSecretForbidden, msgGitHubForbidden, slog.LevelWarn, "apprelay.refused"},
		{"identity not granted", fmt.Errorf("%w: x", ErrNotGranted), proto.AppSecretForbidden, msgGitHubForbidden, slog.LevelWarn, "apprelay.refused"},
		{"not bound", ghapp.ErrNotBound, proto.AppSecretNotFound, msgGitHubNotBound, slog.LevelWarn, "apprelay.refused"},
		{"suspended", ghapp.ErrSuspended, proto.AppSecretUnavailable, msgGitHubSuspended, slog.LevelError, "apprelay.github_failed"},
		{"permissions", pe, proto.AppSecretUnavailable, pe.Sentence(), slog.LevelError, "apprelay.github_failed"},
		{"mismatch", ghapp.ErrBindingMismatch, proto.AppSecretUnavailable, msgGitHubMismatch, slog.LevelError, "apprelay.github_failed"},
		{"refused", &ghapp.GitHubError{Op: "create_token", Status: 401, RequestID: "R1", Kind: ghapp.ErrRefused}, proto.AppSecretUnavailable, msgGitHubRefused, slog.LevelError, "apprelay.github_failed"},
		{"unreachable", &ghapp.GitHubError{Op: "list_installations", Kind: ghapp.ErrUnavailable, Err: errors.New("dial: refused")}, proto.AppSecretUnavailable, msgGitHubUnreachable, slog.LevelError, "apprelay.github_failed"},
		{"deadline", &ghapp.GitHubError{Op: "list_installations", Kind: ghapp.ErrUnavailable, Err: context.DeadlineExceeded}, proto.AppSecretUnavailable, msgGitHubDeadline, slog.LevelError, "apprelay.github_failed"},
		{"store down", sealed, proto.AppSecretUnavailable, msgGitHubStore, slog.LevelError, "apprelay.store_failed"},
		{"stored invalid", ghapp.ErrStoredInvalid, proto.AppSecretUnavailable, msgGitHubStore, slog.LevelError, "apprelay.store_failed"},
		// TC-1224-18: a scope refusal is unavailable with the generic scope
		// sentence, and one ERROR record carrying the scope fields.
		{"scope refused", &ghapp.ScopeError{Reason: ghapp.ReasonGroupPublicUnrestricted, RunnerGroupID: 9}, proto.AppSecretUnavailable, msgGitHubScope, slog.LevelError, "apprelay.github_failed"},
	}
	msgs := map[string]bool{}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h, rec := newTestHandler(t, &stubCaller{err: c.err, value: "never"})
			pub := &capture{}
			h.Handle(t.Context(), pub, proto.AppSecretCallSubject(nodeN), proto.AppSecretReplyPrefix(nodeN)+"t1",
				[]byte(`{"appId":"`+appA+`","op":"github.token"}`))
			r := pub.reply(t)
			if r.Code != c.code || r.Message != c.msg || r.Value != "" || r.CorrelationID == "" {
				t.Errorf("reply %+v, want %s %q and no value", r, c.code, c.msg)
			}
			recs := rec.AtLevel(c.level)
			if len(recs) != 1 {
				t.Fatalf("want one record at %s:\n%s", c.level, rec.Text())
			}
			for k, want := range map[string]string{"event": c.event, "node": nodeN, "app_id": appA, "op": "github.token", "correlation_id": r.CorrelationID} {
				if got, _ := logkittest.Attr(recs[0], k); got != want {
					t.Errorf("%s = %q, want %q", k, got, want)
				}
			}
			if c.name == "permissions" {
				for k, want := range map[string]string{"required": "administration: write, metadata: read", "differing": "contents: read"} {
					if got, _ := logkittest.Attr(recs[0], k); got != want {
						t.Errorf("%s = %q, want %q", k, got, want)
					}
				}
				if !strings.Contains(r.Message, "contents: read") {
					t.Errorf("the sentence %q does not name the differing key", r.Message)
				}
			}
			if c.name == "scope refused" {
				for k, want := range map[string]string{"scope_reason": "group_public_unrestricted", "runner_group_id": "9", "repository_id": "0"} {
					if got, _ := logkittest.Attr(recs[0], k); got != want {
						t.Errorf("%s = %q, want %q", k, got, want)
					}
				}
			}
			if c.name == "refused" {
				if got, _ := logkittest.Attr(recs[0], "github_status"); got != "401" {
					t.Errorf("github_status = %q", got)
				}
			}
		})
		if c.code == proto.AppSecretUnavailable {
			msgs[c.msg] = true
		}
	}
	// Each unavailable cause has its own sentence (the two store causes share one).
	if len(msgs) != 8 {
		t.Errorf("%d distinct unavailable sentences, want 8", len(msgs))
	}

	// ok: the value is the token reply, verbatim.
	tok := `{"token":"ghs_x","expiresAt":"2026-12-31T00:00:00Z","installationId":1,"generation":1}`
	h, _ := newTestHandler(t, &stubCaller{value: tok})
	pub := &capture{}
	h.Handle(t.Context(), pub, proto.AppSecretCallSubject(nodeN), proto.AppSecretReplyPrefix(nodeN)+"t1",
		[]byte(`{"appId":"`+appA+`","op":"github.token"}`))
	r := pub.reply(t)
	if r.Code != proto.AppSecretOK || r.Value != tok || r.Message != "The GitHub token was issued." {
		t.Errorf("ok reply %+v", r)
	}
	var g proto.GitHubToken
	if err := json.Unmarshal([]byte(r.Value), &g); err != nil || g.Token != "ghs_x" {
		t.Errorf("the value is not the token reply: %v", err)
	}
}

// TC-1223-18 (3): the relay service refuses a nil GitHub issuer.
func TestNewService_RefusesNilGitHub_TC1223_18(t *testing.T) {
	s := &spy{}
	if _, err := NewService(ServiceDeps{Apps: s, Grants: s, Index: s, Secrets: s}); err == nil || !strings.Contains(err.Error(), "GitHub") {
		t.Errorf("NewService with no GitHub = %v, want a refusal naming it", err)
	}
}
