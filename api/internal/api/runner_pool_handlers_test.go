package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/ghapp"
	"github.com/geekdojo/rasputin-control-plane/api/internal/secrets"
	"github.com/geekdojo/rasputin-control-plane/api/internal/secretstore"
)

// fakePoolCredentials is the GitHub App service the routes call.
type fakePoolCredentials struct {
	mu        sync.Mutex
	bindErr   error
	revokeErr error
	binds     int
	revokes   int
	got       ghapp.BindRequest
	key       string
	user, app string
}

func (f *fakePoolCredentials) Bind(_ context.Context, user, appID string, req ghapp.BindRequest) (ghapp.Binding, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.binds++
	f.got, f.key, f.user, f.app = req, string(req.PrivateKey.Reveal()), user, appID
	if f.bindErr != nil {
		return ghapp.Binding{}, f.bindErr
	}
	return ghapp.Binding{ClientID: req.ClientID, InstallationID: req.InstallationID, Scope: req.Scope, RepositoryIDs: req.RepositoryIDs,
		Generation: 1, ResidualPrivilege: ghapp.NewResidualPrivilege(req.Scope)}, nil
}

func (f *fakePoolCredentials) Revoke(_ context.Context, user, appID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.revokes++
	f.user, f.app = user, appID
	return f.revokeErr
}

const (
	poolPath   = "/api/apps/" + opAppID + "/runner-pool/github-app"
	poolNeedle = "MIIEpQIBAAKCAQEAneedle1223"
)

func poolBody(extra string) string {
	return `{"clientId":"Iv23li1","installationId":42,"scope":"repository","repositoryIds":[11],` +
		`"privateKey":"-----BEGIN RSA PRIVATE KEY-----\n` + poolNeedle + `\n-----END RSA PRIVATE KEY-----\n","acknowledgeResidualPrivilege":true` + extra + `}`
}

// TC-1223-23: the PUT and DELETE routes follow the plan's table.
func TestRunnerPoolGitHubAppRoutes_TC1223_23(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	var bodies []string
	do := func(method, path, body string) (int, string) {
		w := f.do(t, method, path, body, c)
		bodies = append(bodies, w.Body.String())
		return w.Code, w.Body.String()
	}

	t.Run("unset service", func(t *testing.T) {
		for _, m := range []string{http.MethodPut, http.MethodDelete} {
			before := len(f.logs.withAttr("configfault", "true"))
			if code, b := do(m, poolPath, poolBody("")); code != http.StatusServiceUnavailable || decodeCoded(t, []byte(b)).Code != codePoolCredentialsUnavailable {
				t.Errorf("%s unset = %d %s, want 503", m, code, b)
			}
			recs := f.logs.withAttr("configfault", "true")
			if len(recs) != before+1 || recs[len(recs)-1].Level != slog.LevelError {
				t.Errorf("%s unset: want one ERROR configfault=true record", m)
			}
		}
	})

	pc := &fakePoolCredentials{}
	f.srv.SetPoolCredentials(pc)

	t.Run("success", func(t *testing.T) {
		code, b := do(http.MethodPut, poolPath, poolBody(""))
		if code != http.StatusOK {
			t.Fatalf("PUT = %d %s", code, b)
		}
		var keys map[string]any
		_ = json.Unmarshal([]byte(b), &keys)
		if _, ok := keys["privateKey"]; ok || strings.Contains(b, poolNeedle) || keys["residualPrivilege"] == nil {
			t.Errorf("body %s, want a Binding with residualPrivilege and no key", b)
		}
		if pc.user != "alice" || pc.app != opAppID || !strings.Contains(pc.key, poolNeedle) || pc.got.InstallationID != 42 ||
			pc.got.Scope != ghapp.ScopeRepository || !pc.got.AcknowledgeResidualPrivilege {
			t.Errorf("Bind got %q %q %+v", pc.user, pc.app, pc.got.Scope)
		}
	})

	t.Run("malformed bodies", func(t *testing.T) {
		binds := pc.binds
		for name, body := range map[string]string{
			"not JSON":      "clientId=x",
			"unknown field": poolBody(`,"claims":"x"`),
			"trailing":      poolBody("") + "{}",
			"empty":         "",
			"over 16 KiB":   poolBody(`,"x":"` + strings.Repeat("a", 17<<10) + `"`),
			"wrong type":    `{"installationId":"42"}`,
		} {
			code, b := do(http.MethodPut, poolPath, body)
			if code != http.StatusBadRequest || decodeCoded(t, []byte(b)).Code != codeInvalidRequest {
				t.Errorf("%s = %d %s, want 400 invalid_request", name, code, b)
			}
		}
		if pc.binds != binds {
			t.Error("Bind was called for a malformed body")
		}
	})

	pe := &ghapp.PermissionsError{Required: map[string]string{"administration": "write", "metadata": "read"},
		Differing: map[string]string{"contents": "read"}}
	for _, tc := range []struct {
		why    string
		err    error
		status int
		code   string
		msg    string
		level  slog.Level
	}{
		{"consent", ghapp.ErrConsentRequired, 400, codeGitHubAppConsentRequired, ghapp.NewResidualPrivilege(ghapp.ScopeRepository).Message, slog.LevelWarn},
		{"key", ghapp.ErrKeyInvalid, 400, codeGitHubAppKeyInvalid, msgGitHubAppKeyInvalid, slog.LevelWarn},
		{"scope", ghapp.ErrScopeInvalid, 400, codeGitHubAppScopeInvalid, msgGitHubAppScopeInvalid, slog.LevelWarn},
		{"request", ghapp.ErrRequestInvalid, 400, codeInvalidRequest, msgGitHubAppIDsInvalid, slog.LevelWarn},
		{"no app", ghapp.ErrNoApp, 404, codeAppNotFound, msgAppNotFound, slog.LevelWarn},
		{"not granted", ghapp.ErrNotGranted, 404, codeAppNotFound, msgAppNotFound, slog.LevelWarn},
		{"mismatch", ghapp.ErrBindingMismatch, 409, codeGitHubAppBindingMismatch, msgGitHubAppBindingMismatch, slog.LevelWarn},
		{"conflict", fmt.Errorf("%w: changed", secrets.ErrConflict), 409, codeSecretWriteConflict, msgSecretWriteConflict, slog.LevelWarn},
		{"refused", &ghapp.GitHubError{Op: "list_installations", Status: 401, Kind: ghapp.ErrRefused}, 422, codeGitHubAppRefused, msgGitHubAppRefused, slog.LevelWarn},
		{"permissions", pe, 422, codeGitHubAppPermissionsMismatch, pe.Sentence(), slog.LevelWarn},
		{"unavailable", &ghapp.GitHubError{Op: "list_installations", Status: 502, Kind: ghapp.ErrUnavailable}, 503, codeGitHubUnavailable, msgGitHubUnavailable, slog.LevelError},
		{"sealed", &secretstore.Error{Op: "write", Kind: secretstore.ErrSealed}, 503, "secret_store_unavailable", msgGitHubAppStoreUnavailable, slog.LevelError},
		{"anything else", errors.New("boom"), 500, codePoolCredentialsFailed, msgGitHubAppSaveFailed, slog.LevelError},
	} {
		t.Run(tc.why, func(t *testing.T) {
			pc.bindErr = tc.err
			code, b := do(http.MethodPut, poolPath, poolBody(""))
			ce := decodeCoded(t, []byte(b))
			if code != tc.status || ce.Code != tc.code || ce.Error != tc.msg || !sentenceRe.MatchString(ce.Error) {
				t.Errorf("= %d %+v, want %d %s %q", code, ce, tc.status, tc.code, tc.msg)
			}
			recs := f.logs.withAttr("correlation_id", ce.CorrelationID)
			if len(recs) == 0 || recs[len(recs)-1].Level != tc.level {
				t.Errorf("want the record at %s", tc.level)
			}
		})
	}
	// F-1223-19 (TC-1223-23): a client ID or installation ID the service
	// refuses gets its own sentence, naming both fields and their rules, not
	// the malformed-body one.
	t.Run("ids invalid", func(t *testing.T) {
		for _, err := range []error{
			fmt.Errorf("%w: the client ID is not a GitHub App client ID", ghapp.ErrRequestInvalid),
			fmt.Errorf("%w: the installation ID is not a positive number", ghapp.ErrRequestInvalid),
		} {
			pc.bindErr = err
			code, b := do(http.MethodPut, poolPath, poolBody(""))
			ce := decodeCoded(t, []byte(b))
			if code != http.StatusBadRequest || ce.Code != codeInvalidRequest || ce.Error != msgGitHubAppIDsInvalid {
				t.Errorf("%v = %d %+v, want 400 invalid_request %q", err, code, ce, msgGitHubAppIDsInvalid)
			}
			for _, want := range []string{"clientId", "installationId", "client ID", "1 to 64 letters, digits or dots", "positive whole number"} {
				if !strings.Contains(ce.Error, want) {
					t.Errorf("message %q does not name %q", ce.Error, want)
				}
			}
			for _, not := range []string{"16 KiB", "JSON object"} {
				if strings.Contains(ce.Error, not) {
					t.Errorf("message %q describes a malformed body (%q)", ce.Error, not)
				}
			}
			recs := f.logs.withAttr("correlation_id", ce.CorrelationID)
			cause := ""
			if len(recs) == 1 {
				recs[0].Attrs(func(a slog.Attr) bool {
					if a.Key == "cause" {
						cause = a.Value.String()
					}
					return true
				})
			}
			if len(recs) != 1 || recs[0].Level != slog.LevelWarn || cause != "ids_invalid" {
				t.Errorf("want one WARN record with cause=ids_invalid, got %d records, cause %q", len(recs), cause)
			}
		}
	})
	pc.bindErr = nil
	if !strings.Contains(pe.Sentence(), "administration: write, metadata: read") || !strings.Contains(pe.Sentence(), "contents: read") {
		t.Errorf("the 422 sentence %q does not name the required set and the differing key", pe.Sentence())
	}

	t.Run("DELETE", func(t *testing.T) {
		for _, err := range []error{nil} {
			pc.revokeErr = err
			if code, b := do(http.MethodDelete, poolPath, ""); code != http.StatusNoContent || b != "" {
				t.Errorf("DELETE = %d %q, want 204", code, b)
			}
		}
		if pc.app != opAppID || pc.user != "alice" {
			t.Errorf("Revoke got %q %q", pc.user, pc.app)
		}
		revokes := pc.revokes
		if code, _ := do(http.MethodDelete, "/api/apps/not-a-ulid/runner-pool/github-app", ""); code != http.StatusNotFound {
			t.Errorf("non-canonical DELETE = %d, want 404", code)
		}
		if code, _ := do(http.MethodPut, "/api/apps/"+strings.ToLower(opAppID)+"/runner-pool/github-app", poolBody("")); code != http.StatusNotFound {
			t.Errorf("non-canonical PUT = %d, want 404", code)
		}
		if pc.revokes != revokes {
			t.Error("Revoke was called for an ID no app can have")
		}
		pc.revokeErr = &secretstore.Error{Op: "delete", Kind: secretstore.ErrSealed}
		if code, _ := do(http.MethodDelete, poolPath, ""); code != http.StatusServiceUnavailable {
			t.Errorf("sealed DELETE = %d, want 503", code)
		}
		pc.revokeErr = nil
	})

	t.Run("audit rows carry only the status", func(t *testing.T) {
		for _, action := range []string{"PUT /api/apps/{id}/runner-pool/github-app", "DELETE /api/apps/{id}/runner-pool/github-app"} {
			rs := f.auditRows(t, "action = ?", action)
			if len(rs) == 0 {
				t.Fatalf("no audit rows for %s", action)
			}
			for _, r := range rs {
				if r.Outcome != "started" && !strings.HasPrefix(r.Detail, `{"status":`) || strings.Contains(r.Detail, "Iv23li") ||
					strings.Contains(r.Detail+r.TargetID, poolNeedle) {
					t.Errorf("%s row %+v", action, r)
				}
			}
		}
	})

	for _, b := range append(bodies, logText(f.logs)) {
		if strings.Contains(b, poolNeedle) {
			t.Errorf("the key reached a body or the log: %.200s", b)
		}
	}
}

// logText renders every captured record, message and attributes.
func logText(c *logCapture) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	var b strings.Builder
	for _, r := range c.recs {
		b.WriteString(r.Message)
		r.Attrs(func(a slog.Attr) bool {
			b.WriteString(" " + a.Key + "=" + a.Value.String())
			return true
		})
		b.WriteString("\n")
	}
	return b.String()
}
