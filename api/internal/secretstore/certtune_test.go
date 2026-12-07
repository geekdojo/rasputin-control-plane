package secretstore_test

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/secretstore"
)

// The auth/cert mount's case_sensitive_alias (geekdojo/geekdojo-brain#1173).

const tunePath = "/v1/sys/mounts/auth/cert/tune"

// tuneToken is the token the tune calls send; no error string may carry it.
const tuneToken = "hvs.TUNE-TOKEN-1173-sentinel"

// TC-1173-09: the write is a POST to the tune path with the token in
// X-Vault-Token and the body exactly {"case_sensitive_alias":true}; 204 is
// success.
func TestClient_SetCertAliasCaseSensitive_Request(t *testing.T) {
	var method, path, header, body string
	f := newFixture(t, func(w http.ResponseWriter, r *http.Request) {
		method, path, header = r.Method, r.URL.Path, r.Header.Get("X-Vault-Token")
		b, _ := io.ReadAll(r.Body)
		body = string(b)
		w.WriteHeader(http.StatusNoContent)
	})
	if err := f.client.SetCertAliasCaseSensitive(t.Context(), tok(tuneToken)); err != nil {
		t.Fatal(err)
	}
	if method != http.MethodPost || path != tunePath || header != tuneToken || body != `{"case_sensitive_alias":true}` {
		t.Errorf("request %s %s token %q body %q", method, path, header, body)
	}
}

// TC-1173-10: the read is a GET to the tune path with the token header; an
// absent key reads false, true and false read as given, and a string "true"
// or a malformed body is ErrProtocol, never true.
func TestClient_CertAliasCaseSensitive_Parsing(t *testing.T) {
	for _, tc := range []struct {
		name    string
		body    string
		want    bool
		wantErr error
	}{
		{"absent key", `{"data":{"default_lease_ttl":2764800}}`, false, nil},
		{"true", `{"data":{"case_sensitive_alias":true}}`, true, nil},
		{"false", `{"data":{"case_sensitive_alias":false}}`, false, nil},
		{"the string true", `{"data":{"case_sensitive_alias":"true"}}`, false, secretstore.ErrProtocol},
		{"malformed", `{"data":{"case_sensitive_alias":tr`, false, secretstore.ErrProtocol},
		{"no data", `{"case_sensitive_alias":true}`, false, secretstore.ErrProtocol},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var method, path, header string
			f := newFixture(t, func(w http.ResponseWriter, r *http.Request) {
				method, path, header = r.Method, r.URL.Path, r.Header.Get("X-Vault-Token")
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, tc.body)
			})
			got, err := f.client.CertAliasCaseSensitive(t.Context(), tok(tuneToken))
			if method != http.MethodGet || path != tunePath || header != tuneToken {
				t.Errorf("request %s %s token %q", method, path, header)
			}
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) || got {
					t.Fatalf("= %t, %v; want false and %v", got, err, tc.wantErr)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("= %t, %v; want %t", got, err, tc.want)
			}
		})
	}
}

// TC-1173-11: 403, 500 and 503 on either call are classified through the
// existing kinds, and neither the store's text nor the token reaches an
// error string.
func TestClient_CertTune_Classification(t *testing.T) {
	calls := map[string]func(*fixture) error{
		"read": func(f *fixture) error {
			_, err := f.client.CertAliasCaseSensitive(t.Context(), tok(tuneToken))
			return err
		},
		"write": func(f *fixture) error { return f.client.SetCertAliasCaseSensitive(t.Context(), tok(tuneToken)) },
	}
	for callName, call := range calls {
		for _, tc := range []struct {
			name   string
			status int
			health bool // 503: sys/health answers sealed
			want   error
		}{
			{"403", http.StatusForbidden, false, secretstore.ErrDenied},
			{"500", http.StatusInternalServerError, false, secretstore.ErrUnreachable},
			{"503 sealed", http.StatusServiceUnavailable, true, secretstore.ErrSealed},
		} {
			t.Run(callName+" "+tc.name, func(t *testing.T) {
				f := newFixture(t, func(w http.ResponseWriter, r *http.Request) {
					if r.URL.Path == "/v1/sys/health" {
						writeJSON(w, 503, healthBody(true, true))
						return
					}
					writeJSON(w, tc.status, map[string]any{"errors": []string{"permission denied " + tuneToken}})
				})
				err := call(f)
				var se *secretstore.Error
				if !errors.Is(err, tc.want) || !errors.As(err, &se) || se.Status != tc.status {
					t.Fatalf("err = %v, want %v with status %d", err, tc.want, tc.status)
				}
				if want := "cert_tune_" + callName; se.Op != want {
					t.Errorf("op = %q, want %q", se.Op, want)
				}
				if s := err.Error(); strings.Contains(s, tuneToken) || strings.Contains(s, "permission denied") {
					t.Errorf("error %q carries the store's text or the token", s)
				}
			})
		}
	}
	// A 200 to the write is not its 204: an unexpected status, never success.
	f := newFixture(t, func(w http.ResponseWriter, _ *http.Request) { writeJSON(w, 200, map[string]any{}) })
	if err := f.client.SetCertAliasCaseSensitive(t.Context(), tok(tuneToken)); !errors.Is(err, secretstore.ErrProtocol) {
		t.Errorf("write answered 200: %v, want ErrProtocol", err)
	}
	// A closed connection is unreachable.
	f = newFixture(t, func(w http.ResponseWriter, _ *http.Request) { hangUp(w) })
	if _, err := f.client.CertAliasCaseSensitive(t.Context(), tok(tuneToken)); !errors.Is(err, secretstore.ErrUnreachable) {
		t.Errorf("read on a closed connection: %v, want ErrUnreachable", err)
	}
}
