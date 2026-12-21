package door

import (
	"encoding/base64"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/api/door/policy"
)

// TC-1027-03: a client secret beginning ${vault., in the form (raw and
// percent-encoded) or as the Basic password (raw and percent-encoded), is
// refused at the app door with 400 vault_placeholder, its sentence and a WARN
// record that does not hold the value, whatever the client.
func TestDoor_TC1027_03_VaultPlaceholder(t *testing.T) {
	const placeholder = "${vault.app-x-oidc}"
	basic := func(pw string) http.Header {
		return http.Header{"Authorization": {"Basic " + base64.StdEncoding.EncodeToString([]byte("immich:"+pw))}}
	}
	for name, r := range map[string]req{
		"form raw":      {method: http.MethodPost, target: oidc("token"), form: url.Values{"client_id": {"immich"}, "grant_type": {"authorization_code"}, "client_secret": {placeholder}}},
		"form encoded":  {method: http.MethodPost, target: oidc("token"), ctype: "application/x-www-form-urlencoded", body: "client_id=rasputin-account&grant_type=authorization_code&client_secret=%24%7Bvault.app-x-oidc%7D"},
		"basic raw":     {method: http.MethodPost, target: oidc("token"), form: url.Values{"grant_type": {"authorization_code"}}, header: basic(placeholder)},
		"basic encoded": {method: http.MethodPost, target: oidc("token"), form: url.Values{"grant_type": {"authorization_code"}}, header: basic(url.QueryEscape(placeholder))},
	} {
		f := newFixture(t)
		before := f.up.count()
		w := f.do(App, r)
		f.wantRefused(w, http.StatusBadRequest, before, name)
		if !strings.Contains(w.Body.String(), "This app sent a placeholder instead of its sign-in secret, so it was refused.") {
			t.Errorf("%s: body lacks the sentence: %.300q", name, w.Body.String())
		}
		recs := f.rec.Matching(slog.LevelWarn, "")
		found := false
		for _, rec := range recs {
			rec.Attrs(func(a slog.Attr) bool {
				if a.Value.String() == policy.ReasonVaultPlaceholder {
					found = true
				}
				return true
			})
		}
		if !found {
			t.Errorf("%s: no WARN record with refused=vault_placeholder:\n%s", name, f.rec.Text())
		}
		if strings.Contains(f.rec.Text(), "vault.app-x-oidc") {
			t.Errorf("%s: the value reached the log", name)
		}
	}
	// An ordinary secret passes the rule.
	f := newFixture(t)
	f.wantPass(App, req{method: http.MethodPost, target: oidc("token"),
		form: url.Values{"client_id": {"immich"}, "grant_type": {"authorization_code"}, "client_secret": {"real-secret"}}}, "an ordinary secret")
}

// TC-1027-16 (door half): an unmaterialized vault-backed client's token
// request answers 503 apps_paused with its sentence and an INFO record.
func TestDoor_TC1027_16_AppsPausedIsInfo(t *testing.T) {
	f := newFixture(t)
	f.apps.m["app-01JQ3K7Z9V2M8X4N6R5T0B1C2D"] = policy.AppClient{SecretPaused: true}
	before := f.up.count()
	w := f.do(App, req{method: http.MethodPost, target: oidc("token"),
		form: url.Values{"client_id": {"app-01JQ3K7Z9V2M8X4N6R5T0B1C2D"}, "grant_type": {"authorization_code"}}})
	f.wantRefused(w, http.StatusServiceUnavailable, before, "paused app client")
	if !strings.Contains(w.Body.String(), "Signing in to this app is paused while the cluster&#39;s secret store is unavailable.") &&
		!strings.Contains(w.Body.String(), "Signing in to this app is paused while the cluster's secret store is unavailable.") {
		t.Errorf("body lacks the sentence: %.300q", w.Body.String())
	}
	found := false
	for _, rec := range f.rec.Matching(slog.LevelInfo, "") {
		if rec.Level != slog.LevelInfo {
			continue
		}
		rec.Attrs(func(a slog.Attr) bool {
			if a.Value.String() == policy.ReasonAppsPaused {
				found = true
			}
			return true
		})
	}
	if !found {
		t.Errorf("no INFO record with refused=apps_paused:\n%s", f.rec.Text())
	}
}
