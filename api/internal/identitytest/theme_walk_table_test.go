package identitytest

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// TC-988-19: the walk's page table, built from the theme's coverage record,
// holds a row for every page a base template renders: walked, deferred to the
// issue that builds its flow, binding or door, or never rendered with its
// reason. A rendered id the table does not hold fails the walk, and so does a
// deferred or never-rendered one. TC-988-49 (F-988-42): a row a person
// reaches whose template is only reviewed fails, naming both.
func TestThemeWalk_PageTable(t *testing.T) {
	c := loadCoverage(t)
	table, err := buildPageTable(c.overridden, c.reviewed)
	if err != nil {
		t.Fatalf("the page table: %v", err)
	}
	if _, err := classify(table, "login-login"); err != nil {
		t.Errorf("login-login: %v", err)
	}
	if _, err := classify(table, "login-unknown-fixture-page"); err == nil || !strings.Contains(err.Error(), "not in the page table") {
		t.Errorf("an unknown page id gave %v, want a failure naming it", err)
	}
	if _, err := classify(table, "login-terms"); err == nil || !strings.Contains(err.Error(), "the terms required action is disabled") {
		t.Errorf("a never-rendered page rendered gave %v, want a failure naming its reason", err)
	}
	if _, err := buildPageTable(append(slices.Clone(c.overridden), "brand-new-page.ftl"), c.reviewed); err == nil || !strings.Contains(err.Error(), "login-brand-new-page") {
		t.Errorf("a template with no row gave %v, want a failure naming its page id", err)
	}

	t.Run("TC-988-49 the rows", func(t *testing.T) {
		if len(deferredPages) != 0 {
			t.Errorf("deferredPages = %v, want none", deferredPages)
		}
		for _, id := range []string{"login-select-authenticator", "login-webauthn-authenticate", "login-login-recovery-authn-code-input"} {
			e, err := classify(table, id)
			if err != nil || !strings.Contains(e.why, "TestSignInRules_AgainstPinnedKeycloak TC-1160-11") {
				t.Errorf("%s: %+v, %v; want a walked row naming TestSignInRules_AgainstPinnedKeycloak TC-1160-11", id, e, err)
			}
		}
		for _, id := range []string{"login-login-reset-otp", "login-login-username", "login-login-password", "login-login-passkeys-conditional-authenticate"} {
			if e := table[id]; e.status != pageNever || e.why != "no flow uses its provider" {
				t.Errorf("%s: %+v, want a never row: no flow uses its provider", id, e)
			}
		}
	})

	t.Run("TC-988-49 the chooser back under reviewed fails", func(t *testing.T) {
		var ours []string
		for _, tpl := range c.overridden {
			if tpl != "select-authenticator.ftl" {
				ours = append(ours, tpl)
			}
		}
		_, err := buildPageTable(ours, append(slices.Clone(c.reviewed), "select-authenticator.ftl"))
		if err == nil || !strings.Contains(err.Error(), "login-select-authenticator, but its template select-authenticator.ftl is not overridden") {
			t.Errorf("got %v, want a failure naming login-select-authenticator and select-authenticator.ftl", err)
		}
	})

	t.Run("TC-988-49 a deferred row", func(t *testing.T) {
		was := deferredPages
		t.Cleanup(func() { deferredPages = was })
		// login-terms is a reviewed-only template; moved from never to
		// deferred, it must fail for both reasons.
		never := neverPages["login-terms"]
		delete(neverPages, "login-terms")
		t.Cleanup(func() { neverPages["login-terms"] = never })
		deferredPages = map[string]string{"login-terms": "a later item"}
		_, err := buildPageTable(c.overridden, c.reviewed)
		for _, want := range []string{
			"login-terms, but its template terms.ftl is not overridden",
			"login-terms is deferred without naming the issue that builds it",
		} {
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("got %v, want a failure containing %q", err, want)
			}
		}
	})
}

// TC-988-50 (F-988-42): the render rule. A themed login page rendered from
// a template we do not override fails, naming the page and the template; the
// api's door pages and unthemed pages pass; and the rule never runs with no
// overridden set.
func TestCheckRenderedPage(t *testing.T) {
	ours := map[string]bool{"login-otp.ftl": true, "login.ftl": true}
	for _, c := range []struct {
		theme, id, want string
	}{
		{"rasputin", "login-login-otp", ""},
		{"rasputin", "login-select-authenticator", "the realm rendered login-select-authenticator from base's select-authenticator.ftl inside the Rasputin frame"},
		{"rasputin", "rasputin-door-refusal", ""},
		{"", "login-select-authenticator", ""},
	} {
		err := checkRenderedPage(ours, c.theme, c.id)
		if c.want == "" && err != nil {
			t.Errorf("%q %s: %v, want a pass", c.theme, c.id, err)
		}
		if c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
			t.Errorf("%q %s: %v, want %q", c.theme, c.id, err, c.want)
		}
	}
	if err := checkRenderedPage(map[string]bool{}, "rasputin", "login-login"); err == nil {
		t.Error("an empty overridden set passed, want a failure")
	}

	// The real record loads and holds the chooser.
	if !loadCoverage(t).ours["select-authenticator.ftl"] {
		t.Error("coverage.json does not list select-authenticator.ftl as overridden")
	}

	dir := t.TempDir()
	write := func(name, body string) string {
		f := filepath.Join(dir, name)
		if err := os.WriteFile(f, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return f
	}
	unreadable := filepath.Join(dir, "a-directory.json")
	if err := os.Mkdir(unreadable, 0o700); err != nil {
		t.Fatal(err)
	}
	for what, file := range map[string]string{
		"absent":       filepath.Join(dir, "absent.json"),
		"empty":        write("empty.json", ""),
		"no overrides": write("none.json", `{"overriddenTemplates": [], "reviewedTemplates": {"terms.ftl": "never"}}`),
		"malformed":    write("malformed.json", `{"overriddenTemplates": [`),
		"unreadable":   unreadable,
	} {
		c, err := readCoverage(file)
		if err == nil || !strings.Contains(err.Error(), file) {
			t.Errorf("%s: %v, want a failure naming %s", what, err, file)
		}
		if len(c.ours) != 0 {
			t.Errorf("%s: an overridden set %v came back with the error", what, c.ours)
		}
	}
}

// The Go copy of the forbidden-words rule matches ui/lib/forbidden-words.ts's
// cases (TC-988-05).
func TestThemeWalk_ForbiddenWords(t *testing.T) {
	f := loadForbiddenWords(t)
	for text, want := range map[string]int{
		"Keycloak is down": 1, "two REALMS": 1, "restart tailscaled": 1, "use Google \n Authenticator": 1,
		"RASPUTIN_HEADSCALE_URL": 0, "myrealm": 0, "Sign in to Hoodoo Home": 0,
	} {
		if got := f.hits(text); len(got) != want {
			t.Errorf("hits(%q) = %v, want %d", text, got, want)
		}
	}
}

// The TOTP helper reproduces RFC 6238 appendix B's SHA-1 vector at T=59
// (counter 1), as the walk computes the app's code.
func TestThemeWalk_TOTP(t *testing.T) {
	// "12345678901234567890" in base32.
	got, err := totp("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", 1)
	if err != nil || got != "287082" {
		t.Errorf("totp = %q, %v; want 287082", got, err)
	}
}
