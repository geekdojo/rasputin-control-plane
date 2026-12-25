package storepolicy

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
)

// The api's cert-mount tune identity (geekdojo/geekdojo-brain#1173), read
// statically here; what the store does with it is certtune_functional_test.go.

// certTuneWant is rasputin-app-cert-tune.hcl's whole shape: one stanza, read
// and update on the auth/cert mount's tune path, with case_sensitive_alias
// the only parameter and the JSON boolean true its only value.
var certTuneWant = []stanza{{
	path:    "sys/mounts/auth/cert/tune",
	caps:    []string{"read", "update"},
	allowed: map[string][]string{"case_sensitive_alias": {boolItem + "true"}},
}}

// checkCertTune holds text to certTuneWant. The named faults come first, each
// with a message naming it; any other difference fails the exact comparison.
func checkCertTune(text []byte) error {
	stanzas, err := parseFull(text)
	if err != nil {
		return err
	}
	for _, s := range stanzas {
		if strings.Contains(s.path, "*") || strings.Contains(s.path, "+") {
			return fmt.Errorf("path %q holds a glob", s.path)
		}
		if s.path != certTuneWant[0].path {
			return fmt.Errorf("path %q is not on the allow-list", s.path)
		}
		if _, star := s.allowed["*"]; star {
			return fmt.Errorf("path %q has a \"*\" parameter key, which admits every parameter", s.path)
		}
		if s.required != nil || s.denied != nil {
			return fmt.Errorf("path %q sets required or denied parameters", s.path)
		}
		if !reflect.DeepEqual(s.allowed, certTuneWant[0].allowed) {
			return fmt.Errorf("path %q allowed_parameters = %v, want exactly %v", s.path, s.allowed, certTuneWant[0].allowed)
		}
		if !reflect.DeepEqual(s.caps, certTuneWant[0].caps) {
			return fmt.Errorf("path %q grants %v, want exactly %v", s.path, s.caps, certTuneWant[0].caps)
		}
	}
	if !reflect.DeepEqual(stanzas, certTuneWant) {
		return fmt.Errorf("the policy is %+v, want exactly %+v", stanzas, certTuneWant)
	}
	return nil
}

// TC-1173-12: the tune policy is exactly one path, sys/mounts/auth/cert/tune,
// with capabilities exactly read and update and allowed_parameters exactly
// case_sensitive_alias = [true] as a boolean; no other key, no "*", no other
// path. Both constants name rasputin-app-cert-tune. Each injected fault is
// refused with a message naming it.
func TestCertTunePolicy_Shape(t *testing.T) {
	if CertTunePolicy != "rasputin-app-cert-tune" || CertTuneRole != "rasputin-app-cert-tune" {
		t.Errorf("CertTunePolicy, CertTuneRole = %q, %q; want rasputin-app-cert-tune for both", CertTunePolicy, CertTuneRole)
	}
	if !strings.HasPrefix(CertTunePolicy, AuthorNamespace) {
		t.Errorf("%s must sit inside %s, where the author writes it", CertTunePolicy, AuthorNamespace)
	}
	raw := text(t, CertTunePolicy)
	if err := checkCertTune(raw); err != nil {
		t.Fatalf("the shipped %s.hcl fails the check: %v", CertTunePolicy, err)
	}
	shipped := string(raw)
	const open = `path "sys/mounts/auth/cert/tune" {`
	const pin = `"case_sensitive_alias" = [true]`
	cases := []struct {
		name, old, new, needle string
	}{
		{"the string \"true\"", pin, `"case_sensitive_alias" = ["true"]`, `allowed_parameters = map[case_sensitive_alias:[true]], want exactly map[case_sensitive_alias:[bool:true]]`},
		{"false admitted", pin, `"case_sensitive_alias" = [true, false]`, `case_sensitive_alias:[bool:true bool:false]`},
		{"any value", pin, `"case_sensitive_alias" = []`, `case_sensitive_alias:[]]`},
		{"a second parameter", pin, pin + "\n    \"token_type\" = []", `token_type`},
		{"a * key", pin, pin + "\n    \"*\" = []", `has a "*" parameter key`},
		{"the pin removed", "  allowed_parameters = {\n    " + pin + "\n  }\n", "", `allowed_parameters = map[], want exactly`},
		{"sudo", `capabilities = ["read", "update"]`, `capabilities = ["read", "update", "sudo"]`, `grants [read update sudo]`},
		{"create", `capabilities = ["read", "update"]`, `capabilities = ["create", "read", "update"]`, `grants [create read update]`},
		{"another mount", open, `path "sys/mounts/rasputin-secrets/tune" {`, `"sys/mounts/rasputin-secrets/tune" is not on the allow-list`},
		{"sys/auth", open, `path "sys/auth/cert/tune" {`, `"sys/auth/cert/tune" is not on the allow-list`},
		{"a glob", open, `path "sys/mounts/auth/+/tune" {`, `"sys/mounts/auth/+/tune" holds a glob`},
		{"a second path", open, `path "auth/cert/certs/rasputin-api" { capabilities = ["update"] }` + "\n" + open, `"auth/cert/certs/rasputin-api" is not on the allow-list`},
		{"a denied_parameters", "  }\n}", "  }\n  denied_parameters = {\n    \"x\" = []\n  }\n}", `sets required or denied parameters`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if strings.Count(shipped, tc.old) != 1 {
				t.Fatalf("the injection anchor %q is not in the shipped text exactly once", tc.old)
			}
			injected := strings.Replace(shipped, tc.old, tc.new, 1)
			err := checkCertTune([]byte(injected))
			if err == nil {
				t.Fatalf("the check passed with %s injected:\n%s", tc.name, injected)
			}
			if !strings.Contains(err.Error(), tc.needle) {
				t.Errorf("refusal %q does not name the fault (%s)", err, tc.needle)
			}
		})
	}
}

// TC-1173-12: the parser reads a bare boolean apart from the quoted string,
// and still refuses any other bare word as a list item.
func TestParse_BooleanItems(t *testing.T) {
	st, err := parseFull([]byte("path \"a\" {\n  capabilities = [\"update\"]\n  allowed_parameters = {\n    \"b\" = [true]\n    \"s\" = [\"true\"]\n  }\n}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if got := st[0].allowed; !reflect.DeepEqual(got, map[string][]string{"b": {boolItem + "true"}, "s": {"true"}}) {
		t.Errorf("allowed = %v, want the boolean and the string kept apart", got)
	}
	for _, bad := range []string{"[yes]", "[nil]", "[True]"} {
		if _, err := parseFull([]byte("path \"a\" {\n  capabilities = [\"update\"]\n  allowed_parameters = {\n    \"b\" = " + bad + "\n  }\n}\n")); err == nil {
			t.Errorf("parseFull accepted the list item %s", bad)
		}
	}
	if _, err := parseFull([]byte("path \"a\" { capabilities = [true] }\n")); err == nil {
		t.Error("parseFull accepted a boolean capability")
	}
}

// TC-1189-06: the parser reads a nested list and a bare integer each apart
// from the strings of the same text, and refuses an unclosed nested list, a
// list nested twice and a bare word that is not a number, never returning a
// partial parse.
func TestParse_NestedListsAndIntegers(t *testing.T) {
	st, err := parseFull([]byte("path \"a\" {\n  capabilities = [\"update\"]\n  allowed_parameters = {\n    \"l\" = [[\"x\", \"y\"], [true, 3]]\n    \"n\" = [3600]\n    \"s\" = [\"3600\"]\n    \"e\" = [[]]\n  }\n}\n"))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string][]string{
		"l": {nested("x", "y"), nested(boolItem+"true", intItem+"3")},
		"n": {intItem + "3600"},
		"s": {"3600"},
		"e": {nested()},
	}
	if got := st[0].allowed; !reflect.DeepEqual(got, want) {
		t.Errorf("allowed = %v, want %v", got, want)
	}
	if items, ok := unnest(want["l"][0]); !ok || !reflect.DeepEqual(items, []string{"x", "y"}) {
		t.Errorf("unnest(%q) = %v, %t; want [x y], true", want["l"][0], items, ok)
	}
	if _, ok := unnest("x"); ok {
		t.Error(`unnest("x") reported a list`)
	}
	for name, item := range map[string]string{
		"an unclosed nested list":      `[["x"]`,
		"an unclosed inner list":       `[["x"`,
		"a list nested twice":          `[[["x"]]]`,
		"a non-numeric bare word":      `[abc]`,
		"a word after digits":          `[36x]`,
		"a negative number":            `[-1]`,
		"a bare word in a nested list": `[[abc]]`,
	} {
		t.Run(name, func(t *testing.T) {
			got, err := parseFull([]byte("path \"a\" {\n  capabilities = [\"update\"]\n  allowed_parameters = {\n    \"b\" = " + item + "\n  }\n}\n"))
			if err == nil || got != nil {
				t.Errorf("parseFull(%s) = %+v, %v; want an error and no stanzas", item, got, err)
			}
		})
	}
}
