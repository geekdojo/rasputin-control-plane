package storepolicy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// The two policies geekdojo/geekdojo-brain#1084 adds: the api's key identity
// (rasputin-app-keys) and the identity a later release authors through
// (rasputin-author). Read statically here; what the store does with them is
// policy_functional_test.go.

// appKeysWant is rasputin-app-keys.hcl's whole shape (plan, F-1084-01,
// F-1084-13): four stanzas on the one mount, each exactly one segment deep.
var appKeysWant = []stanza{
	{
		path:    AppKeysMount + "/keys/+",
		caps:    []string{"update", "delete"},
		allowed: map[string][]string{"type": {"aes256-gcm96"}},
	},
	{
		path:    AppKeysMount + "/keys/+/config",
		caps:    []string{"update"},
		allowed: map[string][]string{"deletion_allowed": {boolItem + "true"}},
	},
	{path: AppKeysMount + "/encrypt/+", caps: []string{"update"}},
	{path: AppKeysMount + "/decrypt/+", caps: []string{"update"}},
}

// appKeysNever are path parts no key stanza may name.
var appKeysNever = []string{"export", "backup", "restore", "datakey", "rewrap", "rotate", "trim", "import", "auth/", "sys/"}

// checkAppKeys holds text to appKeysWant. The named faults come first, each
// with a message naming it; any other difference fails the exact comparison,
// naming the stanza.
func checkAppKeys(text []byte) error {
	stanzas, err := parseFull(text)
	if err != nil {
		return err
	}
	want := map[string]stanza{}
	for _, s := range appKeysWant {
		want[s.path] = s
	}
	seen := map[string]bool{}
	for _, s := range stanzas {
		switch {
		case strings.HasSuffix(s.path, "*"):
			return fmt.Errorf("path %q ends in a glob, which reaches a key's sub-paths", s.path)
		case !strings.HasPrefix(s.path, AppKeysMount+"/"):
			return fmt.Errorf("path %q is outside the mount %s", s.path, AppKeysMount)
		case s.path == AppKeysMount+"/keys/" || s.path == AppKeysMount+"/keys":
			return fmt.Errorf("path %q names the key list itself", s.path)
		}
		for _, never := range appKeysNever {
			if strings.Contains(s.path, never) {
				return fmt.Errorf("path %q names %s", s.path, strings.TrimSuffix(never, "/"))
			}
		}
		if strings.Contains(s.path, "/encrypt/") && slices.Contains(s.caps, "create") {
			return fmt.Errorf("path %q grants create, so an encrypt could make a key the index lacks", s.path)
		}
		w, ok := want[s.path]
		if !ok {
			return fmt.Errorf("path %q is not on the allow-list", s.path)
		}
		if seen[s.path] {
			return fmt.Errorf("path %q is granted twice", s.path)
		}
		seen[s.path] = true
		if !reflect.DeepEqual(s.allowed, w.allowed) {
			return fmt.Errorf("path %q allowed_parameters = %v, want exactly %v", s.path, s.allowed, w.allowed)
		}
		if !reflect.DeepEqual(s, w) {
			return fmt.Errorf("path %q is %+v, want exactly %+v", s.path, s, w)
		}
	}
	for _, s := range appKeysWant {
		if !seen[s.path] {
			return fmt.Errorf("path %q on the allow-list is not granted", s.path)
		}
	}
	return nil
}

// TC-1084-01, TC-1189-04: the key policy is exactly the four stanzas on mount
// rasputin-app-keys, with the key type pinned at create (F-1084-13) and
// deletion_allowed the only config parameter, pinned to the boolean true the
// store compares from OpenBao 2.7.4; each injected fault is refused with a
// message naming it.
func TestAppKeysPolicy_Shape(t *testing.T) {
	if AppKeysMount != "rasputin-app-keys" || AppKeysPolicy != "rasputin-app-keys" {
		t.Errorf("AppKeysMount, AppKeysPolicy = %q, %q; want rasputin-app-keys for both", AppKeysMount, AppKeysPolicy)
	}
	raw := text(t, AppKeysPolicy)
	if err := checkAppKeys(raw); err != nil {
		t.Fatalf("the shipped %s.hcl fails the check: %v", AppKeysPolicy, err)
	}
	shipped := string(raw)
	const encOpen = `path "rasputin-app-keys/encrypt/+" {`
	cases := []struct {
		name, old, new, needle string
	}{
		{"rotate added", encOpen, `path "rasputin-app-keys/keys/+/rotate" { capabilities = ["update"] }` + "\n" + encOpen, `"rasputin-app-keys/keys/+/rotate" names rotate`},
		{"a trailing *", `path "rasputin-app-keys/decrypt/+" {`, `path "rasputin-app-keys/decrypt/*" {`, `"rasputin-app-keys/decrypt/*" ends in a glob`},
		{"create on encrypt", "path \"rasputin-app-keys/encrypt/+\" {\n  capabilities = [\"update\"]", "path \"rasputin-app-keys/encrypt/+\" {\n  capabilities = [\"create\", \"update\"]", `"rasputin-app-keys/encrypt/+" grants create`},
		{"the type pin removed", "  allowed_parameters = {\n    \"type\" = [\"aes256-gcm96\"]\n  }\n", "", `"rasputin-app-keys/keys/+" allowed_parameters = map[], want exactly map[type:[aes256-gcm96]]`},
		{"a second key type", `"type" = ["aes256-gcm96"]`, `"type" = ["aes256-gcm96", "rsa-2048"]`, `allowed_parameters = map[type:[aes256-gcm96 rsa-2048]]`},
		{"a sys/ stanza", encOpen, `path "sys/mounts" { capabilities = ["read"] }` + "\n" + encOpen, `"sys/mounts" is outside the mount`},
		{"export", encOpen, `path "rasputin-app-keys/export/+" { capabilities = ["read"] }` + "\n" + encOpen, `"rasputin-app-keys/export/+" names export`},
		{"a second config parameter", `"deletion_allowed" = [true]`, `"deletion_allowed" = [true]` + "\n    \"exportable\" = [true]", `"rasputin-app-keys/keys/+/config" allowed_parameters = map[deletion_allowed:[bool:true] exportable:[bool:true]]`},
		{"an untyped \"true\"", `"deletion_allowed" = [true]`, `"deletion_allowed" = ["true"]`, `"rasputin-app-keys/keys/+/config" allowed_parameters = map[deletion_allowed:[true]], want exactly map[deletion_allowed:[bool:true]]`},
		{"false", `"deletion_allowed" = [true]`, `"deletion_allowed" = [false]`, `allowed_parameters = map[deletion_allowed:[bool:false]], want exactly map[deletion_allowed:[bool:true]]`},
		{"read on a key", `capabilities = ["update", "delete"]`, `capabilities = ["read", "update", "delete"]`, `"rasputin-app-keys/keys/+" is {`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if strings.Count(shipped, tc.old) != 1 {
				t.Fatalf("the injection anchor %q is not in the shipped text exactly once", tc.old)
			}
			injected := strings.Replace(shipped, tc.old, tc.new, 1)
			err := checkAppKeys([]byte(injected))
			if err == nil {
				t.Fatalf("the check passed with %s injected:\n%s", tc.name, injected)
			}
			if !strings.Contains(err.Error(), tc.needle) {
				t.Errorf("refusal %q does not name the fault (%s)", err, tc.needle)
			}
		})
	}
}

// fixedNames are the policy names the store holds from first boot or by
// itself: no author glob may reach one.
var fixedNames = []string{APIPolicy, SealRotatePolicy, ProvisionerPolicy, BindablePolicy, AuthorPolicy, "root", "default"}

// authorRoles are the only roles the author may write, each in its own exact
// stanza: from OpenBao 2.7.4 no glob constrains a role's values, so a role
// the author may add is listed by name (geekdojo/geekdojo-brain#1189).
var authorRoles = []string{AppKeysPolicy, CertTuneRole}

// authorRoleStanza is the exact stanza for the author's role name: the five
// parameters required, the CommonName and the policy each the one-element
// list holding the role's own name, the flag the boolean and the ttl the
// integer of seconds.
func authorRoleStanza(name string) stanza {
	return stanza{
		path:     "auth/cert/certs/" + name,
		caps:     []string{"update"},
		required: []string{"certificate", "allowed_common_names", "token_policies", "token_no_default_policy", "token_ttl"},
		allowed: map[string][]string{
			"certificate":             {},
			"allowed_common_names":    {nested(name)},
			"token_policies":          {nested(name)},
			"token_no_default_policy": {boolItem + "true"},
			"token_ttl":               {intItem + "3600"},
		},
	}
}

// authorWant is rasputin-author.hcl's whole shape (plan, #806's pinned
// disjoint-namespace shape inside rasputin-app-*, with each role exact and
// typed for OpenBao 2.7.4, geekdojo/geekdojo-brain#1189).
var authorWant = []stanza{
	{
		path:    "sys/mounts/" + AuthorNamespace + "*",
		caps:    []string{"read", "update"},
		allowed: map[string][]string{"type": {"transit"}},
	},
	{
		path: "sys/policies/acl/" + AuthorNamespace + "*",
		caps: []string{"read", "create", "update"},
	},
	authorRoleStanza(AppKeysPolicy),
	authorRoleStanza(CertTuneRole),
}

// authorNeverCaps are the capabilities the author never holds: it removes
// nothing, and nothing it reaches needs sudo, list or patch.
var authorNeverCaps = []string{"delete", "sudo", "list", "patch"}

// authorSysPaths are the only sys/ paths the author may name.
var authorSysPaths = []string{"sys/mounts/" + AuthorNamespace + "*", "sys/policies/acl/" + AuthorNamespace + "*"}

// certRolePrefix is the path every cert role sits under.
const certRolePrefix = "auth/cert/certs/"

// globReachesFixed reports the fixed name a path's trailing glob reaches, if
// any: the glob's literal prefix after the last '/' is a prefix of it.
func globReachesFixed(path string) (string, bool) {
	if !strings.HasSuffix(path, "*") {
		return "", false
	}
	lit := strings.TrimSuffix(path, "*")
	lit = lit[strings.LastIndex(lit, "/")+1:]
	for _, f := range fixedNames {
		if strings.HasPrefix(f, lit) {
			return f, true
		}
	}
	return "", false
}

// checkAuthorRolePath holds a stanza under auth/cert/certs/ to one of the
// author's exact roles: no glob, no fixed name, nothing outside the
// namespace and nothing but authorRoles.
func checkAuthorRolePath(path string) error {
	name := strings.TrimPrefix(path, certRolePrefix)
	switch {
	case strings.ContainsAny(name, "*+"):
		return fmt.Errorf("path %q is a glob role path: from OpenBao 2.7.4 no glob constrains a role's values, so each role is its own exact stanza", path)
	case slices.Contains(fixedNames, name):
		return fmt.Errorf("path %q names the fixed name %s", path, name)
	case !strings.HasPrefix(name, AuthorNamespace):
		return fmt.Errorf("path %q is outside the namespace %s", path, AuthorNamespace)
	case !slices.Contains(authorRoles, name):
		return fmt.Errorf("path %q is not one of the author's roles %v", path, authorRoles)
	}
	return nil
}

// checkAuthorValues refuses a pinned value that reaches a fixed name or
// holds a glob, inside a nested list as well as bare.
func checkAuthorValues(s stanza) error {
	for k, v := range s.allowed {
		if k == "certificate" {
			continue
		}
		for _, item := range v {
			vals, ok := unnest(item)
			if !ok {
				vals = []string{item}
			}
			for _, val := range vals {
				f, ok := globReachesFixed("x/" + val)
				if !ok && slices.Contains(fixedNames, val) {
					f, ok = val, true
				}
				if ok {
					return fmt.Errorf("path %q allowed_parameters %q = %q reaches the fixed name %s", s.path, k, v, f)
				}
				if strings.HasPrefix(s.path, certRolePrefix) && strings.ContainsAny(val, "*+") {
					return fmt.Errorf("path %q allowed_parameters %q = %q holds a glob: cert auth reads a CommonName list as globs, so a role would admit more than its own leaf", s.path, k, v)
				}
			}
		}
	}
	return nil
}

// checkAuthor holds text to authorWant. The named faults come first, each
// with a message naming it; any other difference fails the exact comparison,
// naming the stanza.
func checkAuthor(text []byte) error {
	stanzas, err := parseFull(text)
	if err != nil {
		return err
	}
	want := map[string]stanza{}
	for _, s := range authorWant {
		want[s.path] = s
	}
	seen := map[string]bool{}
	for _, s := range stanzas {
		for _, c := range s.caps {
			if slices.Contains(authorNeverCaps, c) {
				return fmt.Errorf("path %q grants %s", s.path, c)
			}
		}
		if strings.HasPrefix(s.path, certRolePrefix) {
			if err := checkAuthorRolePath(s.path); err != nil {
				return err
			}
		} else if f, ok := globReachesFixed(s.path); ok {
			return fmt.Errorf("path %q reaches the fixed name %s", s.path, f)
		}
		if strings.HasPrefix(s.path, "sys/") && !slices.Contains(authorSysPaths, s.path) {
			return fmt.Errorf("path %q is a sys/ path outside the author's mounts and policies", s.path)
		}
		for _, m := range []map[string][]string{s.allowed, s.denied} {
			if _, star := m["*"]; star {
				return fmt.Errorf("path %q has a \"*\" parameter key, which admits every parameter", s.path)
			}
		}
		if _, alias := s.allowed["policies"]; alias {
			return fmt.Errorf("path %q has a policies key: the store folds the alias into token_policies, so only token_policies is pinned", s.path)
		}
		if s.denied != nil {
			return fmt.Errorf("path %q sets denied_parameters, which the typed pins make unneeded", s.path)
		}
		if err := checkAuthorValues(s); err != nil {
			return err
		}
		if err := checkTyped(s); err != nil {
			return err
		}
		w, ok := want[s.path]
		if !ok {
			return fmt.Errorf("path %q is not on the allow-list", s.path)
		}
		if seen[s.path] {
			return fmt.Errorf("path %q is granted twice", s.path)
		}
		seen[s.path] = true
		for _, r := range w.required {
			if !slices.Contains(s.required, r) {
				return fmt.Errorf("path %q required_parameters lacks %q", s.path, r)
			}
		}
		for _, k := range slices.Sorted(maps.Keys(w.allowed)) {
			if !slices.Equal(s.allowed[k], w.allowed[k]) {
				return fmt.Errorf("path %q allowed_parameters %q = %q, want exactly %q", s.path, k, s.allowed[k], w.allowed[k])
			}
		}
		if !reflect.DeepEqual(s, w) {
			return fmt.Errorf("path %q is %+v, want exactly %+v", s.path, s, w)
		}
	}
	for _, s := range authorWant {
		if !seen[s.path] {
			return fmt.Errorf("path %q on the allow-list is not granted", s.path)
		}
	}
	return nil
}

// TC-1084-29, TC-1189-01: the author policy is exactly four stanzas: the
// transit mount, policy text under the namespace, and one exact typed stanza
// for each of its two roles, rasputin-app-keys and rasputin-app-cert-tune,
// whose CommonName and policy are the role's own name. No delete, no "*",
// policies or denied_parameters key, no glob under auth/cert/certs/, no sys/
// path outside its two, and no path or value reaching a fixed name. The
// never-grant paths check (TestSealRotatePolicy_AndNeverGrantPaths) runs over
// every file Names lists.
func TestAuthorPolicy_Shape(t *testing.T) {
	raw := text(t, AuthorPolicy)
	if err := checkAuthor(raw); err != nil {
		t.Fatalf("the shipped %s.hcl fails the check: %v", AuthorPolicy, err)
	}
	stanzas, err := parseFull(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(stanzas, authorWant) {
		t.Errorf("%s.hcl = %+v, want exactly %+v", AuthorPolicy, stanzas, authorWant)
	}
	var roles []string
	for _, s := range stanzas {
		name, ok := strings.CutPrefix(s.path, certRolePrefix)
		if !ok {
			continue
		}
		roles = append(roles, name)
		cn, pol := s.allowed["allowed_common_names"], s.allowed["token_policies"]
		if !slices.Equal(cn, []string{nested(name)}) || !slices.Equal(pol, []string{nested(name)}) {
			t.Errorf("role %s pins CN %v and policy %v, want both exactly [[%s]], its own name", name, cn, pol, name)
		}
		if !strings.HasPrefix(name, AuthorNamespace) || slices.Contains(fixedNames, name) {
			t.Errorf("role %s is outside %s or a fixed name", name, AuthorNamespace)
		}
	}
	if !slices.Equal(roles, authorRoles) {
		t.Errorf("the author's role stanzas are %v, want exactly %v", roles, authorRoles)
	}
	for _, f := range fixedNames {
		if strings.HasPrefix(f, AuthorNamespace) {
			t.Errorf("the fixed name %q is inside the namespace %q", f, AuthorNamespace)
		}
	}
	if !strings.HasPrefix(AppKeysPolicy, AuthorNamespace) || !strings.HasPrefix(AppKeysMount, AuthorNamespace) {
		t.Errorf("%s and %s must sit inside %s, where the author writes them", AppKeysPolicy, AppKeysMount, AuthorNamespace)
	}
	// The mount and policy stanzas are byte-unchanged from v2026.12.0's text,
	// the one P3 field stores keep (testdata, TC-1189-37).
	old, err := os.ReadFile(filepath.Join("testdata", "rasputin-author-v2026.12.0.hcl"))
	if err != nil {
		t.Fatal(err)
	}
	for _, block := range []string{
		"path \"sys/mounts/rasputin-app-*\" {\n  capabilities = [\"read\", \"update\"]\n  allowed_parameters = {\n    \"type\" = [\"transit\"]\n  }\n}\n",
		"path \"sys/policies/acl/rasputin-app-*\" {\n  capabilities = [\"read\", \"create\", \"update\"]\n}\n",
	} {
		if !bytes.Contains(raw, []byte(block)) || !bytes.Contains(old, []byte(block)) {
			t.Errorf("the stanza %q is not byte-equal in the shipped text and v2026.12.0's", block)
		}
	}
}

// TC-1189-02 (F-1189-07): the author checker refuses each injected fault once,
// with a message naming it.
func TestAuthorPolicy_CheckerRefusesFaults(t *testing.T) {
	shipped := string(text(t, AuthorPolicy))
	const keysOpen = `path "auth/cert/certs/rasputin-app-keys" {`
	keysStanza := shipped[strings.Index(shipped, keysOpen):]
	keysStanza = keysStanza[:strings.Index(keysStanza, "\n}\n")+3]
	// role is keysStanza renamed wholesale: its path, CommonName and policy.
	role := func(name string) string {
		return strings.ReplaceAll(keysStanza, AppKeysPolicy, name)
	}
	const (
		cnPin  = `"allowed_common_names"    = [["rasputin-app-keys"]]`
		polPin = `"token_policies"          = [["rasputin-app-keys"]]`
		ndpPin = `"token_no_default_policy" = [true]`
		ttlPin = `"token_ttl"               = [3600]`
	)
	// in swaps old for new inside the rasputin-app-keys stanza only.
	in := func(old, new string) (string, string) {
		return keysStanza, strings.Replace(keysStanza, old, new, 1)
	}
	type fault struct {
		name, old, new, needle string
	}
	cases := []fault{
		{"the delete capability", `capabilities = ["read", "update"]`, `capabilities = ["read", "update", "delete"]`, `"sys/mounts/rasputin-app-*" grants delete`},
		{"the mount type unpinned", `"type" = ["transit"]`, `"type" = []`, `"sys/mounts/rasputin-app-*" allowed_parameters "type" = [], want exactly ["transit"]`},
		{"a namespace that reaches rasputin-api", `path "sys/policies/acl/rasputin-app-*" {`, `path "sys/policies/acl/rasputin-a*" {`, `"sys/policies/acl/rasputin-a*" reaches the fixed name rasputin-api`},
		{"an auth/token path", keysOpen, `path "auth/token/create" { capabilities = ["update"] }` + "\n" + keysOpen, `"auth/token/create" is not on the allow-list`},
		{"the glob role path put back", keysOpen, `path "auth/cert/certs/rasputin-app-*" { capabilities = ["update"] }` + "\n" + keysOpen, `"auth/cert/certs/rasputin-app-*" is a glob role path`},
		{"a renamed stanza binding rasputin-api", keysStanza, role(APIPolicy), `"auth/cert/certs/rasputin-api" names the fixed name rasputin-api`},
		{"a third exact stanza", keysOpen, role(AuthorNamespace+"other") + "\n" + keysOpen, `"auth/cert/certs/rasputin-app-other" is not one of the author's roles`},
		{"an extra sys/ stanza", keysOpen, `path "sys/rotate/root" { capabilities = ["update"] }` + "\n" + keysOpen, `"sys/rotate/root" is a sys/ path outside`},
	}
	for _, fixed := range fixedNames {
		cases = append(cases, fault{"a stanza naming " + fixed, keysOpen, role(fixed) + "\n" + keysOpen, `"auth/cert/certs/` + fixed + `" names the fixed name ` + fixed})
	}
	for _, f := range []struct{ name, old, new, needle string }{
		{"token_policies rasputin-api", polPin, `"token_policies"          = [["rasputin-api"]]`, `"token_policies" = ["list:[\"rasputin-api\"]"] reaches the fixed name rasputin-api`},
		{"a two-element list", polPin, `"token_policies"          = [["rasputin-app-keys", "rasputin-app-cert-tune"]]`, `"token_policies" holds a list of 2 values, want exactly one`},
		{"the CN rasputin-provisioner", cnPin, `"allowed_common_names"    = [["rasputin-provisioner"]]`, `"allowed_common_names" = ["list:[\"rasputin-provisioner\"]"] reaches the fixed name rasputin-provisioner`},
		{"another role's CN", cnPin, `"allowed_common_names"    = [["rasputin-app-cert-tune"]]`, `"auth/cert/certs/rasputin-app-keys" allowed_parameters "allowed_common_names" = ["list:[\"rasputin-app-cert-tune\"]"], want exactly ["list:[\"rasputin-app-keys\"]"]`},
		{"a glob CN", cnPin, `"allowed_common_names"    = [["rasputin-app-*"]]`, `"allowed_common_names" = ["list:[\"rasputin-app-*\"]"] holds a glob`},
		{"a 24h ttl", ttlPin, `"token_ttl"               = [86400]`, `"token_ttl" = ["int:86400"], want exactly ["int:3600"]`},
		{"token_no_default_policy false", ndpPin, `"token_no_default_policy" = [false]`, `"token_no_default_policy" = ["bool:false"], want exactly ["bool:true"]`},
		{"an untyped \"true\"", ndpPin, `"token_no_default_policy" = ["true"]`, `"token_no_default_policy" holds "true", which is not the bool form`},
		{"an untyped \"1h\"", ttlPin, `"token_ttl"               = ["1h"]`, `"token_ttl" holds "1h", which is not the int form`},
		{"a \"*\" key", ttlPin, ttlPin + "\n    \"*\" = []", `"auth/cert/certs/rasputin-app-keys" has a "*" parameter key`},
		{"a policies key", ttlPin, ttlPin + "\n    \"policies\" = [[\"rasputin-app-keys\"]]", `"auth/cert/certs/rasputin-app-keys" has a policies key`},
		{"a denied_parameters", ttlPin + "\n  }", ttlPin + "\n  }\n  denied_parameters = {\n    \"token_policies\" = [\"*,*\"]\n  }", `"auth/cert/certs/rasputin-app-keys" sets denied_parameters`},
		{"a missing required parameter", `"token_no_default_policy", "token_ttl"]`, `"token_ttl"]`, `"auth/cert/certs/rasputin-app-keys" required_parameters lacks "token_no_default_policy"`},
	} {
		old, new := in(f.old, f.new)
		if old == new {
			t.Fatalf("%s: the anchor %q is not in the rasputin-app-keys stanza", f.name, f.old)
		}
		cases = append(cases, fault{f.name, old, new, f.needle})
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if strings.Count(shipped, tc.old) != 1 {
				t.Fatalf("the injection anchor %q is not in the shipped text exactly once", tc.old)
			}
			injected := strings.Replace(shipped, tc.old, tc.new, 1)
			err := checkAuthor([]byte(injected))
			if err == nil {
				t.Fatalf("the check passed with %s injected:\n%s", tc.name, injected)
			}
			if !strings.Contains(err.Error(), tc.needle) {
				t.Errorf("refusal %q does not name the fault (%s)", err, tc.needle)
			}
		})
	}
}

// firstBootSHA256 is each first-boot policy file's sha256. ADR-0010 S9 (ruled
// 2026-11-15): a release never edits a policy created at first boot, so a
// change to any of these is a refusal, not an update to this table.
//
// rasputin-api, -seal-rotate and -bindable are byte-equal to origin/main
// 0ba301f7, before geekdojo/geekdojo-brain#1084. rasputin-provisioner and
// rasputin-author were re-pinned once, by geekdojo/geekdojo-brain#1189 (item
// (b), approved by Bryce with the plan on 2026-12-20), when OpenBao 2.7.4's
// typed parameter checks refused their glob pins. Field stores were already
// live (Bryce, 2026-12-19), and no stored first-boot policy is edited: a
// store initialised before #1189 either rolls forward, re-initialising from
// the image's new text with its secrets carried (no author role, or an
// author that predates the role it must add), or keeps its old text in place
// (a 2026.12.0 store, which needs no new role).
var firstBootSHA256 = map[string]string{
	APIPolicy:         "3c380b2a6eb87a387ab6afad1d800e79702e9abdb25628971da47102e87bf51b",
	SealRotatePolicy:  "4c23732f5889724db3a885c00262bad7e3a26e5520ab5b47731aae584b4572f2",
	ProvisionerPolicy: "a2307e02f39516988025072dd43cf8a54f39c03347f9d4bf82dded6f2ef0c26d",
	BindablePolicy:    "9d12d8f7e3684a8f1e91936fa3acee452283a29267fc85529e93c242dfa02ef1",
	AuthorPolicy:      "5fec7a283ce83867f5a7b31bca20fe494993764cc474defe9e4b8224658157d1",
}

// TC-1084-30, TC-1189-05: every first-boot policy is byte-equal to its pinned
// hash, and the new constants hold their stated values. Names is exactly the
// shipped policies (TestNamesAndText); the pack script's test checks both new
// files arrive (scripts/test-pack-store-policy.sh).
func TestFirstBootPolicies_Unchanged(t *testing.T) {
	for name, want := range firstBootSHA256 {
		sum := sha256.Sum256(text(t, name))
		if got := hex.EncodeToString(sum[:]); got != want {
			t.Errorf("%s.hcl sha256 = %s, want %s: a first-boot policy is never edited (ADR-0010 S9)", name, got, want)
		}
	}
	if AuthorPolicy != "rasputin-author" || AuthorNamespace != "rasputin-app-" {
		t.Errorf("AuthorPolicy, AuthorNamespace = %q, %q", AuthorPolicy, AuthorNamespace)
	}
}

// v2026120SHA256 is the sha256 of each testdata copy of v2026.12.0's text
// (TC-1189-37): `git show v2026.12.0:api/internal/secretstore/storepolicy/<f>`.
// Both are unchanged from v2026.11.3 (the provisioner's is the first-boot
// hash before #1189). They are the text every 2026.12.0 store keeps, which
// the functional test runs on the pinned store.
var v2026120SHA256 = map[string]string{
	"rasputin-author-v2026.12.0.hcl":      "e2f7512471f703d0ec8dbfb0d99a1a0fedc4302284fbfd90e5364ea0ffd5593e",
	"rasputin-provisioner-v2026.12.0.hcl": "d09e71c5a169ff03d469ea4e0311a5f03cd7253ee5aed7e12565f3c0ec4329c8",
}

// TC-1189-37: the testdata holds v2026.12.0's author and provisioner text
// byte for byte, and nothing else.
func TestTestdata_V2026120Text(t *testing.T) {
	ents, err := os.ReadDir("testdata")
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range ents {
		names = append(names, e.Name())
	}
	if want := slices.Sorted(maps.Keys(v2026120SHA256)); !slices.Equal(names, want) {
		t.Errorf("testdata holds %v, want exactly %v", names, want)
	}
	for name, want := range v2026120SHA256 {
		b, err := os.ReadFile(filepath.Join("testdata", name))
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(b)
		if got := hex.EncodeToString(sum[:]); got != want {
			t.Errorf("testdata/%s sha256 = %s, want %s (v2026.12.0's text)", name, got, want)
		}
	}
}
