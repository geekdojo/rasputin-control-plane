package flows

import (
	"bufio"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// flowAliases are the sub-flow aliases among nodes, at one level.
func flowAliases(nodes []Node) []string {
	var out []string
	for _, n := range nodes {
		if n.IsFlow() {
			out = append(out, n.Alias)
		}
	}
	return out
}

// TC-992-01 (revised by TC-1167-37): the reset flow's shape. Its top level
// is choose-user, codes, no-codes, the one require-mfa second step, its deny,
// then reset-password, each REQUIRED or CONDITIONAL; the second step and the
// deny are conditioned on rasputin_require_mfa = "true" and never on a role
// or grant; the second step offers passkey, security key or OTP and no
// recovery code; the deny checks the second step did not run; Render,
// Aliases and RealmRules name it.
func TestResetFlow_TC992_01_Shape(t *testing.T) {
	f := ResetFlow()
	golden(t, ResetAlias, f)
	checkLevels(t, ResetAlias, f)
	for _, n := range f {
		if n.Requirement != Required && n.Requirement != Conditional {
			t.Errorf("top level %s%s is %s", n.Provider, n.Alias, n.Requirement)
		}
	}
	if f[0].Provider != ProviderChooseUser || f[len(f)-1].Provider != ProviderResetPassword {
		t.Fatalf("top level starts %q and ends %q", f[0].Provider, f[len(f)-1].Provider)
	}
	step, deny := ResetAlias+"-require-mfa-second-step", ResetAlias+"-require-mfa-deny"
	want := []string{ResetAlias + "-codes", ResetAlias + "-no-codes", step, deny}
	if got := flowAliases(f); !slices.Equal(got, want) {
		t.Fatalf("sub-flows %v, want %v", got, want)
	}
	codes := f[1]
	if codes.Children[0].Provider != ConditionUserConfigured || codes.Children[1].Provider != ProviderRecoveryCode ||
		codes.Children[1].Requirement != Required {
		t.Errorf("codes is %+v", codes.Children)
	}
	noCodes := f[2]
	if noCodes.Children[0].Config["flow_to_check"] != codes.Alias || noCodes.Children[0].Config["check_result"] != "not-executed" {
		t.Errorf("no-codes checks %v", noCodes.Children[0].Config)
	}
	isRequireMFA := func(n Node) bool {
		return n.Provider == ConditionUserAttribute && n.Config["attribute_name"] == AttrRequireMFA &&
			n.Config["attribute_expected_value"] == "true" && n.Config["not"] == "false"
	}
	s, _ := find(f, step)
	if !isRequireMFA(s.Children[0]) || s.Children[1].Provider != ConditionUserConfigured {
		t.Errorf("%s starts %+v", step, s.Children[:2])
	}
	var alts []string
	for _, c := range s.Children {
		if c.Provider == ProviderRecoveryCode {
			t.Errorf("%s offers a recovery code", step)
		}
		if c.Requirement == Alternative {
			alts = append(alts, c.Provider)
		}
	}
	if !slices.Equal(alts, []string{ProviderPasskey, ProviderSecurityKey, ProviderOTP}) {
		t.Errorf("%s offers %v", step, alts)
	}
	d, _ := find(f, deny)
	if !isRequireMFA(d.Children[0]) || d.Children[1].Provider != ConditionSubFlowExecuted ||
		d.Children[1].Config["flow_to_check"] != step || d.Children[1].Config["check_result"] != "not-executed" {
		t.Errorf("%s is %+v", deny, d.Children)
	}
	for _, st := range Flatten(ResetAlias, f) {
		if st.Provider == "conditional-user-role" || st.Config["attribute_name"] == attrAppRole || st.Config["attribute_name"] == attrNetwork {
			t.Errorf("the reset keys a branch on a role or grant: %+v", st)
		}
	}
	if _, ok := Render(Inputs{}).Flows[ResetAlias]; !ok {
		t.Error("Render has no reset flow")
	}
	if a := Aliases(); len(a) != len(Variants)+1 || a[len(a)-1] != ResetAlias {
		t.Errorf("Aliases = %v", a)
	}
	r := RealmRules(Inputs{})
	if r["resetCredentialsFlow"] != ResetAlias || r["resetPasswordAllowed"] != true {
		t.Errorf("realm rules reset fields %v %v", r["resetCredentialsFlow"], r["resetPasswordAllowed"])
	}
	// Every config alias is unique across the reset flow and the variants.
	seen := map[string]bool{}
	for _, alias := range Aliases() {
		for _, s := range Flatten(alias, Render(Inputs{}).Flows[alias]) {
			for _, a := range []string{s.ConfigAlias, s.Alias} {
				if a != "" && seen[a] {
					t.Errorf("%s is used twice", a)
				}
				seen[a] = true
			}
		}
	}
}

// TC-992-02 (revised by TC-1167-37, F-1167-31): the two deny sentences,
// byte for byte, and each deny holds its own. The require-a-second-step
// sentence names the second step and the recovery code, and points a sole
// administrator to the repair code.
func TestResetFlow_TC992_02_Sentences(t *testing.T) {
	const noCodes = "Recovery codes can't be used for this account. Sign in with a passkey, or ask an administrator to reset your password."
	const requireMFA = "This account requires a second step, so resetting its password needs one too. Use your passkey, security key or authenticator app with a recovery code, or ask an administrator. If you are the only administrator, use the repair code on the control plane."
	if SentenceResetNoCodes != noCodes || SentenceResetRequireMFA != requireMFA {
		t.Fatal("a reset sentence differs from the record's")
	}
	for _, part := range []string{"second step", "recovery code", "only administrator", "repair code on the control plane"} {
		if !strings.Contains(requireMFA, part) {
			t.Errorf("SentenceResetRequireMFA does not name %q", part)
		}
	}
	f := ResetFlow()
	if got := denies(f[2].Children); !slices.Equal(got, []string{noCodes}) {
		t.Errorf("no-codes denies with %q", got)
	}
	n := 0
	for _, x := range f {
		if strings.HasSuffix(x.Alias, "-deny") {
			n++
			if got := denies(x.Children); !slices.Equal(got, []string{requireMFA}) {
				t.Errorf("%s denies with %q", x.Alias, got)
			}
		}
	}
	if n != 1 {
		t.Errorf("%d require-mfa deny flows, want 1", n)
	}
}

// TC-992-24: the theme's password hint names the length(N) the realm's
// policy starts with, which is 15.
func TestPasswordHint_TC992_24_MatchesPolicy(t *testing.T) {
	m := regexp.MustCompile(`^length\((\d+)\)`).FindStringSubmatch(PasswordPolicy)
	if m == nil || m[1] != "15" {
		t.Fatalf("PasswordPolicy starts %q, want length(15)", PasswordPolicy)
	}
	path := filepath.Join("..", "..", "..", "..", "ui", "identity-theme", "src", "login", "messages", "messages_en.properties")
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	found := false
	for sc.Scan() {
		line, ok := strings.CutPrefix(sc.Text(), "rasputinPasswordRule=")
		if !ok {
			continue
		}
		found = true
		if !strings.HasPrefix(line, "Use at least "+m[1]+" characters.") {
			t.Errorf("rasputinPasswordRule is %q, want it to name %s characters", line, m[1])
		}
	}
	if err := sc.Err(); err != nil || !found {
		t.Fatalf("no rasputinPasswordRule line (%v)", err)
	}
}
