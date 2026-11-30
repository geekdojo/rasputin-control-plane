package flows

// The password reset (geekdojo/geekdojo-brain#992, Identity 4.10;
// identity-authz.md §5.4): the realm's reset-credentials flow, which both
// reset clients run through the login-actions/reset-credentials entry. It
// sends no email: a person gives one recovery code, and an account that
// requires a second step (AttrRequireMFA) also gives one that is not on its
// code sheet, before choosing a new password (NIST SP 800-63B-4 recovery at
// AAL2; geekdojo/geekdojo-brain#1167 P7).

// ResetAlias is the reset flow's alias, as the baseline froze it.
const ResetAlias = "rasputin-reset"

// The reset flow's own stock authenticators (Keycloak 26.8.2's provider
// ids; capability row K-FLOW).
const (
	ProviderChooseUser    = "reset-credentials-choose-user"
	ProviderResetPassword = "reset-password"
)

// ResetFlow is the reset flow's top level: choose the account, one recovery
// code or the codeless sentence, then, for an account that requires a second
// step, that step or the require-a-second-step sentence, then the new
// password. It holds only REQUIRED and CONDITIONAL executions, so the level
// rule (Flow) drops nothing. An account that never turned the setting on
// resets with one code.
//
// A name no account has meets the codeless sentence: Choose User clears the
// user, and a recovery code is configured for nobody.
func ResetFlow() []Node {
	b := builder{alias: ResetAlias}
	codes := b.name("codes")
	// The branch's condition appears twice, so each use names its config
	// under a builder of its own.
	steps := builder{alias: ResetAlias + "-second-step"}
	denies := builder{alias: ResetAlias + "-deny"}
	br := requireMFABranch()
	step := b.name(br.part + "-second-step")
	return []Node{
		{Provider: ProviderChooseUser, Requirement: Required},
		{Alias: codes, Requirement: Conditional, Children: []Node{
			{Provider: ConditionUserConfigured, Requirement: Required},
			{Provider: ProviderRecoveryCode, Requirement: Required},
		}},
		{Alias: b.name("no-codes"), Requirement: Conditional, Children: []Node{
			b.notExecuted("no-codes-not-executed", codes),
			b.deny("no-codes-deny", SentenceResetNoCodes),
		}},
		{Alias: step, Requirement: Conditional, Children: []Node{
			br.condition(steps),
			{Provider: ConditionUserConfigured, Requirement: Required},
			{Provider: ProviderPasskey, Requirement: Alternative},
			{Provider: ProviderSecurityKey, Requirement: Alternative},
			{Provider: ProviderOTP, Requirement: Alternative},
		}},
		{Alias: b.name(br.part + "-deny"), Requirement: Conditional, Children: []Node{
			br.condition(denies),
			denies.notExecuted(br.part+"-not-"+step, step),
			denies.deny(br.part, SentenceResetRequireMFA),
		}},
		{Provider: ProviderResetPassword, Requirement: Required},
	}
}

// Aliases are every flow the rules own: the seven sign-in variants', in
// order, then the reset flow's.
func Aliases() []string {
	out := make([]string, 0, len(Variants)+1)
	for _, v := range Variants {
		out = append(out, v.Alias())
	}
	return append(out, ResetAlias)
}
