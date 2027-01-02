package authz

import (
	"errors"
	"fmt"
	"testing"
)

// TC-1285-09 (and F-1285-04): kind equivalence. frozenKinds is every kind in
// the table at 496f2170 with its shape and the capability it was checked
// under, captured from main before any code changed; frozenKindAuthorize
// and frozenKindFloor are copies of that commit's Authorize and
// permitsRule, reading only these literals and the frozen bundles. They
// import no authz table, For or Set: the frozen side is strings.

type frozenKind struct{ shape, cap string }

// 2026-12-24, geekdojo/geekdojo-brain#1292: the entry
// "accounts.enrol_gear_code" {"self", ""} is removed. Operation 136 is
// retired and its kind is gone from kindTable (TC-1292-25); every other kind
// is still compared.
//
// 2026-12-24, geekdojo/geekdojo-brain#1289: the three role definition kinds
// are added, each control with its own operation in the iam task.
//
// 2026-12-30, geekdojo/geekdojo-brain#1299: "roster.converge" is added,
// sysOnly, as trust.converge is.
//
// 2026-12-31, geekdojo/geekdojo-brain#1228: the three runner pool owner kinds
// are added, each control with its own operation in the nodes task, and
// "runner_pool.start" sysOnly.
//
// 2027-01-01, geekdojo/geekdojo-brain#1229: the runner pool's cleanup kinds
// "runner_pool.release" and "runner_pool.retire" are added, sysOnly.
var frozenKinds = map[string]frozenKind{
	"accounts.define_role":               {"control", "iam"},
	"accounts.edit_role":                 {"control", "iam"},
	"accounts.delete_role":               {"control", "iam"},
	"accounts.clear_network_password":    {"others", "iam"},
	"accounts.confirm_email":             {"others", "iam"},
	"accounts.decline":                   {"others", "iam"},
	"accounts.define_claim":              {"control", "iam"},
	"accounts.define_group":              {"control", "iam"},
	"accounts.delete":                    {"others", "iam"},
	"accounts.delete_claim":              {"control", "iam"},
	"accounts.delete_group":              {"control", "iam"},
	"accounts.disable":                   {"others", "iam"},
	"accounts.enable":                    {"others", "iam"},
	"accounts.grant_access":              {"others", "iam"},
	"accounts.grant_designated_role":     {"sysOnly", ""},
	"accounts.grant_waiting":             {"others", "iam"},
	"accounts.issue_device_certificate":  {"self", ""},
	"accounts.remove_credential":         {"self", ""},
	"accounts.remove_mesh_device":        {"selfOrOthers", "iam"},
	"accounts.remove_second_steps":       {"others", "iam"},
	"accounts.rename_credential":         {"self", ""},
	"accounts.repair_reset":              {"repairOnly", ""},
	"accounts.reset_password":            {"others", "iam"},
	"accounts.revoke_access":             {"others", "iam"},
	"accounts.revoke_device_certificate": {"selfOrOthers", "iam"},
	"accounts.set_claims":                {"others", "iam"},
	"accounts.set_display_name":          {"selfOrOthers", "iam"},
	"accounts.set_email":                 {"others", "iam"},
	"accounts.set_first_password":        {"bridge", ""},
	"accounts.set_group_apps":            {"control", "iam"},
	"accounts.set_group_role":            {"control", "iam"},
	"accounts.set_groups":                {"othersOrOwn", "iam"},
	"accounts.set_network_password":      {"self", ""},
	"accounts.set_require_mfa":           {"self", ""},
	"accounts.set_roles":                 {"othersOrOwn", "iam"},
	"accounts.sign_out":                  {"selfOrOthers", "iam"},
	"accounts.unlock":                    {"others", "iam"},
	"app.backchannel_logout":             {"sysOnly", ""},
	"app.delete":                         {"appTier", ""},
	"app.deploy":                         {"appTier", ""},
	"app.edit":                           {"appTier", ""},
	"app.revert":                         {"appTier", ""},
	"app.sso":                            {"appTier", ""},
	"app.sso_reopen_window":              {"appTier", ""},
	"app.stop":                           {"appTier", ""},
	"app.upgrade":                        {"appTier", ""},
	"apps.leaf_rotate":                   {"sysOnly", ""},
	"apps.reconcile":                     {"sysOnly", ""},
	"apps.sso_converge":                  {"sysOnly", ""},
	"backup.restore_app":                 {"appTier", ""},
	"backup.run":                         {"control", "system"},
	"backup.target.claim":                {"control", "system"},
	"bmc.configure":                      {"control", "bmc"},
	"bmc.power":                          {"control", "bmc"},
	"console.root_push":                  {"control", "nodes"},
	"diag.ping":                          {"control", "nodes"},
	"firewall.apply":                     {"control", "firewall"},
	"firewall.dns_forward":               {"control", "firewall"},
	"firewall.radius_forward":            {"sysOnly", ""},
	"firewall.reconcile":                 {"control", "firewall"},
	"firewall.set_active":                {"control", "firewall"},
	"identity.arm":                       {"sysOnly", ""},
	"identity.clients.add":               {"control", "iam"},
	"identity.clients.edit":              {"control", "iam"},
	"identity.clients.remove":            {"control", "iam"},
	"identity.converge":                  {"control", "iam"},
	"identity.migrate":                   {"sysOnly", ""},
	"identity.move":                      {"sysOnly", ""},
	"identity.recover":                   {"sysOnly", ""},
	"identity.recover_admin":             {"sysOnly", ""},
	"identity.reference_check":           {"sysOnly", ""},
	"identity.restart":                   {"repairOr", "iam"},
	"identity.restore_data":              {"repairOnly", ""},
	"identity.revoke":                    {"sysOnly", ""},
	"identity.rotate_signing_key":        {"control", "iam"},
	"identity.service_exit":              {"never", ""},
	"mesh.apply":                         {"control", "mesh"},
	"mesh.enroll_node":                   {"control", "mesh"},
	"mesh.leaf_sweep":                    {"sysOnly", ""},
	"mesh.reconcile":                     {"control", "mesh"},
	"mesh.signin_converge":               {"sysOnly", ""},
	"node.reboot":                        {"control", "nodes"},
	"node.update":                        {"control", "updates"},
	"obs.collectors.deploy_node":         {"sysOnly", ""},
	"obs.collectors.reconcile":           {"sysOnly", ""},
	"obs.collectors.teardown_node":       {"sysOnly", ""},
	"obs.disable":                        {"control", "system"},
	"obs.enable":                         {"control", "system"},
	"os.identity_db_init":                {"never", ""},
	"os.identity_rollback":               {"never", ""},
	"os.seal_key":                        {"never", ""},
	"os.store_init":                      {"never", ""},
	"os.store_migrate":                   {"never", ""},
	"os.store_provision":                 {"never", ""},
	"os.store_rollback":                  {"never", ""},
	"radius.converge":                    {"sysOnly", ""},
	"roster.converge":                    {"sysOnly", ""},
	"runner_pool.set_members":            {"control", "nodes"},
	"runner_pool.set_network":            {"control", "nodes"},
	"runner_pool.set_limit":              {"control", "nodes"},
	"runner_pool.start":                  {"sysOnly", ""},
	"runner_pool.release":                {"sysOnly", ""},
	"runner_pool.retire":                 {"sysOnly", ""},
	"radius.device_add":                  {"control", "iam"},
	"radius.device_edit":                 {"control", "iam"},
	"radius.device_remove":               {"control", "iam"},
	"radius.disable":                     {"control", "iam"},
	"radius.disconnect":                  {"sysOnly", ""},
	"radius.enable":                      {"control", "iam"},
	"radius.set_password_wifi":           {"control", "iam"},
	"radius.set_wifi_names":              {"control", "iam"},
	"secretstore.audit_rotate":           {"sysOnly", ""},
	"secretstore.cert_alias_tune":        {"sysOnly", ""},
	"secretstore.migrate":                {"sysOnly", ""},
	"secretstore.recover":                {"sysOnly", ""},
	"secretstore.seal_rotate":            {"control", "system"},
	"storage.reconcile":                  {"sysOnly", ""},
	"store.reference_check":              {"sysOnly", ""},
	"system.update":                      {"control", "updates"},
	"trust.converge":                     {"sysOnly", ""},
	"updates.security_check":             {"sysOnly", ""},

	// geekdojo/geekdojo-brain#1032 adds the re-import acknowledgement after
	// 496f2170, decided as its control-of-iam neighbours.
	"identity.acknowledge_reimport": {"control", "iam"},

	// geekdojo/geekdojo-brain#1054 lets an administrator set their own
	// network access after 496f2170 (Bryce, 2026-12-24), as set_roles.
	"accounts.set_network": {"othersOrOwn", "iam"},
}

// frozenBundles is what each submitter held at 496f2170, as capability
// names: the system and the zero Submitter held nothing, a repair session
// repair alone, a bridge grant self alone.
var frozenBundles = map[string][]string{
	"admin":    {"view", "apps", "apps.host", "updates", "secrets", "nodes", "firewall", "mesh", "bmc", "iam", "system", "self"},
	"operator": {"view", "apps", "updates", "secrets", "self"},
	"viewer":   {"view", "self"},
	"none":     {"self"},
	"system":   {},
	"repair":   {"repair"},
	"bridge":   {"self"},
	"zero":     {},
}

// frozenSentences is each refusal code's sentence at 496f2170.
var frozenSentences = map[string]string{
	"unknown_kind":     "This kind of job isn't recognised.",
	"system_only":      "This job runs only when the system starts it.",
	"not_submittable":  "This job is recorded from what the operating system reports, so it can't be submitted.",
	"not_permitted":    "You don't have permission to run this job.",
	"not_your_account": "You can only do this for your own account.",
	"own_account":      "This can't be done to your own account.",
	"no_target":        "This job doesn't say which account or app it acts on.",
	"no_app":           "That app doesn't exist.",
	"unknown_tier":     "This app's privilege tier isn't one this control plane recognises, so the job wasn't started.",
}

// frozenSubmitter is a submitter as the frozen evaluator reads it.
type frozenSubmitter struct {
	name, account          string
	system, nobody, bridge bool
}

func (f frozenSubmitter) has(c string) bool {
	for _, b := range frozenBundles[f.name] {
		if b == c {
			return true
		}
	}
	return false
}

// frozenSpec is one spec variant: its account target, its app target, and
// the app's facts as the frozen evaluator reads them.
type frozenSpec struct {
	name, account, app string
	missing, unknown   bool
	host               bool
}

func frozenAllow(ok bool, c string) string {
	if ok {
		return ""
	}
	return c
}

// frozenKindAuthorize is 496f2170's KindPolicy.Authorize, over literals.
func frozenKindAuthorize(k frozenKind, sp frozenSpec, by frozenSubmitter) string {
	if k.shape == "never" {
		return "not_submittable"
	}
	if by.nobody {
		return "not_permitted"
	}
	selfOn := func(target string) string {
		if by.bridge || !by.has("self") {
			return "not_permitted"
		}
		return frozenAllow(by.account != "" && target == by.account, "not_your_account")
	}
	switch k.shape {
	case "sysOnly":
		return frozenAllow(by.system, "system_only")
	case "control":
		return frozenAllow(by.system || by.has(k.cap), "not_permitted")
	case "repairOnly":
		return frozenAllow(by.has("repair"), "not_permitted")
	case "repairOr":
		return frozenAllow(by.system || by.has("repair") || by.has(k.cap), "not_permitted")
	case "self":
		if sp.account == "" {
			return "no_target"
		}
		return selfOn(sp.account)
	case "selfOrOthers":
		if by.system {
			return ""
		}
		if sp.account == "" {
			return "no_target"
		}
		if sp.account == by.account {
			return selfOn(sp.account)
		}
		return frozenAllow(by.has(k.cap), "not_permitted")
	case "others":
		if by.system {
			return ""
		}
		if sp.account == "" {
			return "no_target"
		}
		if sp.account == by.account {
			return "own_account"
		}
		return frozenAllow(by.has(k.cap), "not_permitted")
	case "othersOrOwn":
		if by.system {
			return ""
		}
		if sp.account == "" {
			return "no_target"
		}
		return frozenAllow(by.has(k.cap), "not_permitted")
	case "bridge":
		if !by.bridge {
			return "not_permitted"
		}
		if sp.account == "" {
			return "no_target"
		}
		return frozenAllow(sp.account == by.account, "not_your_account")
	case "appTier":
		if by.system {
			return ""
		}
		switch {
		case sp.app == "":
			return "no_target"
		case sp.missing:
			return "no_app"
		case sp.unknown:
			return "unknown_tier"
		}
		need := "apps"
		if sp.host {
			need = "apps.host"
		}
		return frozenAllow(by.has(need), "not_permitted")
	}
	return "not_permitted"
}

// frozenKindFloor is 496f2170's permitsRule, over literals.
func frozenKindFloor(k frozenKind, by frozenSubmitter) string {
	switch k.shape {
	case "control", "others", "othersOrOwn":
		return frozenAllow(by.has(k.cap), "not_permitted")
	case "appTier":
		return frozenAllow(by.has("apps"), "not_permitted")
	case "self", "selfOrOthers":
		return frozenAllow(by.has("self"), "not_permitted")
	case "repairOnly":
		return frozenAllow(by.has("repair"), "not_permitted")
	case "repairOr":
		return frozenAllow(by.has("repair") || by.has(k.cap), "not_permitted")
	case "bridge":
		return "not_permitted"
	case "sysOnly":
		return "system_only"
	case "never":
		return "not_submittable"
	}
	return "not_permitted"
}

// refusalOf is err's code and sentence, "" for nil, and a marker for an
// error that is not a refusal.
func refusalOf(err error) (string, string) {
	if err == nil {
		return "", ""
	}
	var kr *KindRefusal
	if errors.As(err, &kr) {
		return kr.Code, kr.Sentence
	}
	return "error: " + err.Error(), ""
}

func TestKindEquivalence_TC1285_09(t *testing.T) {
	apps := &fakeApps{facts: map[string]AppFacts{
		"a-routine": {Tiers: []string{"routine"}},
		"a-custom":  {Custom: true},
		"a-host":    {Tiers: []string{"host-trusting"}},
		"a-unknown": {Tiers: []string{"no-such-tier"}},
	}}
	p := newPolicy(t, apps)
	subs := []struct {
		f  frozenSubmitter
		by Submitter
	}{
		{frozenSubmitter{name: "admin", account: "s-admin"}, Person(Subject{Sub: "s-admin", Roles: []string{"admin"}})},
		{frozenSubmitter{name: "operator", account: "s-op"}, Person(Subject{Sub: "s-op", Roles: []string{"operator"}})},
		{frozenSubmitter{name: "viewer", account: "s-viewer"}, Person(Subject{Sub: "s-viewer", Roles: []string{"viewer"}})},
		{frozenSubmitter{name: "none", account: "s-none"}, Person(Subject{Sub: "s-none"})},
		{frozenSubmitter{name: "system", system: true}, SystemSubmitter("scheduler")},
		{frozenSubmitter{name: "repair"}, RepairSession()},
		{frozenSubmitter{name: "bridge", account: "s-bridge", bridge: true}, BridgeGrant("s-bridge")},
		{frozenSubmitter{name: "zero", nobody: true}, Submitter{}},
	}
	if len(frozenKinds) != len(kindTable) {
		t.Errorf("%d frozen kinds, %d in the table: a kind was added or removed", len(frozenKinds), len(kindTable))
	}
	var mismatches []string
	for kind, fk := range frozenKinds {
		for _, s := range subs {
			own := s.f.account
			if own == "" {
				own = "s-unowned"
			}
			for _, sp := range []frozenSpec{
				{name: "own", account: own},
				{name: "other", account: "s-other"},
				{name: "no target"},
				{name: "routine app", app: "a-routine"},
				{name: "custom app", app: "a-custom", host: true},
				{name: "host-trusting app", app: "a-host", host: true},
				{name: "unknown tier", app: "a-unknown", unknown: true},
				{name: "missing app", app: "a-missing", missing: true},
			} {
				var spec []byte
				switch {
				case sp.account != "":
					spec = []byte(`{"accountId":"` + sp.account + `"}`)
				case sp.app != "":
					spec = []byte(`{"appId":"` + sp.app + `"}`)
				default:
					spec = []byte(`{}`)
				}
				want := frozenKindAuthorize(fk, sp, s.f)
				gotCode, gotSentence := refusalOf(p.Authorize(t.Context(), kind, spec, s.by))
				if gotCode != want || gotSentence != frozenSentences[want] {
					mismatches = append(mismatches, fmt.Sprintf("Authorize %s × %s × %s: %q %q, want %q", kind, s.f.name, sp.name, gotCode, gotSentence, want))
				}
			}
			want := frozenKindFloor(fk, s.f)
			gotCode, gotSentence := refusalOf(s.by.Capabilities().PermitsKindRoute(kind))
			if gotCode != want || gotSentence != frozenSentences[want] {
				mismatches = append(mismatches, fmt.Sprintf("floor %s × %s: %q, want %q", kind, s.f.name, gotCode, want))
			}
		}
	}
	for _, m := range mismatches {
		t.Error(m)
	}
	// A failed app read is ErrCheckFailed, never a decision.
	bad := newPolicy(t, &fakeApps{err: errors.New("disk on fire")})
	if err := bad.Authorize(t.Context(), "app.deploy", []byte(`{"appId":"a"}`), subs[0].by); !errors.Is(err, ErrCheckFailed) {
		t.Errorf("a failed app read: %v, want ErrCheckFailed", err)
	}
}
