package accounts

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
)

// A definition's own rules, checked when the request arrives
// (geekdojo/geekdojo-brain#1021): a group's name, and a claim's name, kind,
// allowed values and chosen apps, by the same functions the Job's step
// runs, so ADD GROUP and ADD CLAIM show the reason in place and nothing is
// submitted. The step checks again, under the one accounts lock.

// DefinitionRefused is a definition its own rules refuse: the code and the
// sentence the step would fail with.
type DefinitionRefused struct {
	Code, Sentence string
}

func (e *DefinitionRefused) Error() string { return "accounts: definition refused: " + e.Code }

// checkDefinition checks kind's spec, the change's JSON spec, when kind is
// define_group, define_claim or set_group_apps (geekdojo/geekdojo-brain#1196,
// against groupApps), and answers nil for any other kind. A rule that
// refuses it is a *DefinitionRefused; a failed read of apps or groupApps is
// an error.
func checkDefinition(ctx context.Context, kind string, spec []byte, apps ClaimApps, groupApps GroupAppSource) error {
	if kind != KindDefineGroup && kind != KindDefineClaim && kind != KindSetGroupApps {
		return nil
	}
	var s defSpec
	if err := json.Unmarshal(spec, &s); err != nil {
		return fmt.Errorf("accounts: the definition's spec: %w", err)
	}
	if kind == KindSetGroupApps {
		listed, err := groupAppsOf(ctx, groupApps)
		if err != nil {
			return fmt.Errorf("accounts: read the apps a group can list: %w", err)
		}
		if ref := groupAppRefusal(s.Clients, listed); ref != nil {
			return &DefinitionRefused{Code: ref.Code, Sentence: ref.Sentence}
		}
		return nil
	}
	if kind == KindDefineGroup {
		if !groupName.MatchString(s.Name) {
			return &DefinitionRefused{Code: "group_name", Sentence: sentenceGroupName}
		}
		return nil
	}
	list, err := claimAppsOf(ctx, apps)
	if err != nil {
		return fmt.Errorf("accounts: read the apps a claim can go to: %w", err)
	}
	_, _, err = claimDef(s, list)
	var ref *authz.Refusal
	if errors.As(err, &ref) {
		return &DefinitionRefused{Code: ref.Code, Sentence: ref.Sentence}
	}
	return err
}
