package secrets

import "testing"

// TC-1223-01 (4): the GitHub credential's Ref kind and the signer's actor
// kind are assigned values, never positions (ARCH-ID), and the kinds before
// them keep theirs.
func TestGitHubKindsAreAssigned_TC1223_01(t *testing.T) {
	for name, got := range map[string]int{
		"refNone": int(refNone), "refApp": int(refApp), "refDevice": int(refDevice),
		"refAppRuntime": int(refAppRuntime), "refAppKey": int(refAppKey), "refAppGitHub": int(refAppGitHub),
	} {
		want := map[string]int{"refNone": 0, "refApp": 1, "refDevice": 2, "refAppRuntime": 3, "refAppKey": 4, "refAppGitHub": 5}[name]
		if got != want {
			t.Errorf("%s = %d, want %d", name, got, want)
		}
	}
	for name, got := range map[string]int{
		"actorNone": int(actorNone), "actorOperator": int(actorOperator), "actorDeploy": int(actorDeploy),
		"actorCheck": int(actorCheck), "actorRuntime": int(actorRuntime), "actorDevice": int(actorDevice),
		"actorGitHubSigner": int(actorGitHubSigner),
	} {
		want := map[string]int{"actorNone": 0, "actorOperator": 1, "actorDeploy": 2, "actorCheck": 3, "actorRuntime": 4,
			"actorDevice": 5, "actorGitHubSigner": 6}[name]
		if got != want {
			t.Errorf("%s = %d, want %d", name, got, want)
		}
	}
}
