package storemigrate

import (
	"context"
	"log/slog"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
)

// TC-1223-26 (F-1223-01): the roll-forward keeps an app's GitHub App
// credential. App A's pushed and runtime entries and apps/A/_github-app are
// in the old tree, app B has a row and no credential; after the commit A's
// credential is in the store byte for byte, B's counts as not found, the
// candidates hold one credential reference per app row, and the tree is
// exactly what it was.
func TestRollForward_KeepsGitHubCredential_TC1223_26(t *testing.T) {
	f := newFx(t)
	cred := []byte(`{"version":1,"privateKey":"c2VudGluZWw="}`)
	f.repo.tree["apps/"+appA+"/_github-app"] = cred
	want := map[string]string{}
	for k, v := range f.repo.tree {
		want[k] = string(v)
	}
	if err := f.run(context.Background()); err != nil {
		t.Fatal(err)
	}
	f.rootStep()
	if f.records.migrate.Outcome != "finished" || f.repo.old != nil {
		t.Fatalf("root step says %q, old tree kept %t; want it finished and dropped", f.records.migrate.Outcome, f.repo.old != nil)
	}
	if got, ok := f.repo.value("apps/" + appA + "/_github-app"); !ok || string(got) != string(cred) {
		t.Errorf("A's credential: present %t, byte-identical %t", ok, string(got) == string(cred))
	}
	f.assertTree(want)
	recs := f.rec.Matching(slog.LevelInfo, "read the entries to copy")
	if len(recs) != 1 {
		t.Fatalf("want one migrate_started record:\n%s", f.rec.Text())
	}
	// Four pushed and runtime names (one gone) plus one credential per app
	// (B's absent): 6 candidates, 4 found, 2 not found.
	for k, v := range map[string]string{"candidates": "6", "found": "4", "not_found": "2"} {
		if got, _ := logkittest.Attr(recs[0], k); got != v {
			t.Errorf("%s = %q, want %s", k, got, v)
		}
	}
}
