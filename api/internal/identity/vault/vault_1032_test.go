package vault

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/secret"
)

// TC-1032-30: entries are keyed by client id. Put("x") still writes
// <realm>_app-x-oidc; PutClient("ext-1") writes <realm>_ext-1-oidc at 0400;
// MaterializedClient follows the writes and RemoveClient; an id that is
// neither app-<appID> nor ext-<n> never reaches a path.
func TestVault_TC1032_30_ClientKeyed(t *testing.T) {
	v, dir, _ := newVault(t, nil)
	val := secret.New([]byte("outside-secret-value"))
	defer val.Destroy()
	if err := v.Put(app, val); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "rasputin_app-"+app+"-oidc")); err != nil {
		t.Errorf("Put wrote no app entry: %v", err)
	}
	if !v.MaterializedClient("app-"+app) || !v.Materialized(app) {
		t.Error("an app's Put is not materialized by its client id")
	}
	if v.MaterializedClient("ext-1") {
		t.Fatal("ext-1 materialized before any write")
	}
	if err := v.PutClient("ext-1", val); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "rasputin_ext-1-oidc")
	fi, err := os.Stat(p)
	if err != nil || fi.Mode().Perm() != FileMode {
		t.Fatalf("entry %v, %v; want mode %v", fi, err, FileMode)
	}
	if b, _ := os.ReadFile(p); string(b) != "outside-secret-value" {
		t.Errorf("entry holds %q", b)
	}
	if !v.MaterializedClient("ext-1") {
		t.Error("ext-1 not materialized after PutClient")
	}
	if err := v.RemoveClient("ext-1"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(p); !os.IsNotExist(err) || v.MaterializedClient("ext-1") {
		t.Errorf("after RemoveClient: stat %v, materialized %v", err, v.MaterializedClient("ext-1"))
	}
	if err := v.RemoveClient("ext-1"); err != nil {
		t.Errorf("a missing entry: %v", err)
	}
	for _, bad := range []string{"ext-0", "ext-", "../x", "https://fw.example/saml", "rasputin-console", "ext-1/../../x"} {
		if err := v.PutClient(bad, val); err == nil {
			t.Errorf("PutClient(%q) passed", bad)
		}
		if err := v.RemoveClient(bad); err == nil {
			t.Errorf("RemoveClient(%q) passed", bad)
		}
	}
}
