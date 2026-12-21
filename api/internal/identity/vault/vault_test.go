package vault

import (
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/atrest"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

const app = "01JQ3K7Z9V2M8X4N6R5T0B1C2D"

func newVault(t *testing.T, write func(string, []byte, fs.FileMode, int, int) error) (*Vault, string, *logkittest.Recorder) {
	t.Helper()
	dir := t.TempDir()
	log, rec := logkittest.New()
	if write == nil {
		write = atrest.WriteOwnedSecretFile
	}
	v, err := New(Deps{Dir: dir, Realm: "rasputin", UID: os.Getuid(), GID: os.Getgid(), Write: write, Remove: os.Remove, Log: log})
	if err != nil {
		t.Fatal(err)
	}
	return v, dir, rec
}

// TC-1027-02, TC-1027-07: Put writes the value's exact bytes at 0400 under
// <realm>_app-<id>-oidc and marks the app; Remove unmarks and unlinks, and a
// missing file counts as removed.
func TestVault_PutRemove(t *testing.T) {
	v, dir, _ := newVault(t, nil)
	val := secret.New([]byte("client-secret-value"))
	defer val.Destroy()
	if v.Materialized(app) {
		t.Fatal("materialized before any Put")
	}
	if err := v.Put(app, val); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "rasputin_app-"+app+"-oidc")
	b, err := os.ReadFile(p)
	if err != nil || string(b) != "client-secret-value" {
		t.Fatalf("file %q, %v", b, err)
	}
	info, _ := os.Stat(p)
	if info.Mode().Perm() != FileMode || !v.Materialized(app) {
		t.Errorf("mode %v materialized %t", info.Mode().Perm(), v.Materialized(app))
	}
	if err := v.Remove(app); err != nil || v.Materialized(app) {
		t.Fatalf("Remove = %v, materialized %t", err, v.Materialized(app))
	}
	if _, err := os.Stat(p); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("file still there: %v", err)
	}
	if err := v.Remove(app); err != nil {
		t.Errorf("Remove of a missing file = %v", err)
	}
	if err := v.Put("../etc", val); err == nil {
		t.Error("Put accepted a path for an app id")
	}
}

// TC-1027-28: a failed write logs ERROR identity.vault_write_failed naming
// the path and errno and holding no content, and the app stays
// unmaterialized.
func TestVault_TC1027_28_WriteFails(t *testing.T) {
	v, dir, rec := newVault(t, func(path string, _ []byte, _ fs.FileMode, _, _ int) error {
		return &fs.PathError{Op: "rename", Path: path, Err: syscall.EACCES}
	})
	val := secret.New([]byte("never-logged-value"))
	defer val.Destroy()
	err := v.Put(app, val)
	if err == nil || strings.Contains(err.Error(), "never-logged-value") {
		t.Fatalf("Put = %v", err)
	}
	if v.Materialized(app) {
		t.Error("materialized after a failed write")
	}
	text := rec.Text()
	if strings.Contains(text, "never-logged-value") {
		t.Error("the value reached the log")
	}
	for _, want := range []string{"identity.vault_write_failed", filepath.Join(dir, "rasputin_app-"+app+"-oidc"), syscall.EACCES.Error()} {
		if !strings.Contains(text, want) {
			t.Errorf("log lacks %q:\n%s", want, text)
		}
	}
	if n := len(rec.AtLevel(slog.LevelError)); n != 1 {
		t.Errorf("%d ERROR records, want 1", n)
	}
}

func TestNew_Refuses(t *testing.T) {
	log, _ := logkittest.New()
	if _, err := New(Deps{Dir: "d", Realm: "r", Log: log}); err == nil {
		t.Error("New accepted a nil Write")
	}
	if _, err := New(Deps{Realm: "r", Write: atrest.WriteOwnedSecretFile, Remove: os.Remove, Log: log}); err == nil {
		t.Error("New accepted no Dir")
	}
}
