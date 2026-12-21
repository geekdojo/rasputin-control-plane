//go:build unix

package atrest

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// TC-1027-29: the file has exactly the mode, owner and bytes asked for; the
// owner and mode are on the staged file before the rename; no partial file
// is ever under the final name; an existing file is replaced atomically.
func TestWriteOwnedSecretFile_TC1027_29(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "rasputin_app-x-oidc")
	uid, gid := os.Getuid(), os.Getgid()
	if err := os.WriteFile(path, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	var staged os.FileInfo
	var finalBefore []byte
	rename := func(oldpath, newpath string) error {
		var err error
		if staged, err = os.Lstat(oldpath); err != nil {
			return err
		}
		if finalBefore, err = os.ReadFile(newpath); err != nil {
			return err
		}
		return os.Rename(oldpath, newpath)
	}
	if err := writeOwned(path, []byte("s3cret"), 0o400, uid, gid, rename); err != nil {
		t.Fatal(err)
	}
	st := staged.Sys().(*syscall.Stat_t)
	if staged.Mode().Perm() != 0o400 || int(st.Uid) != uid || int(st.Gid) != gid {
		t.Errorf("staged file mode %v owner %d:%d before the rename", staged.Mode().Perm(), st.Uid, st.Gid)
	}
	if string(finalBefore) != "old" {
		t.Errorf("the final name held %q before the rename, want the old file whole", finalBefore)
	}
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	fst := info.Sys().(*syscall.Stat_t)
	if info.Mode().Perm() != 0o400 || int(fst.Uid) != uid || int(fst.Gid) != gid || !info.Mode().IsRegular() {
		t.Errorf("final mode %v owner %d:%d", info.Mode(), fst.Uid, fst.Gid)
	}
	if b, _ := os.ReadFile(path); !bytes.Equal(b, []byte("s3cret")) {
		t.Errorf("bytes %q, want exactly the data with no newline", b)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, ".*.tmp")); len(left) != 0 {
		t.Errorf("temporary files left: %v", left)
	}

	// The public entry point replaces a symlink at the path rather than
	// writing through it.
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := WriteOwnedSecretFile(link, []byte("v"), 0o400, uid, gid); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(target); string(b) != "keep" {
		t.Errorf("wrote through the symlink: target holds %q", b)
	}

	// A failed rename leaves no staged file.
	if err := writeOwned(path, []byte("x"), 0o400, uid, gid, func(string, string) error { return errors.New("boom") }); err == nil {
		t.Error("a failed rename succeeded")
	}
	if left, _ := filepath.Glob(filepath.Join(dir, ".*.tmp")); len(left) != 0 {
		t.Errorf("temporary files left after a failure: %v", left)
	}
	// A missing directory is an error, never created.
	if err := WriteOwnedSecretFile(filepath.Join(dir, "none", "f"), []byte("x"), 0o400, uid, gid); err == nil {
		t.Error("wrote into a missing directory")
	}
}
