package radius

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/geekdojo/rasputin-control-plane/api/internal/atrest"
)

// Modes of a generation on disk: the container's uid reads it, and nothing
// writes it once it is in place.
const (
	genDirMode  fs.FileMode = 0o500
	genFileMode fs.FileMode = 0o400
)

// tmpSuffix marks a generation still being written.
const tmpSuffix = ".tmp"

// ChownFunc changes a path's owner; production passes os.Chown.
type ChownFunc func(path string, uid, gid int) error

// writeGeneration writes g as runDir/name: into name.tmp first, owned by
// owner through chown, files 0400 and directories 0500, and then renamed
// into place. A failure part way leaves no runDir/name and removes the
// .tmp; an existing generation of another name is never touched.
func writeGeneration(runDir, name string, g Generation, owner Owner, chown ChownFunc) (err error) {
	final := filepath.Join(runDir, name)
	tmp := final + tmpSuffix
	if err := removeTree(tmp); err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = removeTree(tmp) // the error being returned is the one that matters
		}
	}()
	if err := os.MkdirAll(tmp, 0o700); err != nil {
		return fmt.Errorf("radius: generation %s: %w", name, err)
	}
	// Every file is written 0600 through atrest (C08), then chowned and
	// made 0400 below; the path is named in an error, never the bytes.
	write := func(rel string, b []byte) error {
		if err := atrest.WriteSecretFile(filepath.Join(tmp, filepath.FromSlash(rel)), b); err != nil {
			return fmt.Errorf("radius: generation %s: write %s: %w", name, rel, err)
		}
		return nil
	}
	for _, rel := range sortedKeys(g.Files) {
		if err := write(rel, g.Files[rel]); err != nil {
			return err
		}
	}
	for _, rel := range sortedKeys(g.Secrets) {
		if err := write(rel, g.Secrets[rel].Reveal()); err != nil {
			return err
		}
	}
	// Owner and modes, files first, then directories deepest first, so
	// nothing is unreadable to the step that still has to reach it.
	var files, dirList []string
	if err := filepath.WalkDir(tmp, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			dirList = append(dirList, p)
		} else {
			files = append(files, p)
		}
		return nil
	}); err != nil {
		return fmt.Errorf("radius: generation %s: %w", name, err)
	}
	sort.Slice(dirList, func(i, j int) bool { return len(dirList[i]) > len(dirList[j]) })
	for _, p := range files {
		if err := setOwnerMode(p, owner, chown, genFileMode); err != nil {
			return fmt.Errorf("radius: generation %s: %w", name, err)
		}
	}
	for _, p := range dirList {
		if err := setOwnerMode(p, owner, chown, genDirMode); err != nil {
			return fmt.Errorf("radius: generation %s: %w", name, err)
		}
	}
	if err := removeTree(final); err != nil {
		return err
	}
	if err := os.Rename(tmp, final); err != nil {
		return fmt.Errorf("radius: generation %s: put in place: %w", name, err)
	}
	return nil
}

func setOwnerMode(p string, owner Owner, chown ChownFunc, mode fs.FileMode) error {
	if err := chown(p, owner.UID, owner.GID); err != nil {
		return fmt.Errorf("chown %s: %w", filepath.Base(p), err)
	}
	if err := os.Chmod(p, mode); err != nil {
		return fmt.Errorf("chmod %s: %w", filepath.Base(p), err)
	}
	return nil
}

// removeGenerations removes every entry in runDir except keep ("" keeps
// none). A missing runDir holds nothing to remove.
func removeGenerations(runDir, keep string) error {
	entries, err := os.ReadDir(runDir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("radius: list generations: %w", err)
	}
	var errs []error
	for _, e := range entries {
		if e.Name() == keep {
			continue
		}
		errs = append(errs, removeTree(filepath.Join(runDir, e.Name())))
	}
	return errors.Join(errs...)
}

// RemoveGenerationDir removes one generation directory, as a reboot clears
// the appliance's tmpfs. A missing one is removed.
func RemoveGenerationDir(p string) error { return removeTree(p) }

// removeTree removes p, first giving its directories back the owner's write
// bit: a generation's directories are 0500, which an unprivileged owner
// cannot empty. The walk only lists them; the modes change after it.
func removeTree(p string) error {
	if _, err := os.Lstat(p); errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	var dirs []string
	_ = filepath.WalkDir(p, func(q string, d fs.DirEntry, err error) error {
		if err == nil && d.IsDir() {
			dirs = append(dirs, q)
		}
		return nil // best effort; RemoveAll below reports what stays
	})
	for _, d := range dirs {
		_ = os.Chmod(d, 0o700) // best effort, as above
	}
	if err := os.RemoveAll(p); err != nil {
		return fmt.Errorf("radius: remove generation %s: %w", strings.TrimSuffix(filepath.Base(p), tmpSuffix), err)
	}
	return nil
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
