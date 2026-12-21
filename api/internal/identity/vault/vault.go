// Package vault writes the identity service's file-vault entries for app
// clients (geekdojo/geekdojo-brain#1027, Identity 7.3; app-sso.md §4.1, tier
// V): one file per app, <dir>/<realm>_app-<appID>-oidc, mode 0400 and owned
// by the identity service's uid, holding the client secret's bytes and
// nothing else. Keycloak's file vault reads the file on every lookup, so an
// entry needs no restart.
//
// It also records, for this process only, which apps it has written: a
// client whose entry this process has not written is paused at the app door,
// because without the file Keycloak accepts the literal placeholder as the
// secret.
package vault

import (
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"path/filepath"
	"sync"
	"syscall"

	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/flows"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

// FileMode is every entry's mode.
const FileMode fs.FileMode = 0o400

// Deps is everything a Vault needs. New refuses an incomplete one.
type Deps struct {
	// Dir is the vault directory; Realm the realm whose entries it holds.
	Dir, Realm string
	// UID and GID own every entry: the identity service's.
	UID, GID int
	// Write writes one entry atomically with its owner and mode
	// (atrest.WriteOwnedSecretFile); Remove unlinks one (os.Remove).
	Write  func(path string, data []byte, mode fs.FileMode, uid, gid int) error
	Remove func(path string) error
	Log    *slog.Logger
}

// Vault is the app clients' vault entries.
type Vault struct {
	d   Deps
	log *slog.Logger

	mu           sync.Mutex
	materialized map[string]bool
}

// New checks d and returns a Vault. It does no I/O.
func New(d Deps) (*Vault, error) {
	switch {
	case d.Dir == "" || d.Realm == "":
		return nil, errors.New("vault: Deps.Dir and Deps.Realm are required")
	case d.Write == nil || d.Remove == nil || d.Log == nil:
		return nil, errors.New("vault: a collaborator is nil")
	}
	return &Vault{d: d, log: d.Log.With("component", "identity"), materialized: map[string]bool{}}, nil
}

// Path is appID's entry.
func (v *Vault) Path(appID string) string {
	return filepath.Join(v.d.Dir, v.d.Realm+"_"+flows.VaultKey(appID))
}

// Put writes value as appID's entry and marks the app materialized. A failed
// write is logged at ERROR with the path and errno, and the app stays
// unmaterialized. The caller still owns value.
func (v *Vault) Put(appID string, value secret.Value) error {
	if !proto.ValidAppID(appID) {
		return fmt.Errorf("vault: %q is not an app id", appID)
	}
	path := v.Path(appID)
	if err := v.d.Write(path, value.Reveal(), FileMode, v.d.UID, v.d.GID); err != nil {
		attrs := []any{"event", "identity.vault_write_failed", "app_id", appID, "path", path}
		var errno syscall.Errno
		if errors.As(err, &errno) {
			attrs = append(attrs, "errno", errno.Error())
		}
		v.log.Error("An app's sign-in secret could not be written to the identity service's vault.", attrs...)
		return fmt.Errorf("vault: write %s: %w", path, err)
	}
	v.mu.Lock()
	v.materialized[appID] = true
	v.mu.Unlock()
	return nil
}

// Remove unmarks appID, then removes its entry. A missing entry counts as
// removed.
func (v *Vault) Remove(appID string) error {
	if !proto.ValidAppID(appID) {
		return fmt.Errorf("vault: %q is not an app id", appID)
	}
	v.mu.Lock()
	delete(v.materialized, appID)
	v.mu.Unlock()
	if err := v.d.Remove(v.Path(appID)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("vault: remove %s: %w", v.Path(appID), err)
	}
	return nil
}

// Materialized reports whether this process has written appID's entry.
func (v *Vault) Materialized(appID string) bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.materialized[appID]
}
