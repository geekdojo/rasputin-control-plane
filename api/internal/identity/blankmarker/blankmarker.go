// Package blankmarker is the identity service's blank-identity marker, on
// the database side (geekdojo/geekdojo-brain#1010, Identity 5.7).
//
// The identity database initialises itself only when its data directory is
// empty (#975), and it records that it did with an os.identity_db_init
// `created` outcome for the boot it ran in. A database that initialises on a
// cluster whose first administrator was given has lost every account; so has
// a realm whose id differs from the one identity.arm recorded
// (converge.RealmIDKey), which a fresh baseline import mints. The marker is
// two keys in the settings table of rasputin.db, which a restore puts back
// with the database and which the identity service cannot wipe with its own
// data:
//
//   - identity.blank_marker.armed_boot_id: the boot the marker was armed in,
//     on the first-administrator grant (first_admin.given_at), never on data
//     present;
//   - identity.blank_marker.blank_boot_id: the boot a blank identity was
//     recorded in, or empty.
//
// Guard gives the identity state monitor its two facts, Blank and
// RealmReplaced. Only a restore that put back the identity data re-bases the
// marker (Rebase): no repair-session path does.
package blankmarker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"sync"

	"github.com/geekdojo/rasputin-control-plane/api/internal/auth"
	idclient "github.com/geekdojo/rasputin-control-plane/api/internal/identity/client"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/converge"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identitystate"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/osoutcome"
)

// The settings keys, under the identity. prefix the settings table's
// convention asks for (setup/schema.go).
const (
	KeyArmedBootID = "identity.blank_marker.armed_boot_id"
	KeyBlankBootID = "identity.blank_marker.blank_boot_id"
)

// outcomeCreated is the identity database's first-init gate's outcome when
// it initialised an empty database (osoutcome_wiring.go's
// os.identity_db_init vocabulary).
const outcomeCreated = "created"

// The latch's causes.
const (
	causeCreated = "created"
	causeRealm   = "realm"
)

// Settings is the slice of the settings table the marker reads and writes.
// *setup.Store satisfies it; Get answers "" for a key that is not set.
type Settings interface {
	Get(ctx context.Context, key string) (string, error)
	Set(ctx context.Context, key, value string) error
}

// Deps are the marker's collaborators. All are required.
type Deps struct {
	Settings Settings
	// BootID is this boot's id (/proc/sys/kernel/random/boot_id).
	BootID func() (string, error)
	Log    *slog.Logger
}

// Marker holds the marker's keys.
type Marker struct {
	d   Deps
	log *slog.Logger
}

// New checks d and returns a Marker. It does no I/O.
func New(d Deps) (*Marker, error) {
	switch {
	case d.Settings == nil:
		return nil, errors.New("blankmarker: Deps.Settings is nil")
	case d.BootID == nil:
		return nil, errors.New("blankmarker: Deps.BootID is nil")
	case d.Log == nil:
		return nil, errors.New("blankmarker: Deps.Log is nil")
	}
	return &Marker{d: d, log: d.Log.With("component", "identity")}, nil
}

// Rebase runs on the start that applied a restore carrying the identity
// data: the restored database's marker names the boot the backed-up cluster
// was armed in, so an armed marker is moved to this boot, and any blank
// start it recorded is cleared. An unarmed marker stays unarmed: arming
// would bless a realm no grant put accounts into. identity.realm_id is left
// alone, because the database and the identity data come back from one
// backup. A failure is one ERROR and start-up goes on: it fails toward a
// blank alert, never toward silence.
func (m *Marker) Rebase(ctx context.Context) {
	boot, armed, err := m.rebase(ctx)
	if err != nil {
		m.log.ErrorContext(ctx, "The blank-identity marker was not re-based after the restore, so sign-in may read as blank.",
			"event", "identity.blank_marker.rebase_failed", "boot_id", boot, "err", err.Error())
		return
	}
	if armed {
		m.log.InfoContext(ctx, "The blank-identity marker was re-based on the restored sign-in data.",
			"event", "identity.blank_marker.rebased", "boot_id", boot)
	}
}

// rebase moves an armed marker to this boot and clears the latch. It
// returns the boot it read and whether the marker was armed.
func (m *Marker) rebase(ctx context.Context) (string, bool, error) {
	boot, err := m.d.BootID()
	if err != nil {
		return "", false, fmt.Errorf("blankmarker: read the boot id: %w", err)
	}
	armed, err := m.d.Settings.Get(ctx, KeyArmedBootID)
	if err != nil {
		return boot, false, fmt.Errorf("blankmarker: read %s: %w", KeyArmedBootID, err)
	}
	if armed != "" {
		if err := m.d.Settings.Set(ctx, KeyArmedBootID, boot); err != nil {
			return boot, true, fmt.Errorf("blankmarker: write %s: %w", KeyArmedBootID, err)
		}
	}
	if err := m.d.Settings.Set(ctx, KeyBlankBootID, ""); err != nil {
		return boot, armed != "", fmt.Errorf("blankmarker: write %s: %w", KeyBlankBootID, err)
	}
	return boot, armed != "", nil
}

// get reads key with context on an error.
func (m *Marker) get(ctx context.Context, key string) (string, error) {
	v, err := m.d.Settings.Get(ctx, key)
	if err != nil {
		return "", fmt.Errorf("blankmarker: read %s: %w", key, err)
	}
	return v, nil
}

// Ledger is the slice of the job ledger the Guard reads (*jobs.Store).
type Ledger interface {
	ListJobsByKind(ctx context.Context, kind string, limit int) ([]*jobs.Job, error)
}

// FirstAdmin reads the first_admin row (*auth.FirstAdmins).
type FirstAdmin interface {
	FirstAdmin(ctx context.Context) (auth.FirstAdminRow, bool, error)
}

// Admin is the Admin API session (*idclient.Session).
type Admin interface {
	Admin(ctx context.Context, method, path string, in, out any) (idclient.Response, error)
}

// GuardDeps are the Guard's collaborators. All are required.
type GuardDeps struct {
	Marker     *Marker
	Ledger     Ledger
	FirstAdmin FirstAdmin
	Admin      Admin
	// Realm is the realm read: rasputin.
	Realm string
	Log   *slog.Logger
}

// realmKey is one realm reading's cache key: the Keycloak run and the
// recorded realm id it was compared with.
type realmKey struct{ invocation, recorded string }

// Guard gives the identity state monitor the marker's two facts.
type Guard struct {
	d   GuardDeps
	m   *Marker
	log *slog.Logger

	mu sync.Mutex
	// matched holds the (invocation, recorded id) pairs whose realm read
	// matched: one Admin call per Keycloak run and recorded id.
	matched map[realmKey]bool
}

// NewGuard checks d and returns a Guard. It does no I/O.
func NewGuard(d GuardDeps) (*Guard, error) {
	switch {
	case d.Marker == nil:
		return nil, errors.New("blankmarker: GuardDeps.Marker is nil")
	case d.Ledger == nil:
		return nil, errors.New("blankmarker: GuardDeps.Ledger is nil")
	case d.FirstAdmin == nil:
		return nil, errors.New("blankmarker: GuardDeps.FirstAdmin is nil")
	case d.Admin == nil:
		return nil, errors.New("blankmarker: GuardDeps.Admin is nil")
	case d.Realm == "":
		return nil, errors.New("blankmarker: GuardDeps.Realm is empty")
	case d.Log == nil:
		return nil, errors.New("blankmarker: GuardDeps.Log is nil")
	}
	return &Guard{d: d, m: d.Marker, log: d.Log.With("component", "identity"), matched: map[realmKey]bool{}}, nil
}

// Blank is the identity state's blank fact. In order: a recorded blank
// start is blank; an unarmed marker is armed on this boot once the first
// administrator has been given, and is not blank; an armed marker latches
// blank on an os.identity_db_init `created` record from this boot when it
// was armed in another. Every read that fails is an error, which the
// monitor reads as blank (ERR-CLOSED).
func (g *Guard) Blank(ctx context.Context) (bool, error) {
	blank, err := g.m.get(ctx, KeyBlankBootID)
	if err != nil {
		return true, err
	}
	if blank != "" {
		return true, nil
	}
	armed, err := g.m.get(ctx, KeyArmedBootID)
	if err != nil {
		return true, err
	}
	if armed == "" {
		return false, g.arm(ctx)
	}
	created, err := g.createdBoot(ctx)
	if err != nil {
		return true, err
	}
	if created == "" {
		return false, nil
	}
	boot, err := g.m.d.BootID()
	if err != nil {
		return true, fmt.Errorf("blankmarker: read the boot id: %w", err)
	}
	if created != boot || armed == boot {
		return false, nil
	}
	g.latch(ctx, causeCreated, boot, armed)
	return true, nil
}

// arm records this boot as armed once the first administrator has been
// given. A failed write is one ERROR and leaves the marker unarmed, so the
// next reading arms it.
func (g *Guard) arm(ctx context.Context) error {
	row, ok, err := g.d.FirstAdmin.FirstAdmin(ctx)
	if err != nil {
		return fmt.Errorf("blankmarker: read the first administrator: %w", err)
	}
	if !ok || !row.Given {
		return nil
	}
	boot, err := g.m.d.BootID()
	if err != nil {
		return fmt.Errorf("blankmarker: read the boot id: %w", err)
	}
	if err := g.m.d.Settings.Set(ctx, KeyArmedBootID, boot); err != nil {
		g.log.ErrorContext(ctx, "The blank-identity marker could not be armed; the next reading tries again.",
			"event", "identity.blank_marker.arm_failed", "boot_id", boot, "err", err.Error())
		return nil
	}
	g.log.InfoContext(ctx, "The blank-identity marker is armed.", "event", "identity.blank_marker.armed", "boot_id", boot)
	return nil
}

// createdBoot is the boot of the newest os.identity_db_init record when its
// outcome is created, or "". The gate writes one record per boot (keyed on
// boot_id), so the newest is this boot's once it has been read. A record
// whose spec does not parse is an error.
func (g *Guard) createdBoot(ctx context.Context) (string, error) {
	newest, err := g.d.Ledger.ListJobsByKind(ctx, identitystate.DBInitKind, 1)
	if err != nil {
		return "", fmt.Errorf("blankmarker: list the %s records: %w", identitystate.DBInitKind, err)
	}
	if len(newest) == 0 {
		return "", nil
	}
	var s osoutcome.Spec
	if err := json.Unmarshal(newest[0].Spec, &s); err != nil {
		return "", fmt.Errorf("blankmarker: read the %s record %s: %w", identitystate.DBInitKind, newest[0].ID, err)
	}
	if s.Outcome != outcomeCreated {
		return "", nil
	}
	return s.BootID, nil
}

// RealmReplaced is the identity state's realm fact, read on a ready
// service: with the marker armed, not latched, and a realm id recorded, the
// live realm's id is read once per (Keycloak run, recorded id), and a
// different one latches blank. An unarmed or latched marker, or no recorded
// id, is false with no Admin call. Errors are returned and not cached.
func (g *Guard) RealmReplaced(ctx context.Context, kcInvocation string) (bool, error) {
	blank, err := g.m.get(ctx, KeyBlankBootID)
	if err != nil {
		return false, err
	}
	armed, err := g.m.get(ctx, KeyArmedBootID)
	if err != nil {
		return false, err
	}
	if blank != "" || armed == "" {
		return false, nil
	}
	recorded, err := g.m.get(ctx, converge.RealmIDKey)
	if err != nil || recorded == "" {
		return false, err
	}
	key := realmKey{invocation: kcInvocation, recorded: recorded}
	g.mu.Lock()
	seen := g.matched[key]
	g.mu.Unlock()
	if seen {
		return false, nil
	}
	var realm struct {
		ID string `json:"id"`
	}
	if _, err := g.d.Admin.Admin(ctx, http.MethodGet, "/admin/realms/"+url.PathEscape(g.d.Realm), nil, &realm); err != nil {
		return false, fmt.Errorf("blankmarker: read the sign-in realm: %w", err)
	}
	if realm.ID == "" {
		return false, errors.New("blankmarker: the sign-in realm answered no id")
	}
	if realm.ID == recorded {
		g.mu.Lock()
		g.matched[key] = true
		g.mu.Unlock()
		return false, nil
	}
	boot, err := g.m.d.BootID()
	if err != nil {
		// The latch needs this boot's id; the reading is still blank, and the
		// next one reads the realm again.
		g.log.ErrorContext(ctx, "Sign-in's data is missing on a cluster that has accounts, so sign-in is closed until it is restored.",
			"event", "identity.blank", "cause", causeRealm, "armed_boot_id", armed, "err", err.Error())
		return true, nil
	}
	g.latch(ctx, causeRealm, boot, armed)
	return true, nil
}

// latch records the blank start with one ERROR. A failed write still reads
// blank, and the ERROR carries err; the next reading writes it again.
func (g *Guard) latch(ctx context.Context, cause, boot, armed string) {
	attrs := []any{"event", "identity.blank", "cause", cause, "boot_id", boot, "armed_boot_id", armed}
	if err := g.m.d.Settings.Set(ctx, KeyBlankBootID, boot); err != nil {
		attrs = append(attrs, "err", err.Error())
	}
	g.log.ErrorContext(ctx, "Sign-in's data is missing on a cluster that has accounts, so sign-in is closed until it is restored.", attrs...)
}
