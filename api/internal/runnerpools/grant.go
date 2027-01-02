package runnerpools

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/apps"
	"github.com/geekdojo/rasputin-control-plane/api/internal/catalogsync"
)

// The grant's refusals. Check wraps each in a *GrantRefusal that carries the
// sentence the owner and the coordinator read.
var (
	// ErrNotRunnerPool: the app's compose is not a recorded runner-pool
	// version of its own tile.
	ErrNotRunnerPool = errors.New("runnerpools: the app is not a recorded runner-pool version")
	// ErrRecordPending: the app's version is one whose record a catalog could
	// not save yet.
	ErrRecordPending = errors.New("runnerpools: the app's runner-pool record is not saved yet")
)

// The grant's reason sentences.
const (
	reasonNotCatalog        = "This app was not installed from the App catalog, so it cannot run a runner pool."
	reasonNotCatalogCompose = "This app's compose did not come from the App catalog, so it cannot run a runner pool."
	// reasonNotRecorded is the answer for a catalog app whose compose matches
	// no recorded version (plan §1e).
	reasonNotRecorded = "This app's compose is not a runner-pool version this control plane has recorded from a signed catalog. Upgrade it from the App catalog to use its runner pool."
	// reasonPendingFormat names the version and the three facts that save the
	// record again, and says when the pool turns on (F-1228-28).
	reasonPendingFormat = "This control plane could not save the record that this app's version (catalog v%d) came from a signed runner-pool tile, so its runner pool is off until that record is saved. It is saved again when the control plane restarts, when a newer catalog is put into effect, or when you deploy this app. Once the record is saved, the pool turns on at this app's next deploy."
)

// GrantRefusal is a refused Check: Err is ErrNotRunnerPool or
// ErrRecordPending, and Reason the sentence a person reads.
type GrantRefusal struct {
	Err    error
	Reason string
}

func (r *GrantRefusal) Error() string { return r.Err.Error() + ": " + r.Reason }

func (r *GrantRefusal) Unwrap() error { return r.Err }

// BindingReader reads the recorded versions (*Store).
type BindingReader interface {
	Binding(ctx context.Context, tileID, hash string) (Binding, bool, error)
	TileRecorded(ctx context.Context, tileID string) (bool, error)
}

// GrantDeps is everything a Grant needs. Pending is the catalog store's
// pending runner-pool versions of a tile (catalogsync.Store.PendingVersions).
type GrantDeps struct {
	Bindings BindingReader
	Pending  func(tileID string) []catalogsync.RunnerPoolVersion
	Log      *slog.Logger
}

// Grant answers whether an app is a runner-pool coordinator: whether its
// compose is a runner-pool version of its own catalog tile that this control
// plane recorded when a signed catalog went into effect. It only reads, and
// never reads the current catalog: a version stays granted after the
// catalog publishes a newer tile, drops the tile, or makes it preview
// (Bryce, 2026-12-31, on F-1228-14: "agreed on "B without the withdrawal
// list"").
type Grant struct {
	d GrantDeps
	// bound is grantBound; a test shortens it.
	bound time.Duration
}

// grantBound bounds the one read of Granted and of Held.
const grantBound = 5 * time.Second

// NewGrant refuses a GrantDeps with a nil field.
func NewGrant(d GrantDeps) (*Grant, error) {
	if d.Bindings == nil || d.Pending == nil || d.Log == nil {
		return nil, errors.New("runnerpools: NewGrant: Bindings, Pending and Log are required")
	}
	return &Grant{d: d, bound: grantBound}, nil
}

// Check is app's recorded Binding, or a *GrantRefusal: a custom app, an app
// whose compose did not come from the catalog, a version whose record is
// pending (ErrRecordPending), or any other compose (ErrNotRunnerPool). A
// store error is returned as is, logged at ERROR, and grants nothing.
func (g *Grant) Check(ctx context.Context, app *apps.App) (Binding, error) {
	if app == nil || app.SourceTile == "" {
		return Binding{}, &GrantRefusal{Err: ErrNotRunnerPool, Reason: reasonNotCatalog}
	}
	if app.ComposeCatalogVersion == 0 {
		return Binding{}, &GrantRefusal{Err: ErrNotRunnerPool, Reason: reasonNotCatalogCompose}
	}
	b, ok, err := g.d.Bindings.Binding(ctx, app.SourceTile, app.ComposeSHA256)
	if err != nil {
		g.d.Log.LogAttrs(ctx, slog.LevelError, "runner-pool grant could not be checked; the app is not granted",
			slog.String("component", "runnerpools"),
			slog.String("event", "runnerpools.grant_failed"),
			slog.String("app_id", app.ID),
			slog.String("tile_id", app.SourceTile),
			slog.String("err", err.Error()))
		return Binding{}, fmt.Errorf("runnerpools: check the grant of %s: %w", app.ID, err)
	}
	if ok {
		return b, nil
	}
	for _, v := range g.d.Pending(app.SourceTile) {
		if apps.ComposeHash(v.Compose) == app.ComposeSHA256 {
			return Binding{}, &GrantRefusal{Err: ErrRecordPending, Reason: fmt.Sprintf(reasonPendingFormat, v.CatalogVersion)}
		}
	}
	return Binding{}, &GrantRefusal{Err: ErrNotRunnerPool, Reason: reasonNotRecorded}
}

// Granted reports whether Check grants app, under a bound of its own. It
// fails closed: a refusal or a store error is not granted. It satisfies
// ghapp.Grants and the app identity's grant predicate.
func (g *Grant) Granted(app *apps.App) bool {
	ctx, cancel := context.WithTimeout(context.Background(), g.bound)
	defer cancel()
	_, err := g.Check(ctx, app)
	return err == nil
}

// GrantsTile reports whether tileID is a runner-pool tile: whether this
// control plane recorded any runner-pool version of it from a signed
// catalog. It is what the tile's setup needs to discover a GitHub App before
// any app of it exists (geekdojo/geekdojo-brain#1233); each app is still
// granted by Granted. It fails closed, under a bound of its own: a store
// error or the bound running out logs one ERROR and is not granted, and the
// error is returned so the setup says the check failed rather than that the
// tile is not recorded. It satisfies ghapp.Grants.
func (g *Grant) GrantsTile(tileID string) (bool, error) {
	if tileID == "" {
		return false, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), g.bound)
	defer cancel()
	ok, err := g.d.Bindings.TileRecorded(ctx, tileID)
	if err != nil {
		g.d.Log.LogAttrs(ctx, slog.LevelError, "runner-pool tile grant could not be checked; the tile is not granted",
			slog.String("component", "runnerpools"),
			slog.String("event", "runnerpools.tile_grant_failed"),
			slog.String("tile_id", tileID),
			slog.String("err", err.Error()))
		return false, fmt.Errorf("runnerpools: check the tile grant of %s: %w", tileID, err)
	}
	return ok, nil
}

// Held reports whether the runner pool could ever have given app a relay
// socket: app is a catalog app whose tile has any recorded runner-pool
// version. It ignores the app's current compose and the current catalog, so
// an app whose grant was lost after its socket was issued is still held, and
// its delete removes the socket. It never grants anything: it is the app
// identity's held predicate, read only by the delete saga.
//
// It fails towards removal, under a bound of its own: a store error logs one
// WARN and is held, because a wrong false leaves a key on the node and a
// wrong true costs one idempotent remove.
func (g *Grant) Held(app *apps.App) bool {
	if app == nil || app.SourceTile == "" {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), g.bound)
	defer cancel()
	ok, err := g.d.Bindings.TileRecorded(ctx, app.SourceTile)
	if err != nil {
		g.d.Log.LogAttrs(ctx, slog.LevelWarn, "runner-pool records could not be read; the app's relay socket is removed anyway",
			slog.String("component", "runnerpools"),
			slog.String("event", "runnerpools.held_check_failed"),
			slog.String("app_id", app.ID),
			slog.String("tile_id", app.SourceTile),
			slog.String("err", err.Error()))
		return true
	}
	return ok
}
