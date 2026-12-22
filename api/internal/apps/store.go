package apps

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strconv"
	"strings"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/dbutil"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/geekdojo/rasputin-control-plane/tileschema"
)

// Store is the SQLite-backed ledger of declared apps.
type Store struct {
	db *sql.DB
}

func OpenStore(ctx context.Context, path string) (*Store, error) {
	db, err := dbutil.Open(ctx, path, schema, "apps")
	if err != nil {
		return nil, err
	}
	applyMigrations(ctx, db)
	if err := backfillComposeHash(ctx, db); err != nil {
		_ = db.Close()
		return nil, err
	}
	return &Store{db: db}, nil
}

// ComposeHash is the hex sha256 of a compose file's exact bytes. It is how an
// installed app and its catalog tile are compared (#409): install copies the
// tile's compose verbatim, so the same bytes mean the same compose, and any
// change to the tile — an image digest, an env var, a comment — is a
// difference the owner gets to look at before taking it. Deliberately not a
// normalized or semantic comparison: deciding which changes "don't count" is a
// judgement, and this is a fact.
func ComposeHash(composeYAML string) string {
	sum := sha256.Sum256([]byte(composeYAML))
	return hex.EncodeToString(sum[:])
}

// backfillComposeHash stamps compose_sha256 on every row that has none — every
// app installed before the column existed. It runs on every open and touches
// only blank rows, so after the first open it finds nothing to do.
//
// Unlike the ALTERs it fails the open. A blank hash is not a harmless default:
// it differs from every tile's hash, so every catalog app would read as having
// an upgrade available that nobody published, and an owner who took it would
// be "upgrading" to whatever the catalog holds today from a state nothing
// recorded.
func backfillComposeHash(ctx context.Context, db *sql.DB) error {
	type pending struct{ id, hash string }
	// Read everything, and close the cursor, before the first UPDATE: the pool
	// is one connection, so writing while the cursor still holds it would
	// deadlock.
	todo, err := func() ([]pending, error) {
		rows, err := db.QueryContext(ctx, `SELECT id, compose_yaml FROM apps WHERE compose_sha256 = ''`)
		if err != nil {
			return nil, err
		}
		defer func() { _ = rows.Close() }()
		var out []pending
		for rows.Next() {
			var id, compose string
			if err := rows.Scan(&id, &compose); err != nil {
				return nil, err
			}
			out = append(out, pending{id, ComposeHash(compose)})
		}
		return out, rows.Err()
	}()
	if err != nil {
		return fmt.Errorf("apps: backfill compose hash: %w", err)
	}
	for _, p := range todo {
		if _, err := db.ExecContext(ctx, `UPDATE apps SET compose_sha256 = ? WHERE id = ? AND compose_sha256 = ''`, p.hash, p.id); err != nil {
			return fmt.Errorf("apps: backfill compose hash for %s: %w", p.id, err)
		}
	}
	return nil
}

func applyMigrations(ctx context.Context, db *sql.DB) {
	for _, stmt := range migrations {
		if _, err := db.ExecContext(ctx, stmt); err != nil {
			msg := err.Error()
			if strings.Contains(msg, "duplicate column name") ||
				strings.Contains(msg, "already exists") {
				continue // expected: column already present
			}
			log.Printf("apps: migration %q: %v", stmt, err)
		}
	}
}

func (s *Store) Close() error { return s.db.Close() }

func ms(t time.Time) int64     { return t.UnixMilli() }
func fromMs(v int64) time.Time { return time.UnixMilli(v).UTC() }

// Create inserts a new app. It stamps a.ComposeSHA256 from a.ComposeYAML rather
// than trusting the field, so the hash an upgrade check reads is always the
// hash of what was actually stored.
func (s *Store) Create(ctx context.Context, a *App) error {
	a.ComposeSHA256 = ComposeHash(a.ComposeYAML)
	opSecrets, err := encodeOperatorSecrets(a.OperatorSecrets)
	if err != nil {
		return err
	}
	sso, err := encodeSSO(a.SSO)
	if err != nil {
		return err
	}
	var ackAt sql.NullInt64
	ackBy := ""
	if a.BackupAck != nil {
		ackAt = sql.NullInt64{Int64: ms(a.BackupAck.At), Valid: true}
		ackBy = a.BackupAck.By
	}
	_, err = s.db.ExecContext(ctx, `
        INSERT INTO apps (id, name, compose_yaml, target_node, published_port,
                          source_tile, deploy_budget_s, expose_lan, web_tls, last_status, created_at, updated_at,
                          backup_ack_at, backup_ack_by, compose_sha256, compose_catalog_version, privilege_tier,
                          operator_secrets, sso)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		a.ID, a.Name, a.ComposeYAML, a.TargetNode, a.PublishedPort,
		a.SourceTile, a.DeployBudgetSeconds, a.ExposeLAN, a.WebTLS, string(a.LastStatus), ms(a.CreatedAt), ms(a.UpdatedAt),
		ackAt, ackBy, a.ComposeSHA256, a.ComposeCatalogVersion, a.PrivilegeTier, opSecrets, sso)
	return err
}

// There is deliberately no general Update.
//
// There was one, and nothing in the api ever called it — its only callers were
// its own tests. It wrote name, compose_yaml and target_node and silently
// dropped every other column, which is exactly the shape of trap that costs an
// afternoon: a test seeded an app, called Update to set a published port, and
// passed for the wrong reason because the port was never written and the
// assertion happened to hold anyway.
//
// Mutations here are narrow and named for what they do — SetExposeLAN,
// RecordStatus — so a caller cannot accidentally rewrite an installed app's
// compose while flipping one flag, and so a column added later cannot be
// silently forgotten by a method whose name promises to write everything. If an
// edit-app feature lands it should add its own narrow method the same way, as
// the catalog upgrade did (UpgradeCompose, #409).

// SetExposeLAN flips an app's LAN-exposure opt-in in place.
//
// It exists because the grant had no reverse edge (#197): ExposeLAN was set
// once from the create payload and never updated, so withdrawing LAN
// reachability meant DELETING the app — for any tile with volumes, a choice
// between leaving it on the LAN and destroying its data. The default was right
// and the grant path was well built; the asymmetry was the defect.
//
// Deliberately narrow rather than folded into Update: Update rewrites name,
// compose and target node, and an exposure toggle should not be able to touch
// the compose that was signed and installed.
func (s *Store) SetExposeLAN(ctx context.Context, id string, expose bool, now time.Time) error {
	res, err := s.db.ExecContext(ctx, `
        UPDATE apps SET expose_lan = ?, updated_at = ? WHERE id = ?`,
		expose, ms(now), id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// ComposeUpgrade is everything an in-place upgrade writes (#409): the tile's
// compose and the catalog version it came from, plus the three install-time
// fields install copies from the tile and an upgrade must therefore re-copy.
// Nothing else. The app's identity and the owner's choices — ID, Name,
// TargetNode, ExposeLAN, BackupAck — are not in this struct, so UpgradeCompose
// cannot change them: the ULID is the Compose project and the volume
// namespace, and a new one is a reinstall that starts the app empty.
type ComposeUpgrade struct {
	ComposeYAML         string
	CatalogVersion      int
	PublishedPort       int
	WebTLS              bool
	DeployBudgetSeconds int
	// PrivilegeTier is the tile's declared tier, resolved, so the row keeps
	// describing the compose it holds (#522).
	PrivilegeTier string
	// OperatorSecrets are the tile's operator-secret declarations, for the
	// same reason (#780).
	OperatorSecrets []tileschema.OperatorSecret
	// SSO is the tile's sign-in block, for the same reason (#1026).
	SSO *tileschema.SSO
}

// ErrComposeChanged is UpgradeCompose refusing because the installed compose
// is no longer the one the caller read.
var ErrComposeChanged = errors.New("apps: the installed compose changed since it was read")

// UpgradeCompose replaces an installed app's compose with a catalog tile's, in
// place, keeping the one it replaces in previous_compose_yaml — together with
// the catalog version, route and budget that went with it (#411), so the
// previous compose can be re-applied as the whole record it was.
//
// fromHash is the compose_sha256 the caller read, and the write is conditional
// on it. Two upgrades racing, or an upgrade racing any later compose edit,
// would otherwise both succeed and the second would shift the FIRST upgrade's
// compose into previous_compose_yaml — losing the only copy of the compose
// that was actually running before either began. A mismatch is
// ErrComposeChanged; an unknown id is sql.ErrNoRows.
func (s *Store) UpgradeCompose(ctx context.Context, id, fromHash string, up ComposeUpgrade, now time.Time) error {
	opSecrets, err := encodeOperatorSecrets(up.OperatorSecrets)
	if err != nil {
		return err
	}
	sso, err := encodeSSO(up.SSO)
	if err != nil {
		return err
	}
	res, err := s.db.ExecContext(ctx, `
        UPDATE apps SET previous_compose_yaml = compose_yaml,
                        previous_compose_catalog_version = compose_catalog_version,
                        previous_published_port = published_port, previous_web_tls = web_tls,
                        previous_deploy_budget_s = deploy_budget_s,
                        previous_privilege_tier = privilege_tier,
                        previous_operator_secrets = operator_secrets,
                        previous_sso = sso,
                        compose_yaml = ?, compose_sha256 = ?, compose_catalog_version = ?,
                        published_port = ?, web_tls = ?, deploy_budget_s = ?, privilege_tier = ?,
                        operator_secrets = ?, sso = ?, updated_at = ?,
                        sso_off = CASE WHEN sso = '' AND ? <> '' THEN 1 ELSE sso_off END
        WHERE id = ? AND compose_sha256 = ?`,
		up.ComposeYAML, ComposeHash(up.ComposeYAML), up.CatalogVersion,
		up.PublishedPort, up.WebTLS, up.DeployBudgetSeconds, up.PrivilegeTier, opSecrets, sso, ms(now), sso,
		id, fromHash)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n > 0 {
		return nil
	}
	var exists int
	switch err := s.db.QueryRowContext(ctx, `SELECT 1 FROM apps WHERE id = ?`, id).Scan(&exists); {
	case errors.Is(err, sql.ErrNoRows):
		return sql.ErrNoRows
	case err != nil:
		return err
	}
	return ErrComposeChanged
}

// ErrEditCatalogApp is a compose supplied by the owner for an app installed
// from the catalog. The HTTP layer answers it with a 409, so the text is
// written for the owner.
var ErrEditCatalogApp = errors.New(`this app was installed from the catalog, so its compose changes only to its tile's current one ({"source":"catalog"}) or back to one it already ran ({"sha256":…}), never to a compose sent with the request`)

// EditCompose replaces a custom app's compose with one its owner supplied, in
// place (geekdojo/geekdojo-brain#410), keeping the one it replaces in
// previous_compose_yaml with the rest of its record, exactly as UpgradeCompose
// does.
//
// The compose and its hash change, and the web port when webPort is not 0:
// the port the owner declared beside the compose (geekdojo/geekdojo-brain#1089).
// webPort 0 leaves published_port as it is. A custom app's scheme and budget
// were never copied from a tile, so there is nothing to re-copy; they stay as
// they are. The previous record keeps the port as it was beside the compose
// being replaced, so a re-apply restores that port. compose_catalog_version is 0 — the compose came from no
// catalog — whatever it said before. ID, Name, TargetNode, ExposeLAN and
// BackupAck are not written: the ULID is the Compose project and the volume
// namespace.
//
// Conditional twice. fromHash is the compose_sha256 the caller read, as for
// UpgradeCompose. And the row must have no source_tile: a catalog app's
// compose changes only to its tile's or to one it already ran, never to one a
// client sent, and the store refuses that on its own rather than trusting the
// caller to have checked. An unknown id is sql.ErrNoRows, a catalog app is
// ErrEditCatalogApp, a stale hash is ErrComposeChanged.
//
// The compose is not validated here. The api checks only that it publishes
// the web port in effect on loopback (CheckWebPortPublish,
// geekdojo/geekdojo-brain#1091), as at custom create; nothing else in it is
// judged (ADR-0006 D12).
//
// webTLS is the owner's declaration that the app serves HTTPS on its web port
// (geekdojo/geekdojo-brain#1153): nil keeps the stored web_tls, which the
// previous record retains either way.
func (s *Store) EditCompose(ctx context.Context, id, fromHash, composeYAML string, webPort int, webTLS *bool, now time.Time) error {
	res, err := s.db.ExecContext(ctx, `
        UPDATE apps SET previous_compose_yaml = compose_yaml,
                        previous_compose_catalog_version = compose_catalog_version,
                        previous_published_port = published_port, previous_web_tls = web_tls,
                        previous_deploy_budget_s = deploy_budget_s,
                        previous_privilege_tier = privilege_tier,
                        previous_operator_secrets = operator_secrets,
                        previous_sso = sso,
                        compose_yaml = ?, compose_sha256 = ?, compose_catalog_version = 0, privilege_tier = '',
                        published_port = CASE WHEN ? > 0 THEN ? ELSE published_port END,
                        web_tls = COALESCE(?, web_tls),
                        operator_secrets = '', sso = '', updated_at = ?
        WHERE id = ? AND compose_sha256 = ? AND source_tile = ''`,
		composeYAML, ComposeHash(composeYAML), webPort, webPort, webTLS, ms(now), id, fromHash)
	if err != nil {
		return err
	}
	return s.customWriteOutcome(ctx, res, id)
}

// SetCustomWebPort sets a custom app's web port, its web TLS, or both, without
// changing its compose: the port-only or TLS-only edit
// (geekdojo/geekdojo-brain#1089, #1153), an owner declaring a different port
// or HTTPS flag beside the compose the app already runs. port 0 keeps the
// stored port, and a nil webTLS keeps the stored flag. Only published_port,
// web_tls and updated_at change. The previous record is left alone, since the
// compose it was retained beside has not been replaced.
//
// Conditional twice, as EditCompose is: fromHash is the compose_sha256 the
// caller read, and the row must have no source_tile. An unknown id is
// sql.ErrNoRows, a catalog app is ErrEditCatalogApp, a stale hash is
// ErrComposeChanged.
func (s *Store) SetCustomWebPort(ctx context.Context, id, fromHash string, port int, webTLS *bool, now time.Time) error {
	res, err := s.db.ExecContext(ctx, `
        UPDATE apps SET published_port = CASE WHEN ? > 0 THEN ? ELSE published_port END,
                        web_tls = COALESCE(?, web_tls), updated_at = ?
        WHERE id = ? AND compose_sha256 = ? AND source_tile = ''`,
		port, port, webTLS, ms(now), id, fromHash)
	if err != nil {
		return err
	}
	return s.customWriteOutcome(ctx, res, id)
}

// customWriteOutcome is the answer to a write conditional on a custom app's
// compose hash: nil when it landed, else why it did not.
func (s *Store) customWriteOutcome(ctx context.Context, res sql.Result, id string) error {
	if n, _ := res.RowsAffected(); n > 0 {
		return nil
	}
	var tile string
	switch err := s.db.QueryRowContext(ctx, `SELECT source_tile FROM apps WHERE id = ?`, id).Scan(&tile); {
	case errors.Is(err, sql.ErrNoRows):
		return sql.ErrNoRows
	case err != nil:
		return err
	case tile != "":
		return ErrEditCatalogApp
	}
	return ErrComposeChanged
}

// ErrNoPreviousCompose is RevertCompose finding nothing to re-apply: the app's
// compose has never been replaced. The HTTP layer answers it with a 409, so the
// text is written for the owner.
var ErrNoPreviousCompose = errors.New("this app has no previous compose to re-apply: its compose has never been replaced")

// RevertCompose re-applies an app's previous compose to its row: the previous
// record — compose, catalog version, published port, web TLS and deploy budget
// — becomes the installed one, and the record being left is retained as the
// previous, as every compose change retains what it replaced
// (geekdojo/geekdojo-brain#411). SQLite evaluates every right-hand side
// against the row as it was, which is what makes that a single write.
//
// The caller names the compose it is installing (previousYAML), and the write
// only lands if that is still the previous one. That is what keeps a repeated
// re-apply from bouncing: the app.revert saga names its target by hash, so a
// second request for the same compose finds it installed and writes nothing
// (#410).
//
// It is conditional twice, in the style of UpgradeCompose. fromHash is the
// compose_sha256 the caller read, and previousYAML is the previous compose the
// caller read — and pulled. A write that matched only the first could install
// a previous compose some other job put there after the pull, one whose images
// were never fetched. A mismatch is ErrComposeChanged; a row whose previous
// compose is empty is ErrNoPreviousCompose; an unknown id is sql.ErrNoRows.
//
// Status is not written: the push that follows records what the agent reports.
func (s *Store) RevertCompose(ctx context.Context, id, fromHash, previousYAML string, now time.Time) error {
	if previousYAML == "" {
		return ErrNoPreviousCompose
	}
	res, err := s.db.ExecContext(ctx, `
        UPDATE apps SET compose_yaml = previous_compose_yaml, previous_compose_yaml = compose_yaml,
                        compose_sha256 = ?,
                        compose_catalog_version = previous_compose_catalog_version,
                        previous_compose_catalog_version = compose_catalog_version,
                        published_port = previous_published_port, previous_published_port = published_port,
                        web_tls = previous_web_tls, previous_web_tls = web_tls,
                        deploy_budget_s = previous_deploy_budget_s, previous_deploy_budget_s = deploy_budget_s,
                        privilege_tier = previous_privilege_tier, previous_privilege_tier = privilege_tier,
                        operator_secrets = previous_operator_secrets, previous_operator_secrets = operator_secrets,
                        sso = previous_sso, previous_sso = sso,
                        updated_at = ?
        WHERE id = ? AND compose_sha256 = ? AND previous_compose_yaml = ?`,
		ComposeHash(previousYAML), ms(now), id, fromHash, previousYAML)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n > 0 {
		return nil
	}
	var previous string
	switch err := s.db.QueryRowContext(ctx, `SELECT previous_compose_yaml FROM apps WHERE id = ?`, id).Scan(&previous); {
	case errors.Is(err, sql.ErrNoRows):
		return sql.ErrNoRows
	case err != nil:
		return err
	case previous == "":
		return ErrNoPreviousCompose
	}
	return ErrComposeChanged
}

// RecordPrivilegeAck records an owner's consent to a catalog upgrade that
// raises the app's privilege tier (dec 12, #522), replacing any earlier one.
// Nothing installed changes: the upgrade's job reads the record and writes
// the compose.
//
// Conditional on fromHash, the compose_sha256 the caller read, in the style
// of UpgradeCompose: consent given while looking at one installed compose is
// not recorded against a row that has since moved. A mismatch is
// ErrComposeChanged; an unknown id is sql.ErrNoRows.
func (s *Store) RecordPrivilegeAck(ctx context.Context, id, fromHash string, ack PrivilegeAck) error {
	what, err := json.Marshal(ack.What)
	if err != nil {
		return err
	}
	res, err := s.db.ExecContext(ctx, `
        UPDATE apps SET privilege_ack_at = ?, privilege_ack_by = ?, privilege_ack_what = ?
        WHERE id = ? AND compose_sha256 = ?`,
		ms(ack.At), ack.By, string(what), id, fromHash)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n > 0 {
		return nil
	}
	var exists int
	switch err := s.db.QueryRowContext(ctx, `SELECT 1 FROM apps WHERE id = ?`, id).Scan(&exists); {
	case errors.Is(err, sql.ErrNoRows):
		return sql.ErrNoRows
	case err != nil:
		return err
	}
	return ErrComposeChanged
}

// RestoreStatus puts back the status a step displaced when it marked the app
// deploying, and records why (#411).
//
// A pull that fails, or a compose write refused after one, has changed nothing
// on the node: the app is still doing whatever it was doing before the step
// said "deploying". Leaving it "deploying" strands a running app in a
// transitional badge until the reconcile window lapses, and recording "failed"
// says the app broke when it did not. So the status goes back, and detail
// carries the reason the change was not applied.
//
// Only if nothing has recorded a status since: the write is conditional on the
// row still holding deploying at exactly markedAt, the last_status_at the step
// wrote. Anything newer — a stop, a deploy, a sweep — is later news than the
// status being restored, and wins. restored reports whether the write landed.
//
// last_deployed and last_stopped are deliberately untouched, unlike
// RecordStatus: nothing was deployed or stopped.
func (s *Store) RestoreStatus(ctx context.Context, id string, markedAt time.Time, status proto.AppStatus, detail string, now time.Time) (restored bool, err error) {
	res, err := s.db.ExecContext(ctx, `
        UPDATE apps SET last_status = ?, last_detail = ?, last_status_at = ?, updated_at = ?
        WHERE id = ? AND last_status = ? AND last_status_at = ?`,
		string(status), detail, ms(now), ms(now), id, string(proto.AppStatusDeploying), ms(markedAt))
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// RecordStatus persists the agent-reported status for an app. status is the
// new value; detail is an optional human-readable message; deployed/stopped
// timestamps are updated when status transitions into/out of running.
func (s *Store) RecordStatus(ctx context.Context, appID string, status proto.AppStatus, detail string, now time.Time) error {
	cols := []string{"last_status = ?", "last_detail = ?", "last_status_at = ?", "updated_at = ?"}
	args := []any{string(status), detail, ms(now), ms(now)}

	switch status {
	case proto.AppStatusRunning:
		cols = append(cols, "last_deployed = ?")
		args = append(args, ms(now))
	case proto.AppStatusStopped:
		cols = append(cols, "last_stopped = ?")
		args = append(args, ms(now))
	}
	args = append(args, appID)

	q := "UPDATE apps SET " + joinCols(cols) + " WHERE id = ?"
	res, err := s.db.ExecContext(ctx, q, args...)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// NoteStatusDetail sets an app's last_detail without changing its status, and
// only while its last_status is still status: a reason that explains the
// current status (geekdojo/geekdojo-brain#1153, why a running app's HTTPS
// name is not served) must not land on a row that has moved on. It reports
// whether the row was written; an unknown id, or a status that no longer
// matches, is (false, nil). last_status_at is left alone, as the status did
// not change.
func (s *Store) NoteStatusDetail(ctx context.Context, id string, status proto.AppStatus, detail string, now time.Time) (bool, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE apps SET last_detail = ?, updated_at = ? WHERE id = ? AND last_status = ?`,
		detail, ms(now), id, string(status))
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

func joinCols(cols []string) string {
	out := ""
	for i, c := range cols {
		if i > 0 {
			out += ", "
		}
		out += c
	}
	return out
}

func (s *Store) Delete(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM apps WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

func (s *Store) Get(ctx context.Context, id string) (*App, error) {
	row := s.db.QueryRowContext(ctx, `
        SELECT id, name, compose_yaml, target_node, published_port, source_tile, deploy_budget_s, expose_lan, web_tls, last_status, last_detail,
               last_deployed, last_stopped, last_status_at, created_at, updated_at, backup_ack_at, backup_ack_by,
               compose_sha256, compose_catalog_version, previous_compose_yaml,
               previous_compose_catalog_version, previous_published_port, previous_web_tls, previous_deploy_budget_s,
               privilege_tier, previous_privilege_tier, privilege_ack_at, privilege_ack_by, privilege_ack_what,
               operator_secrets, previous_operator_secrets, sso, previous_sso, platform_ca_sha256, sso_off, sso_client_hash, sso_first_exchange
        FROM apps WHERE id = ?`, id)
	return scanApp(row.Scan)
}

func (s *Store) GetByName(ctx context.Context, name string) (*App, error) {
	row := s.db.QueryRowContext(ctx, `
        SELECT id, name, compose_yaml, target_node, published_port, source_tile, deploy_budget_s, expose_lan, web_tls, last_status, last_detail,
               last_deployed, last_stopped, last_status_at, created_at, updated_at, backup_ack_at, backup_ack_by,
               compose_sha256, compose_catalog_version, previous_compose_yaml,
               previous_compose_catalog_version, previous_published_port, previous_web_tls, previous_deploy_budget_s,
               privilege_tier, previous_privilege_tier, privilege_ack_at, privilege_ack_by, privilege_ack_what,
               operator_secrets, previous_operator_secrets, sso, previous_sso, platform_ca_sha256, sso_off, sso_client_hash, sso_first_exchange
        FROM apps WHERE name = ?`, name)
	return scanApp(row.Scan)
}

func (s *Store) List(ctx context.Context) ([]*App, error) {
	rows, err := s.db.QueryContext(ctx, `
        SELECT id, name, compose_yaml, target_node, published_port, source_tile, deploy_budget_s, expose_lan, web_tls, last_status, last_detail,
               last_deployed, last_stopped, last_status_at, created_at, updated_at, backup_ack_at, backup_ack_by,
               compose_sha256, compose_catalog_version, previous_compose_yaml,
               previous_compose_catalog_version, previous_published_port, previous_web_tls, previous_deploy_budget_s,
               privilege_tier, previous_privilege_tier, privilege_ack_at, privilege_ack_by, privilege_ack_what,
               operator_secrets, previous_operator_secrets, sso, previous_sso, platform_ca_sha256, sso_off, sso_client_hash, sso_first_exchange
        FROM apps ORDER BY created_at ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*App
	for rows.Next() {
		a, err := scanApp(rows.Scan)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func scanApp(scan func(...any) error) (*App, error) {
	var (
		a            App
		status       string
		lastDeployed sql.NullInt64
		lastStopped  sql.NullInt64
		lastStatusAt sql.NullInt64
		createdAt    int64
		updatedAt    int64
		ackAt        sql.NullInt64
		ackBy        string
		privAckAt    sql.NullString
		privAckBy    string
		privAckWhat  string
		opSecrets    string
		prevSecrets  string
		sso          string
		prevSSO      string
	)
	if err := scan(&a.ID, &a.Name, &a.ComposeYAML, &a.TargetNode, &a.PublishedPort,
		&a.SourceTile, &a.DeployBudgetSeconds, &a.ExposeLAN, &a.WebTLS, &status, &a.LastDetail, &lastDeployed, &lastStopped, &lastStatusAt,
		&createdAt, &updatedAt, &ackAt, &ackBy,
		&a.ComposeSHA256, &a.ComposeCatalogVersion, &a.PreviousComposeYAML,
		&a.PreviousComposeCatalogVersion, &a.PreviousPublishedPort, &a.PreviousWebTLS, &a.PreviousDeployBudgetSeconds,
		&a.PrivilegeTier, &a.PreviousPrivilegeTier, &privAckAt, &privAckBy, &privAckWhat,
		&opSecrets, &prevSecrets, &sso, &prevSSO, &a.PlatformCAFingerprint, &a.SSOOff, &a.SSOClient, &a.SSOFirstExchange); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	a.LastStatus = proto.AppStatus(status)
	if lastDeployed.Valid {
		t := fromMs(lastDeployed.Int64)
		a.LastDeployed = &t
	}
	if lastStopped.Valid {
		t := fromMs(lastStopped.Int64)
		a.LastStopped = &t
	}
	if lastStatusAt.Valid {
		t := fromMs(lastStatusAt.Int64)
		a.LastStatusAt = &t
	}
	a.CreatedAt = fromMs(createdAt)
	a.UpdatedAt = fromMs(updatedAt)
	if ackAt.Valid {
		a.BackupAck = &BackupAck{At: fromMs(ackAt.Int64), By: ackBy}
	}
	a.PrivilegeAck = readPrivilegeAck(a.ID, privAckAt, privAckBy, privAckWhat)
	var err error
	if a.OperatorSecrets, err = decodeOperatorSecrets(a.ID, "operator_secrets", opSecrets); err != nil {
		return nil, err
	}
	if a.PreviousOperatorSecrets, err = decodeOperatorSecrets(a.ID, "previous_operator_secrets", prevSecrets); err != nil {
		return nil, err
	}
	if a.SSO, err = decodeJSONColumn[*tileschema.SSO](a.ID, "sso", sso); err != nil {
		return nil, err
	}
	if a.PreviousSSO, err = decodeJSONColumn[*tileschema.SSO](a.ID, "previous_sso", prevSSO); err != nil {
		return nil, err
	}
	return &a, nil
}

// SetSSOClient records app id's sign-in client record
// (geekdojo/geekdojo-brain#1027): "", SSOClientPending, SSOClientRemoving or
// the client's hash. An unknown id is sql.ErrNoRows.
func (s *Store) SetSSOClient(ctx context.Context, id, record string) error {
	res, err := s.db.ExecContext(ctx, `UPDATE apps SET sso_client_hash = ? WHERE id = ?`, record, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// SetSSOFirstExchange records whether the app door saw app id's client's
// first successful code exchange (geekdojo/geekdojo-brain#1028). It writes
// only a change: changed is false for a row that already held seen, and for
// an unknown id.
func (s *Store) SetSSOFirstExchange(ctx context.Context, id string, seen bool) (changed bool, err error) {
	res, err := s.db.ExecContext(ctx, `UPDATE apps SET sso_first_exchange = ? WHERE id = ? AND sso_first_exchange <> ?`, seen, id, seen)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

// SetSSOOff records app id's sign-in switch (geekdojo/geekdojo-brain#1027):
// off keeps the app's own login. It writes only while the row's compose is
// still composeHash, the compose the switch was checked against; otherwise,
// or for an unknown id, it is sql.ErrNoRows.
func (s *Store) SetSSOOff(ctx context.Context, id, composeHash string, off bool) error {
	res, err := s.db.ExecContext(ctx, `UPDATE apps SET sso_off = ? WHERE id = ? AND compose_sha256 = ?`, off, id, composeHash)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// RecordPlatformCA records the fingerprint of the cluster CA app id's last
// successful deploy carried, "" when it carried none (#1026). An unknown id is
// sql.ErrNoRows.
func (s *Store) RecordPlatformCA(ctx context.Context, id, fingerprint string) error {
	res, err := s.db.ExecContext(ctx, `UPDATE apps SET platform_ca_sha256 = ? WHERE id = ?`, fingerprint, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// encodeOperatorSecrets is the operator_secrets column for decls: "" for
// none, so a row with nothing declared reads exactly like a row from before
// the column existed, and JSON otherwise.
func encodeOperatorSecrets(decls []tileschema.OperatorSecret) (string, error) {
	return encodeJSONColumn(decls, len(decls) == 0, "operator secrets")
}

// encodeSSO is the sso column for block: "" for none, JSON otherwise (#1026).
func encodeSSO(block *tileschema.SSO) (string, error) {
	return encodeJSONColumn(block, block == nil, "the sso block")
}

// encodeJSONColumn is a JSON column for v: "" when none is set, so a row
// with nothing reads exactly like a row from before the column existed, and
// JSON otherwise. what names v in the error.
func encodeJSONColumn(v any, none bool, what string) (string, error) {
	if none {
		return "", nil
	}
	b, err := json.Marshal(v)
	if err != nil {
		return "", fmt.Errorf("apps: encoding %s: %w", what, err)
	}
	return string(b), nil
}

// decodeOperatorSecrets reads an operator_secrets column (#780).
//
// "" is none: every row from before the column existed, and every app whose
// tile declares nothing. A field this build does not know is IGNORED, not
// refused (ADR-0006 Decision 7): a later release may add one, such as a
// required flag, and a control plane rolled back to this one must still read
// the row, or one app's declarations would fail GET /api/apps for every app.
//
// JSON that does not parse is an error, and the row fails to read, so the
// app cannot be deployed (ERR-CLOSED). Ignoring it would read as "nothing
// declared", and the deploy would then derive the owner's secrets. Only
// encodeOperatorSecrets writes the column, so this is a damaged database.
func decodeOperatorSecrets(appID, column, raw string) ([]tileschema.OperatorSecret, error) {
	return decodeJSONColumn[[]tileschema.OperatorSecret](appID, column, raw)
}

// decodeJSONColumn reads a JSON column written by encodeJSONColumn, under
// decodeOperatorSecrets' rules: "" is none (the zero T), an unknown field is
// ignored, and JSON that does not parse fails the row (ERR-CLOSED).
func decodeJSONColumn[T any](appID, column, raw string) (T, error) {
	var out T
	if raw == "" {
		return out, nil
	}
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		var zero T
		return zero, fmt.Errorf("apps: app %s: the %s column does not decode: %w", appID, column, err)
	}
	return out, nil
}

// readPrivilegeAck turns the three privilege_ack_* columns into the app's
// consent record (#522), never failing the row.
//
// A record this build cannot trust — a timestamp that is not a number, no
// consenting user's name, JSON that does not decode strictly, or a decoded
// record that names no tier it knows or no compose hash — is not "no consent was needed" and not consent to anything.
// It comes back flagged Unreadable, carrying no consent, and the app loads
// with the rest of its row: one bad record must not take GET /api/apps, the
// backup fan-out or the reconcile sweep down with it. It fails closed where
// it matters, in CheckUpgradeConsent, which refuses a raise over it and says
// how to replace it. Only RecordPrivilegeAck writes these columns, from a
// struct, so this is a bad disk or a hand edit, and it is logged.
//
// ackAt is read as text so that even a non-number in the INTEGER column is a
// flagged record rather than a scan error. No timestamp and nothing else set
// is the ordinary "no consent recorded", nil.
func readPrivilegeAck(appID string, ackAt sql.NullString, by, what string) *PrivilegeAck {
	if !ackAt.Valid && by == "" && what == "" {
		return nil
	}
	unreadable := func(why string) *PrivilegeAck {
		log.Printf("apps: app %s: privilege consent record is unreadable (%s); a tier-raising upgrade of it is refused until the owner consents again", appID, why)
		ack := &PrivilegeAck{By: by, Unreadable: true}
		if ms, err := strconv.ParseInt(ackAt.String, 10, 64); err == nil {
			ack.At = fromMs(ms)
		}
		return ack
	}
	// A NULL timestamp beside a by or a what reads as "" here, and fails too.
	at, err := strconv.ParseInt(ackAt.String, 10, 64)
	if err != nil {
		return unreadable("timestamp missing or not a number")
	}
	if by == "" {
		// The writer refuses a consent with no name on it; so does the reader.
		return unreadable("no name")
	}
	var consent PrivilegeConsent
	dec := json.NewDecoder(strings.NewReader(what))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&consent); err != nil || dec.More() {
		return unreadable("does not decode")
	}
	if !tileschema.KnownTier(consent.Tier) || !ValidComposeHash(consent.ComposeSHA256) {
		return unreadable("names no known tier or no compose hash")
	}
	return &PrivilegeAck{At: fromMs(at), By: by, What: consent}
}
