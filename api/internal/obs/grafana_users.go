package obs

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"

	"github.com/google/uuid"
	_ "modernc.org/sqlite"
)

// removeNameKeyedGrafanaUsers deletes, from Grafana's own database, every
// person row whose login is not an account subject, with its organisation
// memberships (geekdojo/geekdojo-brain#1003). It returns how many user rows
// and how many membership rows it deleted.
//
// The api tells Grafana who a person is by their subject alone, and every
// subject is a UUID (identity service ids, and the UUIDv5 of a moved account),
// so a non-service-account row keyed by anything else can only be left over:
// the server-administrator `admin` row Grafana created before initial admin
// creation was turned off, the shared `rasputin-operator` fallback, and rows
// keyed by sign-in names from before the api sent subjects. Service accounts
// are kept whatever their login.
//
// The trigger is the stored fact, read on every Start, before compose up.
// When nothing matches (a fresh install, or a database already cleaned)
// nothing is written. It edits only the user and org_user tables: Grafana's
// own delete is a single-table delete and its ids are never reused, so rows
// left in other tables never attach to a new person.
//
// It may run while Grafana is serving from the same database (the upgrade
// path, where Grafana restarts before the supervisor's Start): both Grafana
// releases run SQLite in rollback-journal mode, which locks across
// processes, and the transaction is taken IMMEDIATE so busy_timeout waits out
// Grafana's write lock rather than failing on it. Grafana's journal mode is
// left alone, as carryDatasourceUIDs leaves it.
//
// When it deletes rows it writes one INFO record to logger with the counts
// and the database's file name, never a login; when it deletes nothing, or
// fails, it logs nothing (a failure is the caller's to report). A nil logger
// skips the record: the composition root does not pass one yet.
//
// An error names the step that failed, never a login.
func removeNameKeyedGrafanaUsers(ctx context.Context, logger *slog.Logger, dbPath string) (users, memberships int64, err error) {
	const prefix = "grafana name-keyed users"
	if _, err := os.Stat(dbPath); errors.Is(err, fs.ErrNotExist) {
		return 0, 0, nil // Grafana has never run here: nobody to remove.
	} else if err != nil {
		return 0, 0, fmt.Errorf("%s: stat: %w", prefix, err)
	}
	db, err := sql.Open("sqlite", "file:"+dbPath+"?_pragma=busy_timeout(5000)&_txlock=immediate")
	if err != nil {
		return 0, 0, fmt.Errorf("%s: open: %w", prefix, err)
	}
	defer db.Close()

	var tables int
	if err := db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'user'`).Scan(&tables); err != nil {
		return 0, 0, fmt.Errorf("%s: read schema: %w", prefix, err)
	}
	if tables == 0 {
		return 0, 0, nil // Grafana never got as far as its user table.
	}

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return 0, 0, fmt.Errorf("%s: begin: %w", prefix, err)
	}
	defer func() { _ = tx.Rollback() }() // a no-op once committed

	ids, err := nameKeyedUserIDs(ctx, tx)
	if err != nil {
		return 0, 0, fmt.Errorf("%s: select: %w", prefix, err)
	}
	if len(ids) == 0 {
		return 0, 0, nil
	}
	for _, id := range ids {
		n, err := execCount(ctx, tx, `DELETE FROM org_user WHERE user_id = ?`, id)
		if err != nil {
			return 0, 0, fmt.Errorf("%s: delete memberships: %w", prefix, err)
		}
		memberships += n
		if n, err = execCount(ctx, tx, `DELETE FROM "user" WHERE id = ?`, id); err != nil {
			return 0, 0, fmt.Errorf("%s: delete users: %w", prefix, err)
		}
		users += n
	}
	if err := tx.Commit(); err != nil {
		return 0, 0, fmt.Errorf("%s: commit: %w", prefix, err)
	}
	if logger != nil {
		logger.LogAttrs(ctx, slog.LevelInfo, "obs supervisor: removed Grafana users not keyed by an account id",
			slog.Int64("users", users), slog.Int64("org_memberships", memberships),
			slog.String("db", filepath.Base(dbPath)))
	}
	return users, memberships, nil
}

// execCount runs one statement in tx and returns the rows it changed.
func execCount(ctx context.Context, tx *sql.Tx, query string, args ...any) (int64, error) {
	res, err := tx.ExecContext(ctx, query, args...)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// nameKeyedUserIDs is the id of every person row (not a service account)
// whose login is not a subject.
func nameKeyedUserIDs(ctx context.Context, tx *sql.Tx) ([]int64, error) {
	rows, err := tx.QueryContext(ctx, `SELECT id, login FROM "user" WHERE is_service_account = 0`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		var login string
		if err := rows.Scan(&id, &login); err != nil {
			return nil, err
		}
		if !isSubject(login) {
			ids = append(ids, id)
		}
	}
	return ids, rows.Err()
}

// isSubject reports whether login has an account subject's form: a UUID in
// its 36-character hyphenated text.
func isSubject(login string) bool {
	if len(login) != 36 {
		return false
	}
	_, err := uuid.Parse(login)
	return err == nil
}
