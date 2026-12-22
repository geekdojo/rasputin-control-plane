package audit

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

// Started is the actor and budget of ref's started record: the first record
// whose ref is ref and whose outcome is started (a Job's, under its job id,
// or a recorded route's, under its correlation id). ok is false when ref has
// none. A record that joins ref takes them (Record.Join).
func (s *Store) Started(ctx context.Context, ref string) (actor, budget string, ok bool, err error) {
	err = s.db.QueryRowContext(ctx,
		`SELECT actor, budget FROM audit_records WHERE ref = ? AND outcome = ? ORDER BY seq LIMIT 1`,
		ref, string(OutcomeStarted)).Scan(&actor, &budget)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return "", "", false, nil
	case err != nil:
		return "", "", false, fmt.Errorf("audit: started record of a ref: %w", err)
	}
	return actor, budget, true, nil
}
