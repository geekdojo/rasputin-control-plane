package audit

// schema is audit_records (AR §3). seq orders insertion and is never reused
// (AUTOINCREMENT), so a trim's id built from it is unique. The trim is the only
// delete, and nothing updates a row. detail is bounded here as a backstop to
// the Recorder's own 1 KiB check.
const schema = `
CREATE TABLE IF NOT EXISTS audit_records (
    seq          INTEGER PRIMARY KEY AUTOINCREMENT,
    id           TEXT    NOT NULL UNIQUE,
    at           INTEGER NOT NULL,
    class        TEXT    NOT NULL,
    outcome      TEXT    NOT NULL,
    actor        TEXT    NOT NULL DEFAULT '',
    via          TEXT    NOT NULL DEFAULT '',
    grant_id     TEXT    NOT NULL DEFAULT '',
    subject      TEXT    NOT NULL DEFAULT '',
    target_kind  TEXT    NOT NULL DEFAULT '',
    target_id    TEXT    NOT NULL DEFAULT '',
    action       TEXT    NOT NULL DEFAULT '',
    ref          TEXT    NOT NULL DEFAULT '',
    source       TEXT    NOT NULL DEFAULT '',
    source_class TEXT    NOT NULL DEFAULT '',
    budget       TEXT    NOT NULL CHECK (budget IN ('actions', 'personal')),
    detail       TEXT    NOT NULL DEFAULT '' CHECK (length(detail) <= 1024)
);
CREATE INDEX IF NOT EXISTS idx_audit_records_budget  ON audit_records(budget, seq);
CREATE INDEX IF NOT EXISTS idx_audit_records_actor   ON audit_records(actor, seq);
CREATE INDEX IF NOT EXISTS idx_audit_records_subject ON audit_records(subject, seq);
CREATE INDEX IF NOT EXISTS idx_audit_records_target  ON audit_records(target_kind, target_id, seq);
CREATE INDEX IF NOT EXISTS idx_audit_records_ref     ON audit_records(ref, seq);
`
