// Package audit is the operator-action audit record (geekdojo/geekdojo-brain#322;
// the design is projects/rasputin/design/identity/audit-record.md, "AR"): one
// append-only table, audit_records, in rasputin.db, so it is backed up and
// restored with the rest of the api's database.
//
// It holds two layers (ARCH-BL):
//
//   - Recorder, the business service: it validates and bounds each record,
//     chooses its budget, inserts it idempotently on its id, trims a budget
//     that passes its cap, and serves the narrowed reads.
//   - Store, the model layer beneath it: insert, count, trim oldest, query.
//
// Every feed declares its own one-method interface, Record(ctx, Record) error,
// and the read routes declare List (ARCH-ISP). *Recorder satisfies them all.
// Nothing but the Recorder calls the Store.
//
// Retention is two size budgets, not a clock (AR §9, ARCH-FACTS): actions
// holds what ran under a capability other than self, and personal holds
// refusals and a person's own changes. A trim's audit-trimmed record goes into
// the budget it trimmed, so a flood of personal records never adds a row to
// actions or removes one from it (Bryce, 2026-12-20, F-322-08).
package audit
