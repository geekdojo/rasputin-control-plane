package audit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

// maxDetail is a record's detail bound (AR §3, §7).
const maxDetail = 1024

// The text columns' bounds, in bytes (F-322-01). A value past its bound is
// cut at a UTF-8 boundary, never refused: a refusal record exists to record
// exactly the input that was refused.
const (
	maxID         = 160
	maxAction     = 96
	maxActor      = 64
	maxSubject    = 64
	maxTargetKind = 32
	maxTargetID   = 96
	maxRef        = 64
	maxVia        = 64
)

// The source classes (AR §3).
const (
	SourceControlPlane = "control-plane"
	SourcePrivate      = "private"
	SourceHome         = "home"
)

// Caps are the two budgets' caps and how many of a budget's oldest records
// one trim removes.
type Caps struct {
	Actions  int
	Personal int
	TrimSize int
}

// DefaultCaps are AR §9's: 100,000 actions, 50,000 personal, trimmed 1,000
// at a time.
var DefaultCaps = Caps{Actions: 100_000, Personal: 50_000, TrimSize: 1_000}

// recordStore is the Store's slice the Recorder calls. *Store satisfies it.
type recordStore interface {
	Insert(ctx context.Context, r Row) (bool, string, error)
	Counts(ctx context.Context) (map[string]int, error)
	TrimOldest(ctx context.Context, budget string, n int, build func(Trimmed) Row) (Trimmed, error)
	Query(ctx context.Context, f Filter, before int64, limit int) ([]Row, error)
	Started(ctx context.Context, ref string) (actor, budget string, ok bool, err error)
}

// RecorderDeps are a Recorder's collaborators. NewRecorder refuses a nil one
// and caps that are not positive.
type RecorderDeps struct {
	Store recordStore
	Now   func() time.Time
	Log   *slog.Logger
	// Tailnet is the private network's address ranges (mesh.TailnetPrefixes).
	Tailnet func() []netip.Prefix
	Caps    Caps
}

// Recorder is the audit record's business service (AR §4.1).
type Recorder struct {
	d RecorderDeps

	// mu serialises writes, so a budget's count and its trim agree: exactly
	// one trim runs per crossing of a cap. SQLite has one writer anyway.
	mu sync.Mutex
	// counts is each budget's row count, loaded from the store by the first
	// write and kept by every write after it; nil until loaded. The Recorder
	// is the only writer, and a restore restarts the process.
	counts map[string]int
	// classes counts the records this process inserted, per class: the
	// history metric (obs.MetricIdentityHistoryEvents).
	classes map[Class]uint64
}

// NewRecorder checks d. It does no I/O.
func NewRecorder(d RecorderDeps) (*Recorder, error) {
	switch {
	case d.Store == nil:
		return nil, errors.New("audit: NewRecorder: the store is nil")
	case d.Now == nil:
		return nil, errors.New("audit: NewRecorder: the clock is nil")
	case d.Log == nil:
		return nil, errors.New("audit: NewRecorder: the logger is nil")
	case d.Tailnet == nil:
		return nil, errors.New("audit: NewRecorder: the tailnet ranges are nil")
	case d.Caps.Actions <= 0 || d.Caps.Personal <= 0 || d.Caps.TrimSize <= 0:
		return nil, errors.New("audit: NewRecorder: the caps must be positive")
	}
	return &Recorder{d: d, classes: map[Class]uint64{}}, nil
}

// Record validates, bounds and writes rec, then trims its budget when the
// write took it past its cap. It returns an error wrapping ErrInvalid for a
// record it refuses as built, and one wrapping ErrUnavailable when it cannot
// write; each is logged once, at ERROR, with the record's ref, class, action
// and outcome and never an address or a name. A duplicate id, or an outcome
// whose started record is absent, writes nothing and returns nil.
func (r *Recorder) Record(ctx context.Context, rec Record) error {
	row, err := r.build(rec)
	if err != nil {
		r.logFailure(ctx, rec, err)
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.counts == nil {
		counts, err := r.d.Store.Counts(ctx)
		if err != nil {
			err = fmt.Errorf("%w: %w", ErrUnavailable, err)
			r.logFailure(ctx, rec, err)
			return err
		}
		r.counts = counts
	}
	if rec.Join != "" {
		actor, budget, ok, err := r.d.Store.Started(ctx, rec.Join)
		if err != nil {
			err = fmt.Errorf("%w: %w", ErrUnavailable, err)
			r.logFailure(ctx, rec, err)
			return err
		}
		if ok {
			row.Actor, row.Budget = actor, budget
		}
	}
	inserted, budget, err := r.d.Store.Insert(ctx, row)
	if err != nil {
		err = fmt.Errorf("%w: %w", ErrUnavailable, err)
		r.logFailure(ctx, rec, err)
		return err
	}
	if !inserted {
		return nil
	}
	r.counts[budget]++
	r.classes[rec.Class]++
	if r.counts[budget] > r.capOf(budget) {
		r.trim(ctx, budget)
	}
	return nil
}

// build turns rec into its row: validated, bounded, stamped, its source
// classified and its budget chosen.
func (r *Recorder) build(rec Record) (Row, error) {
	if !knownClass(rec.Class) {
		return Row{}, fmt.Errorf("%w: unknown class %q", ErrInvalid, cut(string(rec.Class), maxAction))
	}
	if !outcomes[rec.Outcome] {
		return Row{}, fmt.Errorf("%w: unknown outcome %q", ErrInvalid, cut(string(rec.Outcome), maxAction))
	}
	if rec.ID == "" {
		return Row{}, fmt.Errorf("%w: the record has no id", ErrInvalid)
	}
	detail, err := encodeDetail(rec.Detail)
	if err != nil {
		return Row{}, err
	}
	at := rec.At
	if at.IsZero() {
		at = r.d.Now()
	}
	row := Row{
		ID: cut(rec.ID, maxID), At: at.UnixMilli(), Class: string(rec.Class), Outcome: string(rec.Outcome),
		Actor: cut(rec.Actor, maxActor), Via: cut(rec.Via, maxVia), Subject: cut(rec.Subject, maxSubject),
		TargetKind: cut(rec.TargetKind, maxTargetKind), TargetID: cut(rec.TargetID, maxTargetID),
		Action: cut(rec.Action, maxAction), Ref: cut(rec.Ref, maxRef), Detail: detail,
		Budget: budgetOf(rec), Follows: cut(rec.Follows, maxID),
	}
	if rec.Source.IsValid() {
		src := rec.Source.Unmap()
		row.Source, row.SourceClass = src.String(), r.sourceClass(src)
	}
	return row, nil
}

// encodeDetail is d as JSON: "" for none, and ErrInvalid for one that can
// carry a secret.Value or encodes past 1 KiB.
func encodeDetail(d Detail) (string, error) {
	if d == nil {
		return "", nil
	}
	if secret.Contains(d) {
		return "", fmt.Errorf("%w: a detail cannot carry a secret.Value", ErrInvalid)
	}
	b, err := json.Marshal(d)
	if err != nil {
		return "", fmt.Errorf("%w: encode the detail: %w", ErrInvalid, err)
	}
	if len(b) > maxDetail {
		return "", fmt.Errorf("%w: the detail is %d bytes, over %d", ErrInvalid, len(b), maxDetail)
	}
	return string(b), nil
}

// budgetOf is AR §9's rule, as amended by F-322-08: an audit-trimmed record
// goes to the budget it trimmed; role-effective, role-definition, restored
// and break-glass records other than a refusal go to actions; a refusal, or
// an action that passed under no capability or self, goes to personal;
// anything else to actions. An outcome that follows its started record takes
// that record's budget in the store, whatever this returns.
func budgetOf(rec Record) string {
	switch {
	case rec.Class == ClassTrimmed:
		if td, ok := rec.Detail.(TrimDetail); ok && td.Budget == BudgetPersonal {
			return BudgetPersonal
		}
		return BudgetActions
	case rec.Outcome == OutcomeRefused:
		return BudgetPersonal
	case rec.Class == ClassRoleEffective, rec.Class == ClassRoleDefinition, rec.Class == ClassRestored, rec.Class == ClassBreakGlass:
		return BudgetActions
	case rec.Capability == "" || rec.Capability == CapabilitySelf:
		return BudgetPersonal
	}
	return BudgetActions
}

// sourceClass is control-plane for a loopback address, private for one in
// the tailnet's ranges, and home for anything else. a is already unmapped,
// so a 4-in-6 tailnet address is private (F-322-07).
func (r *Recorder) sourceClass(a netip.Addr) string {
	if a.IsLoopback() {
		return SourceControlPlane
	}
	for _, p := range r.d.Tailnet() {
		if p.Contains(a) {
			return SourcePrivate
		}
	}
	return SourceHome
}

func (r *Recorder) capOf(budget string) int {
	if budget == BudgetPersonal {
		return r.d.Caps.Personal
	}
	return r.d.Caps.Actions
}

// trim removes budget's oldest records and writes the audit-trimmed record
// into the same budget (F-322-08). The caller holds mu. A trim that fails is
// logged and leaves the counts as they were; the next insert past the cap
// tries again.
func (r *Recorder) trim(ctx context.Context, budget string) {
	t, err := r.d.Store.TrimOldest(ctx, budget, r.d.Caps.TrimSize, func(t Trimmed) Row {
		detail, _ := json.Marshal(TrimDetail{Budget: budget, Removed: t.Removed, From: t.From.UnixMilli(), To: t.To.UnixMilli()})
		return Row{
			ID: "trim:" + budget + ":" + strconv.FormatInt(t.ToSeq, 10), At: r.d.Now().UnixMilli(),
			Class: string(ClassTrimmed), Outcome: string(OutcomeSucceeded), Actor: ActorSystem,
			Action: "audit.trim", Budget: budget, Detail: string(detail),
		}
	})
	if err != nil {
		r.d.Log.LogAttrs(ctx, slog.LevelError, "audit: trim failed",
			slog.String("budget", budget), slog.String("err", err.Error()))
		return
	}
	if t.Removed == 0 {
		return
	}
	r.counts[budget] += 1 - t.Removed
	r.classes[ClassTrimmed]++
	r.d.Log.LogAttrs(ctx, slog.LevelInfo, "audit: budget trimmed",
		slog.String("budget", budget), slog.Int("removed", t.Removed), slog.Time("oldest_kept", t.OldestKept))
}

// logFailure is the one ERROR record of a write that failed. It carries the
// ref, class, action and outcome, never the actor, subject or source.
func (r *Recorder) logFailure(ctx context.Context, rec Record, err error) {
	r.d.Log.LogAttrs(ctx, slog.LevelError, "audit: record not written",
		slog.String("ref", OneLine(cut(rec.Ref, maxRef))), slog.String("class", OneLine(cut(string(rec.Class), maxAction))),
		slog.String("action", OneLine(cut(rec.Action, maxAction))), slog.String("outcome", OneLine(cut(string(rec.Outcome), maxAction))),
		slog.String("err", OneLine(err.Error())))
}

// OneLine is v with its line breaks removed, so a logged value cannot forge a
// log line, whatever handler writes it. Log sites whose values a requester can
// shape pass them through it (CodeQL go/log-injection), as busauth's oneLine
// does.
func OneLine(v string) string {
	return strings.ReplaceAll(strings.ReplaceAll(v, "\n", ""), "\r", "")
}

// ClassCount is how many records of Class this process has inserted.
type ClassCount struct {
	Class Class
	Count uint64
}

// ClassCounts is one count per fixed class, in Classes' order.
func (r *Recorder) ClassCounts() []ClassCount {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]ClassCount, 0, len(Classes))
	for _, c := range Classes {
		out = append(out, ClassCount{Class: c, Count: r.classes[c]})
	}
	return out
}

// Reader is who reads the record: their capabilities, their account id, and
// whether the read is of their own records only (GET /api/me/audit-records).
type Reader struct {
	Caps    authz.Set
	Account string
	Own     bool
}

// Query is one page's bounds: rows with seq below Before (0 is the newest),
// at most Limit of them, with TargetKind set, only the rows whose target is
// TargetKind and TargetID, and with Sessions, only the rows of the
// SessionClasses (the activity view, geekdojo/geekdojo-brain#323).
type Query struct {
	Before     int64
	Limit      int
	TargetKind string
	TargetID   string
	Sessions   bool
}

// MaxLimit is the most records one page holds.
const MaxLimit = 200

// Entry is one record as a reader sees it.
type Entry struct {
	Seq         int64           `json:"seq"`
	ID          string          `json:"id"`
	At          time.Time       `json:"at"`
	Class       string          `json:"class"`
	Outcome     string          `json:"outcome"`
	Actor       string          `json:"actor"`
	Via         string          `json:"via,omitempty"`
	GrantID     string          `json:"grantId,omitempty"`
	Subject     string          `json:"subject,omitempty"`
	TargetKind  string          `json:"targetKind,omitempty"`
	TargetID    string          `json:"targetId,omitempty"`
	Action      string          `json:"action,omitempty"`
	Ref         string          `json:"ref,omitempty"`
	Source      string          `json:"source,omitempty"`
	SourceClass string          `json:"sourceClass,omitempty"`
	Budget      string          `json:"budget"`
	Detail      json.RawMessage `json:"detail,omitempty"`
}

// Page is one page of entries, newest first. Next is the Before of the page
// after it, or 0 when this is the last.
type Page struct {
	Records []Entry `json:"records"`
	Next    int64   `json:"next,omitempty"`
}

// List is AR §4.5's read, narrowed here and failing closed: a reader holding
// audit.read who did not ask for their own gets every record; a reader with
// an account who holds me.read, or asked for their own, gets the records where
// they are the actor or the subject; anyone else gets an empty page. In the
// narrowed read, a record whose actor is not the reader carries no source
// and no source class (F-322-04): a person is never shown the address of the
// administrator who acted on them. A store error wraps ErrUnavailable.
// The operations List reads (geekdojo/geekdojo-brain#1285).
var (
	opAuditRead = authz.OperationNamed("audit.read")
	opMeRead    = authz.OperationNamed("me.read")
)

func (r *Recorder) List(ctx context.Context, rd Reader, q Query) (Page, error) {
	var f Filter
	switch {
	case !rd.Own && rd.Caps.HasOp(opAuditRead):
		f.All = true
	case rd.Account != "" && (rd.Own || rd.Caps.HasOp(opMeRead)):
		f.Account = rd.Account
	default:
		return Page{Records: []Entry{}}, nil
	}
	f.TargetKind, f.TargetID = q.TargetKind, q.TargetID
	if q.Sessions {
		f.Classes = sessionClassNames()
	}
	limit := q.Limit
	if limit <= 0 || limit > MaxLimit {
		limit = MaxLimit
	}
	rows, err := r.d.Store.Query(ctx, f, q.Before, limit)
	if err != nil {
		return Page{}, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	p := Page{Records: make([]Entry, 0, len(rows))}
	for _, row := range rows {
		e := Entry{
			Seq: row.Seq, ID: row.ID, At: time.UnixMilli(row.At).UTC(), Class: row.Class, Outcome: row.Outcome,
			Actor: row.Actor, Via: row.Via, GrantID: row.GrantID, Subject: row.Subject, TargetKind: row.TargetKind,
			TargetID: row.TargetID, Action: row.Action, Ref: row.Ref, Source: row.Source, SourceClass: row.SourceClass,
			Budget: row.Budget,
		}
		if row.Detail != "" {
			e.Detail = json.RawMessage(row.Detail)
		}
		if !f.All && row.Actor != rd.Account {
			e.Source, e.SourceClass = "", ""
		}
		p.Records = append(p.Records, e)
	}
	if len(rows) == limit {
		p.Next = rows[len(rows)-1].Seq
	}
	return p, nil
}

func knownClass(c Class) bool {
	for _, k := range Classes {
		if k == c {
			return true
		}
	}
	return false
}

// cut is s bounded to n bytes, cut at a UTF-8 boundary, with any invalid
// UTF-8 replaced first so the result is always valid.
func cut(s string, n int) string {
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "\uFFFD")
	}
	if len(s) <= n {
		return s
	}
	i := n
	for i > 0 && !utf8.RuneStart(s[i]) {
		i--
	}
	return s[:i]
}
