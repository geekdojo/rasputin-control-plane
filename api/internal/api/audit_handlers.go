package api

import (
	"context"
	"log/slog"
	"net/http"
	"strconv"

	"github.com/geekdojo/rasputin-control-plane/api/internal/audit"
	"github.com/geekdojo/rasputin-control-plane/api/internal/auth"
)

// The audit record's two read routes (geekdojo/geekdojo-brain#322;
// audit-record.md §4.5, §6): GET /api/audit-records under iam reads every
// record, and GET /api/me/audit-records under self reads the caller's own.
// The Recorder narrows each read itself; these handlers parse the query and
// add the names.

// AuditReader reads one page of the audit record for a reader
// (*audit.Recorder).
type AuditReader interface {
	List(ctx context.Context, rd audit.Reader, q audit.Query) (audit.Page, error)
}

// defaultAuditLimit is a page's size when the query names none.
const defaultAuditLimit = 50

// codeAuditQueryInvalid: the history query carried a parameter or value
// the read routes do not take.
const (
	codeAuditQueryInvalid = "audit_query_invalid"
	msgAuditQueryInvalid  = "The history can be asked for only with a limit from 1 to 200, a positive before, a targetKind together with its targetId, and view=sessions."
)

// auditEntry is one record as the read routes answer it: the record, and the
// actor's and subject's names resolved now, never stored (AR §3).
type auditEntry struct {
	audit.Entry
	ActorName      string `json:"actorName,omitempty"`
	ActorRemoved   bool   `json:"actorRemoved,omitempty"`
	SubjectName    string `json:"subjectName,omitempty"`
	SubjectRemoved bool   `json:"subjectRemoved,omitempty"`
}

// auditPage is one page as the read routes answer it.
type auditPage struct {
	Records []auditEntry `json:"records"`
	Next    int64        `json:"next,omitempty"`
}

// GET /api/audit-records?limit=&before=&targetKind=&targetId=&view=sessions
func (s *Server) handleAuditRecords(w http.ResponseWriter, r *http.Request) {
	s.serveAudit(w, r, false)
}

// GET /api/me/audit-records?limit=&before=&targetKind=&targetId=&view=sessions
func (s *Server) handleMyAuditRecords(w http.ResponseWriter, r *http.Request) {
	s.serveAudit(w, r, true)
}

// serveAudit answers one page for the caller, own for the self route. Any
// query parameter but one limit and one before, or a value out of range, is
// 400 (SEC-INPUT). A store error is 503 audit_unavailable under one ERROR
// record; a directory that cannot be read leaves the names out under one WARN.
func (s *Server) serveAudit(w http.ResponseWriter, r *http.Request, own bool) {
	q, ok := parseAuditQuery(r)
	if !ok {
		s.writeCodedError(w, r, http.StatusBadRequest, codeAuditQueryInvalid, msgAuditQueryInvalid)
		return
	}
	rd := audit.Reader{Own: own}
	if p, ok := auth.PrincipalFrom(r.Context()); ok {
		rd.Caps, rd.Account = p.Capabilities(), p.Sub
	}
	page, err := s.history.List(r.Context(), rd, q)
	if err != nil {
		id := s.correlationID(r)
		s.log.LogAttrs(r.Context(), slog.LevelError, "api: the audit record could not be read",
			slog.String("correlation_id", id), slog.String("err", err.Error()))
		writeCodedBody(w, http.StatusServiceUnavailable, codeAuditUnavailable, msgAuditReadUnavailable, id)
		return
	}
	names, known := s.auditNames(r)
	out := auditPage{Records: make([]auditEntry, 0, len(page.Records)), Next: page.Next}
	for _, e := range page.Records {
		ae := auditEntry{Entry: e}
		ae.ActorName, ae.ActorRemoved = nameOf(e.Actor, names, known)
		ae.SubjectName, ae.SubjectRemoved = nameOf(e.Subject, names, known)
		out.Records = append(out.Records, ae)
	}
	writeJSON(w, http.StatusOK, out)
}

// parseAuditQuery is the query's limit (default 50, 1 to 200), before (a
// positive seq), target (targetKind with targetId, each non-empty and within
// the record's bounds) and view (sessions only: the session-event classes,
// geekdojo/geekdojo-brain#323), or false for anything else.
func parseAuditQuery(r *http.Request) (audit.Query, bool) {
	q := audit.Query{Limit: defaultAuditLimit}
	for k, vs := range r.URL.Query() {
		if len(vs) != 1 {
			return q, false
		}
		v := vs[0]
		switch k {
		case "view":
			if v != "sessions" {
				return q, false
			}
			q.Sessions = true
		case "limit", "before":
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil || n <= 0 {
				return q, false
			}
			if k == "before" {
				q.Before = n
			} else if n > audit.MaxLimit {
				return q, false
			} else {
				q.Limit = int(n)
			}
		case "targetKind":
			if v == "" || len(v) > audit.MaxTargetKind {
				return q, false
			}
			q.TargetKind = v
		case "targetId":
			if v == "" || len(v) > audit.MaxTargetID {
				return q, false
			}
			q.TargetID = v
		default:
			return q, false
		}
	}
	if (q.TargetKind == "") != (q.TargetID == "") {
		return q, false
	}
	return q, true
}

// auditNames is every account's name by id, and whether the directory was
// read. No directory (a control plane without the sign-in service) is not
// read and logs nothing; one that fails is logged at WARN.
func (s *Server) auditNames(r *http.Request) (map[string]string, bool) {
	if s.accountsDirectory == nil {
		return nil, false
	}
	rows, err := s.accountsDirectory.List(r.Context())
	if err != nil {
		s.log.LogAttrs(r.Context(), slog.LevelWarn, "api: audit record names left out: the account directory could not be read",
			slog.String("correlation_id", s.correlationID(r)), slog.String("err", err.Error()))
		return nil, false
	}
	names := make(map[string]string, len(rows))
	for _, p := range rows {
		n := p.DisplayName
		if n == "" {
			n = p.Username
		}
		names[p.ID] = n
	}
	return names, true
}

// nameOf is id's name, and whether id is an account the directory no longer
// holds. system, break-glass and the empty actor are never removed.
func nameOf(id string, names map[string]string, known bool) (string, bool) {
	if !known || id == "" || id == audit.ActorSystem || id == audit.ActorBreakGlass {
		return "", false
	}
	n, ok := names[id]
	return n, !ok
}
