package radius

import (
	"context"
	"database/sql"
	"encoding/hex"
	"fmt"
	"net/netip"
	"strings"
	"time"
)

// The live RADIUS sessions (geekdojo/geekdojo-brain#1046, Identity 9.5),
// recorded from accounting. Every accept carries a Class tag naming the
// level, the account and the certificate's device record; the NAS echoes
// it in accounting (RFC 2865 §5.25), which ties a session to an account
// with no write at accept time. A session is keyed per NAS: one registered
// device can be a range holding several access points, and an
// Acct-Session-Id is unique only per NAS.

// classPrefix starts every Class tag this control plane writes.
const classPrefix = "rasputin:"

// classTag is the Class value an accept carries:
// rasputin:<level>:<accountID>:<recordID>, the record empty on a password
// accept.
func classTag(level Level, accountID, recordID string) string {
	return classPrefix + string(level) + ":" + accountID + ":" + recordID
}

// maxAccountingValue is the longest accounting value read: a RADIUS
// attribute's value is at most 253 bytes (RFC 2865 §5).
const maxAccountingValue = 253

// The Acct-Status-Type values accounting acts on, as FreeRADIUS names them.
const (
	acctStart   = "Start"
	acctInterim = "Interim-Update"
	acctStop    = "Stop"
	acctOn      = "Accounting-On"
	acctOff     = "Accounting-Off"
)

// SessionKey is one session: the device it was registered under, the NAS
// address its accounting came from, and its Acct-Session-Id.
type SessionKey struct {
	Device, NASIP, SessionID string
}

// Session is one recorded live session.
type Session struct {
	SessionKey
	AccountID string
	Level     Level
	// RecordID is the certificate's device record on an EAP-TLS session,
	// "" on a password session.
	RecordID string
	// UserName and Station are the session's User-Name and
	// Calling-Station-Id, "" when the NAS sent none; they go back in the
	// Disconnect-Request and never into a log record.
	UserName, Station string
	Updated           time.Time
	// Unconfirmed is when a Disconnect-Request for it went unconfirmed,
	// zero when none did; Person is whose session it is, as the warning
	// names them.
	Unconfirmed time.Time
	Person      string
}

// MarkedSession is a session whose Disconnect went unconfirmed, with
// its device's name.
type MarkedSession struct {
	Session
	DeviceName string
}

// AccountingRequest is an Accounting-Request as the bridge read it. A
// field that cannot be used is "", and the request then records nothing.
type AccountingRequest struct {
	Device string
	// Status is the Acct-Status-Type's name.
	Status string
	// NASIP is the packet's source address, canonical; "" when it did not
	// parse as IPv4.
	NASIP     string
	SessionID string
	Station   string
	User      string
	// Tagged is a request whose Class is this control plane's well-formed
	// tag; Level, AccountID and RecordID are then its fields.
	Tagged    bool
	Level     Level
	AccountID string
	RecordID  string
}

// ParseAccounting reads an Accounting-Request's fields with get, the form's
// value for a name. It never fails: a value over 253 bytes or holding a
// line break makes the whole request unusable (SEC-INPUT), which records
// nothing and is still answered 204, so the NAS is never pushed into
// retrying a request that can't be used.
func ParseAccounting(device string, get func(string) string) AccountingRequest {
	vals := map[string]string{}
	for _, name := range []string{"status", "session", "station", "user", "class", "src"} {
		v := get(name)
		if !accountingValue(v, name == "class") {
			return AccountingRequest{Device: device}
		}
		vals[name] = v
	}
	req := AccountingRequest{Device: device, Status: vals["status"], SessionID: vals["session"],
		Station: vals["station"], User: vals["user"]}
	if a, err := netip.ParseAddr(vals["src"]); err == nil && a.Unmap().Is4() {
		req.NASIP = a.Unmap().String()
	}
	req.Level, req.AccountID, req.RecordID, req.Tagged = parseClass(vals["class"])
	return req
}

// accountingValue reports whether v is a value to read: one line, and at
// most 253 bytes, or a hex Class of at most 253 bytes once decoded.
func accountingValue(v string, class bool) bool {
	if strings.ContainsAny(v, "\r\n") {
		return false
	}
	limit := maxAccountingValue
	if class {
		limit = len("0x") + 2*maxAccountingValue
	}
	return len(v) <= limit
}

// parseClass reads a Class value: FreeRADIUS writes the octets as 0x<hex>,
// and a value that is not hex is read as it is. ok is false for anything
// but a well-formed tag of this control plane's.
func parseClass(v string) (Level, string, string, bool) {
	raw := v
	if h, found := strings.CutPrefix(v, "0x"); found {
		b, err := hex.DecodeString(h)
		if err != nil {
			return "", "", "", false
		}
		raw = string(b)
	}
	rest, found := strings.CutPrefix(raw, classPrefix)
	if !found || len(raw) > maxAccountingValue {
		return "", "", "", false
	}
	f := strings.Split(rest, ":")
	if len(f) != 3 || f[1] == "" || strings.ContainsAny(raw, "\x00") {
		return "", "", "", false
	}
	level := Level(f[0])
	switch level {
	case LevelJoin, LevelGearRead, LevelGearAdmin:
	default:
		return "", "", "", false
	}
	if f[2] != "" && !ValidDeviceID(f[2]) {
		return "", "", "", false
	}
	return level, f[1], f[2], true
}

// sessionColumns are a session row's columns, in scanSession's order.
const sessionColumns = `device_id, nas_ip, acct_session_id, account_id, level, record_id, user_name, station, updated_ms, unconfirmed_ms, person`

func scanSession(sc rowScanner, extra ...any) (Session, error) {
	var (
		s                   Session
		level               string
		updated, unconfirmd int64
	)
	dest := append([]any{&s.Device, &s.NASIP, &s.SessionID, &s.AccountID, &level, &s.RecordID, &s.UserName, &s.Station,
		&updated, &unconfirmd, &s.Person}, extra...)
	if err := sc.Scan(dest...); err != nil {
		return Session{}, err
	}
	s.Level, s.Updated = Level(level), time.UnixMilli(updated)
	if unconfirmd != 0 {
		s.Unconfirmed = time.UnixMilli(unconfirmd)
	}
	return s, nil
}

// UpsertSession records s, or updates the recorded one's time, user name
// and station. It never changes an unconfirmed mark or its person, so an
// Interim-Update keeps the warning (F-1046-02).
func (s *Store) UpsertSession(ctx context.Context, x Session) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO radius_sessions
		(device_id, nas_ip, acct_session_id, account_id, level, record_id, user_name, station, updated_ms)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(device_id, nas_ip, acct_session_id) DO UPDATE SET
			updated_ms = excluded.updated_ms, user_name = excluded.user_name, station = excluded.station`,
		x.Device, x.NASIP, x.SessionID, x.AccountID, string(x.Level), x.RecordID, x.UserName, x.Station, x.Updated.UnixMilli())
	if err != nil {
		return fmt.Errorf("radius: record a session: %w", err)
	}
	return nil
}

// EndSession forgets one session: its Stop arrived.
func (s *Store) EndSession(ctx context.Context, k SessionKey) error {
	return s.deleteSessions(ctx, "end a session", `DELETE FROM radius_sessions WHERE device_id = ? AND nas_ip = ? AND acct_session_id = ?`,
		k.Device, k.NASIP, k.SessionID)
}

// DeleteSession forgets one session: its Disconnect was confirmed.
func (s *Store) DeleteSession(ctx context.Context, k SessionKey) error { return s.EndSession(ctx, k) }

// EndNASSessions forgets every session of one NAS under device: its
// Accounting-On or Accounting-Off says it holds none.
func (s *Store) EndNASSessions(ctx context.Context, device, nasIP string) error {
	return s.deleteSessions(ctx, "end a NAS's sessions", `DELETE FROM radius_sessions WHERE device_id = ? AND nas_ip = ?`, device, nasIP)
}

func (s *Store) deleteSessions(ctx context.Context, what, q string, args ...any) error {
	if _, err := s.db.ExecContext(ctx, q, args...); err != nil {
		return fmt.Errorf("radius: %s: %w", what, err)
	}
	return nil
}

// SessionsFor is every recorded session of accountID, in key order.
func (s *Store) SessionsFor(ctx context.Context, accountID string) ([]Session, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+sessionColumns+` FROM radius_sessions WHERE account_id = ?
		ORDER BY device_id, nas_ip, acct_session_id`, accountID)
	if err != nil {
		return nil, fmt.Errorf("radius: read the sessions: %w", err)
	}
	defer rows.Close()
	var out []Session
	for rows.Next() {
		x, err := scanSession(rows)
		if err != nil {
			return nil, fmt.Errorf("radius: read the sessions: %w", err)
		}
		out = append(out, x)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("radius: read the sessions: %w", err)
	}
	return out, nil
}

// MarkUnconfirmed records that k's Disconnect went unconfirmed at at, for
// person.
func (s *Store) MarkUnconfirmed(ctx context.Context, k SessionKey, at time.Time, person string) error {
	if _, err := s.db.ExecContext(ctx, `UPDATE radius_sessions SET unconfirmed_ms = ?, person = ?
		WHERE device_id = ? AND nas_ip = ? AND acct_session_id = ?`, at.UnixMilli(), person, k.Device, k.NASIP, k.SessionID); err != nil {
		return fmt.Errorf("radius: mark a session unconfirmed: %w", err)
	}
	return nil
}

// Unconfirmed is every session marked unconfirmed whose device is still
// registered, with that device's name, in key order.
func (s *Store) Unconfirmed(ctx context.Context) ([]MarkedSession, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT s.device_id, s.nas_ip, s.acct_session_id, s.account_id, s.level, s.record_id,
		s.user_name, s.station, s.updated_ms, s.unconfirmed_ms, s.person, d.name
		FROM radius_sessions s JOIN radius_devices d ON d.id = s.device_id
		WHERE s.unconfirmed_ms != 0 ORDER BY s.device_id, s.account_id, s.nas_ip, s.acct_session_id`)
	if err != nil {
		return nil, fmt.Errorf("radius: read the unconfirmed sessions: %w", err)
	}
	defer rows.Close()
	var out []MarkedSession
	for rows.Next() {
		var u MarkedSession
		if u.Session, err = scanSession(rows, &u.DeviceName); err != nil {
			return nil, fmt.Errorf("radius: read the unconfirmed sessions: %w", err)
		}
		out = append(out, u)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("radius: read the unconfirmed sessions: %w", err)
	}
	return out, nil
}

// deleteDeviceSessions forgets every session of device in tx.
func deleteDeviceSessions(ctx context.Context, tx *sql.Tx, device string) error {
	_, err := tx.ExecContext(ctx, `DELETE FROM radius_sessions WHERE device_id = ?`, device)
	return err
}
