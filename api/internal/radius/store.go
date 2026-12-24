// Package radius runs the control plane's RADIUS server
// (geekdojo/geekdojo-brain#1042, Identity 9.1): the pinned FreeRADIUS image
// as one hardened container, configured from this package's own templates,
// recreated exactly when what it was built from changes.
//
// RADIUS is off by default. radius.enable mints the network-access CA and the
// server leaf, sets it on, and converges; radius.disable removes the
// container. The only user warning is DisableWarning, which Identity 9.6
// shows before an administrator disables a running server.
//
// Each request is decided live by the api (geekdojo/geekdojo-brain#1043,
// Identity 9.2): the server asks the Decider through rlm_rest on the node
// listener, and every request it cannot have decided ends in silence.
package radius

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/api/internal/dbutil"
)

// schema is one row, id 1, created with RADIUS off, and the RADIUS password
// failure records (geekdojo/geekdojo-brain#1043): each account's consecutive
// failures against its current verifier, with the time of the last, and the
// accounts whose network password 100 failures turned off. The registered
// network devices and the registry's one row, its generation and the LAN
// addresses it last recorded, are Identity 9.4's
// (geekdojo/geekdojo-brain#1045); no device's secret is ever in a row. The
// live sessions accounting recorded are Identity 9.5's
// (geekdojo/geekdojo-brain#1046, sessions.go). Every
// statement is idempotent, so a database from an earlier release gains what
// it lacks on its first open and keeps it on every later one.
const schema = `
CREATE TABLE IF NOT EXISTS radius_state (
    id            INTEGER PRIMARY KEY CHECK (id = 1),
    enabled       INTEGER NOT NULL DEFAULT 0,
    password_wifi INTEGER NOT NULL DEFAULT 0,
    wifi_names    TEXT NOT NULL DEFAULT '[]',
    hash          TEXT NOT NULL DEFAULT '',
    outcome       TEXT NOT NULL DEFAULT '',
    reason        TEXT NOT NULL DEFAULT ''
);
INSERT OR IGNORE INTO radius_state (id) VALUES (1);
CREATE TABLE IF NOT EXISTS radius_failures (
    account_id      TEXT PRIMARY KEY,
    verifier_sum    TEXT NOT NULL,
    count           INTEGER NOT NULL,
    last_failure_ms INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS radius_cleared (
    account_id TEXT PRIMARY KEY,
    username   TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS radius_devices (
    id              TEXT PRIMARY KEY,
    name            TEXT NOT NULL,
    address         TEXT NOT NULL UNIQUE,
    gear            INTEGER NOT NULL DEFAULT 0,
    access          INTEGER NOT NULL DEFAULT 0,
    transport       TEXT NOT NULL DEFAULT 'udp',
    profile         TEXT NOT NULL DEFAULT '{}',
    disconnect_port INTEGER NOT NULL DEFAULT 3799,
    last_seen_ms    INTEGER NOT NULL DEFAULT 0,
    moved           INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS radius_registry (
    id         INTEGER PRIMARY KEY CHECK (id = 1),
    generation INTEGER NOT NULL DEFAULT 0,
    lan_ips    TEXT NOT NULL DEFAULT '[]'
);
INSERT OR IGNORE INTO radius_registry (id) VALUES (1);
CREATE TABLE IF NOT EXISTS radius_sessions (
    device_id       TEXT NOT NULL,
    nas_ip          TEXT NOT NULL,
    acct_session_id TEXT NOT NULL,
    account_id      TEXT NOT NULL,
    level           TEXT NOT NULL,
    record_id       TEXT NOT NULL DEFAULT '',
    user_name       TEXT NOT NULL DEFAULT '',
    station         TEXT NOT NULL DEFAULT '',
    updated_ms      INTEGER NOT NULL,
    unconfirmed_ms  INTEGER NOT NULL DEFAULT 0,
    person          TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (device_id, nas_ip, acct_session_id)
);
CREATE INDEX IF NOT EXISTS radius_sessions_account ON radius_sessions (account_id);
`

// The recorded outcomes of a converge.
const (
	// OutcomeOK is a converge that left the container running with the
	// recorded hash.
	OutcomeOK = "ok"
	// OutcomeFailed is a converge that could not finish.
	OutcomeFailed = "failed"
	// OutcomeRefused is a converge that would not start a container: the
	// network-access CA is absent, or there is no usable LAN IPv4.
	OutcomeRefused = "refused"
	// OutcomeKept is a converge that could not read every device's secret
	// because the secret store was unavailable, and so left the running
	// container serving the generation it was built from (F-1045-08). The
	// recorded hash is that container's label.
	OutcomeKept = "kept"
)

// State is the radius_state row.
type State struct {
	Enabled      bool
	PasswordWiFi bool
	WiFiNames    []string
	// Hash, Outcome and Reason are the last recorded converge's; Outcome is
	// "" before the first.
	Hash, Outcome, Reason string
}

// Store is the radius_state table, the model service for this package.
type Store struct{ db *sql.DB }

// NewStore applies the schema to db and returns the store.
func NewStore(ctx context.Context, db *sql.DB) (*Store, error) {
	if _, err := db.ExecContext(ctx, schema); err != nil {
		return nil, fmt.Errorf("radius: apply schema: %w", err)
	}
	if err := clearRetiredProfileLevel(ctx, db); err != nil {
		return nil, err
	}
	return &Store{db: db}, nil
}

// OpenStore opens the api's database at path with the standard pragmas and
// returns the store.
func OpenStore(ctx context.Context, path string) (*Store, error) {
	db, err := dbutil.Open(ctx, path, schema, "radius")
	if err != nil {
		return nil, err
	}
	if err := clearRetiredProfileLevel(ctx, db); err != nil {
		_ = db.Close()
		return nil, err
	}
	return &Store{db: db}, nil
}

// clearRetiredProfileLevel removes the retired gear-admin level an older
// release stored in a device's profile (authz.RetiredNetworkGrant,
// geekdojo/geekdojo-brain#1292), keeping every other level as stored, so
// the device's EDIT passes checkProfile again. A profile that isn't JSON is
// never parsed and stays as it is. It runs on every open; once cleared it
// changes no row.
func clearRetiredProfileLevel(ctx context.Context, db *sql.DB) error {
	path := `$."` + authz.RetiredNetworkGrant + `"`
	if _, err := db.ExecContext(ctx, `UPDATE radius_devices SET profile = json_remove(profile, ?1)
        WHERE CASE WHEN json_valid(profile) THEN json_type(profile, ?1) IS NOT NULL ELSE 0 END`, path); err != nil {
		return fmt.Errorf("radius: clear the retired profile level: %w", err)
	}
	return nil
}

// Close closes the database handle.
func (s *Store) Close() error { return s.db.Close() }

// Get reads the row.
func (s *Store) Get(ctx context.Context) (State, error) {
	var (
		st    State
		names string
	)
	err := s.db.QueryRowContext(ctx,
		`SELECT enabled, password_wifi, wifi_names, hash, outcome, reason FROM radius_state WHERE id = 1`).
		Scan(&st.Enabled, &st.PasswordWiFi, &names, &st.Hash, &st.Outcome, &st.Reason)
	if errors.Is(err, sql.ErrNoRows) {
		return State{}, errors.New("radius: radius_state has no row")
	}
	if err != nil {
		return State{}, fmt.Errorf("radius: read state: %w", err)
	}
	if err := json.Unmarshal([]byte(names), &st.WiFiNames); err != nil {
		return State{}, fmt.Errorf("radius: read state: wifi_names: %w", err)
	}
	return st, nil
}

// SetEnabled sets enabled.
func (s *Store) SetEnabled(ctx context.Context, on bool) error {
	return s.exec(ctx, "enabled", `UPDATE radius_state SET enabled = ? WHERE id = 1`, on)
}

// SetPasswordWiFi sets password_wifi.
func (s *Store) SetPasswordWiFi(ctx context.Context, on bool) error {
	return s.exec(ctx, "password_wifi", `UPDATE radius_state SET password_wifi = ? WHERE id = 1`, on)
}

// SetWiFiNames replaces wifi_names.
func (s *Store) SetWiFiNames(ctx context.Context, names []string) error {
	if names == nil {
		names = []string{}
	}
	b, err := json.Marshal(names)
	if err != nil {
		return fmt.Errorf("radius: encode wifi_names: %w", err)
	}
	return s.exec(ctx, "wifi_names", `UPDATE radius_state SET wifi_names = ? WHERE id = 1`, string(b))
}

// RecordOutcome records a converge's hash, outcome and reason.
func (s *Store) RecordOutcome(ctx context.Context, hash, outcome, reason string) error {
	return s.exec(ctx, "outcome", `UPDATE radius_state SET hash = ?, outcome = ?, reason = ? WHERE id = 1`, hash, outcome, reason)
}

func (s *Store) exec(ctx context.Context, what, q string, args ...any) error {
	res, err := s.db.ExecContext(ctx, q, args...)
	if err != nil {
		return fmt.Errorf("radius: write %s: %w", what, err)
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return fmt.Errorf("radius: write %s: radius_state has no row (%d, %v)", what, n, err)
	}
	return nil
}

// DefaultDisconnectPort is a device's Disconnect port when none is given
// (RFC 5176); 0 is off.
const DefaultDisconnectPort = 3799

// DeviceRow is one registered network device, as the registry keeps it.
type DeviceRow struct {
	ID, Name string
	// Address is the canonical /24 to /32 IPv4 prefix its requests come
	// from; no two devices share one.
	Address   netip.Prefix
	Uses      Uses
	Transport Transport
	Profile   Profile
	// DisconnectPort is where Disconnect-Messages go; 0 is off.
	DisconnectPort int
	// LastSeen is when the device was last heard from; zero before.
	LastSeen time.Time
	// Moved is a device that may still point at an address the control
	// plane no longer has (RebindLAN); its first request clears it.
	Moved bool
}

// Device is the row as the decider reads it.
func (r DeviceRow) Device() Device { return Device{ID: r.ID, Uses: r.Uses, Profile: r.Profile} }

// The registry's store errors.
var (
	// ErrDuplicateAddress is a device whose address another device holds.
	ErrDuplicateAddress = errors.New("radius: another device already uses this address")
)

// profileJSON is a Profile as the row stores it: {"<level>": [{"name",
// "value"}]}.
type profileJSON map[Level][]attrJSON

type attrJSON struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

func encodeProfile(p Profile) (string, error) {
	out := profileJSON{}
	for lvl, attrs := range p.Custom {
		for _, a := range attrs {
			out[lvl] = append(out[lvl], attrJSON(a))
		}
	}
	b, err := json.Marshal(out)
	if err != nil {
		return "", fmt.Errorf("radius: encode a device profile: %w", err)
	}
	return string(b), nil
}

func decodeProfile(s string) (Profile, error) {
	var in profileJSON
	if err := json.Unmarshal([]byte(s), &in); err != nil {
		return Profile{}, fmt.Errorf("radius: read a device profile: %w", err)
	}
	if len(in) == 0 {
		return Profile{}, nil
	}
	p := Profile{Custom: map[Level][]Attr{}}
	for lvl, attrs := range in {
		for _, a := range attrs {
			p.Custom[lvl] = append(p.Custom[lvl], Attr(a))
		}
	}
	return p, nil
}

const deviceColumns = `id, name, address, gear, access, transport, profile, disconnect_port, last_seen_ms, moved`

type rowScanner interface{ Scan(dest ...any) error }

func scanDevice(sc rowScanner) (DeviceRow, error) {
	var (
		r                DeviceRow
		addr, transport  string
		profile          string
		lastSeen         int64
		gear, access, mv bool
	)
	if err := sc.Scan(&r.ID, &r.Name, &addr, &gear, &access, &transport, &profile, &r.DisconnectPort, &lastSeen, &mv); err != nil {
		return DeviceRow{}, err
	}
	pfx, err := netip.ParsePrefix(addr)
	if err != nil {
		return DeviceRow{}, fmt.Errorf("radius: device %s: its address: %w", r.ID, err)
	}
	if r.Profile, err = decodeProfile(profile); err != nil {
		return DeviceRow{}, fmt.Errorf("radius: device %s: %w", r.ID, err)
	}
	r.Address, r.Uses, r.Transport, r.Moved = pfx, Uses{Gear: gear, Access: access}, Transport(transport), mv
	if lastSeen != 0 {
		r.LastSeen = time.UnixMilli(lastSeen)
	}
	return r, nil
}

// ListDevices reads the registry's generation and every device, in id
// order, in one read transaction.
func (s *Store) ListDevices(ctx context.Context) (int64, []DeviceRow, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return 0, nil, fmt.Errorf("radius: list devices: %w", err)
	}
	defer func() { _ = tx.Rollback() }() // a read-only transaction: nothing to keep
	var gen int64
	if err := tx.QueryRowContext(ctx, `SELECT generation FROM radius_registry WHERE id = 1`).Scan(&gen); err != nil {
		return 0, nil, fmt.Errorf("radius: read the device generation: %w", err)
	}
	rows, err := tx.QueryContext(ctx, `SELECT `+deviceColumns+` FROM radius_devices ORDER BY id`)
	if err != nil {
		return 0, nil, fmt.Errorf("radius: list devices: %w", err)
	}
	defer rows.Close()
	var out []DeviceRow
	for rows.Next() {
		r, err := scanDevice(rows)
		if err != nil {
			return 0, nil, fmt.Errorf("radius: list devices: %w", err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return 0, nil, fmt.Errorf("radius: list devices: %w", err)
	}
	return gen, out, nil
}

// GetDevice reads one device; ErrDeviceNotFound when there is none.
func (s *Store) GetDevice(ctx context.Context, id string) (DeviceRow, error) {
	r, err := scanDevice(s.db.QueryRowContext(ctx, `SELECT `+deviceColumns+` FROM radius_devices WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return DeviceRow{}, ErrDeviceNotFound
	}
	if err != nil {
		return DeviceRow{}, fmt.Errorf("radius: read device %s: %w", id, err)
	}
	return r, nil
}

// AddressTaken reports whether a device other than exceptID holds addr.
func (s *Store) AddressTaken(ctx context.Context, addr netip.Prefix, exceptID string) (bool, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM radius_devices WHERE address = ? AND id != ?`, addr.String(), exceptID).Scan(&n)
	if err != nil {
		return false, fmt.Errorf("radius: check a device address: %w", err)
	}
	return n > 0, nil
}

// asDuplicateAddress turns the address's unique-index violation into
// ErrDuplicateAddress. SQLite names the column: "UNIQUE constraint failed:
// radius_devices.address".
func asDuplicateAddress(err error) error {
	if err != nil && strings.Contains(err.Error(), "radius_devices.address") {
		return ErrDuplicateAddress
	}
	return err
}

// bumpGeneration moves the registry's generation in tx.
func bumpGeneration(ctx context.Context, tx *sql.Tx) error {
	if _, err := tx.ExecContext(ctx, `UPDATE radius_registry SET generation = generation + 1 WHERE id = 1`); err != nil {
		return fmt.Errorf("radius: move the device generation: %w", err)
	}
	return nil
}

// InsertDevice adds r and moves the generation, in one transaction. A
// device whose address another holds is ErrDuplicateAddress: the address is
// checked inside the transaction, and the unique index is the backstop.
func (s *Store) InsertDevice(ctx context.Context, r DeviceRow) error {
	profile, err := encodeProfile(r.Profile)
	if err != nil {
		return err
	}
	return s.inTx(ctx, "add a device", func(tx *sql.Tx) error {
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM radius_devices WHERE address = ?`, r.Address.String()).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			return ErrDuplicateAddress
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO radius_devices (id, name, address, gear, access, transport, profile, disconnect_port)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
			r.ID, r.Name, r.Address.String(), r.Uses.Gear, r.Uses.Access, string(r.Transport), profile, r.DisconnectPort)
		if err != nil {
			return asDuplicateAddress(err)
		}
		return bumpGeneration(ctx, tx)
	})
}

// UpdateDevice replaces r's name, address, uses, profile and Disconnect
// port and moves the generation, in one transaction; its transport, last
// seen and moved flag are kept. An absent device is ErrDeviceNotFound, and
// an address another device holds is ErrDuplicateAddress.
func (s *Store) UpdateDevice(ctx context.Context, r DeviceRow) error {
	profile, err := encodeProfile(r.Profile)
	if err != nil {
		return err
	}
	return s.inTx(ctx, "edit a device", func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE radius_devices SET name = ?, address = ?, gear = ?, access = ?, profile = ?, disconnect_port = ?
			WHERE id = ?`, r.Name, r.Address.String(), r.Uses.Gear, r.Uses.Access, profile, r.DisconnectPort, r.ID)
		if err != nil {
			return asDuplicateAddress(err)
		}
		if n, err := res.RowsAffected(); err != nil || n != 1 {
			return errors.Join(ErrDeviceNotFound, err)
		}
		return bumpGeneration(ctx, tx)
	})
}

// DeleteDevice removes id and its recorded sessions and moves the
// generation, in one transaction. An absent device is success and moves
// nothing: the end state holds.
func (s *Store) DeleteDevice(ctx context.Context, id string) error {
	return s.inTx(ctx, "remove a device", func(tx *sql.Tx) error {
		if err := deleteDeviceSessions(ctx, tx, id); err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, `DELETE FROM radius_devices WHERE id = ?`, id)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil || n == 0 {
			return err
		}
		return bumpGeneration(ctx, tx)
	})
}

// LANRebind is what RebindLAN found.
type LANRebind struct {
	// Old is the set recorded before.
	Old []netip.Addr
	// Moved is true when an address in Old is gone from the new set: every
	// device was then marked moved. Warned is how many were.
	Moved  bool
	Warned int
}

// RebindLAN records lan, the control plane's LAN IPv4 addresses, and marks
// every device moved when an address recorded before is gone from it, in
// one transaction (geekdojo/geekdojo-brain#1045). The first record, an
// unchanged set and an added address mark nothing. An empty lan records
// nothing and marks nothing (F-1045-02): a link blip is no move, so
// {A} → {} → {A} warns nobody. It moves no generation: the label hash
// already follows the LAN addresses.
func (s *Store) RebindLAN(ctx context.Context, lan []netip.Addr) (LANRebind, error) {
	if len(lan) == 0 {
		return LANRebind{}, nil
	}
	var out LANRebind
	err := s.inTx(ctx, "record the LAN addresses", func(tx *sql.Tx) error {
		var raw string
		if err := tx.QueryRowContext(ctx, `SELECT lan_ips FROM radius_registry WHERE id = 1`).Scan(&raw); err != nil {
			return err
		}
		if err := json.Unmarshal([]byte(raw), &out.Old); err != nil {
			return fmt.Errorf("lan_ips: %w", err)
		}
		for _, a := range out.Old {
			if !slices.Contains(lan, a) {
				out.Moved = true
				break
			}
		}
		if out.Moved {
			res, err := tx.ExecContext(ctx, `UPDATE radius_devices SET moved = 1`)
			if err != nil {
				return err
			}
			n, err := res.RowsAffected()
			if err != nil {
				return err
			}
			out.Warned = int(n)
		}
		b, err := json.Marshal(lan)
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `UPDATE radius_registry SET lan_ips = ? WHERE id = 1`, string(b))
		return err
	})
	if err != nil {
		return LANRebind{}, err
	}
	return out, nil
}

// DeviceSeen records that device id was heard from at at, and clears its
// moved flag. An unknown id changes nothing and is nil. It moves no
// generation.
func (s *Store) DeviceSeen(ctx context.Context, id string, at time.Time) error {
	if _, err := s.db.ExecContext(ctx, `UPDATE radius_devices SET last_seen_ms = ?, moved = 0 WHERE id = ?`, at.UnixMilli(), id); err != nil {
		return fmt.Errorf("radius: record that device %s was heard from: %w", id, err)
	}
	return nil
}

// inTx runs fn in one write transaction, committing only when it returns
// nil. Every error is wrapped with the operation's name and nothing else, so
// a sentinel fn returns (ErrDuplicateAddress, ErrDeviceNotFound) still
// matches errors.Is.
func (s *Store) inTx(ctx context.Context, what string, fn func(tx *sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("radius: %s: %w", what, err)
	}
	if err := fn(tx); err != nil {
		_ = tx.Rollback() // the failure is the one returned
		return fmt.Errorf("radius: %s: %w", what, err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("radius: %s: %w", what, err)
	}
	return nil
}
