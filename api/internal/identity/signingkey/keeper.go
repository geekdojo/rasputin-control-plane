package signingkey

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	idclient "github.com/geekdojo/rasputin-control-plane/api/internal/identity/client"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/events"
	"github.com/geekdojo/rasputin-control-plane/proto"
)

// AlertID is the critical alert raised while the realm's signing key is not
// the one recorded, or devices must still import a rotated certificate.
const AlertID = "identity:signing-key-changed"

// alertText is the alert's title and detail.
const alertText = "The sign-in signing key changed. Network devices that use Rasputin sign-in will refuse it until their settings are updated."

// Admin is the api's Admin API session as rasputin-admin (*idclient.Session).
type Admin interface {
	Admin(ctx context.Context, method, path string, in, out any) (idclient.Response, error)
}

// Settings is the settings store (*setup.Store). Get answers "" for a key
// that is not set.
type Settings interface {
	Get(ctx context.Context, key string) (string, error)
	Set(ctx context.Context, key, value string) error
}

// Restores is the newest identity restore the job ledger holds
// (identitystate.Restores).
type Restores interface {
	// LatestRestore is the id of the newest os.identity_rollback job with
	// outcome restored, "" when there is none.
	LatestRestore(ctx context.Context) (string, error)
}

// Deps is everything a Keeper needs. New refuses an incomplete one.
type Deps struct {
	Admin    Admin
	Settings Settings
	// Restores tells a record written before the identity data was put back
	// from its pre-update copy from one written after (F-1033-30).
	Restores Restores
	// Realm is the realm kept: rasputin.
	Realm string
	// Lock is the realm lock migrations and converge share. Check runs
	// under converge's hold of it; RotateJob takes it.
	Lock *sync.Mutex
	// Rand supplies a minted certificate's serial.
	Rand io.Reader
	// Now stamps a minted certificate's notBefore and the alert's Since.
	Now func() time.Time
	Log *slog.Logger
}

// Keeper checks the realm's signing key against its record and rotates it
// when an operator confirms a compromise.
type Keeper struct {
	d   Deps
	log *slog.Logger
	gen atomic.Uint64

	mu    sync.Mutex
	alert *proto.Alert
}

// New checks d and returns a Keeper. It does no I/O.
func New(d Deps) (*Keeper, error) {
	if d.Admin == nil || d.Settings == nil || d.Restores == nil || d.Lock == nil || d.Rand == nil || d.Now == nil || d.Log == nil {
		return nil, errors.New("signingkey: a collaborator is nil")
	}
	if d.Realm == "" {
		return nil, errors.New("signingkey: Deps.Realm is empty")
	}
	return &Keeper{d: d, log: d.Log.With("component", "identity")}, nil
}

// stepError is a failure sentence a person reads: the runner stores a failed
// step's err.Error() as the job's error. The Admin API's detail goes to the
// log under the job's id.
type stepError string

func (e stepError) Error() string { return string(e) }

const (
	errStale    = stepError("The signing key or its network devices changed since this was confirmed, so nothing was rotated. Confirm it again.")
	errRead     = stepError("The sign-in signing key could not be read, so nothing was rotated.")
	errCreate   = stepError("A new sign-in signing key could not be made, so nothing was rotated.")
	errDisable  = stepError("A new signing key was made but the old one could not be turned off; run the rotation again.")
	errRecorded = stepError("A new signing key was made but its record could not be stored; run the rotation again.")
)

// ----- reading the realm ----------------------------------------------------

// keyRep is one key in GET /admin/realms/{realm}/keys. ProviderID is its
// component's id; Certificate is the base64 DER.
type keyRep struct {
	Kid         string `json:"kid"`
	Algorithm   string `json:"algorithm"`
	ProviderID  string `json:"providerId"`
	Status      string `json:"status"`
	Use         string `json:"use"`
	Certificate string `json:"certificate"`
}

type keysRep struct {
	Active map[string]string `json:"active"`
	Keys   []keyRep          `json:"keys"`
}

// compRep is one key provider component; raw is it as read, so a write
// puts back what it found.
type compRep struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	ProviderID string `json:"providerId"`
	raw        map[string]json.RawMessage
}

// Device is a SAML client that must import the certificate again after a
// rotation.
type Device struct {
	ClientID string `json:"clientId"`
	Name     string `json:"name"`
}

// realmState is one reading of the realm.
type realmState struct {
	keys    keysRep
	comps   []compRep
	devices []Device // the protocol=saml clients, by client id
}

func (k *Keeper) base() string { return "/admin/realms/" + url.PathEscape(k.d.Realm) }

// readRecord is the stored record, its state and its raw value.
func (k *Keeper) readRecord(ctx context.Context) (record, recordState, error) {
	v, err := k.d.Settings.Get(ctx, RecordKey)
	if err != nil {
		return record{}, recordAbsent, fmt.Errorf("signingkey: read the record: %w", err)
	}
	r, st := parseRecord(v)
	return r, st, nil
}

// readRealm reads the keys, the key providers and the SAML clients.
func (k *Keeper) readRealm(ctx context.Context) (realmState, error) {
	var s realmState
	if _, err := k.d.Admin.Admin(ctx, http.MethodGet, k.base()+"/keys", nil, &s.keys); err != nil {
		return s, fmt.Errorf("signingkey: read the keys: %w", err)
	}
	var raws []map[string]json.RawMessage
	if _, err := k.d.Admin.Admin(ctx, http.MethodGet, k.base()+"/components?type="+url.QueryEscape(KeyProviderType), nil, &raws); err != nil {
		return s, fmt.Errorf("signingkey: read the key providers: %w", err)
	}
	for _, raw := range raws {
		var c compRep
		for field, dst := range map[string]*string{"id": &c.ID, "name": &c.Name, "providerId": &c.ProviderID} {
			_ = json.Unmarshal(raw[field], dst)
		}
		c.raw = raw
		s.comps = append(s.comps, c)
	}
	// Only the three fields are decoded: a client's secret is never read.
	var clients []struct {
		ClientID string `json:"clientId"`
		Name     string `json:"name"`
		Protocol string `json:"protocol"`
	}
	if _, err := k.d.Admin.Admin(ctx, http.MethodGet, k.base()+"/clients", nil, &clients); err != nil {
		return s, fmt.Errorf("signingkey: read the clients: %w", err)
	}
	for _, c := range clients {
		if c.Protocol == "saml" {
			s.devices = append(s.devices, Device{ClientID: c.ClientID, Name: c.Name})
		}
	}
	slices.SortFunc(s.devices, func(a, b Device) int { return strings.Compare(a.ClientID, b.ClientID) })
	return s, nil
}

// enabledRS256 are the RS256 signing keys that are ACTIVE or PASSIVE.
func (s realmState) enabledRS256() []keyRep {
	var out []keyRep
	for _, key := range s.keys.Keys {
		if key.Algorithm == Algorithm && key.Use == "SIG" && (key.Status == "ACTIVE" || key.Status == "PASSIVE") {
			out = append(out, key)
		}
	}
	return out
}

// activeKid is the kid of the ACTIVE RS256 signing key among enabled, ""
// for none.
func activeKid(enabled []keyRep) string {
	for _, key := range enabled {
		if key.Status == "ACTIVE" {
			return key.Kid
		}
	}
	return ""
}

func (s realmState) fallbacks() []string {
	var out []string
	for _, c := range s.comps {
		if strings.HasPrefix(c.Name, "fallback-") {
			out = append(out, c.Name)
		}
	}
	return out
}

func (s realmState) component(id string) (compRep, bool) {
	for _, c := range s.comps {
		if c.ID == id {
			return c, true
		}
	}
	return compRep{}, false
}

func (s realmState) deviceIDs() []string {
	out := make([]string, 0, len(s.devices))
	for _, d := range s.devices {
		out = append(out, d.ClientID)
	}
	return out
}

// certHash is the hex sha256 of a key's base64 DER certificate, "" when it
// has none or it does not decode.
func certHash(b64 string) string {
	der, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(der) == 0 {
		return ""
	}
	return CertHash(der)
}

// ----- the check -------------------------------------------------------------

// Check is the start-up check, run by converge under its hold of the realm
// lock, after its first reading and before any write. It passes when
// exactly one RS256 signing key is enabled, it is ACTIVE, its kid and its
// certificate's sha256 equal the record, and no fallback-* key provider
// exists. A difference raises the critical alert. With no record, a single
// key the api minted is recorded. A read that fails returns its error and
// leaves the alert as it was. A passing check cuts the record's devices to
// the SAML clients that still exist; the alert holds while any remain and
// clears when none do. On a record that reads, every check also records the
// newest identity restore, and whether this check saw a mismatch, writing
// only when either changes: a mismatch never changes the record's kid, hash
// or devices. When the newest restore cannot be read, the check still
// compares (F-1033-45): a mismatch raises the alert, a match leaves it as it
// was, nothing is adopted or written, and the read's error is returned.
func (k *Keeper) Check(ctx context.Context, jobID string) error {
	rec, st, err := k.readRecord(ctx)
	if err != nil {
		return err
	}
	restore, restoreErr := k.latestRestore(ctx)
	rs, err := k.readRealm(ctx)
	if err != nil {
		return err
	}
	enabled := rs.enabledRS256()
	fallbacks := rs.fallbacks()
	single := len(enabled) == 1 && enabled[0].Status == "ACTIVE" && len(fallbacks) == 0
	var key keyRep
	if single {
		key = enabled[0]
	}
	hash := certHash(key.Certificate)
	if st == recordAbsent {
		if key, hash, ok := adoptable(rs); ok {
			if restoreErr != nil {
				return restoreErr
			}
			if err := k.d.Settings.Set(ctx, RecordKey, record{Kid: key.Kid, CertSHA256: hash, Restore: restore}.encode()); err != nil {
				return fmt.Errorf("signingkey: write the record: %w", err)
			}
			k.log.LogAttrs(ctx, slog.LevelInfo, "The sign-in signing key was recorded.",
				slog.String("event", "identity.signing_key.recorded"), slog.String("job_id", jobID), slog.String("kid", key.Kid))
			k.clear(ctx, jobID, false)
			return nil
		}
	}
	certMatches := st == recordOK && hash != "" && hash == rec.CertSHA256
	if st != recordOK || !single || key.Kid != rec.Kid || !certMatches {
		k.raise()
		k.log.LogAttrs(ctx, slog.LevelError, "The sign-in signing key is not the one Rasputin recorded.",
			slog.String("event", "identity.signing_key.changed"), slog.String("job_id", jobID),
			slog.String("record", st.String()), slog.String("expected_kid", rec.Kid), slog.String("active_kid", activeKid(enabled)),
			slog.Int("enabled_rs256", len(enabled)), slog.Bool("cert_matches", certMatches), slog.Any("fallback_providers", fallbacks))
		if st != recordOK || restoreErr != nil {
			return restoreErr
		}
		// The record's key, hash and devices stay; only the newest restore
		// and the mark that a mismatch was seen change (F-1033-33, F-1033-37).
		upd := rec
		upd.Restore, upd.Mismatch = restore, true
		return k.update(ctx, rec, upd)
	}
	if restoreErr != nil {
		return restoreErr
	}
	// The key is the recorded one: the devices still to update decide.
	present := rs.deviceIDs()
	var kept []string
	for _, id := range rec.Reimport {
		if slices.Contains(present, id) {
			kept = append(kept, id)
		}
	}
	upd := rec
	if len(kept) < len(rec.Reimport) {
		upd.Reimport = kept
	}
	upd.Restore, upd.Mismatch = restore, false
	if err := k.update(ctx, rec, upd); err != nil {
		return err
	}
	if len(kept) > 0 {
		k.raise()
		return nil
	}
	k.clear(ctx, jobID, len(rec.Reimport) > 0)
	return nil
}

// adoptable is the realm's one key the api could have minted: the single
// enabled RS256 key, ACTIVE, beside no fallback-* provider, held by a
// rasputin-signing component of the rsa provider, with a rasputin- kid and a
// certificate that decodes. It answers the key and its certificate's hash.
func adoptable(rs realmState) (keyRep, string, bool) {
	enabled := rs.enabledRS256()
	if len(enabled) != 1 || enabled[0].Status != "ACTIVE" || len(rs.fallbacks()) != 0 {
		return keyRep{}, "", false
	}
	key := enabled[0]
	hash := certHash(key.Certificate)
	c, _ := rs.component(key.ProviderID)
	if hash == "" || c.Name != ComponentName || c.ProviderID != ProviderID || !strings.HasPrefix(key.Kid, KidPrefix) {
		return keyRep{}, "", false
	}
	return key, hash, true
}

// latestRestore is the newest restore job's id, "" for none.
func (k *Keeper) latestRestore(ctx context.Context) (string, error) {
	id, err := k.d.Restores.LatestRestore(ctx)
	if err != nil {
		return "", fmt.Errorf("signingkey: read the newest identity restore: %w", err)
	}
	return id, nil
}

// update writes upd when it differs from rec, the record as read.
func (k *Keeper) update(ctx context.Context, rec, upd record) error {
	if upd.encode() == rec.encode() {
		return nil
	}
	if err := k.d.Settings.Set(ctx, RecordKey, upd.encode()); err != nil {
		return fmt.Errorf("signingkey: write the record: %w", err)
	}
	return nil
}

// raise raises the alert, keeping its Since when it is already raised.
func (k *Keeper) raise() {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.alert != nil {
		return
	}
	k.alert = &proto.Alert{
		ID: AlertID, Severity: proto.AlertCrit, Source: proto.AlertSourceSecurity,
		Title: alertText, Detail: alertText, Since: k.d.Now(), RelatedKind: "accounts",
	}
}

// clear clears the alert, logging the restore when it was raised or the
// record's devices have just all gone.
func (k *Keeper) clear(ctx context.Context, jobID string, devicesDone bool) {
	k.mu.Lock()
	was := k.alert != nil
	k.alert = nil
	k.mu.Unlock()
	if was || devicesDone {
		k.log.LogAttrs(ctx, slog.LevelInfo, "The sign-in signing key is the recorded one again, and no device waits for it.",
			slog.String("event", "identity.signing_key.restored"), slog.String("job_id", jobID))
	}
}

// Alerts is the signing-key alert while it is raised.
func (k *Keeper) Alerts(context.Context, time.Time) []proto.Alert {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.alert == nil {
		return nil
	}
	return []proto.Alert{*k.alert}
}

// Generation counts the facts that make the check due again: a rotation's
// end, and a pending device's deletion. ConvergeCond folds it into its
// re-arm key.
func (k *Keeper) Generation() uint64 { return k.gen.Load() }

// AdminEvent bumps the generation on a CLIENT DELETE while the record still
// lists devices to update, so the next check can clear the alert. Nothing
// else bumps it: a COMPONENT event never does, so converge's own fallback
// delete never makes converge due again (F-1033-09). A record that cannot
// be read bumps it too: an extra check is harmless.
func (k *Keeper) AdminEvent(ctx context.Context, e events.AdminEvent) {
	if e.ResourceType != "CLIENT" || e.OperationType != "DELETE" {
		return
	}
	rec, st, err := k.readRecord(ctx)
	if err == nil && (st != recordOK || len(rec.Reimport) == 0) {
		return
	}
	k.gen.Add(1)
}

// ----- the key m0001 mints after a restore -----------------------------------

// Posted is one key provider component a create made: its id, the base of
// the create's Location, and the kid and certificate hash of the key its body
// carried. It holds nothing secret.
type Posted struct {
	ID         string
	Kid        string
	CertSHA256 string
}

// PostedKey is the kid and certificate hash a component-create body carries
// when Material.Component made it. It reads only those two public fields,
// never the private key.
func PostedKey(body any) (kid, certSHA256 string, ok bool) {
	c, ok := body.(componentBody)
	if !ok {
		return "", "", false
	}
	return c.m.Kid, c.m.CertSHA256, true
}

// Reinstalled wraps migration m0001 (migrations.Around): it runs apply, which
// is m0001 itself, and then records the key m0001 minted in place of the
// stale record a fallback left behind. When a failed update trial falls
// back, the OS puts the identity data back from its pre-update copy, which
// never had the trial's key, while rasputin.db keeps the record of it; the
// retry's m0001 then mints another (F-1033-30). It runs inside the runner's
// hold of the realm lock and never takes it itself.
//
// It re-records only when all of these hold: the record reads and carries no
// mismatch mark; a restore newer than the one the record names is in the
// ledger; apply's own POST made exactly one component; the realm's one
// adoptable key is held by that component, with the kid and certificate hash
// that POST carried (F-1033-36, F-1033-39); and that key is not the recorded
// one. Otherwise it writes nothing, and the next Check raises the alert as
// before.
//
// apply's error is returned unchanged. Reinstalled's own failures are logged
// and leave the record as it was: it returns nil, so the later migrations
// still run, and Check raises the alert until a compromise rotation.
func (k *Keeper) Reinstalled(ctx context.Context, jobID string, apply func(context.Context) ([]Posted, error)) error {
	created, err := apply(ctx)
	if err != nil {
		return err
	}
	rec, st, err := k.readRecord(ctx)
	if err != nil {
		k.rerecordFailed(ctx, jobID, "record", err)
		return nil
	}
	restore, err := k.latestRestore(ctx)
	if err != nil {
		k.rerecordFailed(ctx, jobID, "restore", err)
		return nil
	}
	rs, err := k.readRealm(ctx)
	if err != nil {
		k.rerecordFailed(ctx, jobID, "realm", err)
		return nil
	}
	if st != recordOK || rec.Mismatch || restore == "" || restore == rec.Restore || len(created) != 1 {
		return nil
	}
	key, hash, ok := adoptable(rs)
	if !ok || (key.Kid == rec.Kid && hash == rec.CertSHA256) {
		return nil
	}
	if p := created[0]; key.ProviderID != p.ID || key.Kid != p.Kid || hash != p.CertSHA256 {
		return nil
	}
	upd := rec
	upd.Kid, upd.CertSHA256, upd.Restore, upd.Mismatch = key.Kid, hash, restore, false
	if err := k.d.Settings.Set(ctx, RecordKey, upd.encode()); err != nil {
		k.rerecordFailed(ctx, jobID, "write", err)
		return nil
	}
	k.log.LogAttrs(ctx, slog.LevelWarn,
		"The sign-in data was put back from its copy taken before an update, so the signing key Rasputin made again was recorded in place of the one that copy never had.",
		slog.String("event", "identity.signing_key.rerecorded"), slog.String("job_id", jobID),
		slog.String("old_kid", rec.Kid), slog.String("new_kid", key.Kid), slog.String("restore_job", restore))
	return nil
}

// rerecordFailed writes Reinstalled's one ERROR; read names what failed.
func (k *Keeper) rerecordFailed(ctx context.Context, jobID, read string, err error) {
	k.log.LogAttrs(ctx, slog.LevelError,
		"The signing key Rasputin made after a restore could not be checked against its record, so the record was left as it was.",
		slog.String("event", "identity.signing_key.rerecord_failed"), slog.String("job_id", jobID),
		slog.String("read", read), slog.String("err", err.Error()))
}

// ----- the confirmation -----------------------------------------------------

// Confirmation is the 409 a rotation answers without its current token: the
// consequence sentence and the token the confirmed request carries back.
type Confirmation struct {
	Sentence string
	Token    string
}

// token is the rotation's state token: it changes when the active RS256
// kid, the record's kid or the set of SAML clients does. It is the SHA-256
// hex digest of its parts, one per line, made as accounts/acks.go's
// stateToken makes one (F-1033-07).
func token(rs realmState, rec record) string {
	parts := append([]string{RotateKind, rs.keys.Active[Algorithm], rec.Kid}, rs.deviceIDs()...)
	sum := sha256.Sum256([]byte(strings.Join(parts, "\n")))
	return hex.EncodeToString(sum[:])
}

// sentence is the rotation's consequence, naming the devices.
func sentence(devices []Device) string {
	const lead = "Rotating the sign-in signing key replaces it for good. Apps follow the new key on their own"
	if len(devices) == 0 {
		return lead + ". No network device uses Rasputin sign-in now."
	}
	names := make([]string, len(devices))
	for i, d := range devices {
		names[i] = cmpOr(d.Name, d.ClientID)
	}
	noun := "devices"
	if len(devices) == 1 {
		noun = "device"
	}
	return lead + ", but each network device that uses Rasputin sign-in refuses sign-ins until its certificate is imported again: " +
		strconv.Itoa(len(devices)) + " " + noun + " (" + strings.Join(names, ", ") + ")."
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// Confirm decides a rotation request: nil when tok is the current token,
// else the confirmation to answer. A read that fails is an error, never nil.
func (k *Keeper) Confirm(ctx context.Context, tok string) (*Confirmation, error) {
	rec, _, err := k.readRecord(ctx)
	if err != nil {
		return nil, err
	}
	rs, err := k.readRealm(ctx)
	if err != nil {
		return nil, err
	}
	cur := token(rs, rec)
	if tok != "" && tok == cur {
		return nil, nil
	}
	return &Confirmation{Sentence: sentence(rs.devices), Token: cur}, nil
}

// ----- the rotation ---------------------------------------------------------

// Result is a rotation's job result: the new kid and the devices that must
// import the new certificate.
type Result struct {
	Kid      string   `json:"kid"`
	Reimport []Device `json:"reimport"`
}

// RotateJob is identity.rotate_signing_key's step, under the realm lock. A
// missing or stale token refuses with nothing written. Otherwise it mints a
// key and creates its component, turns every other enabled RS256 key off,
// records the new key with the SAML devices to update, raises the alert and
// bumps the generation. Any failure after the create raises the alert at
// once and bumps the generation; the record is then the old one, so every
// later check keeps the alert raised.
func (k *Keeper) RotateJob(ctx context.Context, jobID, tok string) (Result, error) {
	if tok == "" {
		return Result{}, errStale
	}
	k.d.Lock.Lock()
	defer k.d.Lock.Unlock()
	rec, _, err := k.readRecord(ctx)
	if err != nil {
		k.rotateFailed(ctx, jobID, "read", err)
		return Result{}, errRead
	}
	rs, err := k.readRealm(ctx)
	if err != nil {
		k.rotateFailed(ctx, jobID, "read", err)
		return Result{}, errRead
	}
	restore, err := k.latestRestore(ctx)
	if err != nil {
		k.rotateFailed(ctx, jobID, "read", err)
		return Result{}, errRead
	}
	if token(rs, rec) != tok {
		return Result{}, errStale
	}
	var realm struct {
		ID string `json:"id"`
	}
	if _, err := k.d.Admin.Admin(ctx, http.MethodGet, k.base(), nil, &realm); err != nil {
		k.rotateFailed(ctx, jobID, "read", err)
		return Result{}, errRead
	}
	m, err := Mint(k.d.Rand, k.d.Now(), k.d.Realm)
	if err != nil {
		k.rotateFailed(ctx, jobID, "mint", err)
		return Result{}, errCreate
	}
	_, err = k.d.Admin.Admin(ctx, http.MethodPost, k.base()+"/components", m.Component(realm.ID), nil)
	m.Destroy()
	if err != nil {
		k.rotateFailed(ctx, jobID, "create", err)
		return Result{}, errCreate
	}
	// From here on the realm holds a key the record does not name.
	fail := func(e stepError, stage string, err error) (Result, error) {
		k.raise()
		k.gen.Add(1)
		k.rotateFailed(ctx, jobID, stage, err)
		return Result{}, e
	}
	var old []string
	for _, key := range rs.enabledRS256() {
		c, ok := rs.component(key.ProviderID)
		if !ok {
			return fail(errDisable, "disable", fmt.Errorf("signingkey: key %s has no key provider", key.Kid))
		}
		if err := k.disable(ctx, c); err != nil {
			return fail(errDisable, "disable", err)
		}
		old = append(old, key.Kid)
	}
	devices := rs.devices
	if devices == nil {
		devices = []Device{}
	}
	upd := rec
	upd.Kid, upd.CertSHA256, upd.Reimport, upd.Restore, upd.Mismatch = m.Kid, m.CertSHA256, rs.deviceIDs(), restore, false
	if err := k.d.Settings.Set(ctx, RecordKey, upd.encode()); err != nil {
		return fail(errRecorded, "record", err)
	}
	k.raise()
	k.log.LogAttrs(ctx, slog.LevelInfo, "The sign-in signing key was rotated.",
		slog.String("event", "identity.signing_key.rotated"), slog.String("job_id", jobID),
		slog.Any("old_kids", old), slog.String("new_kid", m.Kid), slog.Any("devices", rs.deviceIDs()))
	k.gen.Add(1)
	return Result{Kid: m.Kid, Reimport: devices}, nil
}

// disable PUTs c as read with enabled and active set to "false".
func (k *Keeper) disable(ctx context.Context, c compRep) error {
	body := map[string]json.RawMessage{}
	for f, v := range c.raw {
		body[f] = v
	}
	cfg := map[string]json.RawMessage{}
	if raw, ok := body["config"]; ok {
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return fmt.Errorf("signingkey: key provider %s's config: %w", c.Name, err)
		}
	}
	cfg["enabled"], cfg["active"] = json.RawMessage(`["false"]`), json.RawMessage(`["false"]`)
	b, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	body["config"] = b
	_, err = k.d.Admin.Admin(ctx, http.MethodPut, k.base()+"/components/"+url.PathEscape(c.ID), body, nil)
	return err
}

// rotateFailed writes the one ERROR of a failed rotation, with the Admin
// API's detail when err carries it. It never logs a body.
func (k *Keeper) rotateFailed(ctx context.Context, jobID, stage string, err error) {
	attrs := []slog.Attr{slog.String("event", "identity.signing_key.rotate_failed"), slog.String("job_id", jobID), slog.String("stage", stage)}
	var ie *idclient.Error
	if errors.As(err, &ie) {
		attrs = append(attrs, ie.LogAttrs()...)
	} else {
		attrs = append(attrs, slog.String("err", err.Error()))
	}
	k.log.LogAttrs(ctx, slog.LevelError, "The sign-in signing key rotation failed.", attrs...)
}
