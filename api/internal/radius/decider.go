package radius

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"sync"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/audit"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

const (
	// radiusSessionLifetime is every accept's Session-Timeout: how long gear
	// keeps a session before it asks again. Gear without Disconnect-Message
	// emits no fact that a grant was removed, so the bound ends the session
	// (D22, radius.md §7).
	radiusSessionLifetime = 7 * 24 * time.Hour
	// maxConcurrentChecks is how many Argon2id checks run at once, each
	// holding 64 MiB. Over it, a request is answered with silence: the
	// resource is the fact, and nothing waits in a queue. Provisional: the
	// IDT-13 measurement on the smallest control plane replaces it
	// (TC-1043-39).
	maxConcurrentChecks = 2
	// clearAt is the consecutive checked failures that turn a network
	// password off (NIST SP 800-63B-4 §3.2.2).
	clearAt = 100
	// maxPasswordBytes is the longest password checked; a longer one is
	// refused after the dummy check.
	maxPasswordBytes = 128
)

// The growing waits (Bryce, 2026-12-21): after failureWaitAfter consecutive
// failures each further attempt waits before its password is checked,
// failureWaitMinLifetime doubling to at most failureWaitMaxLifetime. The
// wait is the stored time of the last failure plus waitFor(count), compared
// with the clock when a request is decided: no timer runs.
const (
	failureWaitAfter       = 5
	failureWaitMinLifetime = 30 * time.Second
	failureWaitMaxLifetime = time.Hour
)

// waitFor is the wait the nth consecutive failure sets: none below
// failureWaitAfter, then failureWaitMinLifetime doubling per failure up to
// failureWaitMaxLifetime. A large n returns the maximum before it shifts,
// so the shift cannot overflow.
func waitFor(n int) time.Duration {
	if n < failureWaitAfter {
		return 0
	}
	shift := n - failureWaitAfter
	if shift >= 62 || failureWaitMinLifetime > failureWaitMaxLifetime>>shift {
		return failureWaitMaxLifetime
	}
	return failureWaitMinLifetime << shift
}

// Outcome is how a decision is answered.
type Outcome int

// The outcomes.
const (
	// OutcomeAccept is 200 with the attributes (204 for accounting).
	OutcomeAccept Outcome = iota + 1
	// OutcomeRefuse is the one 401, identical for every refusal.
	OutcomeRefuse
	// OutcomeBusy is silence: the check cap is full, or this account is
	// being checked.
	OutcomeBusy
	// OutcomeUnavailable is silence: something the decision needs could not
	// be read.
	OutcomeUnavailable
	// OutcomeForbidden is a caller that is not this control plane's RADIUS
	// server.
	OutcomeForbidden
)

// String is the outcome's log code.
func (o Outcome) String() string {
	switch o {
	case OutcomeAccept:
		return "accept"
	case OutcomeRefuse:
		return "reject"
	case OutcomeBusy:
		return "busy"
	case OutcomeUnavailable:
		return "unavailable"
	case OutcomeForbidden:
		return "forbidden"
	}
	return "unknown"
}

// Answer is what the caller receives: nothing in it differs between two
// refusals.
type Answer struct {
	Outcome Outcome
	// List and Attrs are an accept's.
	List  string
	Attrs []Attr
}

// Decision is a decision: the answer, and the log record's fixed reason code
// and opaque account id, which never reach the caller.
type Decision struct {
	Answer
	Reason    string
	AccountID string
}

// The reasons a decision records.
const (
	reasonWrongPassword  = "wrong_password"
	reasonUnknownAccount = "unknown_account"
	reasonInvalidName    = "invalid_username"
	reasonDisabled       = "disabled"
	reasonNoVerifier     = "no_verifier"
	reasonVerifier       = "verifier_unusable"
	reasonWaiting        = "waiting"
	reasonLocked         = "locked"
	reasonGrantMissing   = "no_grant"
	reasonGearAdmin      = "gear_admin_needs_code"
	reasonDeviceUse      = "device_use"
	reasonSerial         = "serial_mismatch"
)

// Caller is who called: the node the presented key belongs to, and the
// request's correlation id for the log.
type Caller struct{ NodeID, CorrelationID string }

// PasswordRequest is a PAP login at gear, or (Inner) an EAP-TTLS/PAP inner
// tunnel. A zero Username is a name that did not parse.
type PasswordRequest struct {
	Device   string
	Inner    bool
	Username Username
	Password secret.Value
}

// CertificateRequest is an EAP-TLS device certificate. NameRefusal is
// ParseCertCN's refusal of its CommonName, "" when Name parsed.
type CertificateRequest struct {
	Device      string
	Name        CertName
	NameRefusal string
	Serial      *big.Int
}

// ErrDeviceNotFound is a device the registry does not hold.
var ErrDeviceNotFound = errors.New("radius: no such device")

type accountReader interface {
	ByUsername(ctx context.Context, name Username) (NetworkAccount, error)
	ByID(ctx context.Context, id string) (NetworkAccount, error)
}

type verifierClearer interface {
	ClearNetworkVerifier(ctx context.Context, accountID string) error
}

type checker interface {
	Check(v Verifier, pw secret.Value) bool
	Dummy(v Verifier, pw secret.Value)
}

// deviceLookup is the device registry as the decider reads it: a device's
// uses and profile, and the fact that a device was heard from, which clears
// its LAN-move warning (geekdojo/geekdojo-brain#1045).
type deviceLookup interface {
	DeviceInfo(ctx context.Context, id string) (Device, error)
	Seen(ctx context.Context, id string, at time.Time) error
}

type failureStore interface {
	Failures(ctx context.Context, accountID, sum string) (int, time.Time, error)
	Miss(ctx context.Context, accountID, sum string, now time.Time) (int, error)
	ResetFailures(ctx context.Context, accountID string) error
	RecordCleared(ctx context.Context, accountID string, username Username) error
	ForgetCleared(ctx context.Context, accountID string) error
	Cleared(ctx context.Context) ([]ClearedAccount, error)
}

type stateReader interface {
	Get(ctx context.Context) (State, error)
}

// sessionRecorder is the live sessions as accounting writes them (*Store,
// geekdojo/geekdojo-brain#1046).
type sessionRecorder interface {
	UpsertSession(ctx context.Context, s Session) error
	EndSession(ctx context.Context, k SessionKey) error
	EndNASSessions(ctx context.Context, device, nasIP string) error
}

// CheckCap is maxConcurrentChecks, the Cap the composition root passes.
const CheckCap = maxConcurrentChecks

// DeciderDeps are the decider's collaborators, from the composition root.
type DeciderDeps struct {
	Accounts accountReader
	Clearer  verifierClearer
	Checker  checker
	Devices  deviceLookup
	Failures failureStore
	State    stateReader
	// Sessions records the live sessions accounting reports.
	Sessions sessionRecorder
	// Now is the clock the waits are read against.
	Now func() time.Time
	// SelfNodeID is the control plane's own node: the only caller.
	SelfNodeID string
	// Cap is how many checks run at once.
	Cap int
	// Rand draws the dummy verifier.
	Rand io.Reader
	Log  *slog.Logger
}

// Decider decides each RADIUS request from the person's account, live.
type Decider struct {
	d     DeciderDeps
	dummy Verifier
	slots chan struct{}
	mu    sync.Mutex
	busy  map[Username]bool
}

// NewDecider returns a decider over d.
func NewDecider(d DeciderDeps) (*Decider, error) {
	if d.Accounts == nil || d.Clearer == nil || d.Checker == nil || d.Devices == nil || d.Failures == nil ||
		d.State == nil || d.Sessions == nil || d.Now == nil || d.Rand == nil || d.Log == nil {
		return nil, errors.New("radius: NewDecider: a collaborator is missing")
	}
	if d.Cap < 1 {
		return nil, fmt.Errorf("radius: NewDecider: the check cap is %d", d.Cap)
	}
	dummy, err := dummyVerifier(d.Rand)
	if err != nil {
		return nil, err
	}
	return &Decider{d: d, dummy: dummy, slots: make(chan struct{}, d.Cap), busy: map[Username]bool{}}, nil
}

func refuse(reason, accountID string) Decision {
	return Decision{Answer: Answer{Outcome: OutcomeRefuse}, Reason: reason, AccountID: accountID}
}

// unavailable logs a failed dependency at ERROR. Its values can come from a
// device on the network (a device id, an error quoting a request field), so
// each string is one line (CodeQL go/log-injection). attrs are key, value
// pairs.
func (dc *Decider) unavailable(ctx context.Context, c Caller, msg string, err error, attrs ...string) Decision {
	args := []any{"correlation_id", audit.OneLine(c.CorrelationID), "err", audit.OneLine(err.Error())}
	for _, a := range attrs {
		args = append(args, audit.OneLine(a))
	}
	dc.d.Log.ErrorContext(ctx, msg, args...)
	return Decision{Answer: Answer{Outcome: OutcomeUnavailable}}
}

// identityUnavailable is a failed account read: the identity service is the
// one dependency whose outage is expected and handled, so WARN.
func (dc *Decider) identityUnavailable(ctx context.Context, c Caller, err error) Decision {
	dc.d.Log.WarnContext(ctx, "radius: identity unavailable", "correlation_id", audit.OneLine(c.CorrelationID), "err", audit.OneLine(err.Error()))
	return Decision{Answer: Answer{Outcome: OutcomeUnavailable}}
}

// acquire takes a check slot and, for a parsed name, that name's one check,
// without blocking. ok false is busy.
func (dc *Decider) acquire(name Username) (release func(), ok bool) {
	select {
	case dc.slots <- struct{}{}:
	default:
		return nil, false
	}
	if name == "" {
		return func() { <-dc.slots }, true
	}
	dc.mu.Lock()
	if dc.busy[name] {
		dc.mu.Unlock()
		<-dc.slots
		return nil, false
	}
	dc.busy[name] = true
	dc.mu.Unlock()
	return func() {
		dc.mu.Lock()
		delete(dc.busy, name)
		dc.mu.Unlock()
		<-dc.slots
	}, true
}

func (dc *Decider) busyDecision(ctx context.Context, c Caller) Decision {
	dc.d.Log.WarnContext(ctx, "radius: busy, answered with silence", "correlation_id", c.CorrelationID)
	return Decision{Answer: Answer{Outcome: OutcomeBusy}}
}

// seen records that device id was heard from, whatever the request's
// outcome. A failed record is one WARN and changes no decision. The id comes
// from a device on the network, so it is one line (CodeQL go/log-injection).
func (dc *Decider) seen(ctx context.Context, id string) {
	if id == "" {
		return
	}
	if err := dc.d.Devices.Seen(ctx, id, dc.d.Now()); err != nil {
		dc.d.Log.WarnContext(ctx, "radius: record that a device was heard from",
			"device_id", audit.OneLine(id), "err", audit.OneLine(err.Error()))
	}
}

// device is the registered device with id; found false when there is none.
func (dc *Decider) device(ctx context.Context, id string) (Device, bool, error) {
	dev, err := dc.d.Devices.DeviceInfo(ctx, id)
	if errors.Is(err, ErrDeviceNotFound) {
		return Device{}, false, nil
	}
	if err != nil {
		return Device{}, false, err
	}
	return dev, true, nil
}

// DecidePassword decides a password login. Every refusal is the same 401
// and costs one Argon2id check; whatever cannot be decided is silence.
func (dc *Decider) DecidePassword(ctx context.Context, c Caller, req PasswordRequest) Decision {
	if c.NodeID != dc.d.SelfNodeID || c.NodeID == "" {
		return Decision{Answer: Answer{Outcome: OutcomeForbidden}}
	}
	dc.seen(ctx, req.Device)
	dev, found, err := dc.device(ctx, req.Device)
	if err != nil {
		return dc.unavailable(ctx, c, "radius: read the device", err, "device_id", req.Device)
	}
	st, err := dc.d.State.Get(ctx)
	if err != nil {
		return dc.unavailable(ctx, c, "radius: read the RADIUS state", err)
	}
	release, ok := dc.acquire(req.Username)
	if !ok {
		return dc.busyDecision(ctx, c)
	}
	defer release()
	pw := req.Password
	dummy := func(reason, accountID string) Decision {
		dc.d.Checker.Dummy(dc.dummy, pw)
		return refuse(reason, accountID)
	}
	usable := found && ((!req.Inner && dev.Uses.Gear) || (req.Inner && dev.Uses.Access && st.PasswordWiFi))
	switch {
	case !usable:
		return dummy(reasonDeviceUse, "")
	case req.Username == "":
		return dummy(reasonInvalidName, "")
	case pw.Len() > maxPasswordBytes:
		return dummy(reasonWrongPassword, "")
	}
	acct, err := dc.d.Accounts.ByUsername(ctx, req.Username)
	switch {
	case errors.Is(err, ErrAccountNotFound):
		return dummy(reasonUnknownAccount, "")
	case err != nil:
		return dc.identityUnavailable(ctx, c, err)
	case !acct.Enabled:
		return dummy(reasonDisabled, acct.ID)
	case acct.Verifier.Len() == 0:
		return dummy(reasonNoVerifier, acct.ID)
	}
	defer acct.Verifier.Destroy()
	v, err := ParseVerifier(acct.Verifier)
	if err != nil {
		dc.d.Log.ErrorContext(ctx, "radius: the account's network password verifier is unusable",
			"correlation_id", c.CorrelationID, "account_id", acct.ID, "err", err.Error())
		return dummy(reasonVerifier, acct.ID)
	}
	defer v.hash.Destroy()
	sum := verifierSum(acct.Verifier)
	count, last, err := dc.d.Failures.Failures(ctx, acct.ID, sum)
	if err != nil {
		return dc.unavailable(ctx, c, "radius: read the failure count", err, "account_id", acct.ID)
	}
	now := dc.d.Now()
	if count >= clearAt {
		// The clear at the 100th failure did not finish: the password is
		// never checked again, and the clear is retried (F-1043-04).
		d := dummy(reasonLocked, acct.ID)
		dc.clear(ctx, c, acct.ID, req.Username)
		return d
	}
	if waiting(now, last, count) {
		return dummy(reasonWaiting, acct.ID)
	}
	if !dc.d.Checker.Check(v, pw) {
		n, err := dc.d.Failures.Miss(ctx, acct.ID, sum, now)
		if err != nil {
			return dc.unavailable(ctx, c, "radius: record a failure", err, "account_id", acct.ID)
		}
		if n >= clearAt {
			dc.clear(ctx, c, acct.ID, req.Username)
		}
		return refuse(reasonWrongPassword, acct.ID)
	}
	if err := dc.d.Failures.ResetFailures(ctx, acct.ID); err != nil {
		return dc.unavailable(ctx, c, "radius: reset the failure count", err, "account_id", acct.ID)
	}
	if err := dc.d.Failures.ForgetCleared(ctx, acct.ID); err != nil {
		return dc.unavailable(ctx, c, "radius: forget a cleared password", err, "account_id", acct.ID)
	}
	level, reason := passwordLevel(acct, req.Inner)
	if reason != "" {
		return refuse(reason, acct.ID)
	}
	return dc.accept(ctx, c, dev, level, req.Inner, acct.ID, "")
}

// waiting reports whether an account with count failures, the last at last,
// is still in its wait at now. A clock that reads earlier than the last
// failure is not a wait (F-1043-19).
func waiting(now, last time.Time, count int) bool {
	w := waitFor(count)
	return w > 0 && !now.Before(last) && now.Before(last.Add(w))
}

// passwordLevel is the level a password login gets, or the refusal's
// reason. A gear login needs gear-read; gear-admin is refused until its
// authenticator code exists (Identity 9.7), whatever else is held. An inner
// tunnel needs join.
func passwordLevel(acct NetworkAccount, inner bool) (Level, string) {
	switch {
	case inner && acct.HasGrant(LevelJoin):
		return LevelJoin, ""
	case inner:
		return "", reasonGrantMissing
	case acct.HasGrant(LevelGearAdmin):
		return "", reasonGearAdmin
	case acct.HasGrant(LevelGearRead):
		return LevelGearRead, ""
	}
	return "", reasonGrantMissing
}

// accept is the accept for level on dev: the profile's attributes, the
// session lifetime, on network access Termination-Action, so the device
// re-authenticates rather than drops off when the session ends, and the
// Class tag the NAS echoes in accounting, which ties the session to the
// account and to recordID, the certificate's device record ("" on a
// password accept; geekdojo/geekdojo-brain#1046). Network access through the
// inner tunnel writes the outer session-state.
func (dc *Decider) accept(ctx context.Context, c Caller, dev Device, level Level, inner bool, accountID, recordID string) Decision {
	attrs, err := dev.Profile.attrsFor(level)
	if err != nil {
		return dc.unavailable(ctx, c, "radius: the device's profile holds an attribute RADIUS cannot send", err, "device_id", dev.ID)
	}
	attrs = append(attrs, Attr{Name: "Session-Timeout", Value: fmt.Sprint(int64(radiusSessionLifetime / time.Second))})
	list := ListReply
	if level == LevelJoin {
		attrs = append(attrs, Attr{Name: "Termination-Action", Value: "RADIUS-Request"})
		if inner {
			list = ListOuterSessionState
		}
	}
	attrs = append(attrs, Attr{Name: "Class", Value: classTag(level, accountID, recordID)})
	return Decision{Answer: Answer{Outcome: OutcomeAccept, List: list, Attrs: attrs}, AccountID: accountID}
}

// clear turns the account's network password off after 100 consecutive
// failures. A clear that fails keeps the count, so the next request is
// refused as locked and retries it.
func (dc *Decider) clear(ctx context.Context, c Caller, accountID string, name Username) {
	if err := dc.d.Clearer.ClearNetworkVerifier(ctx, accountID); err != nil {
		dc.d.Log.ErrorContext(ctx, "radius: could not turn off a network password after 100 failures",
			"correlation_id", c.CorrelationID, "account_id", accountID, "err", err.Error())
		return
	}
	if err := dc.d.Failures.ResetFailures(ctx, accountID); err != nil {
		dc.d.Log.ErrorContext(ctx, "radius: reset the failure count after a clear", "correlation_id", c.CorrelationID,
			"account_id", accountID, "err", err.Error())
	}
	if err := dc.d.Failures.RecordCleared(ctx, accountID, name); err != nil {
		dc.d.Log.ErrorContext(ctx, "radius: record a cleared password", "correlation_id", c.CorrelationID,
			"account_id", accountID, "err", err.Error())
	}
	dc.d.Log.WarnContext(ctx, "radius: network password cleared after 100 failures",
		"correlation_id", c.CorrelationID, "account_id", accountID)
}

// DecideCertificate decides an EAP-TLS device certificate. The growing
// waits don't apply: there is no password to guess.
func (dc *Decider) DecideCertificate(ctx context.Context, c Caller, req CertificateRequest) Decision {
	if c.NodeID != dc.d.SelfNodeID || c.NodeID == "" {
		return Decision{Answer: Answer{Outcome: OutcomeForbidden}}
	}
	dc.seen(ctx, req.Device)
	dev, found, err := dc.device(ctx, req.Device)
	if err != nil {
		return dc.unavailable(ctx, c, "radius: read the device", err, "device_id", req.Device)
	}
	release, ok := dc.acquire("")
	if !ok {
		return dc.busyDecision(ctx, c)
	}
	defer release()
	switch {
	case !found || !dev.Uses.Access:
		return refuse(reasonDeviceUse, "")
	case req.NameRefusal != "":
		return refuse(req.NameRefusal, "")
	}
	acct, err := dc.d.Accounts.ByID(ctx, req.Name.Account)
	switch {
	case errors.Is(err, ErrAccountNotFound):
		return refuse(reasonUnknownAccount, "")
	case err != nil:
		return dc.identityUnavailable(ctx, c, err)
	}
	acct.Verifier.Destroy()
	switch {
	case !acct.Enabled:
		return refuse(reasonDisabled, acct.ID)
	case !acct.HasGrant(LevelJoin):
		return refuse(reasonGrantMissing, acct.ID)
	}
	for _, rec := range acct.Devices {
		if rec.ID == req.Name.Device && req.Serial != nil && rec.Serial.Cmp(req.Serial) == 0 {
			return dc.accept(ctx, c, dev, LevelJoin, false, acct.ID, rec.ID)
		}
	}
	return refuse(reasonSerial, acct.ID)
}

// Account answers an Accounting-Request and keeps the live sessions
// (geekdojo/geekdojo-brain#1046): a Start or an Interim-Update carrying this
// control plane's Class tag records the session; a Stop ends it, with or
// without Class; an Accounting-On or Accounting-Off ends that NAS's
// sessions only. Anything else, and a request with a field it can't use,
// is answered and records nothing. A store write that fails is silence, so
// the NAS sends the request again on its own.
func (dc *Decider) Account(ctx context.Context, c Caller, req AccountingRequest) Decision {
	if c.NodeID != dc.d.SelfNodeID || c.NodeID == "" {
		return Decision{Answer: Answer{Outcome: OutcomeForbidden}}
	}
	dc.seen(ctx, req.Device)
	if req.NASIP == "" {
		return Decision{Answer: Answer{Outcome: OutcomeAccept}}
	}
	key := SessionKey{Device: req.Device, NASIP: req.NASIP, SessionID: req.SessionID}
	var err error
	switch req.Status {
	case acctStart, acctInterim:
		if req.SessionID == "" || !req.Tagged {
			break
		}
		err = dc.d.Sessions.UpsertSession(ctx, Session{SessionKey: key, AccountID: req.AccountID, Level: req.Level,
			RecordID: req.RecordID, UserName: req.User, Station: req.Station, Updated: dc.d.Now()})
	case acctStop:
		if req.SessionID != "" {
			err = dc.d.Sessions.EndSession(ctx, key)
		}
	case acctOn, acctOff:
		err = dc.d.Sessions.EndNASSessions(ctx, req.Device, req.NASIP)
	}
	if err != nil {
		return dc.unavailable(ctx, c, "radius: record a session from accounting", err, "device_id", req.Device)
	}
	return Decision{Answer: Answer{Outcome: OutcomeAccept}, AccountID: req.AccountID}
}

// The cleared-password warning.
const (
	alertClearedPrefix = "radius:password-cleared:"
	alertClearedTitle  = "A network password was turned off after 100 wrong attempts."
)

// Alerts is one warning per account whose network password 100 failures
// turned off. It goes once a decision finds the account's new password.
func (dc *Decider) Alerts(ctx context.Context, now time.Time) []proto.Alert {
	cleared, err := dc.d.Failures.Cleared(ctx)
	if err != nil {
		dc.d.Log.ErrorContext(ctx, "radius: read the cleared passwords for the alerts", "err", err.Error())
		return nil
	}
	out := make([]proto.Alert, 0, len(cleared))
	for _, a := range cleared {
		out = append(out, proto.Alert{
			ID: alertClearedPrefix + a.ID, Severity: proto.AlertWarn, Source: proto.AlertSourceSecurity,
			Title:  alertClearedTitle,
			Detail: a.Username + "'s network password was turned off after 100 wrong attempts in a row. It works again once they set a new one.",
			Since:  now,
		})
	}
	return out
}
