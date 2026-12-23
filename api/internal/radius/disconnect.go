package radius

import (
	"context"
	"crypto/hmac"
	"crypto/md5" // RFC 3579's Message-Authenticator is HMAC-MD5 by definition (RFC 5176 §3.3)
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"layeh.com/radius"
	"layeh.com/radius/rfc2865"
	"layeh.com/radius/rfc2866"
	"layeh.com/radius/rfc2869"
	"layeh.com/radius/rfc3576"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/audit"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/lanaddr"
	"github.com/geekdojo/rasputin-control-plane/api/internal/secrets"
	"github.com/geekdojo/rasputin-control-plane/proto"
)

// Signing a person off the network (geekdojo/geekdojo-brain#1046, Identity
// 9.5): when someone loses network access, each live session the rule says
// must end gets one RFC 5176 Disconnect-Request, sent to the NAS its
// accounting came from on its device's Disconnect port, from the control
// plane's primary LAN address, never resent. Each device's answer is
// recorded on the job. A device that doesn't confirm keeps a warning naming
// the person until a fact clears it, and gear that can't be sent to keeps
// the session until its Session-Timeout (D22).

// DisconnectReplyTimeout bounds one Disconnect exchange: the wait for the
// device's answer to the one packet sent. It is an I/O bound, never a
// retry.
const DisconnectReplyTimeout = 5 * time.Second

// UntilSessionTimeout is a device that can't be sent a Disconnect, a RadSec
// device or one whose Disconnect port is off: its session ends at
// Session-Timeout, within 7 days.
const UntilSessionTimeout accounts.Result = "until_session_timeout"

// hookEnded is a sign-off that sent at least one Disconnect-Request, or
// would have but for a failure before the packet left (F-1046-20).
const hookEnded = "ended"

// targetDevicePrefix names a network device's target on the job.
const targetDevicePrefix = "radius-device:"

// deletedPerson is the warning's name for a person whose account is gone.
const deletedPerson = "a person whose account was deleted"

// The unconfirmed sign-off's warning.
const (
	alertUnconfirmedPrefix = "radius:disconnect-unconfirmed:"
	alertUnconfirmedTitle  = "A network device did not confirm it signed someone out."
)

// sessionKeeper is the live sessions as a sign-off reads and settles them
// (*Store).
type sessionKeeper interface {
	SessionsFor(ctx context.Context, accountID string) ([]Session, error)
	DeleteSession(ctx context.Context, k SessionKey) error
	MarkUnconfirmed(ctx context.Context, k SessionKey, at time.Time, person string) error
	Unconfirmed(ctx context.Context) ([]MarkedSession, error)
}

// disconnectDevices reads a device's Disconnect port, transport and secret
// reference (*Store).
type disconnectDevices interface {
	GetDevice(ctx context.Context, id string) (DeviceRow, error)
}

// disconnectSecrets reads a device's shared secret (*secrets.Service).
type disconnectSecrets interface {
	Read(ctx context.Context, a secrets.Actor, r secrets.Ref) (secrets.Secret, error)
}

// DisconnectorDeps are the sign-off's collaborators, from the composition
// root.
type DisconnectorDeps struct {
	State    stateReader
	Sessions sessionKeeper
	Devices  disconnectDevices
	Accounts credAccounts
	Secrets  disconnectSecrets
	// LAN is the control plane's LAN addresses: each Disconnect is sent
	// from the primary one.
	LAN func() lanaddr.Snapshot
	// Now dates an unconfirmed mark; Rand draws each packet's Identifier.
	Now  func() time.Time
	Rand io.Reader
	Log  *slog.Logger
	// Reply bounds one exchange (DisconnectReplyTimeout).
	Reply time.Duration
}

// Disconnector signs people off the network devices their sessions run on.
type Disconnector struct {
	d   DisconnectorDeps
	log *slog.Logger
	mu  sync.Mutex // Rand is not safe for concurrent reads
}

// NewDisconnector checks d and returns the sign-off. It does no I/O.
func NewDisconnector(d DisconnectorDeps) (*Disconnector, error) {
	if d.State == nil || d.Sessions == nil || d.Devices == nil || d.Accounts == nil || d.Secrets == nil || d.LAN == nil ||
		d.Now == nil || d.Rand == nil || d.Log == nil {
		return nil, errors.New("radius: NewDisconnector: a collaborator is missing")
	}
	if d.Reply <= 0 {
		return nil, fmt.Errorf("radius: NewDisconnector: the reply bound is %s", d.Reply)
	}
	return &Disconnector{d: d, log: d.Log.With("component", "radius")}, nil
}

// mustDisconnect is THE decision whether lost access ends session s of the
// account acct, read as it is now (found false: the account is gone). It is
// keyed on the values the decider decides from, so a session ends exactly
// when its next request would be refused:
//   - a gone or disabled account ends every session;
//   - a certificate session ends unless join is held and its device record
//     kept; a cleared network password leaves it alone;
//   - a password session ends when the account has no verifier, or when
//     passwordLevel no longer gives it its level.
//
// rasputin_app_role is no input: the decider never reads it.
func mustDisconnect(acct NetworkAccount, found bool, s Session) bool {
	if !found || !acct.Enabled {
		return true
	}
	if s.RecordID != "" {
		if !acct.HasGrant(LevelJoin) {
			return true
		}
		return !slices.ContainsFunc(acct.Devices, func(r DeviceRecord) bool { return r.ID == s.RecordID })
	}
	if acct.Verifier.Len() == 0 {
		return true
	}
	level, _ := passwordLevel(acct, s.Level == LevelJoin)
	return level != s.Level
}

// The results of one exchange, worst last.
type exchangeResult int

const (
	resultACK exchangeResult = iota
	resultNAK
	resultNoAnswer
)

func (r exchangeResult) target() accounts.Result {
	switch r {
	case resultACK:
		return accounts.Delivered
	case resultNAK:
		return accounts.Refused
	}
	return accounts.Unreachable
}

// deviceTarget is one device's sessions to sign off, and what it can be
// sent.
type deviceTarget struct {
	id       string
	sessions []Session
	// row is the device read; ok false when it couldn't be read.
	row DeviceRow
	ok  bool
	// secret is the device's shared secret; nil when it can't be sent.
	secret []byte
	worst  exchangeResult
}

// SignOff ends accountID's live sessions that mustDisconnect says must end,
// on every device that supports Disconnect-Message, and returns one target
// per device with its worst result. With RADIUS off, or no session
// recorded, it does nothing. An error is a read it couldn't make, before
// any packet was sent: the RADIUS state, the sessions, or the account.
func (dc *Disconnector) SignOff(ctx context.Context, accountID string) (accounts.Outcome, error) {
	st, err := dc.d.State.Get(ctx)
	if err != nil {
		return accounts.Outcome{}, fmt.Errorf("radius: read the RADIUS state: %w", err)
	}
	if !st.Enabled {
		return accounts.Outcome{Outcome: hookNotNeeded}, nil
	}
	all, err := dc.d.Sessions.SessionsFor(ctx, accountID)
	if err != nil {
		return accounts.Outcome{}, err
	}
	if len(all) == 0 {
		return accounts.Outcome{Outcome: hookNotNeeded}, nil
	}
	acct, err := dc.d.Accounts.ByID(ctx, accountID)
	found := true
	switch {
	case errors.Is(err, ErrAccountNotFound):
		found = false
	case err != nil:
		return accounts.Outcome{}, fmt.Errorf("radius: read the account: %w", err)
	}
	var chosen []Session
	for _, s := range all {
		if mustDisconnect(acct, found, s) {
			chosen = append(chosen, s)
		}
	}
	acct.Verifier.Destroy()
	person := deletedPerson
	if found {
		person = audit.OneLine(acct.Username)
	}
	devices := dc.targets(ctx, chosen)
	out := accounts.Outcome{Outcome: hookNotNeeded}
	var send []*deviceTarget
	for _, t := range devices {
		if t.ok && (t.row.Transport == TransportRadSec || t.row.DisconnectPort == 0) {
			dc.log.InfoContext(ctx, "radius: this device can't be sent a Disconnect, so the session lasts until its Session-Timeout",
				dc.attrs(ctx, t.id, accountID, "event", "radius.disconnect", "result", string(UntilSessionTimeout))...)
			continue
		}
		out.Outcome = hookEnded
		send = append(send, t)
	}
	dc.send(ctx, accountID, person, send)
	for _, t := range devices {
		r := t.worst.target()
		if t.ok && (t.row.Transport == TransportRadSec || t.row.DisconnectPort == 0) {
			r = UntilSessionTimeout
		}
		out.Targets = append(out.Targets, accounts.TargetResult{Target: targetDevicePrefix + t.id, Result: r})
	}
	return out, nil
}

// targets groups the chosen sessions by device, in device order, and reads
// each device. A device that can't be read is sent nothing and counts as
// unreachable.
func (dc *Disconnector) targets(ctx context.Context, chosen []Session) []*deviceTarget {
	byID := map[string]*deviceTarget{}
	var out []*deviceTarget
	for _, s := range chosen {
		t := byID[s.Device]
		if t == nil {
			t = &deviceTarget{id: s.Device}
			byID[s.Device] = t
			out = append(out, t)
		}
		t.sessions = append(t.sessions, s)
	}
	slices.SortFunc(out, func(a, b *deviceTarget) int { return strings.Compare(a.id, b.id) })
	for _, t := range out {
		row, err := dc.d.Devices.GetDevice(ctx, t.id)
		if err != nil {
			dc.log.ErrorContext(ctx, "radius: read a network device to sign someone off it", "job_id", jobs.JobIDFromContext(ctx),
				"device_id", audit.OneLine(t.id), "err", audit.OneLine(err.Error()))
			continue
		}
		t.row, t.ok = row, true
	}
	return out
}

// attrs are a disconnect record's fields: the job, the device and the
// account, then more.
func (dc *Disconnector) attrs(ctx context.Context, device, accountID string, more ...any) []any {
	return append([]any{"job_id", jobs.JobIDFromContext(ctx), "device_id", audit.OneLine(device), "account_id", accountID}, more...)
}

// send sends each target's sessions one Disconnect-Request each, all in
// parallel, and settles each session's row by its answer: deleted when the
// session is gone, marked unconfirmed for person otherwise. A target whose
// secret, address or device can't be had is unreachable, and nothing is
// sent to it.
func (dc *Disconnector) send(ctx context.Context, accountID, person string, targets []*deviceTarget) {
	if len(targets) == 0 {
		return
	}
	primary, ok := dc.d.LAN().Primary()
	type job struct {
		t  *deviceTarget
		s  Session
		id byte
	}
	var work []job
	for _, t := range targets {
		t.worst = resultNoAnswer
		if !ok {
			dc.log.WarnContext(ctx, "radius: the control plane has no LAN address to send a Disconnect from",
				dc.attrs(ctx, t.id, accountID, "event", "radius.disconnect", "result", "no_answer", "reason", "no_lan_address")...)
		}
		if !ok || !t.ok {
			dc.markAll(ctx, accountID, person, t)
			continue
		}
		if t.secret = dc.secret(ctx, t.id); t.secret == nil {
			dc.markAll(ctx, accountID, person, t)
			continue
		}
		t.worst = resultACK
		for _, s := range t.sessions {
			id, err := dc.identifier()
			if err != nil {
				dc.log.ErrorContext(ctx, "radius: draw a Disconnect identifier", dc.attrs(ctx, t.id, accountID, "err", err.Error())...)
				t.worst = resultNoAnswer
				dc.mark(ctx, accountID, person, s)
				continue
			}
			work = append(work, job{t: t, s: s, id: id})
		}
	}
	results := make([]exchangeResult, len(work))
	var wg sync.WaitGroup
	for i, w := range work {
		wg.Go(func() {
			results[i] = dc.exchange(ctx, accountID, person, primary.IP, w.t, w.s, w.id)
		})
	}
	wg.Wait()
	for i, w := range work {
		w.t.worst = max(w.t.worst, results[i])
	}
	for _, t := range targets {
		clear(t.secret)
	}
}

// identifier draws one packet Identifier from Rand.
func (dc *Disconnector) identifier() (byte, error) {
	dc.mu.Lock()
	defer dc.mu.Unlock()
	var b [1]byte
	if _, err := io.ReadFull(dc.d.Rand, b[:]); err != nil {
		return 0, err
	}
	return b[0], nil
}

// secret reads device id's shared secret as the registry's actor; nil, and
// one ERROR record, when it can't be read.
func (dc *Disconnector) secret(ctx context.Context, id string) []byte {
	ref, err := deviceRef(id)
	if err == nil {
		var s secrets.Secret
		if s, err = dc.d.Secrets.Read(ctx, registryActor, ref); err == nil {
			defer s.Value.Destroy()
			return slices.Clone(s.Value.Reveal())
		}
	}
	dc.log.ErrorContext(ctx, "radius: read a network device's shared secret to sign someone off it", "job_id", jobs.JobIDFromContext(ctx),
		"device_id", audit.OneLine(id), "ref", ref.String(), "err", audit.OneLine(err.Error()))
	return nil
}

func (dc *Disconnector) markAll(ctx context.Context, accountID, person string, t *deviceTarget) {
	for _, s := range t.sessions {
		dc.mark(ctx, accountID, person, s)
	}
}

// mark records that s's sign-off went unconfirmed; a write that fails is
// one ERROR record.
func (dc *Disconnector) mark(ctx context.Context, accountID, person string, s Session) {
	if err := dc.d.Sessions.MarkUnconfirmed(ctx, s.SessionKey, dc.d.Now(), person); err != nil {
		dc.log.ErrorContext(ctx, "radius: record an unconfirmed sign-off", dc.attrs(ctx, s.Device, accountID, "err", err.Error())...)
	}
}

// forget deletes s's row once the device says the session is gone.
func (dc *Disconnector) forget(ctx context.Context, accountID string, s Session) {
	if err := dc.d.Sessions.DeleteSession(ctx, s.SessionKey); err != nil {
		dc.log.ErrorContext(ctx, "radius: forget a signed-off session", dc.attrs(ctx, s.Device, accountID, "err", err.Error())...)
	}
}

// exchange sends s's one Disconnect-Request from src to its NAS on t's
// Disconnect port, waits at most Reply for an authentic answer, and settles
// the row. Never resent: Retry is 0, and an unauthentic or unparseable
// answer is dropped, so it ends as no answer at the bound.
func (dc *Disconnector) exchange(ctx context.Context, accountID, person string, src net.IP, t *deviceTarget, s Session, id byte) exchangeResult {
	pkt, err := disconnectPacket(id, t.secret, s)
	if err != nil {
		dc.log.ErrorContext(ctx, "radius: build a Disconnect-Request", dc.attrs(ctx, t.id, accountID, "err", err.Error())...)
		dc.mark(ctx, accountID, person, s)
		return resultNoAnswer
	}
	client := radius.Client{Retry: 0, MaxPacketErrors: 0, Dialer: net.Dialer{LocalAddr: &net.UDPAddr{IP: src}}}
	xctx, cancel := context.WithTimeout(ctx, dc.d.Reply)
	defer cancel()
	answer, err := client.Exchange(xctx, pkt, net.JoinHostPort(s.NASIP, strconv.Itoa(t.row.DisconnectPort)))
	switch {
	case err != nil:
		more := []any{"event", "radius.disconnect", "result", "no_answer"}
		var oe *net.OpError
		if errors.As(err, &oe) && oe.Op == "dial" {
			more = append(more, "reason", "bind")
		}
		dc.log.WarnContext(ctx, "radius: a network device did not answer a Disconnect-Request", dc.attrs(ctx, t.id, accountID, more...)...)
		dc.mark(ctx, accountID, person, s)
		return resultNoAnswer
	case answer.Code == radius.CodeDisconnectACK:
		dc.log.InfoContext(ctx, "radius: a network device signed someone off", dc.attrs(ctx, t.id, accountID,
			"event", "radius.disconnect", "result", "ack")...)
		dc.forget(ctx, accountID, s)
		return resultACK
	case answer.Code == radius.CodeDisconnectNAK:
		cause := rfc3576.ErrorCause_Get(answer)
		dc.log.WarnContext(ctx, "radius: a network device refused a Disconnect-Request", dc.attrs(ctx, t.id, accountID,
			"event", "radius.disconnect", "result", "nak", "error_cause", int(cause))...)
		if cause == rfc3576.ErrorCause_Value_SessionContextNotFound {
			dc.forget(ctx, accountID, s)
		} else {
			dc.mark(ctx, accountID, person, s)
		}
		return resultNAK
	default:
		dc.log.WarnContext(ctx, "radius: a network device answered a Disconnect-Request with another code", dc.attrs(ctx, t.id, accountID,
			"event", "radius.disconnect", "result", "no_answer", "code", int(answer.Code))...)
		dc.mark(ctx, accountID, person, s)
		return resultNoAnswer
	}
}

// disconnectPacket is s's Disconnect-Request (RFC 5176 §3): its User-Name,
// Acct-Session-Id and Calling-Station-Id where recorded, and a
// Message-Authenticator, HMAC-MD5 under the secret over the packet with a
// zero Request Authenticator (RFC 5176 §3.3). The library's Encode then sets
// the Request Authenticator, MD5 over the packet with 16 zero octets and
// the secret (§2.3). Nothing else is computed here (SEC-CRYPTO).
func disconnectPacket(id byte, secret []byte, s Session) (*radius.Packet, error) {
	p := &radius.Packet{Code: radius.CodeDisconnectRequest, Identifier: id, Secret: secret}
	add := func(set func(*radius.Packet, string) error, v string) error {
		if v == "" {
			return nil
		}
		return set(p, v)
	}
	if err := errors.Join(add(rfc2865.UserName_AddString, s.UserName), add(rfc2866.AcctSessionID_AddString, s.SessionID),
		add(rfc2865.CallingStationID_AddString, s.Station)); err != nil {
		return nil, fmt.Errorf("radius: a Disconnect-Request attribute: %w", err)
	}
	var zero [md5.Size]byte
	if err := rfc2869.MessageAuthenticator_Add(p, zero[:]); err != nil {
		return nil, fmt.Errorf("radius: a Disconnect-Request attribute: %w", err)
	}
	wire, err := p.MarshalBinary()
	if err != nil {
		return nil, fmt.Errorf("radius: encode a Disconnect-Request: %w", err)
	}
	mac := hmac.New(md5.New, secret)
	mac.Write(wire)
	if err := rfc2869.MessageAuthenticator_Set(p, mac.Sum(nil)); err != nil {
		return nil, fmt.Errorf("radius: a Disconnect-Request attribute: %w", err)
	}
	return p, nil
}

// Alerts is one warning per device and person whose sign-off a device
// didn't confirm, while the mark is within the session lifetime. A fact
// clears it by deleting the row: a Stop or an Accounting-On or -Off from
// that NAS, the device's removal, or a later confirmed sign-off. Otherwise
// it goes 7 days after the mark, when the session's Session-Timeout has
// ended it, compared here at read time; no timer runs.
func (dc *Disconnector) Alerts(ctx context.Context, now time.Time) []proto.Alert {
	rows, err := dc.d.Sessions.Unconfirmed(ctx)
	if err != nil {
		dc.log.ErrorContext(ctx, "radius: read the unconfirmed sign-offs for the alerts", "err", err.Error())
		return nil
	}
	seen := map[string]bool{}
	var out []proto.Alert
	for _, r := range rows {
		if !r.Unconfirmed.Add(radiusSessionLifetime).After(now) {
			continue
		}
		id := alertUnconfirmedPrefix + r.Device + ":" + r.AccountID
		if seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, proto.Alert{
			ID: id, Severity: proto.AlertWarn, Source: proto.AlertSourceSecurity,
			Title: alertUnconfirmedTitle,
			Detail: audit.OneLine(r.DeviceName + " did not confirm it ended " + r.Person + "'s session. " +
				"It ends when they sign out, when the device restarts, or within 7 days."),
			Since: now, RelatedKind: alertRelatedKind, RelatedID: r.Device,
		})
	}
	return sortAlerts(out)
}
