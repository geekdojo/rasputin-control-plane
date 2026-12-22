package radius

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/geekdojo/rasputin-control-plane/api/internal/auth"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/lanaddr"
	"github.com/geekdojo/rasputin-control-plane/api/internal/secrets"
	"github.com/geekdojo/rasputin-control-plane/api/internal/secretstore"
	"github.com/geekdojo/rasputin-control-plane/api/internal/tlsca"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

// The device registry (geekdojo/geekdojo-brain#1045, Identity 9.4): the
// network devices an administrator registers, each with a shared secret
// held only in the secret store at devices/radius/<id>. A request is decided
// before anything is held (CheckAdd, CheckEdit); its job is submitted with
// the secret held beside it, never in its spec (Submit), and the job writes
// the store entry before the row (registryjobs.go). The registry is the
// converger's DeviceSource, the decider's device lookup, and the source of
// two per-device warnings: a device left out because its secret could not
// be read, and a device that may still point at an address the control
// plane no longer has.

// The shared secret's bounds: at least 16 bytes, which FreeRADIUS's own
// 12-byte floor sits under, and at most 128, the most RFC 2865 gear takes.
const (
	minSharedSecretBytes = 16
	maxSharedSecretBytes = 128
)

// deviceKind is the device kind the registry's secrets live under.
const deviceKind = "radius"

// registryActor is the registry's one actor at the secrets service.
var registryActor = secrets.DeviceActor(deviceKind)

// CodeDeviceNotFound is an edit naming a device the registry does not hold.
const CodeDeviceNotFound = "device_not_found"

// The registry's request refusals (ERR-MESSAGE).
const (
	sentenceSecretShort     = "A shared secret must be at least 16 characters."
	sentenceSecretLong      = "A shared secret must be at most 128 characters."
	sentenceSecretChars     = "A shared secret can use only letters, digits and printable symbols other than spaces, quotation marks, backslashes, $ and %."
	sentenceSecretCommon    = "That shared secret is too common. Choose another."
	sentenceAddress         = "Enter the device's IPv4 address, or a range of up to 256 addresses written like 192.168.1.0/24."
	sentenceAddressTaken    = "Another RADIUS device already uses this address."
	sentenceUses            = "Choose at least one use for this device: signing in to it, or putting devices on the network."
	sentenceTransport       = "Choose udp or radsec as the device's transport."
	sentenceDisconnectPort  = "The Disconnect port must be a number from 1 to 65535, or off."
	sentenceProfileLevel    = "A device profile sets attributes only for join, gear-read or gear-admin."
	sentenceAttrUnknown     = "That isn't a reply attribute a device profile can set."
	sentenceTransportChange = "A device's transport can't be changed. Remove the device and add it again."
	sentenceRadSecCA        = "Enable RADIUS before adding a RadSec device: its certificate comes from RADIUS's certificate authority, which enabling RADIUS creates."
	sentenceDeviceUnknown   = "There's no RADIUS device with this id."
)

// sentenceAttrDenied and sentenceAttrValue name the attribute; the name
// always comes from a fixed list, never from the request.
const (
	sentenceAttrDenied = "%s is set by RADIUS itself, so a device profile can't set it."
	sentenceAttrValue  = "The value for %s isn't one it can take."
	// mppeDeniedName stands for every MS-MPPE- attribute, which are
	// refused by prefix.
	mppeDeniedName = "An MS-MPPE key attribute"
)

// deviceSecrets is the secrets service as the registry uses it
// (*secrets.Service).
type deviceSecrets interface {
	Read(ctx context.Context, a secrets.Actor, r secrets.Ref) (secrets.Secret, error)
	Create(ctx context.Context, a secrets.Actor, r secrets.Ref, v secret.Value) (int, error)
	Replace(ctx context.Context, a secrets.Actor, r secrets.Ref, v secret.Value) (int, error)
	Delete(ctx context.Context, a secrets.Actor, r secrets.Ref) error
}

// registryStore is the slice of Store the registry uses.
type registryStore interface {
	ListDevices(ctx context.Context) (int64, []DeviceRow, error)
	GetDevice(ctx context.Context, id string) (DeviceRow, error)
	AddressTaken(ctx context.Context, addr netip.Prefix, exceptID string) (bool, error)
	InsertDevice(ctx context.Context, r DeviceRow) error
	UpdateDevice(ctx context.Context, r DeviceRow) error
	DeleteDevice(ctx context.Context, id string) error
	DeviceSeen(ctx context.Context, id string, at time.Time) error
}

// RegistryDeps are the registry's collaborators, from the composition root.
type RegistryDeps struct {
	Store   registryStore
	Secrets deviceSecrets
	// Deny is the shipped deny list, the network password's.
	Deny DenyChecker
	// Runner submits an administrator's job; Jobs submits its converge.
	Runner credRunner
	Jobs   ChildSubmitter
	// Downloads holds each RadSec device's one-time file.
	Downloads *Downloads
	// NetworkCA loads the network-access CA, never creating one
	// (tlsca.Load); ControlplaneCA is a RadSec file's anchor.
	NetworkCA      func() (*tlsca.CA, error)
	ControlplaneCA *tlsca.CA
	// LAN is the control plane's LAN addresses: a moved device's warning
	// names the primary one.
	LAN func() lanaddr.Snapshot
	// Rand draws device ids and keys; Now dates the gear certificates.
	Rand io.Reader
	Now  func() time.Time
	Log  *slog.Logger
}

// Registry is the device registry's business service.
type Registry struct {
	d     RegistryDeps
	holds *holds
	log   *slog.Logger

	mu sync.Mutex
	// leftOut are the devices the last Devices call could not read a
	// secret for, by id; each call replaces it.
	leftOut map[string]leftOutDevice
}

// leftOutDevice is a device Devices left out, as its warning names it.
type leftOutDevice struct {
	name    string
	address netip.Prefix
}

// NewRegistry checks d and returns the registry. It does no I/O.
func NewRegistry(d RegistryDeps) (*Registry, error) {
	if d.Store == nil || d.Secrets == nil || d.Deny == nil || d.Runner == nil || d.Jobs == nil || d.Downloads == nil ||
		d.NetworkCA == nil || d.ControlplaneCA == nil || d.LAN == nil || d.Rand == nil || d.Now == nil || d.Log == nil {
		return nil, errors.New("radius: NewRegistry: a collaborator is missing")
	}
	return &Registry{d: d, holds: &holds{m: map[string]held{}}, log: d.Log.With("component", "radius"),
		leftOut: map[string]leftOutDevice{}}, nil
}

// deviceRef is device id's secret reference.
func deviceRef(id string) (secrets.Ref, error) { return secrets.DeviceSecret(deviceKind, id) }

// Devices is the converger's DeviceSource: every registered device, each
// UDP device with its shared secret read from the store. A secret the store
// answers absent or refused leaves that device out. Any other failure
// leaves it out too and marks the call unavailable: the list then comes
// with an error wrapping ErrStoreUnavailable (F-1045-08). RadSec devices
// read nothing. radsec is true while any RadSec device exists.
func (r *Registry) Devices(ctx context.Context) (int64, []Client, bool, error) {
	gen, rows, err := r.d.Store.ListDevices(ctx)
	if err != nil {
		return 0, nil, false, err
	}
	var (
		clients     []Client
		radsec      bool
		unavailable error
	)
	left := map[string]leftOutDevice{}
	for _, row := range rows {
		c := Client{Device: row.Device(), Addr: row.Address, Transport: row.Transport}
		if row.Transport == TransportRadSec {
			radsec = true
			clients = append(clients, c)
			continue
		}
		ref, err := deviceRef(row.ID)
		if err == nil {
			var s secrets.Secret
			s, err = r.d.Secrets.Read(ctx, registryActor, ref)
			if err == nil {
				c.Secret = s.Value
				clients = append(clients, c)
				continue
			}
		}
		if !errors.Is(err, secretstore.ErrNotFound) && !errors.Is(err, secrets.ErrForbidden) && !errors.Is(err, secrets.ErrInvalidRef) {
			unavailable = errors.Join(unavailable, err)
		}
		left[row.ID] = leftOutDevice{name: row.Name, address: row.Address}
		r.log.WarnContext(ctx, "radius: a device was left out: its shared secret could not be read",
			"device_id", row.ID, "ref", ref.String(), "err", err.Error())
	}
	r.mu.Lock()
	r.leftOut = left
	r.mu.Unlock()
	if unavailable != nil {
		return gen, clients, radsec, fmt.Errorf("%w: %w", ErrStoreUnavailable, unavailable)
	}
	return gen, clients, radsec, nil
}

// DeviceInfo is the decider's lookup: ErrDeviceNotFound for an id the
// registry does not hold.
func (r *Registry) DeviceInfo(ctx context.Context, id string) (Device, error) {
	row, err := r.d.Store.GetDevice(ctx, id)
	if err != nil {
		return Device{}, err
	}
	return row.Device(), nil
}

// Seen records that device id was heard from at at, which clears its moved
// warning. An unknown id is nil.
func (r *Registry) Seen(ctx context.Context, id string, at time.Time) error {
	return r.d.Store.DeviceSeen(ctx, id, at)
}

// The registry's warnings, raised and cleared on facts.
const (
	alertLeftOutPrefix = "radius:device-left-out:"
	alertLeftOutTitle  = "RADIUS couldn't read a device's shared secret."
	alertMovedPrefix   = "radius:device-moved:"
	alertMovedTitle    = "A RADIUS device may still point at the control plane's old address."
	// alertRelatedKind is what every registry warning is about.
	alertRelatedKind = "network-device"
)

// Alerts are one warning per device the last converge left out, and one
// per device that may still point at an address the control plane no
// longer has. A left-out warning clears at the next converge that reads
// the device's secret; a moved one at the device's first request.
func (r *Registry) Alerts(ctx context.Context, now time.Time) []proto.Alert {
	var out []proto.Alert
	r.mu.Lock()
	for id, d := range r.leftOut {
		out = append(out, proto.Alert{
			ID: alertLeftOutPrefix + id, Severity: proto.AlertWarn, Source: proto.AlertSourceSecurity,
			Title: alertLeftOutTitle,
			Detail: fmt.Sprintf("RADIUS left %s (%s) out, so it doesn't answer that device. Once the secret store is ready, "+
				"enable RADIUS again to bring it back, or edit the device and give it a new shared secret.", d.name, clientIPAddr(d.address)),
			Since: now, RelatedKind: alertRelatedKind, RelatedID: id,
		})
	}
	r.mu.Unlock()
	_, rows, err := r.d.Store.ListDevices(ctx)
	if err != nil {
		r.log.ErrorContext(ctx, "radius: read the devices for the alerts", "err", err.Error())
		return sortAlerts(out)
	}
	primary := "its current LAN address"
	if ip := r.d.LAN().PrimaryIP(); ip != nil {
		primary = ip.String()
	}
	for _, row := range rows {
		if !row.Moved {
			continue
		}
		out = append(out, proto.Alert{
			ID: alertMovedPrefix + row.ID, Severity: proto.AlertWarn, Source: proto.AlertSourceSecurity,
			Title: alertMovedTitle,
			Detail: fmt.Sprintf("The control plane's LAN address changed. Point %s at %s for RADIUS. "+
				"This warning clears when RADIUS next hears from it.", row.Name, primary),
			Since: now, RelatedKind: alertRelatedKind, RelatedID: row.ID,
		})
	}
	return sortAlerts(out)
}

// sortAlerts orders alerts by id, so a read is stable.
func sortAlerts(as []proto.Alert) []proto.Alert {
	slices.SortFunc(as, func(a, b proto.Alert) int { return strings.Compare(a.ID, b.ID) })
	return as
}

// DeviceInput is an add or an edit, as the route parsed it. Secret is a
// UDP device's shared secret (on an edit, empty keeps the stored one);
// ImportPassword is a RadSec device's file password. The check owns both.
type DeviceInput struct {
	Name           string
	Address        string
	Uses           Uses
	Transport      string
	Profile        map[string][]Attr
	DisconnectPort *int
	Secret         secret.Value
	ImportPassword secret.Value
}

// Destroy destroys the input's secret and import password.
func (in DeviceInput) Destroy() {
	in.Secret.Destroy()
	in.ImportPassword.Destroy()
}

// DeviceSpec is radius.device_add's and radius.device_edit's spec. It holds
// no secret: the shared secret or import password is held beside the job.
type DeviceSpec struct {
	DeviceID       string      `json:"deviceId"`
	Name           string      `json:"name"`
	Address        string      `json:"address"`
	Gear           bool        `json:"gear"`
	Access         bool        `json:"access"`
	Transport      Transport   `json:"transport"`
	Profile        profileJSON `json:"profile,omitempty"`
	DisconnectPort int         `json:"disconnectPort"`
}

// DeviceRemoveSpec is radius.device_remove's spec.
type DeviceRemoveSpec struct {
	DeviceID string `json:"deviceId"`
}

// row is the spec as a row, refusing any spec that is not one CheckAdd or
// CheckEdit would have built.
func (s DeviceSpec) row() (DeviceRow, error) {
	addr, err := netip.ParsePrefix(s.Address)
	if err != nil || !usableClientPrefix(addr) || !ValidDeviceID(s.DeviceID) || !validDeviceName(s.Name) ||
		(s.Transport != TransportUDP && s.Transport != TransportRadSec) {
		return DeviceRow{}, ErrSpec
	}
	p := Profile{}
	if len(s.Profile) > 0 {
		p.Custom = map[Level][]Attr{}
		for lvl, attrs := range s.Profile {
			for _, a := range attrs {
				p.Custom[lvl] = append(p.Custom[lvl], Attr(a))
			}
		}
	}
	return DeviceRow{ID: s.DeviceID, Name: s.Name, Address: addr, Uses: Uses{Gear: s.Gear, Access: s.Access},
		Transport: s.Transport, Profile: p, DisconnectPort: s.DisconnectPort}, nil
}

// DevicePayload is a checked add or edit: its job's spec, the value held
// beside it (the shared secret, or a RadSec file's import password; empty
// on an edit that keeps the secret), and the console session a RadSec
// file is delivered to. Destroy destroys the held value.
type DevicePayload struct {
	Spec    DeviceSpec
	held    secret.Value
	session auth.SessionRef
}

// Destroy destroys the held value.
func (p *DevicePayload) Destroy() { p.held.Destroy() }

// CheckAdd decides an add, in order: the fields (*Refused invalid_request),
// the address against the registered ones, then the secret or the RadSec
// device's import password and CA. A deny list that cannot be read is
// ErrDenyListUnreadable, under one ERROR record; a store read that fails is
// ErrCheckUnavailable. Allowed, it returns the payload, which then owns the
// input's held value; refused, the caller destroys the input.
func (r *Registry) CheckAdd(ctx context.Context, p auth.Principal, in DeviceInput) (*DevicePayload, error) {
	spec, ref := checkFields(in)
	if ref != nil {
		return nil, ref
	}
	if err := r.checkAddress(ctx, spec.Address, ""); err != nil {
		return nil, err
	}
	var held, other secret.Value
	switch spec.Transport {
	case TransportUDP:
		if err := r.checkSecret(ctx, in.Secret); err != nil {
			return nil, err
		}
		held, other = in.Secret, in.ImportPassword
	case TransportRadSec:
		if err := r.checkRadSec(in.ImportPassword); err != nil {
			return nil, err
		}
		held, other = in.ImportPassword, in.Secret
	}
	id, err := newDeviceID(r.d.Rand)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCheckUnavailable, err)
	}
	spec.DeviceID = id
	other.Destroy()
	return &DevicePayload{Spec: spec, held: held, session: p.Session}, nil
}

// CheckEdit decides an edit of device id: an unknown id is *Refused
// device_not_found, a transport change is refused, and then as CheckAdd,
// the address checked against every other device. With no secret the
// stored one is kept. A RadSec device's edit holds nothing.
func (r *Registry) CheckEdit(ctx context.Context, p auth.Principal, id string, in DeviceInput) (*DevicePayload, error) {
	row, err := r.d.Store.GetDevice(ctx, id)
	if errors.Is(err, ErrDeviceNotFound) {
		return nil, &Refused{Code: CodeDeviceNotFound, Sentence: sentenceDeviceUnknown}
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCheckUnavailable, err)
	}
	spec, ref := checkFields(in)
	if ref != nil {
		return nil, ref
	}
	if spec.Transport != row.Transport {
		return nil, invalid(sentenceTransportChange)
	}
	if err := r.checkAddress(ctx, spec.Address, id); err != nil {
		return nil, err
	}
	var held secret.Value
	if spec.Transport == TransportUDP && in.Secret.Len() > 0 {
		if err := r.checkSecret(ctx, in.Secret); err != nil {
			return nil, err
		}
		held = in.Secret
	} else {
		in.Secret.Destroy()
	}
	in.ImportPassword.Destroy()
	spec.DeviceID = id
	return &DevicePayload{Spec: spec, held: held, session: p.Session}, nil
}

// checkRadSec decides a RadSec add: the gear file's import password must
// be at least importPasswordMinChars characters, and the network-access CA
// that issues the gear certificate must exist (F-1045-04).
func (r *Registry) checkRadSec(importPw secret.Value) error {
	if utf8.RuneCount(importPw.Reveal()) < importPasswordMinChars {
		return invalid(sentenceImportPassword)
	}
	_, err := r.d.NetworkCA()
	switch {
	case errors.Is(err, tlsca.ErrCAAbsent):
		return invalid(sentenceRadSecCA)
	case err != nil:
		return fmt.Errorf("%w: %w", ErrCheckUnavailable, err)
	}
	return nil
}

func invalid(sentence string) *Refused { return &Refused{Code: CodeInvalid, Sentence: sentence} }

// checkFields checks everything but the address's uniqueness and the
// secret, and returns the spec they make (with no device id yet).
func checkFields(in DeviceInput) (DeviceSpec, *Refused) {
	if !validDeviceName(in.Name) {
		return DeviceSpec{}, invalid(sentenceDeviceName)
	}
	addr, ok := ParseDeviceAddress(in.Address)
	if !ok {
		return DeviceSpec{}, invalid(sentenceAddress)
	}
	if !in.Uses.Gear && !in.Uses.Access {
		return DeviceSpec{}, invalid(sentenceUses)
	}
	t := Transport(in.Transport)
	if t != TransportUDP && t != TransportRadSec {
		return DeviceSpec{}, invalid(sentenceTransport)
	}
	port := DefaultDisconnectPort
	if in.DisconnectPort != nil {
		port = *in.DisconnectPort
	}
	if port < 0 || port > 65535 {
		return DeviceSpec{}, invalid(sentenceDisconnectPort)
	}
	profile, ref := checkProfile(in.Profile)
	if ref != nil {
		return DeviceSpec{}, ref
	}
	return DeviceSpec{Name: in.Name, Address: addr.String(), Gear: in.Uses.Gear, Access: in.Uses.Access,
		Transport: t, Profile: profile, DisconnectPort: port}, nil
}

// profileLevels are the levels a device profile sets attributes for.
var profileLevels = map[Level]bool{LevelJoin: true, LevelGearRead: true, LevelGearAdmin: true}

// checkProfile checks each level and each attribute through
// CheckCustomAttr.
func checkProfile(in map[string][]Attr) (profileJSON, *Refused) {
	if len(in) == 0 {
		return nil, nil
	}
	out := profileJSON{}
	for lvl, attrs := range in {
		if !profileLevels[Level(lvl)] {
			return nil, invalid(sentenceProfileLevel)
		}
		for _, a := range attrs {
			if err := CheckCustomAttr(a); err != nil {
				return nil, invalid(customAttrSentence(a, err))
			}
			out[Level(lvl)] = append(out[Level(lvl)], attrJSON(a))
		}
	}
	return out, nil
}

// customAttrSentence is CheckCustomAttr's refusal of a as a sentence. A
// name is named only when a fixed list holds it: the denied list, or the
// allowlist for a wrong value. An unknown name is never echoed.
func customAttrSentence(a Attr, err error) string {
	switch {
	case errors.Is(err, errDeniedAttr) && customDenied[a.Name]:
		return fmt.Sprintf(sentenceAttrDenied, a.Name)
	case errors.Is(err, errDeniedAttr):
		return fmt.Sprintf(sentenceAttrDenied, mppeDeniedName)
	}
	if _, ok := customAllowed[a.Name]; ok {
		return fmt.Sprintf(sentenceAttrValue, a.Name)
	}
	return sentenceAttrUnknown
}

// ParseDeviceAddress reads a device's address: an IPv4 address, which is
// its /32, or a masked prefix from /24 to /32. An unmasked range, IPv6,
// unspecified, loopback, multicast or link-local is refused.
func ParseDeviceAddress(s string) (netip.Prefix, bool) {
	var p netip.Prefix
	if strings.Contains(s, "/") {
		var err error
		if p, err = netip.ParsePrefix(s); err != nil {
			return netip.Prefix{}, false
		}
	} else {
		a, err := netip.ParseAddr(s)
		if err != nil {
			return netip.Prefix{}, false
		}
		p = netip.PrefixFrom(a, 32)
	}
	a := p.Addr()
	if !usableClientPrefix(p) || a.IsLoopback() || a.IsMulticast() || a.IsLinkLocalUnicast() || a.Zone() != "" {
		return netip.Prefix{}, false
	}
	return p, true
}

// checkAddress refuses an address another device holds.
func (r *Registry) checkAddress(ctx context.Context, address, exceptID string) error {
	addr, err := netip.ParsePrefix(address)
	if err != nil {
		return invalid(sentenceAddress)
	}
	taken, err := r.d.Store.AddressTaken(ctx, addr, exceptID)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrCheckUnavailable, err)
	}
	if taken {
		return invalid(sentenceAddressTaken)
	}
	return nil
}

// checkSecret is CheckSharedSecret as a request refusal.
func (r *Registry) checkSecret(ctx context.Context, v secret.Value) error {
	sentence, err := CheckSharedSecret(v, r.d.Deny)
	if err != nil {
		r.log.LogAttrs(ctx, slog.LevelError, "The password deny list could not be read, so a RADIUS shared secret was refused.",
			slog.String("event", "pwpolicy.list_unreadable"), slog.String("err", err.Error()))
		return ErrDenyListUnreadable
	}
	if sentence != "" {
		return invalid(sentence)
	}
	return nil
}

// CheckSharedSecret returns the sentence of the first rule v breaks: fewer
// than 16 or more than 128 bytes, a byte a configuration string cannot
// carry (sharedSecretByte, the rule secretLine renders by), or the shipped
// deny list; "" when it breaks none. An unreadable deny list is an error
// wrapping ErrDenyListUnreadable. The bytes are read in place, never copied.
func CheckSharedSecret(v secret.Value, deny DenyChecker) (string, error) {
	b := v.Reveal()
	switch {
	case len(b) < minSharedSecretBytes:
		return sentenceSecretShort, nil
	case len(b) > maxSharedSecretBytes:
		return sentenceSecretLong, nil
	}
	for _, c := range b {
		if !sharedSecretByte(c) {
			return sentenceSecretChars, nil
		}
	}
	ref, err := deny.Check(v, "", "")
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrDenyListUnreadable, err)
	}
	if ref.Refused() {
		return sentenceSecretCommon, nil
	}
	return "", nil
}

// Submit submits kind (radius.device_add or radius.device_edit) for p with
// pl's held value beside the job, put before the job's first step can run.
// Submit owns pl: a submission that fails destroys what it held.
func (r *Registry) Submit(ctx context.Context, p auth.Principal, kind string, pl *DevicePayload) (*jobs.Job, error) {
	id := ""
	j, err := r.d.Runner.SubmitFor(ctx, p.Submitter(), kind, pl.Spec, func(jobID string) error {
		id = jobID
		r.holds.put(jobID, held{password: pl.held, session: pl.session})
		return nil
	})
	if err != nil {
		if id != "" {
			r.holds.drop(id)
		} else {
			pl.Destroy()
		}
		return nil, err
	}
	return j, nil
}

// TakeDownload is a RadSec device's file, once, for its owner from the
// console session that asked for it (Downloads.Take).
func (r *Registry) TakeDownload(jobID, sub string, session auth.SessionRef) (DeviceFile, bool) {
	return r.d.Downloads.Take(jobID, sub, session)
}
