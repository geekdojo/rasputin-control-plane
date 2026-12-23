package radius

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	idclient "github.com/geekdojo/rasputin-control-plane/api/internal/identity/client"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/flows"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/removednames"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

// The account attributes the decider reads. AttrNetworkGrants is the
// accounts package's AttrNetwork; the other two are admin-only attributes
// the user profile declares (flows.AdminOnlyAttributes).
const (
	AttrNetworkGrants   = "rasputin_network"
	AttrNetworkVerifier = flows.AttrNetworkVerifier
	AttrNetworkDevices  = flows.AttrNetworkDevices
)

// listingPage is how many accounts one brief listing asks for. A page that
// comes back full is an error, never a truncated search.
const listingPage = 1000

// ErrAccountNotFound is an account that does not exist.
var ErrAccountNotFound = errors.New("radius: no such account")

// errIdentityUnavailable wraps every other failure to read an account: the
// decider cannot decide, so it answers with silence.
var errIdentityUnavailable = errors.New("radius: the identity service could not be read")

// Admin is the Admin API session (*idclient.Session).
type Admin interface {
	Admin(ctx context.Context, method, path string, in, out any) (idclient.Response, error)
}

// DeviceRecord is one rasputin_network_devices value: a device certificate
// issued to the account, with the platform, date and name it was issued
// for (geekdojo/geekdojo-brain#1047 lists them).
type DeviceRecord struct {
	ID       string
	Serial   *big.Int
	Platform Platform
	Created  time.Time
	Name     string
}

// NetworkAccount is what the decider reads of an account. Verifier is held
// as a secret from the moment it is decoded (ADR-0009).
type NetworkAccount struct {
	ID string
	// Username is the account's sign-in name, which a warning names the
	// person by (geekdojo/geekdojo-brain#1046).
	Username string
	Enabled  bool
	Grants   []Level
	Verifier secret.Value
	Devices  []DeviceRecord
}

// UnmarshalJSON decodes the account's representation. The verifier's bytes
// go straight into a secret.Value, never through a Go string. A device
// record that does not parse is dropped, so it matches no certificate.
func (a *NetworkAccount) UnmarshalJSON(b []byte) error {
	var rep struct {
		ID         string                       `json:"id"`
		Username   string                       `json:"username"`
		Enabled    bool                         `json:"enabled"`
		Attributes map[string][]json.RawMessage `json:"attributes"`
	}
	if err := json.Unmarshal(b, &rep); err != nil {
		return err
	}
	*a = NetworkAccount{ID: rep.ID, Username: rep.Username, Enabled: rep.Enabled}
	for _, raw := range rep.Attributes[AttrNetworkGrants] {
		var s string
		if json.Unmarshal(raw, &s) == nil {
			a.Grants = append(a.Grants, Level(s))
		}
	}
	if vs := rep.Attributes[AttrNetworkVerifier]; len(vs) > 0 {
		raw := vs[0]
		a.Verifier = secret.New(bytes.TrimSuffix(bytes.TrimPrefix(raw, []byte(`"`)), []byte(`"`)))
		for _, v := range vs {
			clear(v)
		}
	}
	for _, raw := range rep.Attributes[AttrNetworkDevices] {
		var s string
		if json.Unmarshal(raw, &s) != nil {
			continue
		}
		if d, ok := parseDeviceRecord(s); ok {
			a.Devices = append(a.Devices, d)
		}
	}
	return nil
}

// parseDeviceRecord reads "<id>:<serial>:<platform>:<created>:<name>"; the
// name may itself hold ':'.
func parseDeviceRecord(s string) (DeviceRecord, bool) {
	f := strings.SplitN(s, ":", 5)
	if len(f) != 5 || !ValidDeviceID(f[0]) {
		return DeviceRecord{}, false
	}
	serial, err := ParseSerial(f[1])
	if err != nil {
		return DeviceRecord{}, false
	}
	d := DeviceRecord{ID: f[0], Serial: serial, Platform: Platform(f[2]), Name: f[4]}
	// The issue job writes unix seconds (formatDeviceRecord). A date in any
	// other form leaves Created zero and keeps the record: the decider
	// matches the serial alone.
	if created, err := strconv.ParseInt(f[3], 10, 64); err == nil {
		d.Created = time.Unix(created, 0).UTC()
	}
	return d, true
}

// ValidAccountID reports whether id has an account id's form, the
// identity service's UUID (accountIDPattern, the form the dummy id takes in
// NewKeycloakAccounts). An endpoint
// checks it before an id reaches the identity service's path (SEC-INPUT).
func ValidAccountID(id string) bool { return accountIDPattern.MatchString(id) }

// HasGrant reports whether the account holds level.
func (a NetworkAccount) HasGrant(level Level) bool {
	for _, g := range a.Grants {
		if g == level {
			return true
		}
	}
	return false
}

// KeycloakAccounts reads accounts from the identity service's Admin API: the
// model service for the decider's account reads.
type KeycloakAccounts struct {
	admin Admin
	realm string
	// dummyID is a UUID-shaped account id no account holds, drawn once: an
	// unknown name reads it, so a known name and an unknown one make the
	// same Admin API round trips.
	dummyID string
}

// NewKeycloakAccounts returns the reader, drawing its dummy id from rand.
func NewKeycloakAccounts(admin Admin, realm string, rand io.Reader) (*KeycloakAccounts, error) {
	if admin == nil || realm == "" || rand == nil {
		return nil, errors.New("radius: NewKeycloakAccounts: a collaborator is missing")
	}
	b := make([]byte, 16)
	if _, err := io.ReadFull(rand, b); err != nil {
		return nil, fmt.Errorf("radius: draw the dummy account id: %w", err)
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	h := hex.EncodeToString(b)
	id := h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
	return &KeycloakAccounts{admin: admin, realm: realm, dummyID: id}, nil
}

func (k *KeycloakAccounts) usersPath() string {
	return "/admin/realms/" + url.PathEscape(k.realm) + "/users"
}

// listingQuery is the brief listing's query. It names no account, so no
// sign-in name ever reaches a request path, and so none reaches the
// identity client's log (F-1043-01).
var listingQuery = fmt.Sprintf("?briefRepresentation=true&first=0&max=%d", listingPage)

// ByUsername finds the account whose sign-in name is name, in normal form,
// from the brief listing, and reads it. An unknown name reads the dummy id
// instead, whose 404 is ErrAccountNotFound (F-1043-15). Two matches and a
// full page are errors, as is any failed read.
func (k *KeycloakAccounts) ByUsername(ctx context.Context, name Username) (NetworkAccount, error) {
	var list []struct {
		ID       string `json:"id"`
		Username string `json:"username"`
	}
	if _, err := k.admin.Admin(ctx, http.MethodGet, k.usersPath()+listingQuery, nil, &list); err != nil {
		return NetworkAccount{}, fmt.Errorf("%w: list the accounts: %w", errIdentityUnavailable, err)
	}
	if len(list) >= listingPage {
		return NetworkAccount{}, fmt.Errorf("%w: the account listing came back full (%d)", errIdentityUnavailable, len(list))
	}
	id := ""
	for _, u := range list {
		if removednames.Normal(u.Username) != string(name) {
			continue
		}
		if id != "" {
			return NetworkAccount{}, fmt.Errorf("%w: two accounts share one sign-in name", errIdentityUnavailable)
		}
		id = u.ID
	}
	if id == "" {
		var discard json.RawMessage
		_, err := k.admin.Admin(ctx, http.MethodGet, k.usersPath()+"/"+url.PathEscape(k.dummyID), nil, &discard)
		if err == nil || errors.Is(err, idclient.ErrNotFound) {
			return NetworkAccount{}, ErrAccountNotFound
		}
		return NetworkAccount{}, fmt.Errorf("%w: read the account: %w", errIdentityUnavailable, err)
	}
	return k.ByID(ctx, id)
}

// ByID reads the account with id. A missing account is ErrAccountNotFound.
func (k *KeycloakAccounts) ByID(ctx context.Context, id string) (NetworkAccount, error) {
	var a NetworkAccount
	if _, err := k.admin.Admin(ctx, http.MethodGet, k.usersPath()+"/"+url.PathEscape(id), nil, &a); err != nil {
		if errors.Is(err, idclient.ErrNotFound) {
			return NetworkAccount{}, ErrAccountNotFound
		}
		return NetworkAccount{}, fmt.Errorf("%w: read the account: %w", errIdentityUnavailable, err)
	}
	return a, nil
}
