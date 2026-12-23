package radius

import (
	"context"
	"errors"
	"fmt"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/auth"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
)

// The network reads (geekdojo/geekdojo-brain#1047, Identity 9.6): a person's
// own network credentials for Profile and "Your account", and another
// person's for the Accounts drawer. Neither returns a verifier: only whether
// one is set, and the verifier read is destroyed on every path.

// Offer is what Profile offers a person to set up: a network password, Wi-Fi
// certificates, or both.
type Offer struct {
	Password     bool `json:"password"`
	Certificates bool `json:"certificates"`
}

// offerFor is the one offer rule, built on the checks the requests make
// (MayHoldPassword, MayIssueCertificate): a password while RADIUS is
// enabled and the grants let the person hold one, a certificate while the
// grants let them be issued one.
func offerFor(grants []Level, st State) Offer {
	return Offer{
		Password:     st.Enabled && MayHoldPassword(grants, st.PasswordWiFi),
		Certificates: MayIssueCertificate(grants, st.Enabled),
	}
}

// NetworkDevice is one Wi-Fi certificate issued to an account, as a person
// sees it: never its serial or key.
type NetworkDevice struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Platform string `json:"platform"`
	// Created is when it was issued, in unix milliseconds; 0 when the
	// record's date is not in the issue job's form.
	Created int64 `json:"created"`
}

// SelfView is GET /api/me/network: what the person may set up, whether
// their network password is set, their Wi-Fi certificates, and the job ids
// of the files this session may download once.
type SelfView struct {
	Offer       Offer           `json:"offer"`
	PasswordSet bool            `json:"passwordSet"`
	Devices     []NetworkDevice `json:"devices"`
	Files       []string        `json:"files"`
}

// PersonView is GET /api/accounts/{id}/network: the account's network
// grants, whether its network password is set, and its Wi-Fi certificates.
type PersonView struct {
	Grants      []Level         `json:"grants"`
	PasswordSet bool            `json:"passwordSet"`
	Devices     []NetworkDevice `json:"devices"`
}

// networkDevices is a's device records as a person sees them.
func networkDevices(a NetworkAccount) []NetworkDevice {
	out := make([]NetworkDevice, 0, len(a.Devices))
	for _, d := range a.Devices {
		v := NetworkDevice{ID: d.ID, Name: d.Name, Platform: string(d.Platform)}
		if !d.Created.IsZero() {
			v.Created = d.Created.UnixMilli()
		}
		out = append(out, v)
	}
	return out
}

// Mine is p's own network view: the account and RADIUS's state are read
// (ErrCheckUnavailable when either cannot be), and only p's files for p's
// own session are listed.
func (c *Credentials) Mine(ctx context.Context, p auth.Principal) (SelfView, error) {
	acct, st, err := c.facts(ctx, p.Sub)
	if err != nil {
		return SelfView{}, err
	}
	defer acct.Verifier.Destroy()
	files := c.d.Downloads.Ready(p.Sub, p.Session)
	if files == nil {
		files = []string{}
	}
	return SelfView{
		Offer: offerFor(acct.Grants, st), PasswordSet: acct.Verifier.Len() > 0,
		Devices: networkDevices(acct), Files: files,
	}, nil
}

// Person is the network view of the account with id. A missing account is
// ErrAccountNotFound; any other failed read wraps ErrCheckUnavailable.
func (c *Credentials) Person(ctx context.Context, id string) (PersonView, error) {
	acct, err := c.d.Accounts.ByID(ctx, id)
	if err != nil {
		if errors.Is(err, ErrAccountNotFound) {
			return PersonView{}, err
		}
		return PersonView{}, fmt.Errorf("%w: %w", ErrCheckUnavailable, err)
	}
	defer acct.Verifier.Destroy()
	grants := acct.Grants
	if grants == nil {
		grants = []Level{}
	}
	return PersonView{Grants: grants, PasswordSet: acct.Verifier.Len() > 0, Devices: networkDevices(acct)}, nil
}

// RevokeOwn submits the revocation of one of p's own Wi-Fi certificates.
// The spec names p's own account alone, so a device id of anyone else's
// account removes nothing; one's own revocation needs no fresh sign-in
// (the job's authorize step, C24).
func (c *Credentials) RevokeOwn(ctx context.Context, p auth.Principal, deviceID string) (*jobs.Job, error) {
	j, err := c.d.Runner.SubmitFor(ctx, p.Submitter(), accounts.KindRevokeDeviceCertificate,
		accounts.DeviceSpec{AccountID: p.Sub, DeviceID: deviceID}, nil)
	if err != nil {
		return nil, fmt.Errorf("radius: submit %s: %w", accounts.KindRevokeDeviceCertificate, err)
	}
	return j, nil
}
