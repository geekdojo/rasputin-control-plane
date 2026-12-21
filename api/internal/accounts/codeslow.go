package accounts

import (
	"context"
	"errors"
	"time"

	"github.com/geekdojo/rasputin-control-plane/proto"
)

// The codes-running-low warning (geekdojo/geekdojo-brain#330): one alert per
// enabled account that asks for a second step at every sign-in and holds
// CodesLowAt recovery codes or fewer (CodesLow). It is a state derived on
// read, as alerts.LastResort is: it shows while the fact holds and the first
// read after new codes are made no longer returns it. It carries the
// account's opaque id only, never a name or an email; the Accounts page
// names the person when it is read (Appendix F).

// CodesLowAlertPrefix is the codes-running-low alert's id before the
// account's opaque id.
const CodesLowAlertPrefix = "accounts:codes-low:"

// The alert's titles: the design's sentence for an administrator, and one
// for any other account (geekdojo/geekdojo-brain#330's scope).
const (
	codesLowAdminTitle   = "An administrator's recovery codes are running low."
	codesLowAccountTitle = "An account's recovery codes are running low."
	codesLowLastAdmin    = " This is the last administrator."
)

// CodesWatchUsers are the reads CodesWatch makes (*Users). Administrators
// counts admin held directly or through any group
// (geekdojo/geekdojo-brain#1195), so the last-administrator line does too.
type CodesWatchUsers interface {
	Directory(ctx context.Context) ([]Listed, error)
	Administrators(ctx context.Context) ([]Account, error)
	CredentialList(ctx context.Context, sub string) ([]Credential, error)
}

// CodesWatch derives the codes-running-low warnings.
type CodesWatch struct{ u CodesWatchUsers }

// NewCodesWatch checks u and returns a CodesWatch. It does no I/O.
func NewCodesWatch(u CodesWatchUsers) (*CodesWatch, error) {
	if u == nil {
		return nil, errors.New("accounts: NewCodesWatch: the users are nil")
	}
	return &CodesWatch{u: u}, nil
}

// Alerts is one warning per account whose codes are running low, or none.
// Any read that fails raises nothing, never a partial set: a warning says a
// fact is true, and an unread fact is not one. The identity service being
// unreadable is its own alert. Nothing is logged: this runs on every alerts
// read, and a line per poll would add no fact.
func (w *CodesWatch) Alerts(ctx context.Context, now time.Time) []proto.Alert {
	all, err := w.u.Directory(ctx)
	if err != nil {
		return nil
	}
	admins, err := w.u.Administrators(ctx)
	if err != nil {
		return nil
	}
	admin := make(map[string]bool, len(admins))
	enabledAdmins := 0
	for _, a := range admins {
		admin[a.ID] = true
		if a.Enabled {
			enabledAdmins++
		}
	}
	var out []proto.Alert
	for _, a := range all {
		if !a.Enabled || !a.RequireMFA {
			continue
		}
		creds, err := w.u.CredentialList(ctx, a.ID)
		if err != nil {
			return nil
		}
		if _, codes := signInOf(creds); !CodesLow(a.RequireMFA, codes) {
			continue
		}
		title := codesLowAccountTitle
		if admin[a.ID] {
			title = codesLowAdminTitle
			if enabledAdmins == 1 {
				title += codesLowLastAdmin
			}
		}
		out = append(out, proto.Alert{
			ID:          CodesLowAlertPrefix + a.ID,
			Severity:    proto.AlertWarn,
			Source:      proto.AlertSourceSecurity,
			Title:       title,
			Since:       now,
			RelatedKind: "accounts",
			RelatedID:   a.ID,
		})
	}
	return out
}
