package apps

// The one declared sign-out value (geekdojo/geekdojo-brain#1029, Identity
// 7.5; app-sso.md §7.3, C4): what signing a person out does to an app's own
// session, read from its tile's sso block and rendered here, in Go, as the
// sentences the drawer, Profile's and Your account's APPS block, and the
// consequence sentences show. The UI renders the lines verbatim and holds no
// copy of its own (ARCH-PARITY).

import (
	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/tileschema"
)

// The reaches a sign-out has into an app's own session.
const (
	// ReachNow is an app that declares back-channel logout: the relay tells
	// it at once.
	ReachNow = "now"
	// ReachNextRefresh is an app whose refresh checks the identity service.
	ReachNextRefresh = "next_refresh"
	// ReachOwnSession is any other app: its own session runs until it ends
	// there.
	ReachOwnSession = "own_session"
)

// SignOut is an app's declared sign-out: its reach, the bound its tile
// declares for its own session, the credentials a sign-out does not affect,
// and the sentences that say so.
type SignOut struct {
	Reach       string   `json:"reach"`
	Bound       string   `json:"bound,omitempty"`
	NotAffected []string `json:"notAffected,omitempty"`
	Lines       []string `json:"lines"`
}

// SignOutOf is the one derivation of s's sign-out (E80): logout wins over
// refreshChecksIdP, and an app that declares neither keeps its own session
// until its bound. NotAffected is s's local credentials, in order.
func SignOutOf(s *tileschema.SSO) SignOut {
	if s == nil {
		return SignOut{Reach: ReachOwnSession, Lines: []string{"Its own session continues until it ends there."}}
	}
	out := SignOut{NotAffected: append([]string(nil), s.LocalCredentials...)}
	switch {
	case s.Logout != nil:
		out.Reach = ReachNow
		out.Lines = []string{"Signing out ends its session now."}
	case s.RefreshChecksIdP:
		out.Reach = ReachNextRefresh
		out.Lines = []string{"Signing out ends its session at its next refresh."}
	default:
		out.Reach, out.Bound = ReachOwnSession, s.SessionBound
		line := "Its own session continues until it ends there."
		if s.SessionBound != "" {
			line = "Its own session continues until it ends there: " + s.SessionBound + "."
		}
		out.Lines = []string{line}
	}
	if len(out.NotAffected) > 0 {
		out.Lines = append(out.Lines, "Not affected: "+accounts.JoinNames(out.NotAffected)+".")
	}
	return out
}
