package accounts

import "context"

// ClaimApp is one app a custom claim can be sent to
// (geekdojo/geekdojo-brain#1021; identity-authz.md §3.4): its sign-in
// client's id, its display name, and the claim names it reads for its own
// access, which no claim sent to it may take.
type ClaimApp struct {
	ClientID string
	Name     string
	Reserved []string
}

// ClaimApps lists the apps a claim can be sent to. Only an app that
// declares the names it reads for its own access is listed, so a claim can
// never carry an app's role (ERR-CLOSED).
type ClaimApps interface {
	ClaimApps(ctx context.Context) ([]ClaimApp, error)
}

// NoClaimApps is ClaimApps before any app declares its reserved claim names
// (Identity 7.4 and 7.8, geekdojo/geekdojo-brain#1025 and #1028): no app, so
// every chosen app is refused. It follows NoAppSignIns' precedent.
type NoClaimApps struct{}

// ClaimApps lists no app.
func (NoClaimApps) ClaimApps(context.Context) ([]ClaimApp, error) { return nil, nil }

// claimAppsOf is apps' list, none for a nil apps: a missing list reads as
// no apps, so every chosen app is refused (ERR-CLOSED).
func claimAppsOf(ctx context.Context, apps ClaimApps) ([]ClaimApp, error) {
	if apps == nil {
		return nil, nil
	}
	return apps.ClaimApps(ctx)
}

// clientIDs is apps' client ids, in order.
func clientIDs(apps []ClaimApp) []string {
	out := make([]string, 0, len(apps))
	for _, a := range apps {
		out = append(out, a.ClientID)
	}
	return out
}
