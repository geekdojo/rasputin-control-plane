package main

import (
	"log/slog"
	"net/http"
	"net/url"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/ghapp"
)

// githubTokenGrants are the catalog tiles granted GitHub installation tokens
// through the app relay (geekdojo/geekdojo-brain#1223). None ships: a tile
// is granted here, by a reviewed change, once the runner pool's own gates
// are in place.
var githubTokenGrants = []string{}

// githubAPIBase is GitHub's REST API, the only GitHub the service calls.
const githubAPIBase = "https://api.github.com"

// githubCallTimeout bounds one GitHub call, below the relay's issue bound.
const githubCallTimeout = 10 * time.Second

// publicRepositoriesEnabled is the release switch for public runner groups
// (geekdojo/geekdojo-brain#1224). It ships false: a binding with a public
// group is refused as repository_public, and a private group alone is
// admitted. It turns on in a reviewed api release, never by a setting, once
// all of these hold: the schedule payload is seen (P5e or RPT-12 S7) beside
// P5's and P6's passes; the image hook case passes under --read-only with
// #1219's runner root; RPT-12's public steps pass on the bench; and Bryce
// has ruled on risks R3, R4, R6, R7 and R8.
const publicRepositoriesEnabled = false

// refuseGitHubRedirect is the GitHub client's CheckRedirect: it follows no
// redirect and hands the redirect's own answer back, which ghapp reports as
// a refusal. Go's client keeps the Authorization header on a same-host
// redirect, an https-to-http one included, so following one could send the
// App's JWT or an installation token to a URL nobody chose (F-1219-23).
func refuseGitHubRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

// newPoolCredentials builds the runner pool GitHub App service over the
// secrets service and the app rows, granting githubTokenGrants.
func newPoolCredentials(secretsSvc ghapp.CredentialStore, appsStore ghapp.AppLookup, logger *slog.Logger) (*ghapp.Service, error) {
	base, err := url.Parse(githubAPIBase)
	if err != nil {
		return nil, err
	}
	gh, err := ghapp.NewGitHub(&http.Client{Timeout: githubCallTimeout, CheckRedirect: refuseGitHubRedirect}, base)
	if err != nil {
		return nil, err
	}
	return ghapp.NewService(poolCredentialsDeps(secretsSvc, appsStore, gh, logger))
}

// poolCredentialsDeps is the service's collaborators as the composition
// root wires them, with the release switch.
func poolCredentialsDeps(secretsSvc ghapp.CredentialStore, appsStore ghapp.AppLookup, gh ghapp.GitHubAPI, logger *slog.Logger) ghapp.Deps {
	return ghapp.Deps{Secrets: secretsSvc, Apps: appsStore, Grants: ghapp.NewTileGrants(githubTokenGrants),
		GitHub: gh, Now: time.Now, Log: logger, PublicRepositories: publicRepositoriesEnabled}
}
