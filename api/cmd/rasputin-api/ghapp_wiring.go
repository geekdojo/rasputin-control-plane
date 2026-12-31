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

// newPoolCredentials builds the runner pool GitHub App service over the
// secrets service and the app rows, granting githubTokenGrants.
func newPoolCredentials(secretsSvc ghapp.CredentialStore, appsStore ghapp.AppLookup, logger *slog.Logger) (*ghapp.Service, error) {
	base, err := url.Parse(githubAPIBase)
	if err != nil {
		return nil, err
	}
	gh, err := ghapp.NewGitHub(&http.Client{Timeout: githubCallTimeout}, base)
	if err != nil {
		return nil, err
	}
	return ghapp.NewService(ghapp.Deps{Secrets: secretsSvc, Apps: appsStore, Grants: ghapp.NewTileGrants(githubTokenGrants),
		GitHub: gh, Now: time.Now, Log: logger})
}
