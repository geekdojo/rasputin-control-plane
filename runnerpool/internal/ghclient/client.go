package ghclient

import (
	"context"
	"errors"
	"net/http"

	"github.com/actions/scaleset"
)

// ClientConfig is what a coordinator's scale set client is for.
type ClientConfig struct {
	GitHubConfigURL string
	InstallationID  int64
	SystemInfo      scaleset.SystemInfo
}

// NewClient builds the scale set client over base, its installation tokens
// coming from source (geekdojo/geekdojo-brain#1223). base is copied, not
// changed: the copy's Transport is a tokenRoundTripper over base's own
// (http.DefaultTransport when unset). opts are scaleset's own options (a
// logger, a retry policy); the HTTP client is always the copy.
func NewClient(cfg ClientConfig, source TokenSource, base *http.Client, opts ...scaleset.HTTPOption) (*scaleset.Client, error) {
	switch {
	case source == nil:
		return nil, errors.New("ghclient: NewClient: the token source is nil")
	case base == nil:
		return nil, errors.New("ghclient: NewClient: the base HTTP client is nil")
	case cfg.InstallationID <= 0:
		return nil, errors.New("ghclient: NewClient: the installation ID is not set")
	}
	hc := interceptedClient(base, source, cfg.InstallationID)
	placeholder := scaleset.JWTProviderFunc(func(context.Context) (string, error) { return placeholderJWT, nil })
	return scaleset.NewClientWithJWTProvider(scaleset.ClientWithJWTProviderConfig{
		GitHubConfigURL: cfg.GitHubConfigURL, InstallationID: cfg.InstallationID, SystemInfo: cfg.SystemInfo,
	}, placeholder, append(opts, scaleset.WithHTTPClient(hc))...)
}

// interceptedClient is a shallow copy of base whose Transport is a
// tokenRoundTripper over base's own, or http.DefaultTransport when base has
// none. base is not changed.
func interceptedClient(base *http.Client, source TokenSource, installationID int64) *http.Client {
	next := base.Transport
	if next == nil {
		next = http.DefaultTransport
	}
	hc := *base
	hc.Transport = &tokenRoundTripper{next: next, source: source, installationID: installationID}
	return &hc
}
