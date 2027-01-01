package ghclient

import (
	"context"
	"errors"
	"fmt"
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
	hc.CheckRedirect = sameHostRedirect(base.CheckRedirect)
	return &hc
}

// maxRedirects is net/http's own limit, kept when the base has no policy.
const maxRedirects = 10

// sameHostRedirect refuses a redirect that is not https or whose host is not
// exactly the original request's host: every request the client sends can
// carry a token (geekdojo/geekdojo-brain#1225, F-1225-10), and Go re-sends
// the Authorization header to any host under the original's domain. Message
// sessions inherit the rule with the client. A redirect it allows then goes
// to next, or to net/http's limit of 10 when next is nil.
func sameHostRedirect(next func(*http.Request, []*http.Request) error) func(*http.Request, []*http.Request) error {
	return func(req *http.Request, via []*http.Request) error {
		if len(via) == 0 {
			return errors.New("ghclient: a redirect with no original request")
		}
		if req.URL.Scheme != "https" || req.URL.Host != via[0].URL.Host {
			return fmt.Errorf("ghclient: refused a redirect to another host or to a scheme that is not https (%s)", req.URL.Scheme)
		}
		if next != nil {
			return next(req, via)
		}
		if len(via) >= maxRedirects {
			return errors.New("ghclient: stopped after 10 redirects")
		}
		return nil
	}
}
