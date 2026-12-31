package ghapp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/geekdojo/rasputin-control-plane/secret"
)

// HTTPDoer sends one request. *http.Client satisfies it.
type HTTPDoer interface {
	Do(req *http.Request) (*http.Response, error)
}

// maxResponseBytes bounds how much of one GitHub answer is read.
const maxResponseBytes = 1 << 20

// GitHub is the two GitHub REST calls the service makes as the App: listing
// its installations and minting an installation token. It makes no decision.
type GitHub struct {
	doer HTTPDoer
	base *url.URL
}

// NewGitHub is the client over doer at base, https://api.github.com in
// production. It refuses a nil doer or URL.
func NewGitHub(doer HTTPDoer, base *url.URL) (*GitHub, error) {
	switch {
	case doer == nil:
		return nil, errors.New("ghapp: NewGitHub: the HTTP client is nil")
	case base == nil:
		return nil, errors.New("ghapp: NewGitHub: the base URL is nil")
	}
	return &GitHub{doer: doer, base: base}, nil
}

// Account is the GitHub account an installation belongs to.
type Account struct {
	ID    int64  `json:"id"`
	Login string `json:"login"`
	// Type is Organization or User.
	Type string `json:"type"`
}

// Installation is one installation of the App, as GitHub lists it.
type Installation struct {
	ID          int64             `json:"id"`
	AppID       int64             `json:"app_id"`
	Account     Account           `json:"account"`
	Permissions map[string]string `json:"permissions"`
}

// MintBody is the body of a token request: the repositories (repository
// scope only) and the permissions the token carries.
type MintBody struct {
	RepositoryIDs []int64           `json:"repository_ids,omitempty"`
	Permissions   map[string]string `json:"permissions"`
}

// Minted is an installation token and when GitHub says it expires. The
// caller destroys Token.
type Minted struct {
	Token     secret.Value
	ExpiresAt time.Time
}

// ListInstallations is GET /app/installations?per_page=2 as the App: two
// are enough to tell exactly one from more than one.
func (g *GitHub) ListInstallations(ctx context.Context, jwt secret.Value) ([]Installation, error) {
	const op = "list_installations"
	body, err := g.call(ctx, op, http.MethodGet, "/app/installations?per_page=2", jwt, nil, http.StatusOK)
	if err != nil {
		return nil, err
	}
	var out []Installation
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, &GitHubError{Op: op, Status: http.StatusOK, Kind: ErrUnavailable, Err: errors.New("the answer is not a list of installations")}
	}
	return out, nil
}

// CreateToken is POST /app/installations/{id}/access_tokens as the App, with
// body.
func (g *GitHub) CreateToken(ctx context.Context, jwt secret.Value, installationID int64, body MintBody) (Minted, error) {
	const op = "create_token"
	in, err := json.Marshal(body)
	if err != nil {
		return Minted{}, fmt.Errorf("ghapp: encode the token request: %w", err)
	}
	out, err := g.call(ctx, op, http.MethodPost, "/app/installations/"+strconv.FormatInt(installationID, 10)+"/access_tokens",
		jwt, in, http.StatusCreated)
	if err != nil {
		return Minted{}, err
	}
	defer clear(out)
	var w struct {
		Token     string    `json:"token"`
		ExpiresAt time.Time `json:"expires_at"`
	}
	if err := json.Unmarshal(out, &w); err != nil {
		return Minted{}, &GitHubError{Op: op, Status: http.StatusCreated, Kind: ErrUnavailable, Err: errors.New("the answer is not a token")}
	}
	return Minted{Token: secret.New([]byte(w.Token)), ExpiresAt: w.ExpiresAt}, nil
}

// call sends one request and returns the body of an answer with status
// want. Any other answer is a *GitHubError: ErrRefused for 401, 403, 404 and
// 422, ErrUnavailable for everything else and for a transport failure. Its
// body is never kept.
func (g *GitHub) call(ctx context.Context, op, method, path string, jwt secret.Value, in []byte, want int) ([]byte, error) {
	u, err := g.base.Parse(path)
	if err != nil {
		return nil, fmt.Errorf("ghapp: %s: build the URL: %w", op, err)
	}
	var rd io.Reader
	if in != nil {
		rd = bytes.NewReader(in)
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), rd)
	if err != nil {
		return nil, fmt.Errorf("ghapp: %s: build the request: %w", op, err)
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("Authorization", "Bearer "+string(jwt.Reveal()))
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := g.doer.Do(req)
	if err != nil {
		return nil, &GitHubError{Op: op, Kind: ErrUnavailable, Err: transportCause(err)}
	}
	defer resp.Body.Close()
	ge := &GitHubError{Op: op, Status: resp.StatusCode, RequestID: resp.Header.Get("X-GitHub-Request-Id")}
	if resp.StatusCode != want {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxResponseBytes))
		switch resp.StatusCode {
		case http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusUnprocessableEntity:
			ge.Kind = ErrRefused
		default:
			ge.Kind = ErrUnavailable
		}
		return nil, ge
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		ge.Kind, ge.Err = ErrUnavailable, transportCause(err)
		return nil, ge
	}
	if len(body) > maxResponseBytes {
		clear(body)
		ge.Kind, ge.Err = ErrUnavailable, fmt.Errorf("the answer is larger than %d bytes", maxResponseBytes)
		return nil, ge
	}
	return body, nil
}

// transportCause keeps a transport error's kind and drops its text when that
// text could carry the request: a *url.Error names the URL, which holds no
// secret, but is reduced to its operation and cause all the same, and a
// context error is kept as it is so errors.Is still matches it.
func transportCause(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return fmt.Errorf("%s: %w", ue.Op, ue.Err)
	}
	return err
}
