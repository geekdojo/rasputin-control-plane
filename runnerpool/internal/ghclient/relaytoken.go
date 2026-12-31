package ghclient

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

// InstallationToken is one GitHub installation token the api minted for
// the coordinator (geekdojo/geekdojo-brain#1223): narrowed to the bound
// repositories and the scope's permissions, about an hour long.
type InstallationToken struct {
	Token          secret.Value
	ExpiresAt      time.Time
	InstallationID int64
	Generation     int
}

// TokenSource gives an installation token on demand. RelayTokenSource is
// the shipped one.
type TokenSource interface {
	Token(ctx context.Context) (InstallationToken, error)
}

// maxTokenReply bounds the relay's answer; a token reply is well under 1 KiB.
const maxTokenReply = 64 << 10

// relayRoute is the relay socket's route for an installation token.
const relayRoute = "/v1/github/token"

// RelayTokenSource asks the app relay socket for a token: HTTPS over the
// Unix socket, TLS 1.3 only, trusting only the mounted controlplane CA under
// proto.AppRelayServerName. There is no other source and no fallback.
type RelayTokenSource struct {
	client *http.Client
}

// NewRelayTokenSource builds the source over the socket at sockPath and the
// CA at caPath, each call bounded by timeout.
func NewRelayTokenSource(sockPath, caPath string, timeout time.Duration) (*RelayTokenSource, error) {
	pemBytes, err := readMounted(caPath)
	if err != nil {
		return nil, fmt.Errorf("ghclient: read the relay CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		return nil, errors.New("ghclient: the relay CA holds no certificate")
	}
	if timeout <= 0 {
		return nil, errors.New("ghclient: the relay timeout must be positive")
	}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", sockPath)
		},
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS13,
			RootCAs:    pool,
			ServerName: proto.AppRelayServerName,
		},
		ForceAttemptHTTP2: false,
	}
	return &RelayTokenSource{client: &http.Client{Transport: tr, Timeout: timeout}}, nil
}

// readMounted reads the file at p through an os.Root on its directory, so
// the name cannot climb out of the directory it is mounted in.
func readMounted(p string) ([]byte, error) {
	root, err := os.OpenRoot(filepath.Dir(p))
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	return root.ReadFile(filepath.Base(p))
}

// relayError is the relay's error body; only the code and the correlation
// id are kept.
type relayError struct {
	Code          string `json:"code"`
	CorrelationID string `json:"correlationId"`
}

// Token asks the relay for a token. An error names only the relay's code
// and correlation id, or the transport's failure; never a response body.
func (s *RelayTokenSource) Token(ctx context.Context) (InstallationToken, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+proto.AppRelayServerName+relayRoute, http.NoBody)
	if err != nil {
		return InstallationToken{}, fmt.Errorf("ghclient: relay token request: %w", err)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return InstallationToken{}, fmt.Errorf("ghclient: relay token call: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxTokenReply))
	defer clear(body)
	if err != nil {
		return InstallationToken{}, fmt.Errorf("ghclient: relay token read: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		var e relayError
		_ = json.Unmarshal(body, &e)
		return InstallationToken{}, fmt.Errorf("ghclient: the relay refused the token: status %d, code %q, correlation id %q",
			resp.StatusCode, safeField(e.Code), safeField(e.CorrelationID))
	}
	return decodeToken(body)
}

// decodeToken decodes the relay's token reply strictly.
func decodeToken(body []byte) (InstallationToken, error) {
	var g proto.GitHubToken
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&g); err != nil || g.Token == "" || g.ExpiresAt.IsZero() || g.InstallationID <= 0 {
		return InstallationToken{}, errors.New("ghclient: the relay's token reply is not a token")
	}
	t := InstallationToken{Token: secret.New([]byte(g.Token)), ExpiresAt: g.ExpiresAt, InstallationID: g.InstallationID, Generation: g.Generation}
	g.Token = ""
	return t, nil
}

// safeField keeps a relay code or correlation id only when it is short and
// plain, so a body that is not the relay's cannot carry text into an error.
func safeField(s string) string {
	if len(s) > 64 {
		return "?"
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-') {
			return "?"
		}
	}
	return s
}
