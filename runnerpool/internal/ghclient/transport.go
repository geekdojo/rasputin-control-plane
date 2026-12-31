package ghclient

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"time"
)

// placeholderJWT is the "JWT" the scale set client is given. It is not a
// credential: tokenRoundTripper answers the one request that carries it
// from the token source, and refuses every other request that does, so it
// never leaves the process.
const placeholderJWT = "rasputin-relay-placeholder"

// tokenRoundTripper sits under the scale set client
// (geekdojo/geekdojo-brain#1223, F-1223-02). The client mints installation
// tokens by POSTing its JWT to /app/installations/<id>/access_tokens; this
// transport answers that request locally with a token from the relay, so
// the App's key never reaches the coordinator and scaleset keeps its own
// refresh, session and long-poll handling.
type tokenRoundTripper struct {
	next           http.RoundTripper
	source         TokenSource
	installationID int64
}

// RoundTrip answers a placeholder-bearer token mint for the bound
// installation, refuses any other placeholder-bearer request, and sends the
// rest to next.
func (t *tokenRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Header.Get("Authorization") != "Bearer "+placeholderJWT {
		return t.next.RoundTrip(req)
	}
	if req.Body != nil {
		_ = req.Body.Close()
	}
	if req.Method != http.MethodPost || !t.mintPath(req.URL.Path) {
		return nil, fmt.Errorf("ghclient: refused to send %s %s with the relay placeholder", req.Method, req.URL.Path)
	}
	tok, err := t.source.Token(req.Context())
	if err != nil {
		return nil, err
	}
	defer tok.Token.Destroy()
	if tok.InstallationID != t.installationID {
		return nil, fmt.Errorf("ghclient: the relay's token is for installation %d, not the bound %d", tok.InstallationID, t.installationID)
	}
	body, err := json.Marshal(struct {
		Token     string    `json:"token"`
		ExpiresAt time.Time `json:"expires_at"`
	}{string(tok.Token.Reveal()), tok.ExpiresAt})
	if err != nil {
		return nil, errors.New("ghclient: encode the token answer")
	}
	return &http.Response{
		Status:        "201 Created",
		StatusCode:    http.StatusCreated,
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        http.Header{"Content-Type": []string{"application/json"}},
		Body:          io.NopCloser(bytes.NewReader(body)),
		ContentLength: int64(len(body)),
		Request:       req,
	}, nil
}

// mintPath is the bound installation's token path, on github.com or under
// GitHub Enterprise Server's /api/v3.
func (t *tokenRoundTripper) mintPath(p string) bool {
	want := "/app/installations/" + strconv.FormatInt(t.installationID, 10) + "/access_tokens"
	return p == want || p == "/api/v3"+want
}
