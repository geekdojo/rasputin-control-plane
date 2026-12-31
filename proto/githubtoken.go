package proto

import (
	"log/slog"
	"time"
)

// The GitHub token operation (geekdojo/geekdojo-brain#1223). A coordinator
// app granted GitHub tokens asks for one installation token on its relay
// socket (POST /v1/github/token, with no body). The agent carries it to the
// api as an AppSecretCall with this op, the socket's app id and nothing else;
// the api's reply carries a GitHubToken, as JSON, in Value. The api builds and
// signs the App JWT itself: a call carries no claims, no lifetime and nothing
// to sign.
const AppGitHubTokenOp = "github.token"

// GitHubToken is one installation token the api minted for the app's bound
// GitHub App installation, narrowed to the binding's repositories and
// permissions. Generation is the binding's credential generation: it counts
// every import, rotation and scope change. The token is valid until ExpiresAt,
// which GitHub sets (one hour); nothing revokes it sooner.
type GitHubToken struct {
	Token          string    `json:"token"`
	ExpiresAt      time.Time `json:"expiresAt"`
	InstallationID int64     `json:"installationId"`
	Generation     int       `json:"generation"`
}

// LogValue renders the token reply without the token.
func (g GitHubToken) LogValue() slog.Value {
	return slog.GroupValue(slog.Time("expiresAt", g.ExpiresAt), slog.Int64("installationId", g.InstallationID),
		slog.Int("generation", g.Generation))
}
