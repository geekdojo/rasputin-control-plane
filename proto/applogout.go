package proto

// The back-channel logout relay's bus contract (geekdojo/geekdojo-brain#1029,
// Identity 7.5; app-sso.md §7.2): the api verifies the logout token the
// identity service posted for an app's client, then sends it on this verb to
// the agent on the app's node, which posts it unchanged to the app's own
// back-channel path on that node's loopback. The app verifies the identity
// service's signature itself, so the token's bytes travel; they ride only in
// LogoutToken, which never renders.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/geekdojo/rasputin-control-plane/tileschema"
)

// AppLogoutVerb is the api → agent verb that delivers one logout token to an
// app on the agent's node. An agent that predates it has no subscription; its
// floor is in verbMinAgentVersion, so the api can tell the operator to update
// the node.
const AppLogoutVerb = "app.backchannel_logout"

// AppLogoutSubject is the cmd subject for delivering a logout token to an app
// on nodeID.
func AppLogoutSubject(nodeID string) string {
	return NodeCmdSubject(nodeID, AppLogoutVerb)
}

// AppLogoutMaxTokenBytes bounds a logout token: one is about a kilobyte, and
// the api's form bound is the same 64 KiB.
const AppLogoutMaxTokenBytes = 64 << 10

// logoutTokenRedacted is what every rendering of a LogoutToken prints.
const logoutTokenRedacted = "[redacted]"

// LogoutToken is a back-channel logout token on the wire. It renders
// "[redacted]" through String, every fmt verb and log/slog. It deliberately
// has no MarshalJSON: its JSON encoding IS the wire to the agent, which posts
// it on unchanged (AppSecretEnv's precedent).
type LogoutToken string

// String renders the redaction marker.
func (LogoutToken) String() string { return logoutTokenRedacted }

// Format renders the redaction marker for every verb, %#v included.
func (LogoutToken) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, logoutTokenRedacted) }

// LogValue renders the redaction marker in log/slog.
func (LogoutToken) LogValue() slog.Value { return slog.StringValue(logoutTokenRedacted) }

// AppLogoutCmd is the request body on AppLogoutSubject: the app, its web port
// on the node, its tile's back-channel path, and the token.
type AppLogoutCmd struct {
	AppID string      `json:"appId"`
	Port  int         `json:"port"`
	Path  string      `json:"path"`
	Token LogoutToken `json:"token"`
}

// LogValue renders the command without its token, so a command logged
// whole through slog's JSON handler, which would otherwise encode the struct,
// never carries it.
func (c AppLogoutCmd) LogValue() slog.Value {
	return slog.GroupValue(slog.String("appId", c.AppID), slog.Int("port", c.Port), slog.String("path", c.Path),
		slog.String("token", logoutTokenRedacted))
}

// Validate refuses a command the agent must not post: an app id that is not
// one, a port outside 1-65535, a path the sso block's rule refuses, and a
// token that is empty or AppLogoutMaxTokenBytes or longer. Its errors name the
// field, never the value.
func (c AppLogoutCmd) Validate() error {
	switch {
	case !ValidAppID(c.AppID):
		return errors.New("applogout: appId is not an app id")
	case c.Port < 1 || c.Port > 65535:
		return errors.New("applogout: port is not 1 to 65535")
	case tileschema.CheckSSOPath("path", c.Path) != nil:
		return errors.New("applogout: path is not an exact back-channel path")
	case c.Token == "":
		return errors.New("applogout: token is empty")
	case len(c.Token) >= AppLogoutMaxTokenBytes:
		return errors.New("applogout: token is too long")
	}
	return nil
}

// The outcomes of one delivery.
const (
	// LogoutDelivered is an app that answered 2xx.
	LogoutDelivered = "delivered"
	// LogoutRefused is an app that answered anything else; Status says what.
	LogoutRefused = "refused"
	// LogoutUnreachable is an app the agent could not reach in time.
	LogoutUnreachable = "unreachable"
)

// AppLogoutAck is the reply to an AppLogoutCmd: the outcome and, for a
// refusal, the app's HTTP status. Error is set, with no outcome, for a
// command the agent refused to post.
type AppLogoutAck struct {
	Outcome string `json:"outcome,omitempty"`
	Status  int    `json:"status,omitempty"`
	Error   string `json:"error,omitempty"`
}

// NewLogoutClient is the client a delivery posts through: no proxy, whatever
// the environment says, no redirect followed, and timeout bounding the whole
// post.
func NewLogoutClient(timeout time.Duration) *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil
	return &http.Client{
		Transport:     tr,
		Timeout:       timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// DeliverLogout posts cmd's token unchanged, form-encoded as
// logout_token=<jwt> (OIDC Back-Channel Logout 1.0 §2.5), to
// http://127.0.0.1:<port><path> through client. A 2xx is delivered, any
// other status refused with that status (a redirect is not followed), and a
// transport error or timeout unreachable. The caller validates cmd first.
func DeliverLogout(ctx context.Context, client *http.Client, cmd AppLogoutCmd) AppLogoutAck {
	target := "http://127.0.0.1:" + strconv.Itoa(cmd.Port) + cmd.Path
	body := url.Values{"logout_token": {string(cmd.Token)}}.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, strings.NewReader(body))
	if err != nil {
		return AppLogoutAck{Outcome: LogoutUnreachable}
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := client.Do(req)
	if err != nil {
		return AppLogoutAck{Outcome: LogoutUnreachable}
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	_ = resp.Body.Close()
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return AppLogoutAck{Outcome: LogoutDelivered, Status: resp.StatusCode}
	}
	return AppLogoutAck{Outcome: LogoutRefused, Status: resp.StatusCode}
}
