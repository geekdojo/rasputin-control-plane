package apprelay

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/proto"
)

// TC-1223-22: POST /v1/github/token forwards the socket's own app ID and
// op github.token with no name or value, and answers 200 with the api's
// value byte for byte; a body is 400 invalid and not forwarded; another
// method is 405 with Allow: POST; the api's refusals map to their statuses.
func TestGitHubRoute_TC1223_22(t *testing.T) {
	tok := `{"token":"ghs_route","expiresAt":"2026-12-31T00:00:00Z","installationId":7,"generation":2}`
	for name, c := range map[string]struct {
		method, body string
		reply        proto.AppSecretReply
		status       int
		forwarded    bool
	}{
		"ok":          {http.MethodPost, "", proto.AppSecretReply{Code: proto.AppSecretOK, Value: tok}, http.StatusOK, true},
		"a body":      {http.MethodPost, `{"claims":{"iss":"x"}}`, proto.AppSecretReply{Code: proto.AppSecretOK, Value: tok}, http.StatusBadRequest, false},
		"one byte":    {http.MethodPost, " ", proto.AppSecretReply{Code: proto.AppSecretOK, Value: tok}, http.StatusBadRequest, false},
		"GET":         {http.MethodGet, "", proto.AppSecretReply{Code: proto.AppSecretOK}, http.StatusMethodNotAllowed, false},
		"PUT":         {http.MethodPut, "", proto.AppSecretReply{Code: proto.AppSecretOK}, http.StatusMethodNotAllowed, false},
		"forbidden":   {http.MethodPost, "", proto.AppSecretReply{Code: proto.AppSecretForbidden, Message: "No."}, http.StatusForbidden, true},
		"not_found":   {http.MethodPost, "", proto.AppSecretReply{Code: proto.AppSecretNotFound, Message: "Unbound."}, http.StatusNotFound, true},
		"unavailable": {http.MethodPost, "", proto.AppSecretReply{Code: proto.AppSecretUnavailable, Message: "Later."}, http.StatusServiceUnavailable, true},
	} {
		t.Run(name, func(t *testing.T) {
			fwd := &fakeForwarder{reply: c.reply}
			srv := httptest.NewServer(routes(appA, fwd, counter()))
			defer srv.Close()
			req, _ := http.NewRequest(c.method, srv.URL+"/v1/github/token", strings.NewReader(c.body))
			req.Header.Set("X-Rasputin-App", "01J9ZK3Q0M8X7Y6W5V4T3S2R1B")
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = resp.Body.Close() }()
			b, _ := io.ReadAll(resp.Body)
			if resp.StatusCode != c.status {
				t.Fatalf("status %d, want %d: %s", resp.StatusCode, c.status, b)
			}
			calls := fwd.seen()
			if !c.forwarded {
				if len(calls) != 0 {
					t.Errorf("forwarded %v", calls)
				}
			} else if len(calls) != 1 || calls[0] != (proto.AppSecretCall{AppID: appA, Op: proto.AppGitHubTokenOp}) {
				t.Errorf("forwarded %+v, want the socket's app and github.token alone", calls)
			}
			switch {
			case c.status == http.StatusOK:
				if string(b) != tok {
					t.Errorf("body %q, want the api's value byte for byte", b)
				}
			case c.status == http.StatusMethodNotAllowed && resp.Header.Get("Allow") != "POST":
				t.Errorf("Allow = %q, want POST", resp.Header.Get("Allow"))
			default:
				var e errorBody
				if err := json.Unmarshal(b, &e); err != nil || e.Message == "" || e.CorrelationID == "" {
					t.Errorf("error body %s", b)
				}
				if c.status == http.StatusBadRequest && e.Code != proto.AppSecretInvalid {
					t.Errorf("code %q, want invalid", e.Code)
				}
			}
		})
	}
}
