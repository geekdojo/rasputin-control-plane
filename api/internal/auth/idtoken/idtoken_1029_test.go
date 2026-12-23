package idtoken_test

import (
	"errors"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/auth/idtoken"
	"github.com/geekdojo/rasputin-control-plane/api/internal/doors"
)

// TC-1029-09: Logout returns sid and sub as present, each alone too;
// LogoutToken keeps its signature, returns the sid, and refuses a sid-less
// token with ErrInvalid.
func TestVerifier_TC1029_09_Logout(t *testing.T) {
	ks := newKeyServer(t)
	table, _ := doors.New("ci")
	now := time.Now()
	const client = "app-01JQ3K7Z9V2M8X4N6R5T0B1C2A"
	v, err := idtoken.New(t.Context(), table.App.Issuer, client, ks.client(t).Forwarding(table.App.SetForwarded), func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	claims := func(sid, sub string) map[string]any {
		c := map[string]any{"iss": table.App.Issuer, "aud": client, "jti": "j", "iat": now.Unix(), "exp": now.Add(time.Minute).Unix(),
			"events": map[string]any{"http://schemas.openid.net/event/backchannel-logout": map[string]any{}}}
		if sid != "" {
			c["sid"] = sid
		}
		if sub != "" {
			c["sub"] = sub
		}
		return c
	}
	for _, c := range []struct{ sid, sub string }{{"sid-1", "sub-1"}, {"sid-1", ""}, {"", "sub-1"}} {
		got, err := v.Logout(t.Context(), ks.sign(t, claims(c.sid, c.sub)))
		if err != nil || got != (idtoken.LogoutClaims{SID: c.sid, Subject: c.sub}) {
			t.Errorf("Logout(sid %q sub %q) = %+v, %v", c.sid, c.sub, got, err)
		}
	}
	if _, err := v.Logout(t.Context(), ks.sign(t, claims("", ""))); !errors.Is(err, idtoken.ErrInvalid) {
		t.Errorf("neither sid nor sub: %v, want ErrInvalid", err)
	}
	if sid, err := v.LogoutToken(t.Context(), ks.sign(t, claims("sid-1", "sub-1"))); err != nil || sid != "sid-1" {
		t.Errorf("LogoutToken = %q, %v", sid, err)
	}
	if _, err := v.LogoutToken(t.Context(), ks.sign(t, claims("", "sub-1"))); !errors.Is(err, idtoken.ErrInvalid) {
		t.Errorf("LogoutToken of a sid-less token: %v, want ErrInvalid", err)
	}
}
