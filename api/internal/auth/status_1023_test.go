package auth

import (
	"encoding/json"
	"net/http"
	"testing"
)

// statusAt is GET /api/auth/status's body read at host.
func statusAt(t *testing.T, r *signinRig, host string, cookies ...*http.Cookie) map[string]any {
	t.Helper()
	w := r.get("/api/auth/status", host, cookies...)
	if w.Code != http.StatusOK {
		t.Fatalf("status at %s: %d %s", host, w.Code, w.Body.String())
	}
	var m map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &m); err != nil {
		t.Fatal(err)
	}
	return m
}

// fakeName is a SignInName with a fixed answer.
type fakeName bool

func (n fakeName) Published() bool { return bool(n) }

// TC-1023-11: wrongHost is the api's own host predicate (the one Begin
// uses) and signInAt is the console's address, for every Host. firstRun,
// ready and user keep their keys and meaning.
func TestStatus_TC1023_11_WrongHostAndSignInAt(t *testing.T) {
	r := newSigninRig(t)
	r.first.set(true, nil)
	cases := []struct {
		host  string
		wrong bool
	}{
		{"ci.local", false},
		{"ci.local:443", false},
		{"192.0.2.1", true},
		{"other.local", true},
		{"sso-ci.local", true},
		{"ci.local:8443", true},
	}
	for _, c := range cases {
		t.Run(c.host, func(t *testing.T) {
			st := statusAt(t, r, c.host)
			if st["wrongHost"] != c.wrong {
				t.Errorf("wrongHost = %v, want %v", st["wrongHost"], c.wrong)
			}
			if st["signInAt"] != "https://ci.local" {
				t.Errorf("signInAt = %v, want https://ci.local", st["signInAt"])
			}
			if st["firstRun"] != true || st["ready"] != true {
				t.Errorf("firstRun, ready = %v, %v; want true, true", st["firstRun"], st["ready"])
			}
			if _, ok := st["user"]; ok {
				t.Errorf("user present without a session: %v", st["user"])
			}
		})
	}
	// user is still the signed-in person, beside the new fields.
	c := consoleCookie(t, r.f, Principal{Sub: "sub-a", Name: "alice", Roles: []string{"admin"}})
	st := statusAt(t, r, "ci.local", c)
	u, ok := st["user"].(map[string]any)
	if !ok || u["sub"] != "sub-a" || u["name"] != "alice" {
		t.Errorf("user = %v, want sub-a alice", st["user"])
	}
	if st["wrongHost"] != false || st["signInAt"] != "https://ci.local" {
		t.Errorf("signed-in status = %v", st)
	}
}

// TC-1023-12: signInNameUp is the installed name's fact, false with none
// installed (fail closed). With no sign-in installed none of the three keys
// appear and ready is false. A first-run read error still answers 500.
func TestStatus_TC1023_12_SignInNameUp(t *testing.T) {
	t.Run("name published", func(t *testing.T) {
		r := newSigninRig(t)
		r.f.svc.SetSignInName(fakeName(true))
		if st := statusAt(t, r, "ci.local"); st["signInNameUp"] != true {
			t.Errorf("signInNameUp = %v, want true", st["signInNameUp"])
		}
	})
	t.Run("name not published", func(t *testing.T) {
		r := newSigninRig(t)
		r.f.svc.SetSignInName(fakeName(false))
		if st := statusAt(t, r, "ci.local"); st["signInNameUp"] != false {
			t.Errorf("signInNameUp = %v, want false", st["signInNameUp"])
		}
	})
	t.Run("no name set", func(t *testing.T) {
		r := newSigninRig(t)
		st := statusAt(t, r, "ci.local")
		if v, ok := st["signInNameUp"]; !ok || v != false {
			t.Errorf("signInNameUp = %v (present %v), want false", v, ok)
		}
	})
	t.Run("no sign-in installed", func(t *testing.T) {
		f := newAuthFixture(t)
		f.svc.SetSignInName(fakeName(true))
		st := status(t, f.handler())
		for _, k := range []string{"wrongHost", "signInAt", "signInNameUp"} {
			if _, ok := st[k]; ok {
				t.Errorf("key %q present with no sign-in: %v", k, st)
			}
		}
		if st["ready"] != false {
			t.Errorf("ready = %v, want false", st["ready"])
		}
	})
	t.Run("first-run read error", func(t *testing.T) {
		r := newSigninRig(t)
		r.f.svc.SetSignInName(fakeName(true))
		r.f.exec(t, `DROP TABLE users`)
		if w := r.get("/api/auth/status", "ci.local"); w.Code != http.StatusInternalServerError {
			t.Errorf("status answered %d on an unreadable table, want 500", w.Code)
		}
	})
}
