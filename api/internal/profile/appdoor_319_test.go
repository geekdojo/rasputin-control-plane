package profile

import (
	"encoding/json"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
)

// TC-319-47 (GET /api/me's leg): appDoor is "Your account" at the app door
// when the wiring names it, and null without it.
func TestReader_TC319_47_AppDoor(t *testing.T) {
	u := &fakeUsers{people: map[string]accounts.Person{"A": {Username: "alice"}}}
	for _, c := range []struct {
		door string
		want string
	}{
		{"https://signin.ci.internal/account", `"https://signin.ci.internal/account"`},
		{"", "null"},
	} {
		log, _ := logkittest.New()
		r, err := New(Deps{Accounts: u, Credentials: u, History: &fakeHistory{}, DoorOf: doorOf, Sessions: fakeSessions{"A": 1},
			Clock: clock(true), AppDoor: c.door, Log: log})
		if err != nil {
			t.Fatal(err)
		}
		a, err := r.Account(t.Context(), alice)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(a)
		var m map[string]json.RawMessage
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatal(err)
		}
		if got, ok := m["appDoor"]; !ok || string(got) != c.want {
			t.Errorf("AppDoor %q: appDoor %s, want %s", c.door, got, c.want)
		}
	}
}
