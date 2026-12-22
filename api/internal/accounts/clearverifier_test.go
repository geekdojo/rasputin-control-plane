package accounts

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	idclient "github.com/geekdojo/rasputin-control-plane/api/internal/identity/client"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/flows"
)

// putAdmin serves one account representation and records each PUT body.
type putAdmin struct {
	rep  string
	puts []map[string]any
}

func (a *putAdmin) Admin(_ context.Context, method, _ string, in, out any) (idclient.Response, error) {
	if method == http.MethodPut {
		b, _ := json.Marshal(in)
		var m map[string]any
		_ = json.Unmarshal(b, &m)
		a.puts = append(a.puts, m)
		return idclient.Response{Status: http.StatusNoContent}, nil
	}
	return idclient.Response{Status: http.StatusOK}, json.Unmarshal([]byte(a.rep), out)
}

// TC-1043-36: only the verifier is removed; every other attribute and
// profile field goes back as read.
func TestUsers_ClearNetworkVerifier_TC1043_36(t *testing.T) {
	adm := &putAdmin{rep: `{"id":"u1","username":"alice","email":"a@example.com","firstName":"Alice","enabled":true,
		"attributes":{"rasputin_network_verifier":["$argon2id$v=19$m=65536,t=3,p=1$c2FsdA$aGFzaA"],
		"rasputin_network":["gear-read","join"],"rasputin_app_role":["member"],
		"rasputin_webauthn_home":["1"],"rasputin_network_devices":["phone:0a1b:ios:2026-12-01:Alice's phone"],"pet":["cat"]}}`}
	u, err := NewUsers(UsersDeps{Admin: adm, Realm: realm, ConsoleClient: consoleClient})
	if err != nil {
		t.Fatal(err)
	}
	if err := u.ClearNetworkVerifier(t.Context(), "u1"); err != nil {
		t.Fatal(err)
	}
	if len(adm.puts) != 1 {
		t.Fatalf("%d PUTs, want one", len(adm.puts))
	}
	want := map[string]any{
		"username": "alice", "email": "a@example.com", "firstName": "Alice",
		"attributes": map[string]any{
			"rasputin_network": []any{"gear-read", "join"}, "rasputin_app_role": []any{"member"},
			"rasputin_webauthn_home": []any{"1"}, "rasputin_network_devices": []any{"phone:0a1b:ios:2026-12-01:Alice's phone"},
			"pet": []any{"cat"},
		},
	}
	got := adm.puts[0]
	delete(got, "id")
	if !flows.SameJSON(got, want) {
		gb, _ := json.Marshal(got)
		t.Errorf("PUT body %s,\nwant every field but %s as read", gb, flows.AttrNetworkVerifier)
	}
}
