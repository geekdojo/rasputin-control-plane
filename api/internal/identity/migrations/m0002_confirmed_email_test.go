package migrations

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	idclient "github.com/geekdojo/rasputin-control-plane/api/internal/identity/client"
)

// scopeRealm is the Admin API over a realm's client scopes and their
// mappers, recording every write.
type scopeRealm struct {
	scopes map[string][]ScopeMapper // by scope name
	ids    map[string]string        // scope id -> name
	writes []string
	n      int
}

func newScopeRealm(scopes map[string][]ScopeMapper) *scopeRealm {
	f := &scopeRealm{scopes: map[string][]ScopeMapper{}, ids: map[string]string{}}
	for name, ms := range scopes {
		f.add(name, ms)
	}
	return f
}

func (f *scopeRealm) add(name string, ms []ScopeMapper) {
	f.ids["s-"+name] = name
	for _, m := range ms {
		f.n++
		m.ID = fmt.Sprintf("m%d", f.n)
		f.scopes[name] = append(f.scopes[name], m)
	}
	if ms == nil {
		f.scopes[name] = nil
	}
}

func (f *scopeRealm) Admin(_ context.Context, method, path string, in, out any) (idclient.Response, error) {
	const base = "/admin/realms/rasputin/client-scopes"
	rt := func(v any) error { b, _ := json.Marshal(v); return json.Unmarshal(b, out) }
	if method != http.MethodGet {
		f.writes = append(f.writes, method+" "+path)
	}
	rest, _ := strings.CutPrefix(path, base)
	parts := strings.Split(strings.Trim(rest, "/"), "/")
	switch {
	case method == http.MethodGet && rest == "":
		var list []map[string]string
		for id, name := range f.ids {
			list = append(list, map[string]string{"id": id, "name": name})
		}
		return idclient.Response{Status: 200}, rt(list)
	case method == http.MethodPost && rest == "":
		var body struct {
			Name    string        `json:"name"`
			Mappers []ScopeMapper `json:"protocolMappers"`
		}
		b, _ := json.Marshal(in)
		_ = json.Unmarshal(b, &body)
		f.add(body.Name, body.Mappers)
		return idclient.Response{Status: 201}, nil
	case len(parts) >= 3 && parts[1] == "protocol-mappers":
		name := f.ids[parts[0]]
		switch method {
		case http.MethodGet:
			return idclient.Response{Status: 200}, rt(f.scopes[name])
		case http.MethodPost:
			var m ScopeMapper
			b, _ := json.Marshal(in)
			_ = json.Unmarshal(b, &m)
			f.add(name, []ScopeMapper{m})
			return idclient.Response{Status: 201}, nil
		case http.MethodDelete:
			var keep []ScopeMapper
			for _, m := range f.scopes[name] {
				if m.ID != parts[3] {
					keep = append(keep, m)
				}
			}
			f.scopes[name] = keep
			return idclient.Response{Status: 204}, nil
		}
	}
	return idclient.Response{}, fmt.Errorf("unexpected %s %s", method, path)
}

func stockEmailMappers() []ScopeMapper {
	return []ScopeMapper{
		{Name: "email", Protocol: "openid-connect", ProtocolMapper: "oidc-usermodel-property-mapper", Config: map[string]string{"user.attribute": "email", "claim.name": "email"}},
		{Name: "email verified", Protocol: "openid-connect", ProtocolMapper: "oidc-usermodel-property-mapper", Config: map[string]string{"user.attribute": "emailVerified", "claim.name": "email_verified"}},
	}
}

func onlyConfirmed(t *testing.T, f *scopeRealm, scope string) {
	t.Helper()
	ms := f.scopes[scope]
	if len(ms) != 1 || !ms[0].same(ConfirmedEmailMapper()) {
		t.Errorf("scope %s holds %+v, want exactly the confirmed email mapper", scope, ms)
	}
}

// TC-1027-24 (unit): on a realm from v2026.11.3 (no rasputin-app-email, the
// stock email mappers) m0002 creates the scope and rewrites email; a second
// run writes nothing.
func TestConfirmedEmail_TC1027_24_UpdatedRealm(t *testing.T) {
	f := newScopeRealm(map[string][]ScopeMapper{"email": stockEmailMappers(), "profile": nil, "basic": nil})
	env := Env{Admin: f, Realm: "rasputin"}
	if err := applyConfirmedEmail(t.Context(), env); err != nil {
		t.Fatal(err)
	}
	onlyConfirmed(t, f, emailScope)
	onlyConfirmed(t, f, appEmailScope)
	f.writes = nil
	if err := applyConfirmedEmail(t.Context(), env); err != nil {
		t.Fatal(err)
	}
	if len(f.writes) != 0 {
		t.Errorf("the second run wrote %v", f.writes)
	}
}

// TC-1027-24 (unit): on a fresh baseline realm the baseline's
// rasputin-app-email is left unchanged and email is rewritten the same way.
func TestConfirmedEmail_TC1027_24_FreshRealm(t *testing.T) {
	f := newScopeRealm(map[string][]ScopeMapper{"email": stockEmailMappers(), appEmailScope: {ConfirmedEmailMapper()}})
	if err := applyConfirmedEmail(t.Context(), Env{Admin: f, Realm: "rasputin"}); err != nil {
		t.Fatal(err)
	}
	for _, w := range f.writes {
		if strings.Contains(w, "s-"+appEmailScope) {
			t.Errorf("the baseline's rasputin-app-email was written: %s", w)
		}
	}
	onlyConfirmed(t, f, emailScope)
	onlyConfirmed(t, f, appEmailScope)
}

// TC-1027-24: a realm with no email scope fails, naming it.
func TestConfirmedEmail_NoEmailScope(t *testing.T) {
	f := newScopeRealm(map[string][]ScopeMapper{appEmailScope: {ConfirmedEmailMapper()}})
	err := applyConfirmedEmail(t.Context(), Env{Admin: f, Realm: "rasputin"})
	if err == nil || !strings.Contains(err.Error(), "email client scope") {
		t.Errorf("err = %v", err)
	}
}

// TC-1027-24: the Go mapper equals the baseline's rasputin-app-email mapper.
func TestConfirmedEmail_TC1027_24_MapperIsTheBaselines(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "identity", "realm-baseline.json"))
	if err != nil {
		t.Fatal(err)
	}
	var realm struct {
		ClientScopes []struct {
			Name    string        `json:"name"`
			Mappers []ScopeMapper `json:"protocolMappers"`
		} `json:"clientScopes"`
	}
	if err := json.Unmarshal(b, &realm); err != nil {
		t.Fatal(err)
	}
	for _, s := range realm.ClientScopes {
		if s.Name == appEmailScope {
			if len(s.Mappers) != 1 || !s.Mappers[0].same(ConfirmedEmailMapper()) {
				t.Errorf("baseline mapper %+v, Go %+v", s.Mappers, ConfirmedEmailMapper())
			}
			return
		}
	}
	t.Fatal("the baseline has no rasputin-app-email")
}
