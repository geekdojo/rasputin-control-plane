package accounts

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"

	idclient "github.com/geekdojo/rasputin-control-plane/api/internal/identity/client"
)

// The fake Admin API's definitions (geekdojo/geekdojo-brain#994 PR 2):
// realm groups and memberships, the user profile and client scopes with
// their mappers, as Keycloak 26.8.2 answers them. Each write is in the call
// log; the fake's lock is held.

type fakeScope struct {
	id, name string
	mappers  []map[string]any
}

type fakeDefs struct {
	n       int
	groups  []Group
	members map[string][]string
	profile map[string]any
	scopes  []*fakeScope
	// appClients are the app clients a claim can be sent to, by client id:
	// their internal id; clientScopes are each internal id's default
	// client scopes' ids (geekdojo/geekdojo-brain#1021). dropScopePut
	// answers a scope PUT and keeps nothing.
	appClients   map[string]string
	clientScopes map[string][]string
	dropScopePut bool
	// fullMembers answers a group's members read with a full page.
	fullMembers bool
	// roles are each group's console roles, by group id
	// (geekdojo/geekdojo-brain#1194).
	roles map[string][]string
	// dropRoleWrite answers a group's console role write and keeps nothing.
	dropRoleWrite bool
	// clientMappers are each app client's own protocol mappers, by
	// internal id; dropMapperWrite answers a mapper write and keeps nothing
	// (geekdojo/geekdojo-brain#1196).
	clientMappers   map[string][]map[string]any
	dropMapperWrite bool
}

// groupRolesOf is the console roles sub holds through its groups. The
// caller holds the fake's lock.
func (k *fakeKC) groupRolesOf(sub string) []string {
	var out []string
	for _, g := range k.defs.members[sub] {
		out = append(out, k.defs.roles[g]...)
	}
	return out
}

func (d *fakeDefs) next(prefix string) string {
	d.n++
	return prefix + strconv.Itoa(d.n)
}

func conflict(path string) error {
	return &idclient.Error{Op: "admin", Path: path, Status: http.StatusConflict, Kind: idclient.ErrConflict}
}

// isDefinition reports whether parts is a definitions path.
func (k *fakeKC) isDefinition(parts []string) bool {
	switch {
	case parts[0] == "groups", parts[0] == "client-scopes":
		return true
	case parts[0] != "users" || len(parts) < 2:
		return false
	}
	return parts[1] == "profile" || len(parts) >= 3 && parts[2] == "groups"
}

func (k *fakeKC) definitions(method, path string, parts []string, body []byte, out any) (idclient.Response, error) {
	d := &k.defs
	if d.members == nil {
		d.members = map[string][]string{}
	}
	if d.profile == nil {
		d.profile = map[string]any{"attributes": []any{map[string]any{"name": "username"}}, "groups": []any{}}
	}
	ok := idclient.Response{Status: http.StatusOK}
	scope := func(id string) *fakeScope {
		for _, s := range d.scopes {
			if s.id == id {
				return s
			}
		}
		return nil
	}
	switch {
	case parts[0] == "groups" && len(parts) == 1 && method == http.MethodGet:
		answer(out, d.groups)
	case parts[0] == "groups" && len(parts) == 1 && method == http.MethodPost:
		var g Group
		_ = json.Unmarshal(body, &g)
		if slices.ContainsFunc(d.groups, func(x Group) bool { return x.Name == g.Name }) {
			return idclient.Response{}, conflict(path)
		}
		g.ID = d.next("g")
		d.groups = append(d.groups, g)
		k.log.add("define-group:" + g.Name)
		return idclient.Response{Status: http.StatusCreated, Location: "https://kc.invalid/admin/realms/" + realm + "/groups/" + g.ID}, nil
	case parts[0] == "groups" && len(parts) == 3 && parts[2] == "members" && method == http.MethodGet:
		if !slices.ContainsFunc(d.groups, func(x Group) bool { return x.ID == parts[1] }) {
			return idclient.Response{}, notFound(path)
		}
		// The full representation carries each member's enabled state
		// (register row T300).
		list := []map[string]any{}
		for sub, gs := range d.members {
			if slices.Contains(gs, parts[1]) {
				m := map[string]any{"id": sub}
				if x := k.users[sub]; x != nil && strings.Contains(path, "briefRepresentation=false") {
					m["username"], m["enabled"] = x.rep["username"], x.rep["enabled"]
				}
				list = append(list, m)
			}
		}
		for d.fullMembers && len(list) < groupPage {
			list = append(list, map[string]any{"id": "filler" + strconv.Itoa(len(list)), "enabled": true})
		}
		answer(out, list)
	case parts[0] == "groups" && len(parts) == 5 && parts[2] == "role-mappings" && parts[4] == consoleUUID && method == http.MethodGet:
		if !slices.ContainsFunc(d.groups, func(x Group) bool { return x.ID == parts[1] }) {
			return idclient.Response{}, notFound(path)
		}
		list := []map[string]string{}
		for _, r := range d.roles[parts[1]] {
			list = append(list, map[string]string{"name": r})
		}
		answer(out, list)
	case parts[0] == "groups" && len(parts) == 5 && parts[2] == "role-mappings" && parts[4] == consoleUUID &&
		(method == http.MethodPost || method == http.MethodDelete):
		// A group's console role writes (geekdojo/geekdojo-brain#1195),
		// logged as group-add:<group>:<role> and group-remove:<group>:<role>.
		if !slices.ContainsFunc(d.groups, func(x Group) bool { return x.ID == parts[1] }) {
			return idclient.Response{}, notFound(path)
		}
		if d.roles == nil {
			d.roles = map[string][]string{}
		}
		var reps []map[string]any
		_ = json.Unmarshal(body, &reps)
		for _, r := range reps {
			name, _ := r["name"].(string)
			if method == http.MethodPost {
				k.log.add("group-add:" + parts[1] + ":" + name)
				if !d.dropRoleWrite && !slices.Contains(d.roles[parts[1]], name) {
					d.roles[parts[1]] = append(d.roles[parts[1]], name)
				}
				continue
			}
			k.log.add("group-remove:" + parts[1] + ":" + name)
			if !d.dropRoleWrite {
				d.roles[parts[1]] = slices.DeleteFunc(d.roles[parts[1]], func(x string) bool { return x == name })
			}
		}
	case parts[0] == "groups" && len(parts) == 2 && method == http.MethodDelete:
		i := slices.IndexFunc(d.groups, func(x Group) bool { return x.ID == parts[1] })
		if i < 0 {
			return idclient.Response{}, notFound(path)
		}
		d.groups = slices.Delete(d.groups, i, i+1)
		delete(d.roles, parts[1])
		for sub, gs := range d.members {
			d.members[sub] = slices.DeleteFunc(gs, func(g string) bool { return g == parts[1] })
		}
		k.log.add("delete-group:" + parts[1])
	case parts[0] == "users" && parts[1] == "profile" && method == http.MethodGet:
		answer(out, d.profile)
	case parts[0] == "users" && parts[1] == "profile" && method == http.MethodPut:
		var p map[string]any
		_ = json.Unmarshal(body, &p)
		d.profile = p
		k.log.add("put-profile")
	case parts[0] == "users":
		if k.users[parts[1]] == nil {
			return idclient.Response{}, notFound(path)
		}
		sub := parts[1]
		switch {
		case len(parts) == 3 && method == http.MethodGet:
			var list []Group
			for _, g := range d.groups {
				if slices.Contains(d.members[sub], g.ID) {
					list = append(list, g)
				}
			}
			answer(out, list)
		case len(parts) == 4 && !slices.ContainsFunc(d.groups, func(x Group) bool { return x.ID == parts[3] }):
			return idclient.Response{}, notFound(path)
		case len(parts) == 4 && method == http.MethodPut:
			if !slices.Contains(d.members[sub], parts[3]) {
				d.members[sub] = append(d.members[sub], parts[3])
			}
			k.log.add("join:" + parts[3])
		case len(parts) == 4 && method == http.MethodDelete:
			d.members[sub] = slices.DeleteFunc(d.members[sub], func(g string) bool { return g == parts[3] })
			k.log.add("leave:" + parts[3])
		}
	case len(parts) == 1 && method == http.MethodGet:
		var list []map[string]string
		for _, s := range d.scopes {
			list = append(list, map[string]string{"id": s.id, "name": s.name})
		}
		answer(out, list)
	case len(parts) == 1 && method == http.MethodPost:
		var rep struct{ Name string }
		_ = json.Unmarshal(body, &rep)
		if slices.ContainsFunc(d.scopes, func(s *fakeScope) bool { return s.name == rep.Name }) {
			return idclient.Response{}, conflict(path)
		}
		d.scopes = append(d.scopes, &fakeScope{id: d.next("cs"), name: rep.Name})
		k.log.add("create-scope:" + rep.Name)
		return idclient.Response{Status: http.StatusCreated}, nil
	case scope(parts[1]) == nil:
		return idclient.Response{}, notFound(path)
	case len(parts) == 2 && method == http.MethodDelete:
		s := scope(parts[1])
		d.scopes = slices.DeleteFunc(d.scopes, func(x *fakeScope) bool { return x == s })
		k.log.add("delete-scope:" + s.name)
	case len(parts) == 4 && method == http.MethodGet:
		answer(out, scope(parts[1]).mappers)
	case len(parts) == 4 && method == http.MethodPost:
		var m map[string]any
		_ = json.Unmarshal(body, &m)
		m["id"] = d.next("m")
		s := scope(parts[1])
		s.mappers = append(s.mappers, m)
		k.log.add("add-mapper:" + m["protocolMapper"].(string))
	case len(parts) == 5 && method == http.MethodPut:
		var m map[string]any
		_ = json.Unmarshal(body, &m)
		s := scope(parts[1])
		i := slices.IndexFunc(s.mappers, func(x map[string]any) bool { return x["id"] == parts[4] })
		if i < 0 {
			return idclient.Response{}, notFound(path)
		}
		s.mappers[i] = m
		k.log.add("put-mapper:" + m["protocolMapper"].(string))
	default:
		return idclient.Response{}, notFound(path)
	}
	return ok, nil
}

// profileAttr is the user profile's attribute name, nil when it has none.
func (k *fakeKC) profileAttr(name string) map[string]any {
	k.mu.Lock()
	defer k.mu.Unlock()
	attrs, _ := k.defs.profile["attributes"].([]any)
	for _, a := range attrs {
		if m, _ := a.(map[string]any); m["name"] == name {
			return m
		}
	}
	return nil
}

// scopeNamed is the client scope name, nil when the realm has none.
func (k *fakeKC) scopeNamed(name string) *fakeScope {
	k.mu.Lock()
	defer k.mu.Unlock()
	for _, s := range k.defs.scopes {
		if s.name == name {
			return s
		}
	}
	return nil
}

// fakeApps is a ClaimApps fixture, switchable (geekdojo/geekdojo-brain#1021).
type fakeApps struct {
	mu   sync.Mutex
	apps []ClaimApp
	err  error
	// observe, when set, sees every read.
	observe func()
}

func (f *fakeApps) ClaimApps(context.Context) ([]ClaimApp, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.observe != nil {
		f.observe()
	}
	return slices.Clone(f.apps), f.err
}

func (f *fakeApps) set(apps ...ClaimApp) {
	f.mu.Lock()
	f.apps = apps
	f.mu.Unlock()
}

func (f *fakeApps) fail(err error) {
	f.mu.Lock()
	f.err = err
	f.mu.Unlock()
}

// appsAdmin is the fake Admin API with the app clients' default client
// scopes (geekdojo/geekdojo-brain#1021): GET /clients?clientId= for an app
// client, and GET, PUT and DELETE of /clients/{id}/default-client-scopes,
// as Keycloak 26.8.2 answers them; every other call is the fake's own.
type appsAdmin struct{ k *fakeKC }

func (a appsAdmin) Admin(ctx context.Context, method, path string, in, out any) (idclient.Response, error) {
	k := a.k
	rel, _ := strings.CutPrefix(path, "/admin/realms/"+realm)
	u, _ := url.Parse(rel)
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	k.mu.Lock()
	d := &k.defs
	_, app := d.appClients[u.Query().Get("clientId")]
	uuidOK := len(parts) >= 3 && (parts[2] == "default-client-scopes" || parts[2] == "protocol-mappers") &&
		slices.Contains(mapsValues(d.appClients), parts[1])
	k.mu.Unlock()
	if parts[0] != "clients" || !(len(parts) == 1 && app || uuidOK) {
		return k.Admin(ctx, method, path, in, out)
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.fail != nil {
		if err := k.fail(method, rel); err != nil {
			return idclient.Response{}, err
		}
	}
	ok := idclient.Response{Status: http.StatusOK}
	if len(parts) == 1 {
		cid := u.Query().Get("clientId")
		answer(out, []map[string]string{{"id": d.appClients[cid], "clientId": cid}})
		return ok, nil
	}
	clientOf := ""
	for cid, id := range d.appClients {
		if id == parts[1] {
			clientOf = cid
		}
	}
	if parts[2] == "protocol-mappers" {
		return k.clientMapperCall(method, path, parts, in, out)
	}
	held := d.clientScopes[parts[1]]
	switch {
	case len(parts) == 3 && method == http.MethodGet:
		var list []map[string]string
		for _, sid := range held {
			for _, sc := range d.scopes {
				if sc.id == sid {
					list = append(list, map[string]string{"id": sc.id, "name": sc.name})
				}
			}
		}
		answer(out, list)
	case len(parts) == 4 && method == http.MethodPut:
		k.log.add("scope-on:" + clientOf)
		if !d.dropScopePut && !slices.Contains(held, parts[3]) {
			d.clientScopes[parts[1]] = append(held, parts[3])
		}
	case len(parts) == 4 && method == http.MethodDelete:
		if !slices.Contains(held, parts[3]) {
			return idclient.Response{}, notFound(path)
		}
		k.log.add("scope-off:" + clientOf)
		d.clientScopes[parts[1]] = slices.DeleteFunc(slices.Clone(held), func(x string) bool { return x == parts[3] })
	default:
		return idclient.Response{}, notFound(path)
	}
	return ok, nil
}

// clientMapperCall answers GET and POST of /clients/{id}/protocol-mappers/models
// and PUT of /models/{mid}, as Keycloak 26.8.2 does, logged as
// mapper-get:<uuid>, mapper-add:<uuid> and mapper-put:<uuid>. The fake's lock is held.
func (k *fakeKC) clientMapperCall(method, path string, parts []string, in, out any) (idclient.Response, error) {
	d := &k.defs
	if d.clientMappers == nil {
		d.clientMappers = map[string][]map[string]any{}
	}
	uuid := parts[1]
	var m map[string]any
	if in != nil {
		b, _ := json.Marshal(in)
		_ = json.Unmarshal(b, &m)
	}
	ok := idclient.Response{Status: http.StatusOK}
	switch {
	case len(parts) == 4 && method == http.MethodGet:
		k.log.add("mapper-get:" + uuid)
		answer(out, d.clientMappers[uuid])
	case len(parts) == 4 && method == http.MethodPost:
		k.log.add("mapper-add:" + uuid)
		if !d.dropMapperWrite {
			m["id"] = d.next("cm")
			d.clientMappers[uuid] = append(d.clientMappers[uuid], m)
		}
		return idclient.Response{Status: http.StatusCreated}, nil
	case len(parts) == 5 && method == http.MethodPut:
		i := slices.IndexFunc(d.clientMappers[uuid], func(x map[string]any) bool { return x["id"] == parts[4] })
		if i < 0 {
			return idclient.Response{}, notFound(path)
		}
		k.log.add("mapper-put:" + uuid)
		if !d.dropMapperWrite {
			d.clientMappers[uuid][i] = m
		}
	default:
		return idclient.Response{}, notFound(path)
	}
	return ok, nil
}

func mapsValues(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for _, v := range m {
		out = append(out, v)
	}
	return out
}

// addAppClients gives the fake the app clients ids, each with no default
// client scope.
func (k *fakeKC) addAppClients(ids ...string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.defs.appClients == nil {
		k.defs.appClients, k.defs.clientScopes = map[string]string{}, map[string][]string{}
	}
	for _, id := range ids {
		k.defs.appClients[id] = "uuid-" + id
	}
}

// scopeHolders is the app clients whose default scopes hold the scope
// name, sorted.
func (k *fakeKC) scopeHolders(name string) []string {
	k.mu.Lock()
	defer k.mu.Unlock()
	var sid string
	for _, s := range k.defs.scopes {
		if s.name == name {
			sid = s.id
		}
	}
	var out []string
	for cid, id := range k.defs.appClients {
		if sid != "" && slices.Contains(k.defs.clientScopes[id], sid) {
			out = append(out, cid)
		}
	}
	slices.Sort(out)
	return out
}
