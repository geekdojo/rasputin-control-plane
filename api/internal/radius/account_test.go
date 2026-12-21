package radius

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"testing"

	idclient "github.com/geekdojo/rasputin-control-plane/api/internal/identity/client"
)

// fakeAdmin serves the Admin API reads from canned JSON and records every
// request path. An unknown user path is a 404.
type fakeAdmin struct {
	mu      sync.Mutex
	listing []byte
	users   map[string][]byte // by id
	fail    map[string]error  // by path prefix after the realm
	paths   []string
}

func (f *fakeAdmin) Admin(_ context.Context, method, path string, _, out any) (idclient.Response, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.paths = append(f.paths, method+" "+path)
	rel := strings.TrimPrefix(path, "/admin/realms/rasputin")
	for prefix, err := range f.fail {
		if strings.HasPrefix(rel, prefix) {
			return idclient.Response{}, err
		}
	}
	var body []byte
	switch {
	case strings.HasPrefix(rel, "/users?"):
		body = f.listing
	case strings.HasPrefix(rel, "/users/"):
		b, ok := f.users[strings.TrimPrefix(rel, "/users/")]
		if !ok {
			return idclient.Response{}, &idclient.Error{Op: "admin", Path: path, Status: 404, Kind: idclient.ErrNotFound}
		}
		body = b
	}
	return idclient.Response{Status: http.StatusOK}, json.Unmarshal(body, out)
}

func listingOf(n int, extra ...string) []byte {
	var b bytes.Buffer
	b.WriteString("[")
	for i := 0; i < n; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		fmt.Fprintf(&b, `{"id":"%08d-0000-4000-8000-000000000000","username":"user%d"}`, i, i)
	}
	for _, e := range extra {
		if b.Len() > 1 {
			b.WriteString(",")
		}
		b.WriteString(e)
	}
	b.WriteString("]")
	return b.Bytes()
}

// fixedRand is a deterministic Rand.
type fixedRand byte

func (f fixedRand) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = byte(f)
	}
	return len(p), nil
}

const aliceRep = `{"id":"` + aliceID + `","username":"alice","enabled":true,"attributes":{
	"rasputin_network":["gear-read","join"],
	"rasputin_network_verifier":["$argon2id$v=19$m=65536,t=3,p=1$c2FsdA$aGFzaA"],
	"rasputin_network_devices":["phone:0a1b:ios:2026-12-01:Alice's: phone","bad record","tablet:zz:android:x:y"]}}`

var uuidShape = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

// TC-1043-37: name-free account reads, and the same Admin round trips for
// a known name and an unknown one.
func TestKeycloakAccounts_TC1043_37(t *testing.T) {
	ctx := context.Background()
	admin := &fakeAdmin{
		listing: listingOf(3, `{"id":"`+aliceID+`","username":"alice"}`),
		users:   map[string][]byte{aliceID: []byte(aliceRep)},
	}
	k, err := NewKeycloakAccounts(admin, "rasputin", fixedRand(7))
	if err != nil {
		t.Fatal(err)
	}
	name, _ := ParseUsername("Alice")
	a, err := k.ByUsername(ctx, name)
	if err != nil {
		t.Fatal(err)
	}
	known := append([]string(nil), admin.paths...)
	wantKnown := []string{
		"GET /admin/realms/rasputin/users?briefRepresentation=true&first=0&max=1000",
		"GET /admin/realms/rasputin/users/" + aliceID,
	}
	if strings.Join(known, "\n") != strings.Join(wantKnown, "\n") {
		t.Errorf("a known name read %v, want %v", known, wantKnown)
	}
	if a.ID != aliceID || !a.Enabled || !a.HasGrant(LevelGearRead) || !a.HasGrant(LevelJoin) || a.HasGrant(LevelGearAdmin) {
		t.Errorf("decoded %+v", a)
	}
	if string(a.Verifier.Reveal()) != "$argon2id$v=19$m=65536,t=3,p=1$c2FsdA$aGFzaA" {
		t.Errorf("the verifier decoded as %q", a.Verifier.Reveal())
	}
	if len(a.Devices) != 1 || a.Devices[0].ID != "phone" || a.Devices[0].Serial.Int64() != 0xa1b {
		t.Errorf("devices %+v, want the one record that parses, with a name holding ':' and a leading-zero serial", a.Devices)
	}
	admin.paths = nil
	nobody, _ := ParseUsername("nobody")
	if _, err := k.ByUsername(ctx, nobody); err != ErrAccountNotFound {
		t.Errorf("an unknown name = %v, want ErrAccountNotFound", err)
	}
	if len(admin.paths) != 2 || !strings.HasSuffix(admin.paths[1], "/users/"+k.dummyID) {
		t.Errorf("an unknown name read %v, want the listing and /users/{dummyID}", admin.paths)
	}
	if !uuidShape.MatchString(k.dummyID) {
		t.Errorf("dummyID %q is not UUID-shaped", k.dummyID)
	}
	first := admin.paths[1]
	admin.paths = nil
	_, _ = k.ByUsername(ctx, nobody)
	if admin.paths[1] != first {
		t.Errorf("the dummy read moved from %s to %s", first, admin.paths[1])
	}
	k2, _ := NewKeycloakAccounts(admin, "rasputin", fixedRand(9))
	if k2.dummyID == k.dummyID {
		t.Error("dummyID does not come from the injected Rand")
	}
	for _, p := range append(known, admin.paths...) {
		if strings.Contains(strings.ToLower(p), "alice") || strings.Contains(p, "nobody") {
			t.Errorf("an Admin API path holds the sign-in name: %s", p)
		}
	}
	// 999 entries are a listing; 1000 is a full page, and two matches are an
	// error.
	for _, c := range []struct {
		name    string
		listing []byte
		ok      bool
	}{
		{"999 entries", listingOf(998, `{"id":"`+aliceID+`","username":"alice"}`), true},
		{"a full page of 1000", listingOf(999, `{"id":"`+aliceID+`","username":"alice"}`), false},
		{"two matches", listingOf(1, `{"id":"`+aliceID+`","username":"alice"}`, `{"id":"x","username":"ALICE"}`), false},
	} {
		admin.listing = c.listing
		_, err := k.ByUsername(ctx, name)
		if (err == nil) != c.ok {
			t.Errorf("%s: err = %v, want ok %v", c.name, err, c.ok)
		}
	}
	admin.listing = listingOf(3)
	admin.fail = map[string]error{"/users/": &idclient.Error{Op: "admin", Status: 503, Kind: idclient.ErrUnreachable}}
	if _, err := k.ByUsername(ctx, nobody); err == nil || err == ErrAccountNotFound {
		t.Errorf("a failed dummy read = %v, want identity unavailable", err)
	}
	if _, err := k.ByID(ctx, aliceID); err == nil || err == ErrAccountNotFound {
		t.Errorf("a failed ByID = %v, want identity unavailable", err)
	}
}

// TC-1043-12's identity-service half: through the real reader, a failed
// listing, ByID or dummy read, two matches and a full page are each silence
// with the WARN.
func TestDecidePassword_IdentityUnavailable_TC1043_12(t *testing.T) {
	notAvail := &idclient.Error{Op: "admin", Status: 503, Kind: idclient.ErrUnreachable}
	for name, admin := range map[string]*fakeAdmin{
		"the listing fails":    {fail: map[string]error{"/users?": notAvail}},
		"ByID fails":           {listing: listingOf(1, `{"id":"`+aliceID+`","username":"alice"}`), fail: map[string]error{"/users/": notAvail}},
		"the dummy read fails": {listing: listingOf(1), fail: map[string]error{"/users/": notAvail}},
		"two matches":          {listing: listingOf(0, `{"id":"`+aliceID+`","username":"alice"}`, `{"id":"y","username":"alice"}`)},
		"a full page":          {listing: listingOf(1000)},
	} {
		t.Run(name, func(t *testing.T) {
			r := newDrig(t)
			k, err := NewKeycloakAccounts(admin, "rasputin", fixedRand(1))
			if err != nil {
				t.Fatal(err)
			}
			d, err := NewDecider(DeciderDeps{Accounts: k, Clearer: r.accounts, Checker: r.checker, Devices: r.devices,
				Failures: r.failures, State: r.state, Now: r.dec.d.Now, SelfNodeID: selfNode, Cap: 1, Rand: fixedRand(2), Log: r.log.logger()})
			if err != nil {
				t.Fatal(err)
			}
			if got := d.DecidePassword(context.Background(), self, pap("gear-1", "alice", rightPassword)); got.Outcome != OutcomeUnavailable {
				t.Errorf("decision %+v, want unavailable", got.Answer)
			}
			log := r.log.String()
			if countLines(log, "WARN", "radius: identity unavailable") != 1 || strings.Contains(log, "alice") {
				t.Errorf("want one WARN with no name:\n%s", log)
			}
		})
	}
}
