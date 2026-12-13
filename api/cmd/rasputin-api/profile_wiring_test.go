package main

import (
	"context"
	"crypto/rand"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	apipkg "github.com/geekdojo/rasputin-control-plane/api/internal/api"
	"github.com/geekdojo/rasputin-control-plane/api/internal/auth"
	"github.com/geekdojo/rasputin-control-plane/api/internal/doors"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/events"
)

// profileSink records SetProfile.
type profileSink struct {
	n       int
	reader  apipkg.ProfileReader
	changes apipkg.ProfileChanges
}

func (s *profileSink) SetProfile(r apipkg.ProfileReader, c apipkg.ProfileChanges) {
	s.n++
	s.reader, s.changes = r, c
}

// Profile is installed under keycloak only (geekdojo/geekdojo-brain#319).
func TestWireProfile_ByMode(t *testing.T) {
	d, _ := accountsFixture(t, filepath.Join(t.TempDir(), "rasputin.db"))
	console, err := auth.NewConsoleSessions(store(t), time.Now, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	me, err := wireMe(console, accountStore(t))
	if err != nil {
		t.Fatal(err)
	}
	sessions := me.console
	table, tableErr := doors.New("ci")
	for _, mode := range []string{identityModeOff, identityModeKeycloak} {
		d.mode = mode
		acct, err := wireAccounts(t.Context(), d)
		if err != nil {
			t.Fatal(err)
		}
		idw := identityWiring{mode: mode}
		var got profileSink
		err = wireProfile(profileDeps{idw: idw, acct: acct, table: table, tableErr: tableErr, sessions: sessions, clock: syncedClock{},
			log: d.log}, &got)
		want := 0
		if mode == identityModeKeycloak {
			want = 1
		}
		if err != nil || got.n != want || (want == 1 && (got.reader == nil || got.changes == nil)) {
			t.Errorf("mode %s: %v, installed %d times", mode, err, got.n)
		}
		var access accessSink
		if err := wireAccess(profileDeps{acct: acct, ready: readyAlways{}, log: d.log}, &access); err != nil || access.n != want {
			t.Errorf("mode %s: access %v, installed %d times", mode, err, access.n)
		}
	}
}

// The drain's sinks gain one /ws/me sink as a user and an admin sink, and a
// user event for an account reaches its watcher; a nil hub is refused.
func TestMeDrainSinks_TC319_20(t *testing.T) {
	hub := auth.NewMeEvents()
	sinks, err := meDrainSinks(hub, convergeSinks{})
	if err != nil || len(sinks.user) != 1 || len(sinks.admin) != 1 {
		t.Fatalf("sinks %+v, %v", sinks, err)
	}
	ch, cancel := hub.Watch("a")
	defer cancel()
	sinks.user[0].UserEvent(t.Context(), events.UserEvent{Type: "UPDATE_CREDENTIAL", UserID: "a"})
	if !signalled(ch) {
		t.Error("the user sink did not signal the hub")
	}
	if _, err := meDrainSinks(nil, convergeSinks{}); err == nil {
		t.Error("a nil hub was accepted")
	}
}

// accessSink records SetAccess.
type accessSink struct {
	n      int
	reader auth.AccessReader
}

func (s *accessSink) SetAccess(r auth.AccessReader, _ auth.RoleReader, _ auth.Readiness, _ *slog.Logger) error {
	s.n++
	s.reader = r
	return nil
}

type personAt struct{ p accounts.Person }

func (p personAt) Read(context.Context, string) (accounts.Person, error) { return p.p, nil }

type readyAlways struct{}

func (readyAlways) Ready(context.Context) error { return nil }

// me's appAccess is installed only with the accounts and a readiness fact,
// and reads the account's app role as none, user or admin.
func TestWireAccess_TC319_19(t *testing.T) {
	var none accessSink
	if err := wireAccess(profileDeps{}, &none); err != nil || none.n != 0 {
		t.Errorf("outside keycloak: %v, installed %d", err, none.n)
	}
	for role, want := range map[accounts.AppLevel]string{"": "none", accounts.AppUser: "user", accounts.AppAdmin: "admin"} {
		got, err := meAccessReader{users: personAt{accounts.Person{AppRole: role}}}.Access(t.Context(), "s")
		if err != nil || got != want {
			t.Errorf("%q: %q, %v; want %q", role, got, err, want)
		}
	}
}
