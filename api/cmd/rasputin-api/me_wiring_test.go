package main

import (
	"context"
	"crypto/rand"
	"errors"
	"log/slog"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/auth"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/events"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

// meRoles is the role reader the role-change sink reads: roles, or err.
type meRoles struct {
	roles []string
	err   error
}

func (r meRoles) ConsoleRoles(context.Context, string) ([]string, error) { return r.roles, r.err }

// signalled reports whether ch holds a signal, taking it.
func signalled(ch <-chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}

// TC-1022-22: the wiring main.go builds reaches /ws/me's hub. Over a real
// ConsoleSessions holding a session for S, with a watcher on S, the
// role-change sink built through meWiring and the accounts revoker built by
// wireAccounts over meWiring's store each signal S once: (1) a
// CLIENT_ROLE_MAPPING admin event whose roles read succeeds rewrites S's
// row; (2) one whose roles read fails ends S's sessions; (3) the revoker's
// role refresh for S (its roles read refused) ends them. TC-1022-25 is the
// end-to-end leg; this case stands beside it.
func TestMeWiring_TC1022_22_ReachesTheHub(t *testing.T) {
	const sub = "sub-s-5f1a"
	st := store(t)
	sessions, err := auth.NewConsoleSessions(st, time.Now, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	me, err := wireMe(sessions, accountStore(t))
	if err != nil {
		t.Fatal(err)
	}
	watch, cancel := me.hub.Watch(sub)
	defer cancel()
	open := func() secret.Value {
		t.Helper()
		v, err := sessions.Create(t.Context(), auth.Principal{Sub: sub, Name: "s", Roles: []string{"viewer"},
			Session: auth.SessionRef{SID: "sid-" + sub}})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(v.Destroy)
		return v
	}
	resolve := func(v secret.Value) (auth.Principal, bool) {
		t.Helper()
		p, ok, err := sessions.Resolve(t.Context(), v)
		if err != nil {
			t.Fatal(err)
		}
		return p, ok
	}
	event := events.AdminEvent{ResourceType: "CLIENT_ROLE_MAPPING", ResourcePath: "users/" + sub + "/role-mappings/clients/console"}
	log := slog.New(slog.DiscardHandler)

	t.Run("case 1: roles read succeeds", func(t *testing.T) {
		v := open()
		sink, err := me.roleChangeSink(meRoles{roles: []string{"admin"}}, log)
		if err != nil {
			t.Fatal(err)
		}
		sink.AdminEvent(t.Context(), event)
		if !signalled(watch) {
			t.Error("the rewrite did not signal S")
		}
		if signalled(watch) {
			t.Error("more than one signal")
		}
		if p, ok := resolve(v); !ok || !slices.Equal(p.Roles, []string{"admin"}) {
			t.Errorf("S's row after the rewrite: %v %v, want roles [admin]", ok, p.Roles)
		}
	})

	t.Run("case 2: roles read fails", func(t *testing.T) {
		v := open()
		sink, err := me.roleChangeSink(meRoles{err: errors.New("down")}, log)
		if err != nil {
			t.Fatal(err)
		}
		sink.AdminEvent(t.Context(), event)
		if !signalled(watch) {
			t.Error("the end did not signal S")
		}
		if _, ok := resolve(v); ok {
			t.Error("S's session still resolves")
		}
	})

	t.Run("case 3: the revoker's role refresh", func(t *testing.T) {
		v := open()
		d, _ := accountsFixture(t, filepath.Join(t.TempDir(), "rasputin.db"))
		d.console = me.console
		w, err := wireAccounts(t.Context(), d)
		if err != nil {
			t.Fatal(err)
		}
		var step *jobs.WorkflowStep
		for _, s := range w.revoker.Steps(accounts.RoleChange) {
			if s.Name == accounts.StepConsoleSessions {
				step = &s
			}
		}
		if step == nil {
			t.Fatal("the revoker has no console sessions step")
		}
		if _, err := step.Do(&jobs.StepCtx{Ctx: t.Context(), JobID: "job-1", Spec: []byte(`{"accountId":"` + sub + `"}`),
			Log: func(string, string) {}}); err != nil {
			t.Fatalf("the refresh step: %v", err)
		}
		if !signalled(watch) {
			t.Error("the revoker's refresh did not signal S")
		}
		if _, ok := resolve(v); ok {
			t.Error("S's session still resolves after a refused roles read")
		}
	})

	if _, err := wireMe(nil, accountStore(t)); err == nil {
		t.Error("wireMe accepted a nil store")
	}
	if _, err := (meWiring{}).roleChangeSink(meRoles{}, log); err == nil {
		t.Error("an unbuilt meWiring built a sink")
	}
}
