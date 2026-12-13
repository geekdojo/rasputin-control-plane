package main

import (
	"crypto/rand"
	"fmt"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/auth"
	idclient "github.com/geekdojo/rasputin-control-plane/api/internal/identity/client"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/events"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
)

// TC-319-46 (F-319-02): the api ends account sessions itself, with no back
// channel. Over meWiring's store, which wraps the real console and account
// stores in one database: the revoker's session step for sign_out (kept
// and not kept), revoke_access, disable and delete, and the role-change
// sink for an account that no longer exists, each end the person's
// account and console sessions, keep only the kept sid's in whichever
// store holds it, and signal the person's /ws/me watchers.
func TestMeWiring_TC319_46_EndsAccountSessions(t *testing.T) {
	st := store(t)
	console, err := auth.NewConsoleSessions(st, time.Now, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	accts, err := auth.NewAccountSessions(st, time.Now, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	me, err := wireMe(console, accts)
	if err != nil {
		t.Fatal(err)
	}
	d, _ := accountsFixture(t, filepath.Join(t.TempDir(), "rasputin.db"))
	d.console = me.console
	w, err := wireAccounts(t.Context(), d)
	if err != nil {
		t.Fatal(err)
	}
	stepOf := func(kind accounts.RevokeKind) jobs.WorkflowStep {
		for _, s := range w.revoker.Steps(kind) {
			if s.Name == accounts.StepConsoleSessions {
				return s
			}
		}
		t.Fatalf("no sessions step for %s", kind)
		return jobs.WorkflowStep{}
	}
	n := 0
	open := func(sub string) {
		t.Helper()
		n++
		v, err := console.Create(t.Context(), auth.Principal{Sub: sub, Name: "c", Session: auth.SessionRef{SID: fmt.Sprintf("c-%d", n)}})
		if err != nil {
			t.Fatal(err)
		}
		v.Destroy()
		v, err = accts.Create(t.Context(), auth.Principal{Sub: sub, Name: "a", Session: auth.SessionRef{SID: fmt.Sprintf("a-%d", n)}})
		if err != nil {
			t.Fatal(err)
		}
		v.Destroy()
	}
	left := func(sub string) int {
		t.Helper()
		c, err := me.console.CountBySub(t.Context(), sub)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	for _, c := range []struct {
		name string
		kind accounts.RevokeKind
		keep func(n int) string
		want int
	}{
		{"sign_out", accounts.SignOut, nil, 0},
		{"sign_out keeping the account session", accounts.SignOut, func(n int) string { return fmt.Sprintf("a-%d", n) }, 1},
		{"sign_out keeping the console session", accounts.SignOut, func(n int) string { return fmt.Sprintf("c-%d", n) }, 1},
		{"revoke_access", accounts.RemoveAccess, nil, 0},
		{"disable", accounts.Disable, nil, 0},
		{"delete", accounts.Delete, nil, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			sub := "sub-" + c.name
			open(sub)
			watch, cancel := me.hub.Watch(sub)
			defer cancel()
			spec := `{"accountId":"` + sub + `"}`
			if c.keep != nil {
				spec = `{"accountId":"` + sub + `","keepSid":"` + c.keep(n) + `"}`
			}
			step := stepOf(c.kind)
			if _, err := step.Do(&jobs.StepCtx{Ctx: t.Context(), JobID: "job-" + sub, CreatedBy: sub, Spec: []byte(spec),
				Log: func(string, string) {}}); err != nil {
				t.Fatalf("the step: %v", err)
			}
			if got := left(sub); got != c.want {
				t.Errorf("%d sessions left, want %d", got, c.want)
			}
			if !signalled(watch) {
				t.Error("no /ws/me signal")
			}
		})
	}

	t.Run("a role change for an account that no longer exists", func(t *testing.T) {
		sub := "sub-deleted"
		open(sub)
		watch, cancel := me.hub.Watch(sub)
		defer cancel()
		sink, err := me.roleChangeSink(meRoles{err: fmt.Errorf("read: %w", idclient.ErrNotFound)}, slog.New(slog.DiscardHandler))
		if err != nil {
			t.Fatal(err)
		}
		sink.AdminEvent(t.Context(), events.AdminEvent{ResourceType: "CLIENT_ROLE_MAPPING", ResourcePath: "users/" + sub + "/role-mappings/clients/console"})
		if got := left(sub); got != 0 {
			t.Errorf("%d sessions left", got)
		}
		if !signalled(watch) {
			t.Error("no /ws/me signal")
		}
	})
}
