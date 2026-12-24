package main

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/sessions"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
)

// TC-1289-32 (geekdojo/geekdojo-brain#1289): under keycloak the three role
// kinds' workflows are registered; the guard's and the requests' holder
// reader has its records (its read reaches the identity service, which the
// fixture refuses, rather than failing for want of records); the role Jobs
// end SAML sessions through the wiring's one sessions.Ender; and main
// calls noteOperations once.
func TestWireAccounts_TC1289_32_Roles(t *testing.T) {
	d, _ := accountsFixture(t, filepath.Join(t.TempDir(), "rasputin.db"))
	w, err := wireAccounts(t.Context(), d)
	if err != nil {
		t.Fatal(err)
	}
	r := &registered{kinds: map[string]jobs.Workflow{}}
	w.register(r)
	for _, k := range []string{accounts.KindDefineRole, accounts.KindEditRole, accounts.KindDeleteRole} {
		if wf, ok := r.kinds[k]; !ok || wf.System || wf.OnTerminal == nil {
			t.Errorf("%s registered %v", k, ok)
		}
	}
	if _, err := w.roleHolders.RoleHolders(t.Context(), "r-128900000001"); err == nil || errors.Is(err, accounts.ErrNoHolderRecords) {
		t.Errorf("the holder reader: %v, want the identity service's refusal", err)
	}
	if ender, ok := w.roleJobs.SAML.(sessions.Ender); !ok || ender != w.sessions {
		t.Errorf("SAML is %T, not the wiring's ender", w.roleJobs.SAML)
	}
	if w.roleJobs.Store == nil || w.roleJobs.Roles != d.roles || w.roleJobs.Users != w.users {
		t.Errorf("role job deps %+v", w.roleJobs)
	}
	if w.actions()[accounts.KindEditRole] == nil {
		t.Error("edit_role has no fresh-sign-in action")
	}
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	if n := len(regexp.MustCompile(`\bnoteOperations\(`).FindAll(src, -1)); n != 1 {
		t.Errorf("main.go calls noteOperations %d times, want 1", n)
	}
}
