package auth

import (
	"net/http"
	"testing"
)

// completeAdmin runs the console callback with the token's rasputin_roles
// set to roles (nil drops the claim) and returns CallbackResult.Admin.
func (r *signinRig) completeAdmin(t *testing.T, roles []string) bool {
	t.Helper()
	b := r.begin(t)
	c := r.idClaims(b)
	if roles == nil {
		delete(c, "rasputin_roles")
	} else {
		c["rasputin_roles"] = roles
	}
	r.ex.set(r.is.sign(t, c), nil)
	res := r.si.Complete(t.Context(), CallbackInput{PendingKey: b.pending.Value, Query: r.callbackQuery(b, "code-1")})
	if res.Status != http.StatusSeeOther || res.Cookie.Len() == 0 {
		t.Fatalf("roles %v: no session minted: %+v", roles, res)
	}
	res.Cookie.Destroy()
	return res.Admin
}

// TC-1288-08: the callback reports Admin for token roles holding the
// built-in Administrator by its fixed ID, and not for a custom role however
// many operations it carries, operator or none; the first account's give,
// which adds admin, reports Admin too.
func TestComplete_TC1288_08_AdminByFixedID(t *testing.T) {
	r := newSigninRig(t)
	for _, c := range []struct {
		roles []string
		want  bool
	}{
		{[]string{"admin"}, true},
		{[]string{"viewer", "admin"}, true},
		{[]string{"r-a11a11a11a11"}, false},
		{[]string{"operator"}, false},
		{[]string{}, false},
	} {
		if got := r.completeAdmin(t, c.roles); got != c.want {
			t.Errorf("TC-1288-08 %v: Admin %v, want %v", c.roles, got, c.want)
		}
	}
	g := newSigninRig(t)
	g.first.set(true, nil)
	g.claimer.sub = rigSub
	if !g.completeAdmin(t, nil) {
		t.Error("TC-1288-08: the first account's give did not report Admin")
	}
}
