package secrets_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/secrets"
)

// TC-1032-17: the outside-apps registry reads, creates, replaces and deletes
// its own devices/outside-apps/* and nothing more; it never reaches radius's
// tree, radius never reaches its tree, and a kind with no registry is
// refused.
func TestService_DeviceRule_TC1032_17_OutsideApps(t *testing.T) {
	outside := secrets.DeviceActor("outside-apps")
	own := deviceRef(t, "outside-apps", "ext-1")
	radiusDev := deviceRef(t, "radius", "sw1")
	repo, _ := mockRepo(t)
	rg := newRig(t, repo, nil)
	for _, name := range []string{"create", "read", "replace", "delete"} {
		if err := rg.keep(op(rg, name, outside, own)); err != nil {
			t.Errorf("outside-apps %s on %s = %v, want allowed", name, own, err)
		}
	}
	refusedWith := func(what, reason string, err error) {
		t.Helper()
		if !errors.Is(rg.keep(err), secrets.ErrForbidden) || !strings.Contains(err.Error(), reason) {
			t.Errorf("%s = %v, want ErrForbidden: %s", what, err, reason)
		}
	}
	refusedWith("outside-apps exists on its own", "", op(rg, "exists", outside, own))
	for _, name := range []string{"key.create", "key.encrypt", "key.decrypt", "key.destroy"} {
		refusedWith("outside-apps "+name, "", keyOp(rg, name, outside, own))
	}
	calls := rg.repo.callCount()
	for _, name := range []string{"read", "create", "replace", "delete"} {
		refusedWith("outside-apps "+name+" on devices/radius", "the secret belongs to another device kind", op(rg, name, outside, radiusDev))
		refusedWith("radius "+name+" on devices/outside-apps", "the secret belongs to another device kind", op(rg, name, secrets.DeviceActor("radius"), own))
		refusedWith("other "+name+" on its own tree", "no device registry of this kind exists", op(rg, name, secrets.DeviceActor("other"), deviceRef(t, "other", "x")))
	}
	if rg.repo.callCount() != calls {
		t.Errorf("refused calls reached the repository: %v", rg.repo.calls)
	}
	rg.assertNoSentinel()
}
