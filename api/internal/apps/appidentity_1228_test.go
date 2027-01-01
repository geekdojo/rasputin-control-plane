package apps

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/inventory"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/nats-io/nats.go"
)

// pendingRetries records the tiles issue asked to retry.
type pendingRetries struct {
	mu    sync.Mutex
	tiles []string
}

func (p *pendingRetries) retry(_ context.Context, tileID string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.tiles = append(p.tiles, tileID)
}

func (p *pendingRetries) got() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.tiles)
}

func withGrant(t *testing.T, a AppIdentity, granted func(*App) bool, retry func(context.Context, string)) AppIdentity {
	t.Helper()
	g, err := a.WithGrant(granted, retry)
	if err != nil {
		t.Fatalf("WithGrant: %v", err)
	}
	return g
}

// TC-1228-03 (a), (e): an app the runner-pool grant does not grant gets
// exactly today's push: the agent receives the golden bytes recorded before
// the switch existed, and no issuer is called. The push retries the pending
// record of a catalog app's tile first (the deploy fact), and never of a
// custom app. With the production empty tile list, Any() stays false.
func TestAppIdentity_TC1228_03_UngrantedAppIsToday(t *testing.T) {
	issuer := &fakeIssuer{}
	retries := &pendingRetries{}
	identity := withGrant(t, AppIdentity{issuer: issuer}, func(*App) bool { return false }, retries.retry)
	if identity.Any() {
		t.Error("TC-1228-03 (e) Any() is true with no tile listed and WithGrant set")
	}
	build := func(store *Store, inv *inventory.Store, nc *nats.Conn, secrets SecretSource) (jobs.Workflow, error) {
		return DeployWorkflow(store, inv, nc, nil, secrets, identity, testPlatform(t), ssoFor(store))
	}
	for _, c := range deployGoldenCases() {
		if c.name != "plain-tile" && c.name != "custom-app" {
			continue
		}
		t.Run(c.name, func(t *testing.T) {
			got, data := deployGoldenWire(t, build, c)
			want, err := os.ReadFile(filepath.Join(deployGoldenDir, c.name+".golden"))
			if err != nil {
				t.Fatal(err)
			}
			if got != string(want) {
				t.Errorf("TC-1228-03 (a) the agent received different bytes under WithGrant: %s", data)
			}
		})
	}
	if n := issuer.calls(); n != 0 {
		t.Errorf("TC-1228-03 (a) Issue called %d times for ungranted apps", n)
	}
	if got := retries.got(); !slices.Equal(got, []string{"minecraft"}) {
		t.Errorf("TC-1228-03 (a) pending retries = %v, want the catalog app's tile alone, [minecraft]", got)
	}
}

// TC-1228-03 (d): the delete saga's steps for an ungranted app are
// origin/main's: WithGrant does not add teardown_relay.
func TestAppIdentity_TC1228_03_DeleteStepsUnchanged(t *testing.T) {
	identity := withGrant(t, AppIdentity{issuer: &fakeIssuer{}}, func(*App) bool { return false }, (&pendingRetries{}).retry)
	if got, want := deleteSteps(t, identity), []string{"stop", "teardown_leaf", "teardown_sso_client", "remove", "destroy_secrets"}; !slices.Equal(got, want) {
		t.Errorf("TC-1228-03 (d) delete steps = %v, want %v", got, want)
	}
}

// WithGrant: an app the predicate grants is granted and issued, after its
// tile's pending record is retried; a custom app never is, whatever the
// predicate says; and WithGrant refuses a nil function or a switch with no
// issuer.
func TestAppIdentity_TC1228_03_WithGrant(t *testing.T) {
	issuer := &fakeIssuer{}
	var order []string
	identity := withGrant(t, AppIdentity{issuer: issuer},
		func(a *App) bool { order = append(order, "granted"); return a.SourceTile == "pool-tile" },
		func(_ context.Context, tile string) { order = append(order, "retry "+tile) })
	ctx := context.Background()
	granted, err := identity.issue(ctx, &App{ID: testAppID, SourceTile: "pool-tile"})
	if err != nil || !granted {
		t.Fatalf("issue of a granted app = %v, %v; want true, nil", granted, err)
	}
	if got := issuer.issued(); !slices.Equal(got, []string{testAppID}) {
		t.Errorf("issued %v, want [%s]", got, testAppID)
	}
	if !slices.Equal(order, []string{"retry pool-tile", "granted"}) {
		t.Errorf("issue ran %v, want the pending retry before the grant check", order)
	}
	if identity.Granted(&App{ID: "custom", SourceTile: ""}) || identity.Granted(nil) {
		t.Error("a custom app or nil is granted")
	}
	if granted, err := identity.issue(ctx, &App{ID: "custom"}); granted || err != nil {
		t.Errorf("issue of a custom app = %v, %v; want false, nil", granted, err)
	}
	if n := issuer.calls(); n != 1 {
		t.Errorf("Issue called %d times, want 1", n)
	}
	retry := (&pendingRetries{}).retry
	for name, c := range map[string]struct {
		a       AppIdentity
		granted func(*App) bool
		retry   func(context.Context, string)
	}{
		"nil predicate": {AppIdentity{issuer: issuer}, nil, retry},
		"nil retry":     {AppIdentity{issuer: issuer}, func(*App) bool { return true }, nil},
		"no issuer":     {AppIdentity{}, func(*App) bool { return true }, retry},
	} {
		if _, err := c.a.WithGrant(c.granted, c.retry); err == nil {
			t.Errorf("WithGrant with %s: no error", name)
		}
	}
}
