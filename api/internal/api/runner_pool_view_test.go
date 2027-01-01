package api

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/runnerpools"
)

// fakeViewer answers View from its fields.
type fakeViewer struct {
	v   runnerpools.View
	err error
	ids []string
	// c and cErr answer Candidates (geekdojo/geekdojo-brain#1233).
	c    runnerpools.CandidatesView
	cErr error
	// np, npErr and npCalls answer NewPoolCandidates.
	np      runnerpools.NewPoolView
	npErr   error
	npCalls int
}

func (f *fakeViewer) NewPoolCandidates(context.Context) (runnerpools.NewPoolView, error) {
	f.npCalls++
	return f.np, f.npErr
}

func (f *fakeViewer) Candidates(_ context.Context, id string) (runnerpools.CandidatesView, error) {
	f.ids = append(f.ids, id)
	return f.c, f.cErr
}

func (f *fakeViewer) View(_ context.Context, id string) (runnerpools.View, error) {
	f.ids = append(f.ids, id)
	return f.v, f.err
}

// TC-1228-19 (the route): GET /api/apps/{id}/runner-pool answers 401
// without a session, 403 without apps.read, 404 for an absent app, 503 when
// the service is not wired, and the View as camelCase JSON with apps.read.
// What the View holds is proven over the real service (runnerpools
// TestView_TC1228_19).
func TestRunnerPoolView_TC1228_19(t *testing.T) {
	f := newAPIFixture(t)
	path := "/api/apps/" + opAppID + "/runner-pool"
	admin := f.authenticate(t)
	if w := f.do(t, http.MethodGet, path, "", admin); w.Code != http.StatusServiceUnavailable || coded(t, w).Code != codeRunnerPoolsUnavailable {
		t.Errorf("TC-1228-19 unwired = %d %s, want 503", w.Code, w.Body)
	}
	fv := &fakeViewer{v: runnerpools.View{AppID: opAppID, PoolID: "P1", Arch: "arm64", Generation: 3, MaxRunning: 2,
		Reach:   runnerpools.DefaultReach(),
		Members: []runnerpools.ViewMember{{NodeID: "n1", Hostname: "n1.test", Architecture: "arm64"}},
		Grant:   runnerpools.ViewGrant{Granted: true, CatalogVersion: 5}, HomeNetworkWarnings: []string{"w1.", "w2."},
		SwitchExposures: []runnerpools.SwitchExposure{{Switch: "home", Opens: "o.", DNS: "d."}}}}
	f.srv.SetRunnerPools(fv)
	if w := f.do(t, http.MethodGet, path, "", nil); w.Code != http.StatusUnauthorized {
		t.Errorf("TC-1228-19 no session = %d, want 401", w.Code)
	}
	if w := f.do(t, http.MethodGet, path, "", f.authenticateAs(t, "s-none", "none")); w.Code != http.StatusForbidden {
		t.Errorf("TC-1228-19 without apps.read = %d, want 403", w.Code)
	}
	w := f.do(t, http.MethodGet, path, "", f.authenticateAs(t, "s-viewer", "viewer", "viewer"))
	want := `{"appId":"` + opAppID + `","poolId":"P1","arch":"arm64","generation":3,"maxRunning":2,` +
		`"reach":{"home":false,"mesh":false,"console":false,"homeEntries":[],"meshEntries":[],"egressEntries":[],"egressMode":"github"},` +
		`"members":[{"nodeId":"n1","hostname":"n1.test","architecture":"arm64"}],"grant":{"granted":true,"catalogVersion":5},` +
		`"homeNetworkWarnings":["w1.","w2."],"switchExposures":[{"switch":"home","opens":"o.","dns":"d."}],"egressModes":null}` + "\n"
	if w.Code != http.StatusOK || w.Body.String() != want {
		t.Errorf("TC-1228-19 viewer = %d\n got %s\nwant %s", w.Code, w.Body, want)
	}
	fv.err = runnerpools.ErrNoApp
	if w := f.do(t, http.MethodGet, path, "", admin); w.Code != http.StatusNotFound || coded(t, w).Code != codeAppNotFound {
		t.Errorf("TC-1228-19 absent app = %d %s, want 404", w.Code, w.Body)
	}
	fv.err = errors.New("database is locked")
	if w := f.do(t, http.MethodGet, path, "", admin); w.Code != http.StatusInternalServerError || coded(t, w).Error != msgRunnerPoolsFailed {
		t.Errorf("TC-1228-19 a store failure = %d %s, want 500 with a fixed sentence", w.Code, w.Body)
	}
	if w := f.do(t, http.MethodGet, "/api/apps/not-an-id/runner-pool", "", admin); w.Code != http.StatusNotFound {
		t.Errorf("TC-1228-19 a malformed id = %d, want 404", w.Code)
	}
}
