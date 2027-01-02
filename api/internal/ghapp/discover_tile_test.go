package ghapp

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/apps"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
)

// The deploy drawer's discovery (geekdojo/geekdojo-brain#1233, api additions
// A1 and A2): discovery for a catalog tile before any app of it exists, and
// discovery with no installation ID.

func (r *rig) discoverTile(tile string, d DiscoverRequest) (Discovery, error) {
	got, err := r.svc.DiscoverForTile(context.Background(), "alice", tile, d)
	return got, r.keep(err)
}

// discovered is every ghapp.discovered record.
func (r *rig) discoveredRecords() []slog.Record {
	var out []slog.Record
	for _, rec := range r.rec.Records() {
		if ev, _ := logkittest.Attr(rec, "event"); ev == "ghapp.discovered" {
			out = append(out, rec)
		}
	}
	return out
}

// TC-1233-51 (a): a tile not granted is ErrTileNotGranted, not the app's
// ErrNotGranted, with no GitHub call and no store read; Granted(app) still
// answers through GrantsTile.
func TestDiscoverForTile_NotGranted_TC1233_51(t *testing.T) {
	r := orgRig(t, false, nil)
	for _, tile := range []string{"other", ""} {
		if _, err := r.discoverTile(tile, discReq(key0(t))); !errors.Is(err, ErrTileNotGranted) || errors.Is(err, ErrNotGranted) {
			t.Errorf("TC-1233-51 tile %q: %v, want ErrTileNotGranted", tile, err)
		}
	}
	if n := len(r.gh.callLog()); n != 0 || r.store.reads != 0 {
		t.Errorf("TC-1233-51 %d GitHub calls and %d store reads before the refusal", n, r.store.reads)
	}
	g := NewTileGrants([]string{tileT})
	granted := func(g TileGrants, id string) bool {
		ok, err := g.GrantsTile(id)
		if err != nil {
			t.Errorf("TC-1233-51 TileGrants.GrantsTile(%q) error %v, want none", id, err)
		}
		return ok
	}
	if !granted(g, tileT) || granted(g, "other") || granted(g, "") || granted(TileGrants{}, tileT) {
		t.Error("TC-1233-51 GrantsTile does not answer the granted tiles only")
	}
	if !g.Granted(&apps.App{ID: appA, SourceTile: tileT}) || g.Granted(&apps.App{ID: appB, SourceTile: "other"}) || g.Granted(nil) {
		t.Error("TC-1233-51 Granted(app) does not answer through its tile")
	}
}

// TC-1233-51 (b): with no key the tile entry is ErrKeyInvalid, with no
// GitHub call and no store read, even while an app of the tile is bound:
// it never reads a stored key.
func TestDiscoverForTile_KeyRequired_TC1233_51(t *testing.T) {
	r := imported(t)
	calls, reads := len(r.gh.callLog()), r.store.reads
	if _, err := r.discoverTile(tileT, discReq(nil)); !errors.Is(err, ErrKeyInvalid) {
		t.Errorf("TC-1233-51 no key: %v, want ErrKeyInvalid", err)
	}
	if len(r.gh.callLog()) != calls || r.store.reads != reads {
		t.Error("TC-1233-51 the keyless tile discovery called GitHub or read the store")
	}
}

// TC-1233-51 (c), (d), (f): a success writes nothing and answers, for the
// same fake and an unbound app, exactly what the app entry answers; it logs
// INFO ghapp.discovered with tile_id and no app_id; the key is in no answer
// or record, and every minted token is destroyed.
func TestDiscoverForTile_SameAsAppRoute_TC1233_51(t *testing.T) {
	r := orgRig(t, false, nil)
	spy := spied(t, r, false)
	sel := discReq(key0(t))
	sel.Scope, sel.PrivateRunnerGroupID, sel.ScaleSetName = ScopeOrganization, 7, "rp"
	for name, d := range map[string]DiscoverRequest{"no selection": discReq(key0(t)), "a selection": sel} {
		fromApp, err := r.discover(d)
		if err != nil {
			t.Fatalf("TC-1233-51 %s: app entry: %v", name, err)
		}
		fromTile, err := r.discoverTile(tileT, d)
		if err != nil {
			t.Fatalf("TC-1233-51 %s: tile entry: %v", name, err)
		}
		a, _ := json.Marshal(fromApp)
		b, _ := json.Marshal(fromTile)
		if string(a) != string(b) {
			t.Errorf("TC-1233-51 %s: the tile answer differs from the app's:\n%s\n%s", name, b, a)
		}
		if strings.Contains(string(b), string(key0(t))[40:80]) || strings.Contains(string(b), tokenNeedle) {
			t.Errorf("TC-1233-51 %s: a secret is in the answer", name)
		}
	}
	if r.store.writeCount() != 0 {
		t.Errorf("TC-1233-51 %d writes", r.store.writeCount())
	}
	recs := r.discoveredRecords()
	if len(recs) != 4 {
		t.Fatalf("TC-1233-51 %d ghapp.discovered records, want 4", len(recs))
	}
	tiles := 0
	for _, rec := range recs {
		tile, hasTile := logkittest.Attr(rec, "tile_id")
		_, hasApp := logkittest.Attr(rec, "app_id")
		if rec.Level != slog.LevelInfo || hasTile == hasApp {
			t.Errorf("TC-1233-51 record %v: level %v, tile_id %v, app_id %v", rec.Message, rec.Level, hasTile, hasApp)
		}
		if hasTile && tile == tileT {
			tiles++
		}
	}
	if tiles != 2 {
		t.Errorf("TC-1233-51 %d records carry tile_id %s, want 2", tiles, tileT)
	}
	if len(spy.minted) == 0 || spy.live() != 0 {
		t.Errorf("TC-1233-51 %d of %d minted tokens not destroyed", spy.live(), len(spy.minted))
	}
	r.wantNoLeak()
}

// TC-1233-52 (a): with exactly one installation, an absent installation ID
// (0) uses it through both entries, and Discovery.installationId is it.
// (b) two installations and (c) none are refused, as installation() refuses
// them today; (d) a named ID that is not the one installation is refused.
func TestDiscover_NoInstallationID_TC1233_52(t *testing.T) {
	r := orgRig(t, false, nil)
	d := discReq(key0(t))
	d.InstallationID = 0
	got, err := r.discoverTile(tileT, d)
	if err != nil || got.InstallationID != instID {
		t.Errorf("TC-1233-52 (a) tile: installationId %d, %v; want %d", got.InstallationID, err, instID)
	}
	if got, err := r.discover(d); err != nil || got.InstallationID != instID {
		t.Errorf("TC-1233-52 (a) app: installationId %d, %v; want %d", got.InstallationID, err, instID)
	}
	if b, _ := json.Marshal(got); !strings.Contains(string(b), `"installationId":4242`) {
		t.Errorf("TC-1233-52 (a) the answer carries no installationId: %.200s", b)
	}

	one := r.gh.installations[0]
	second := one
	second.ID = instID + 1
	for name, c := range map[string]struct {
		insts []Installation
		id    int64
	}{
		"(b) two installations":   {[]Installation{one, second}, 0},
		"(c) no installation":     {[]Installation{}, 0},
		"(d) another named ID":    {[]Installation{one}, instID + 1},
		"(b) two, with a name":    {[]Installation{one, second}, instID},
		"(c) none, with the name": {nil, instID},
	} {
		r.gh.set(func(f *fakeGitHub) { f.installations = c.insts })
		d := discReq(key0(t))
		d.InstallationID = c.id
		if _, err := r.discoverTile(tileT, d); !errors.Is(err, ErrRefused) {
			t.Errorf("TC-1233-52 %s: %v, want ErrRefused", name, err)
		}
	}
	if r.store.writeCount() != 0 {
		t.Errorf("TC-1233-52 %d writes", r.store.writeCount())
	}
}

// F-1233-38: with a binding, an absent installation ID is the bound one, so
// a keyless discovery uses the stored key; the PUT still refuses 0.
func TestDiscover_NoInstallationIDWithBinding_F1233_38(t *testing.T) {
	r := imported(t)
	d := discReq(nil)
	d.InstallationID = 0
	got, err := r.discover(d)
	if err != nil || got.InstallationID != instID {
		t.Errorf("F-1233-38 keyless, no installation ID: %d, %v; want the bound %d", got.InstallationID, err, instID)
	}
	if r.gh.usedKey != 0 {
		t.Errorf("F-1233-38 the JWT did not verify under the stored key (used %d)", r.gh.usedKey)
	}
	b := req(ScopeRepository, nil, 11, 12)
	b.InstallationID = 0
	writes := r.store.writeCount()
	if _, err := r.bind(b); !errors.Is(err, ErrBindingMismatch) {
		t.Errorf("F-1233-38 a bound PUT with installation 0: %v, want ErrBindingMismatch", err)
	}
	if r.store.writeCount() != writes {
		t.Error("F-1233-38 a PUT with installation 0 wrote")
	}
}

// TC-1233-52 (e), the api half: the PUT the drawer sends names
// Discovery.installationId, and that number is what is bound; a first PUT
// with 0 is refused before any GitHub call or write.
func TestBind_DiscoveredInstallation_TC1233_52(t *testing.T) {
	r := newRig(t, newFakeGitHub(t, &testKey(t, 0).PublicKey).installed(accountOrganization, ScopeRepository))
	d := discReq(key0(t))
	d.InstallationID = 0
	found, err := r.discoverTile(tileT, d)
	if err != nil {
		t.Fatal(err)
	}
	zero := req(ScopeRepository, key0(t), 11)
	zero.InstallationID = 0
	calls := len(r.gh.callLog())
	if _, err := r.bind(zero); !errors.Is(err, ErrRequestInvalid) || len(r.gh.callLog()) != calls || r.store.writeCount() != 0 {
		t.Errorf("TC-1233-52 (e) a first PUT with installation 0: %v, %d calls, %d writes", err, len(r.gh.callLog())-calls, r.store.writeCount())
	}
	put := req(ScopeRepository, key0(t), 11)
	put.InstallationID = found.InstallationID
	if b, err := r.bind(put); err != nil || b.InstallationID != instID {
		t.Fatalf("TC-1233-52 (e) the PUT with the discovered ID: %+v, %v", b, err)
	}
	if doc := r.store.doc(t, appA); doc.InstallationID != instID {
		t.Errorf("TC-1233-52 (e) bound installation %d, want %d", doc.InstallationID, instID)
	}
}
