package storage

import "testing"

// TC-1010-15 (the RestoredIdentity half): only a restored member under
// identity/data/ counts as a restore of the identity data; RestoredStore
// answers as before for each report.
func TestRestoredIdentity_TC1010_15(t *testing.T) {
	cases := map[string]struct {
		rep             RestoreReport
		identity, store bool
	}{
		"identity data member": {RestoreReport{Restored: []RestoredEntry{{Path: "rasputin.db"}, {Path: "identity/data/PG_VERSION"}}}, true, false},
		"directory entry only": {RestoreReport{Restored: []RestoredEntry{{Path: "identity/data"}}}, false, false},
		"version marker only":  {RestoreReport{Restored: []RestoredEntry{{Path: "identity/keycloak-version"}}}, false, false},
		"store members only": {RestoreReport{Restored: []RestoredEntry{{Path: "store/data/000001.log"}, {Path: "store/seal-key"}}},
			false, true},
		"empty":        {RestoreReport{}, false, false},
		"not restored": {RestoreReport{NotRestored: []NotRestoredItem{{Path: "identity/data/PG_VERSION", Reason: "x"}}}, false, false},
		"both": {RestoreReport{Restored: []RestoredEntry{{Path: "store/data/a"}, {Path: "identity/data/base/1"}}},
			true, true},
	}
	for name, c := range cases {
		if got := c.rep.RestoredIdentity(); got != c.identity {
			t.Errorf("%s: RestoredIdentity = %v, want %v", name, got, c.identity)
		}
		if got := c.rep.RestoredStore(); got != c.store {
			t.Errorf("%s: RestoredStore = %v, want %v", name, got, c.store)
		}
	}
}
