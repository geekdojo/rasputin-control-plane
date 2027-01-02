package runnerpools

import (
	"context"
	"strings"
	"testing"
	"time"
)

// TC-1229-28: a rasputin.db from the #1228 schema, with a pool, an app on a
// member and a BMC host set, opens with the three ledger tables and the
// partial unique index and no claims table; the pool reads unchanged, the
// app's board is eligible, and the BMC host is excluded by the static rule.
func TestStore_TC1229_28_Upgrade(t *testing.T) {
	ctx := context.Background()
	r := newRig(t)
	a := r.install(poolTileT)
	r.installCompose("", "services:\n  x:\n    image: x\n", 0) // an app on coordNode
	r.live(coordNode, armNodeA)
	before := r.poolOf(a, 2, coordNode, armNodeA)
	// Back to the #1228 schema: the ledger's tables did not exist.
	for _, tbl := range []string{"runner_pool_reservations", "runner_pool_node_generations", "runner_pool_ledger_seq"} {
		if _, err := r.store.db.Exec(`DROP TABLE ` + tbl); err != nil {
			t.Fatal(err)
		}
	}
	var err error
	if r.store, err = OpenStore(ctx, r.dbPath, time.Now, r.log.logger()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.store.Close() })
	r.svc.d.Store, r.holds.d.Store, r.led.d.Store = r.store, r.store, r.store
	var names []string
	rows, err := r.store.db.Query(`SELECT name FROM sqlite_master WHERE name LIKE 'runner_pool%' OR name LIKE '%claim%'`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var n string
		_ = rows.Scan(&n)
		names = append(names, n)
	}
	_ = rows.Close()
	all := strings.Join(names, " ")
	for _, want := range []string{"runner_pool_reservations", "runner_pool_node_generations", "runner_pool_ledger_seq", "runner_pool_reservations_one_unfreed"} {
		if !strings.Contains(all, want) {
			t.Errorf("TC-1229-28 no %s after the upgrade: %s", want, all)
		}
	}
	if strings.Contains(all, "claim") {
		t.Errorf("TC-1229-28 a claims table exists: %s", all)
	}
	after, _, err := r.store.Pool(ctx, a.ID)
	if err != nil || after.ID != before.ID || after.Generation != before.Generation || len(after.Members) != 2 {
		t.Errorf("TC-1229-28 pool %+v, %v; want %+v", after, err, before)
	}
	r.bmc.set(armNodeA, nil)
	n, excl, err := r.svc.Eligible(ctx, r.settings(a))
	if err != nil || n != 1 || !strings.Contains(reasonsOf(excl)[armNodeA], "BMC host") {
		t.Errorf("TC-1229-28 Eligible %d, %v, %v; want the app's board eligible and the BMC host excluded", n, excl, err)
	}
}
