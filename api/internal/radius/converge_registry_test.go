package radius

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/dbutil"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

// regConverge is a converger rig whose device source is the real registry
// over the registry rig's store (geekdojo/geekdojo-brain#1045).
type regConverge struct {
	*rig
	reg *regRig
}

func newRegConverge(t *testing.T) *regConverge {
	t.Helper()
	reg := newRegRig(t)
	r := newRig(t)
	r.store = reg.store.Store
	r.source = reg.reg
	r.build()
	r.enable()
	return &regConverge{rig: r, reg: reg}
}

// setLAN sets the LAN both the converger and the registry read.
func (c *regConverge) setLAN(ips ...string) {
	c.lan = lanSnap(ips...)
	c.reg.lan = c.lan
}

// clientsConf is the running generation's clients.conf.
func (c *regConverge) clientsConf() string {
	c.t.Helper()
	b, err := os.ReadFile(filepath.Join(c.runDir, c.state().Hash[:16], fileClients))
	if err != nil {
		c.t.Fatal(err)
	}
	return string(b)
}

// alerts are every RADIUS alert: the converger's and the registry's.
func (c *regConverge) alerts() []proto.Alert {
	return JoinAlerts(c.conv.Alerts, c.reg.reg.Alerts)(testCtx(c.t), time.Now())
}

func alertByID(as []proto.Alert, id string) (proto.Alert, bool) {
	for _, a := range as {
		if a.ID == id {
			return a, true
		}
	}
	return proto.Alert{}, false
}

func ids(as []proto.Alert) []string {
	var out []string
	for _, a := range as {
		out = append(out, a.ID)
	}
	return out
}

// TC-1045-02 (issue TC-02, unit half): a new LAN address warns, naming
// each device and the new address, with one INFO line; each warning clears
// on that device's own Seen.
func TestConverge_LANMoveWarnsPerDevice_TC1045_02(t *testing.T) {
	ctx := testCtx(t)
	c := newRegConverge(t)
	a := c.reg.deviceID(c.reg.add(udpInput("switch A", "192.168.1.5", regSecret)))
	b := c.reg.deviceID(c.reg.add(udpInput("switch B", "192.168.1.6", regSecret2)))
	if err := c.conv.Converge(ctx); err != nil {
		t.Fatal(err)
	}
	if got := ids(c.alerts()); len(got) != 0 {
		t.Fatalf("alerts before the move: %v", got)
	}
	c.setLAN("192.168.1.20")
	if err := c.conv.Converge(ctx); err != nil {
		t.Fatal(err)
	}
	al := c.alerts()
	for id, name := range map[string]string{a: "switch A", b: "switch B"} {
		m, ok := alertByID(al, alertMovedPrefix+id)
		if !ok || m.Severity != proto.AlertWarn || m.RelatedKind != "network-device" || m.RelatedID != id ||
			!strings.Contains(m.Detail, name) || !strings.Contains(m.Detail, "192.168.1.20") {
			t.Errorf("moved alert for %s = %+v, %v", name, m, ok)
		}
	}
	logs := c.log.String()
	if strings.Count(logs, `msg="radius: the LAN address changed"`) != 1 || !strings.Contains(logs, "old=192.168.1.10") ||
		!strings.Contains(logs, "new=192.168.1.20") || !strings.Contains(logs, "devices_warned=2") {
		t.Errorf("no one INFO LAN move with old, new and devices_warned=2: %s", logs)
	}
	if err := c.reg.reg.Seen(ctx, a, time.Now()); err != nil {
		t.Fatal(err)
	}
	if got := ids(c.alerts()); !slices.Equal(got, []string{alertMovedPrefix + b}) {
		t.Errorf("after Seen(A): %v, want only B's", got)
	}
	if err := c.reg.reg.Seen(ctx, b, time.Now()); err != nil {
		t.Fatal(err)
	}
	if got := ids(c.alerts()); len(got) != 0 {
		t.Errorf("after Seen(B): %v, want none", got)
	}
}

// TC-1045-13: converge destroys every secret its source returned, on each
// path: unchanged, a failure before render, recreated and kept. The image
// resolve comes before the devices are read, so a failure there hands out
// no secret at all.
func TestConverge_DestroysSecrets_TC1045_13(t *testing.T) {
	ctx := testCtx(t)
	fresh := func(r *rig, err error) []secret.Value {
		vs := []secret.Value{secret.New([]byte("device-shared-secret-1")), secret.New([]byte("device-shared-secret-2"))}
		r.devices = fakeDevices{gen: 1, err: err, clients: []Client{
			{Device: Device{ID: "sw-1", Uses: Uses{Gear: true}}, Addr: netip.MustParsePrefix("192.168.1.20/32"), Secret: vs[0]},
			{Device: Device{ID: "sw-2", Uses: Uses{Gear: true}}, Addr: netip.MustParsePrefix("192.168.1.21/32"), Secret: vs[1]},
		}}
		return vs
	}
	destroyed := func(t *testing.T, path string, vs []secret.Value) {
		t.Helper()
		for i, v := range vs {
			if v.Len() != 0 {
				t.Errorf("%s: secret %d has %d bytes after converge, want 0", path, i, v.Len())
			}
		}
	}
	r := newRig(t)
	r.enable()
	vs := fresh(r, nil)
	if err := r.conv.Converge(ctx); err != nil {
		t.Fatal(err)
	}
	destroyed(t, "recreated", vs)
	vs = fresh(r, nil)
	if err := r.conv.Converge(ctx); err != nil {
		t.Fatal(err)
	}
	destroyed(t, "unchanged", vs)
	r.docker.inspErr = errors.New("docker: daemon gone")
	vs = fresh(r, nil)
	if err := r.conv.Converge(ctx); err == nil {
		t.Fatal("converge with inspect failing: nil")
	}
	destroyed(t, "failed before render", vs)
	r.docker.inspErr = nil
	vs = fresh(r, ErrStoreUnavailable)
	r.devices.clients = r.devices.clients[:1]
	if err := r.conv.Converge(ctx); !errors.Is(err, ErrStoreUnavailable) || r.state().Outcome != OutcomeKept {
		t.Fatalf("converge with the store down: %v, %s; want kept", err, r.state().Outcome)
	}
	destroyed(t, "kept", vs[:1])
	calls := 0
	r.source = DeviceSourceFunc(func(context.Context) (int64, []Client, bool, error) { calls++; return 0, nil, false, nil })
	r.resolve = func(context.Context) (string, string, error) { return "", "", errors.New("no image") }
	r.build()
	if err := r.conv.Converge(ctx); err == nil || calls != 0 {
		t.Errorf("an image resolve failure: %v, %d device reads; want a failure and none", err, calls)
	}
}

// DeviceSourceFunc is a DeviceSource from a function, for tests.
type DeviceSourceFunc func(context.Context) (int64, []Client, bool, error)

func (f DeviceSourceFunc) Devices(ctx context.Context) (int64, []Client, bool, error) { return f(ctx) }

// TC-1045-14 (F-1045-02): RebindLAN's rules on a real store.
func TestStore_RebindLAN_TC1045_14(t *testing.T) {
	ctx := testCtx(t)
	s := newStoreForTest(t)
	A, B := netip.MustParseAddr("192.168.1.10"), netip.MustParseAddr("192.168.1.11")
	insert := func(id, addr string) {
		t.Helper()
		if err := s.InsertDevice(ctx, DeviceRow{ID: id, Name: id, Address: netip.MustParsePrefix(addr), Uses: Uses{Gear: true},
			Transport: TransportUDP}); err != nil {
			t.Fatal(err)
		}
	}
	moved := func() map[string]bool {
		_, rows, err := s.ListDevices(ctx)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]bool{}
		for _, r := range rows {
			out[r.ID] = r.Moved
		}
		return out
	}
	recorded := func() string {
		var raw string
		if err := s.db.QueryRowContext(ctx, `SELECT lan_ips FROM radius_registry WHERE id = 1`).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		return raw
	}
	insert("a", "192.168.1.5/32")
	insert("b", "192.168.1.6/32")
	for _, step := range []struct {
		name   string
		lan    []netip.Addr
		warned int
		rec    string
	}{
		{"the first record", []netip.Addr{A}, 0, `["192.168.1.10"]`},
		{"unchanged", []netip.Addr{A}, 0, `["192.168.1.10"]`},
		{"an added address", []netip.Addr{A, B}, 0, `["192.168.1.10","192.168.1.11"]`},
		{"empty", nil, 0, `["192.168.1.10","192.168.1.11"]`},
	} {
		rb, err := s.RebindLAN(ctx, step.lan)
		if err != nil || rb.Moved || rb.Warned != step.warned || recorded() != step.rec {
			t.Errorf("%s: %+v, %v, recorded %s; want no move and %s", step.name, rb, err, recorded(), step.rec)
		}
		if m := moved(); m["a"] || m["b"] {
			t.Errorf("%s marked %v", step.name, m)
		}
	}
	rb, err := s.RebindLAN(ctx, []netip.Addr{B})
	if err != nil || !rb.Moved || rb.Warned != 2 || recorded() != `["192.168.1.11"]` || !moved()["a"] || !moved()["b"] {
		t.Errorf("a removed address: %+v, %v, recorded %s, moved %v; want every device marked", rb, err, recorded(), moved())
	}
	insert("c", "192.168.1.7/32")
	if moved()["c"] {
		t.Error("a device added after the move is marked")
	}

	// {A} → {} → {A}: a link blip warns nobody.
	s2 := newStoreForTest(t)
	if err := s2.InsertDevice(ctx, DeviceRow{ID: "a", Name: "a", Address: netip.MustParsePrefix("192.168.1.5/32"), Transport: TransportUDP,
		Uses: Uses{Gear: true}}); err != nil {
		t.Fatal(err)
	}
	for _, lan := range [][]netip.Addr{{A}, nil, {A}} {
		if rb, err := s2.RebindLAN(ctx, lan); err != nil || rb.Moved {
			t.Errorf("blip step %v: %+v, %v", lan, rb, err)
		}
	}
	_, rows, _ := s2.ListDevices(ctx)
	if rows[0].Moved {
		t.Error("{A} → {} → {A} marked the device moved")
	}
	c := newRegConverge(t)
	c.reg.deviceID(c.reg.add(udpInput("sw", "192.168.1.5", regSecret)))
	for _, lan := range [][]string{{"192.168.1.10"}, nil, {"192.168.1.10"}} {
		c.setLAN(lan...)
		_ = c.conv.Converge(ctx) // the empty LAN is refused: no usable LAN IPv4
	}
	for _, a := range c.alerts() {
		if strings.HasPrefix(a.ID, alertMovedPrefix) {
			t.Errorf("a moved alert after a link blip: %s", a.ID)
		}
	}
}

// TC-1045-15: Seen and RebindLAN leave the generation and the hash alone.
func TestConverge_SeenKeepsHash_TC1045_15(t *testing.T) {
	ctx := testCtx(t)
	c := newRegConverge(t)
	id := c.reg.deviceID(c.reg.add(udpInput("sw", "192.168.1.5", regSecret)))
	if err := c.conv.Converge(ctx); err != nil {
		t.Fatal(err)
	}
	h, gen := c.state().Hash, c.reg.generation()
	if err := c.reg.reg.Seen(ctx, id, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := c.reg.reg.Seen(ctx, "00000000000000ff", time.Now()); err != nil {
		t.Errorf("Seen of an unknown id = %v, want nil", err)
	}
	if _, err := c.store.RebindLAN(ctx, []netip.Addr{netip.MustParseAddr("192.168.1.10")}); err != nil {
		t.Fatal(err)
	}
	before := len(c.docker.Calls())
	if err := c.conv.Converge(ctx); err != nil {
		t.Fatal(err)
	}
	if c.reg.generation() != gen || c.state().Hash != h {
		t.Errorf("generation %d→%d, hash changed %v", gen, c.reg.generation(), c.state().Hash != h)
	}
	if got := c.docker.Calls()[before:]; !slices.Equal(got, []string{"inspect"}) {
		t.Errorf("docker calls %v, want the container kept", got)
	}
	if row := c.reg.rows()[id]; row.LastSeen.IsZero() {
		t.Error("Seen recorded no time")
	}
}

// schema93 is the radius schema as Identity 9.3 (#1044) released it.
const schema93 = schema91 + `
CREATE TABLE IF NOT EXISTS radius_failures (
    account_id      TEXT PRIMARY KEY,
    verifier_sum    TEXT NOT NULL,
    count           INTEGER NOT NULL,
    last_failure_ms INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS radius_cleared (
    account_id TEXT PRIMARY KEY,
    username   TEXT NOT NULL
);
`

// TC-1045-19: a 9.3 database gains the device tables, keeps its rows, and a
// second open changes nothing; the first converge after the upgrade marks
// no device moved.
func TestStore_UpgradeFrom93_TC1045_19(t *testing.T) {
	ctx := testCtx(t)
	path := filepath.Join(t.TempDir(), "rasputin.db")
	old, err := dbutil.Open(ctx, path, schema93, "radius")
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`UPDATE radius_state SET enabled = 1, hash = 'h', outcome = 'ok' WHERE id = 1`,
		`INSERT INTO radius_failures VALUES ('acct', 'sum', 3, 1000)`,
		`INSERT INTO radius_cleared VALUES ('acct2', 'bob')`,
	} {
		if _, err := old.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	_ = old.Close()
	for i := range 2 {
		s, err := OpenStore(ctx, path)
		if err != nil {
			t.Fatal(err)
		}
		var gen int64
		var lan string
		// The first open's one device insert moves the generation to 1; the
		// second open must keep it.
		if err := s.db.QueryRowContext(ctx, `SELECT generation, lan_ips FROM radius_registry WHERE id = 1`).Scan(&gen, &lan); err != nil ||
			gen != int64(i) || lan != "[]" {
			t.Errorf("open %d: registry %d %s %v; want %d []", i+1, gen, lan, err, i)
		}
		var cols int
		if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM pragma_table_info('radius_devices')`).Scan(&cols); err != nil || cols != 10 {
			t.Errorf("open %d: radius_devices has %d columns, %v", i+1, cols, err)
		}
		st, err := s.Get(ctx)
		n, _, ferr := s.Failures(ctx, "acct", "sum")
		cl, cerr := s.Cleared(ctx)
		if err != nil || st.Hash != "h" || ferr != nil || n != 3 || cerr != nil || len(cl) != 1 {
			t.Errorf("open %d: the 9.3 rows: %+v %v, failures %d %v, cleared %v %v", i+1, st, err, n, ferr, cl, cerr)
		}
		if i == 0 {
			if err := s.InsertDevice(ctx, DeviceRow{ID: "a", Name: "a", Address: netip.MustParsePrefix("192.168.1.5/32"),
				Transport: TransportUDP, Uses: Uses{Gear: true}}); err != nil {
				t.Fatal(err)
			}
		} else {
			rb, err := s.RebindLAN(ctx, []netip.Addr{netip.MustParseAddr("192.168.1.10")})
			_, rows, _ := s.ListDevices(ctx)
			if err != nil || rb.Moved || rows[0].Moved {
				t.Errorf("the first converge's rebind after the upgrade: %+v %v, moved %v", rb, err, rows[0].Moved)
			}
		}
		_ = s.Close()
	}
}

// TC-1045-23: a store sealed at boot, with nothing running, renders the
// readable devices (none), records ok and raises both left-out alerts; the
// first ready reading's converge renders both and recreates the container.
func TestConverge_SealedAtBoot_TC1045_23(t *testing.T) {
	ctx := testCtx(t)
	c := newRegConverge(t)
	a := c.reg.deviceID(c.reg.add(udpInput("switch A", "192.168.1.5", regSecret)))
	b := c.reg.deviceID(c.reg.add(udpInput("switch B", "192.168.1.6", regSecret2)))
	c.reg.sec.failWith("read", "", errors.Join(ErrStoreUnavailable, errSealed))
	if err := c.conv.Converge(ctx); err != nil {
		t.Fatalf("the start converge: %v", err)
	}
	if got := c.docker.Calls(); !slices.Equal(got, []string{"inspect", "network", "rm", "run", "await"}) {
		t.Errorf("docker calls %v", got)
	}
	if conf := c.clientsConf(); strings.Contains(conf, a) || strings.Contains(conf, b) || c.state().Outcome != OutcomeOK {
		t.Errorf("clients.conf %q, outcome %s; want neither device and ok", conf, c.state().Outcome)
	}
	al := c.alerts()
	for id, name := range map[string]string{a: "switch A", b: "switch B"} {
		if m, ok := alertByID(al, alertLeftOutPrefix+id); !ok || !strings.Contains(m.Detail, name) {
			t.Errorf("left-out alert for %s: %+v %v", name, m, ok)
		}
	}
	if _, crit := alertByID(al, AlertNotRunning); crit {
		t.Error("a not-running crit while the partial generation runs")
	}
	// The monitor's first ready reading: one converge (the wiring's
	// OnFirstReady, TC-1045-22).
	c.reg.sec.failWith("read", "", nil)
	before := len(c.docker.Calls())
	if err := c.conv.Converge(ctx); err != nil {
		t.Fatal(err)
	}
	if got := c.docker.Calls()[before:]; !slices.Equal(got, []string{"inspect", "network", "rm", "run", "await"}) {
		t.Errorf("docker calls at first ready %v, want a recreate", got)
	}
	if conf := c.clientsConf(); !strings.Contains(conf, "client "+a) || !strings.Contains(conf, "client "+b) {
		t.Errorf("clients.conf after first ready: %s", conf)
	}
	if got := ids(c.alerts()); len(got) != 0 {
		t.Errorf("alerts after first ready: %v", got)
	}
}

// TC-1045-35 (F-1045-08, F-1045-14): a store unavailable mid-run keeps the
// running generation, with no false crit and a warning that says so; a
// stopped container still raises the crit; the next good read records ok
// against the same label.
func TestConverge_KeptGeneration_TC1045_35(t *testing.T) {
	ctx := testCtx(t)
	const keptSentence = "RADIUS couldn't read the shared secrets from the secret store, so it is still running with the settings it started with. " +
		"To apply the current settings once the store is ready, turn Enable RADIUS off and on again in Accounts → SIGN-IN POLICY."
	c := newRegConverge(t)
	a := c.reg.deviceID(c.reg.add(udpInput("switch A", "192.168.1.5", regSecret)))
	c.reg.deviceID(c.reg.add(udpInput("switch B", "192.168.1.6", regSecret2)))
	if err := c.conv.Converge(ctx); err != nil {
		t.Fatal(err)
	}
	L := c.state().Hash
	c.reg.sec.failWith("read", a, errSealed)
	before := len(c.docker.Calls())
	err := c.conv.Converge(ctx)
	if !errors.Is(err, ErrStoreUnavailable) {
		t.Fatalf("converge = %v, want an error wrapping ErrStoreUnavailable", err)
	}
	if got := c.docker.Calls()[before:]; slices.Contains(got, "rm") || slices.Contains(got, "run") {
		t.Errorf("docker calls %v, want no remove and no start", got)
	}
	if st := c.state(); st.Outcome != OutcomeKept || st.Reason != "store_unavailable" || st.Hash != L {
		t.Errorf("state %+v, want kept, store_unavailable and the running label", st)
	}
	logs := c.log.String()
	if strings.Count(logs, "radius converge: kept the running generation: the secret store is unavailable") != 1 ||
		!strings.Contains(logs, "generation="+L[:16]) || !strings.Contains(logs, "level=WARN") {
		t.Errorf("no one WARN kept with generation and err: %s", logs)
	}
	al := c.alerts()
	if _, crit := alertByID(al, AlertNotRunning); crit {
		t.Errorf("a not-running crit while the kept generation runs: %v", ids(al))
	}
	if k, ok := alertByID(al, AlertGenerationKept); !ok || k.Severity != proto.AlertWarn || k.Detail != keptSentence {
		t.Errorf("kept alert %+v %v, want warn with the sentence", k, ok)
	}
	if l, ok := alertByID(al, alertLeftOutPrefix+a); !ok || !strings.Contains(l.Detail, "switch A") {
		t.Errorf("left-out alert for A: %+v %v", l, ok)
	}
	running := c.docker.state
	c.docker.state.Running = false
	if crit, ok := alertByID(c.alerts(), AlertNotRunning); !ok || crit.Severity != proto.AlertCrit {
		t.Errorf("a stopped kept container raises no crit: %v", ids(c.alerts()))
	}
	c.docker.state = running
	c.reg.sec.failWith("read", a, nil)
	before = len(c.docker.Calls())
	if err := c.conv.Converge(ctx); err != nil {
		t.Fatal(err)
	}
	if st := c.state(); st.Hash != L || st.Outcome != OutcomeOK {
		t.Errorf("the good read: %+v, want ok with hash L", st)
	}
	if got := c.docker.Calls()[before:]; !slices.Equal(got, []string{"inspect"}) {
		t.Errorf("docker calls %v, want the container kept", got)
	}
	if got := ids(c.alerts()); len(got) != 0 {
		t.Errorf("alerts after the good read: %v, want none", got)
	}
}
