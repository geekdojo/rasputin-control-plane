package runnernet

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
	"github.com/geekdojo/rasputin-control-plane/proto"
)

func attr(t *testing.T, rec slog.Record, key string) string {
	t.Helper()
	v, ok := logkittest.Attr(rec, key)
	if !ok {
		t.Errorf("log %q has no %s field", rec.Message, key)
	}
	return v
}

// TC-1218-07: a nil spec, a missing roster, Home with no LAN prefix, or a
// Service that is not watching: Prepare runs zero commands, refuses with its
// Reason, and logs one ERROR line with unit, reason and step.
func TestTC1218_07_MissingPolicyBlocksStartup(t *testing.T) {
	cases := []struct {
		name   string
		setup  func(r *rig)
		spec   *Spec
		reason Reason
		step   string
	}{
		{"nil spec", nil, nil, ReasonNoPolicy, "policy"},
		{"missing roster", func(r *rig) { r.setRoster(nil) }, &specAllOff, ReasonNoInventory, "roster"},
		{"malformed roster", func(r *rig) { r.setRoster([]byte("not a roster\n")) }, &specAllOff, ReasonNoInventory, "roster"},
		{"home with no LAN", func(r *rig) { r.lan = "" }, &specHome, ReasonNoLAN, "policy"},
		{"not watching", func(r *rig) { r.s.setWatching(false) }, &specAllOff, ReasonNotWatching, "watch"},
		{"invalid unit", nil, &specAllOff, ReasonUnknownUnit, "unit"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t, nil)
			if c.setup != nil {
				c.setup(r)
			}
			id := UnitID("7")
			if c.name == "invalid unit" {
				id = "Bad-1"
			}
			a, err := r.s.Prepare(context.Background(), id, c.spec, testScopeLabels)
			if ReasonOf(err) != c.reason {
				t.Fatalf("Prepare = %v, want %s", err, c.reason)
			}
			if !reflect.DeepEqual(a, Attachment{}) {
				t.Errorf("an Attachment was returned: %+v", a)
			}
			if calls := r.log.all(); len(calls) != 0 {
				t.Errorf("commands ran: %v", calls)
			}
			errs := r.rec.AtLevel(slog.LevelError)
			if len(errs) != 1 {
				t.Fatalf("%d ERROR lines, want 1", len(errs))
			}
			if attr(t, errs[0], "unit") != string(id) || attr(t, errs[0], "reason") != string(c.reason) || attr(t, errs[0], "step") != c.step {
				t.Errorf("ERROR fields: %s", r.rec.Text())
			}
			if _, err := os.Stat(r.unitFile("7", "")); !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("the unit directory exists")
			}
		})
	}
}

// TC-1218-08: a fault at each step tears the unit down, returns no
// Attachment, gives the step's Reason and joins any teardown error. A failed
// IPv6 restore leaves no IPv4 rule and never calls Up.
func TestTC1218_08_PrepareFailureTearsDown(t *testing.T) {
	type fault struct {
		name   string
		mod    func(*rig, *Options)
		inject func(r *rig)
		reason Reason
	}
	var once atomic.Bool
	faults := []fault{
		{"ipv4 restore", nil, func(r *rig) { r.nf.failRestore["4"] = &ExecError{Name: "iptables-restore", Code: 2} }, ReasonRules},
		{"ipv6 restore (missing ip6 mangle)", nil, func(r *rig) {
			r.nf.failRestore["6"] = &ExecError{Name: "ip6tables-restore", Code: 2, Stderr: "can't initialize ip6tables table `mangle'"}
		}, ReasonRules},
		{"-C confirm", nil, func(r *rig) {
			once.Store(false)
			r.nf.failCheck = func(Rule) (bool, error) { return !once.CompareAndSwap(false, true), nil }
		}, ReasonNotConfirmed},
		{"directory write", nil, func(r *rig) {
			if err := os.WriteFile(filepath.Join(r.runDir, "rrp-7"), []byte("x"), 0o600); err != nil {
				r.t.Fatal(err)
			}
		}, ReasonProxy},
		{"up", nil, func(r *rig) { r.eng.errUp = errors.New("compose up failed") }, ReasonProxy},
		{"ready stream end", nil, func(r *rig) { r.eng.errReady = errors.New("proxy rrp-7-proxy exited before it logged the ready line") }, ReasonProxy},
		{"ready bound", func(_ *rig, o *Options) { o.ReadyBound = 20 * time.Millisecond }, func(r *rig) {
			r.eng.readyHook = func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() }
		}, ReasonProxy},
		{"verify", nil, func(r *rig) {
			r.eng.readyHook = func(context.Context) error {
				r.nf.seed(IPv4, "mangle", "-A FORWARD -j ACCEPT", 0)
				return nil
			}
		}, ReasonNotConfirmed},
	}
	for _, f := range faults {
		t.Run(f.name, func(t *testing.T) {
			r := newRig(t, f.mod)
			f.inject(r)
			a, err := r.prepare("7", specHome)
			if ReasonOf(err) != f.reason {
				t.Fatalf("Prepare = %v, want %s", err, f.reason)
			}
			if !reflect.DeepEqual(a, Attachment{}) {
				t.Errorf("an Attachment was returned")
			}
			if r.log.index("down rrp-7") < 0 || r.log.index("leftovers 7") < 0 {
				t.Errorf("Teardown did not run: %v", r.log.all())
			}
			if f.name == "verify" {
				r.nf.mu.Lock()
				r.nf.tables[IPv4]["mangle"]["FORWARD"].lines = nil // the seeded ACCEPT is not ours to remove
				r.nf.mu.Unlock()
			}
			if n := r.nf.ruleCount(); n != 0 {
				t.Errorf("%d rules remain:\n%s%s", n, r.nf.render(IPv4), r.nf.render(IPv6))
			}
			if strings.HasPrefix(f.name, "ipv6") && r.log.index("up ") >= 0 {
				t.Errorf("Up ran after a failed IPv6 restore")
			}
			if _, err := os.Stat(r.unitFile("7", "")); !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("the unit directory remains")
			}
			// The unit is gone, so a retry may prepare it again.
			r.nf.failRestore, r.nf.failCheck = map[string]error{}, nil
			r.eng.errUp, r.eng.errReady, r.eng.readyHook = nil, nil, nil
			if _, err := r.prepare("7", specHome); err != nil {
				t.Errorf("retry after teardown: %v", err)
			}
		})
	}

	t.Run("a teardown error is joined", func(t *testing.T) {
		r := newRig(t, nil)
		r.eng.errUp = errors.New("compose up failed")
		r.eng.errDown = errors.New("compose down failed")
		_, err := r.prepare("7", specHome)
		if ReasonOf(err) != ReasonProxy {
			t.Fatalf("Prepare = %v", err)
		}
		j, ok := err.(interface{ Unwrap() []error })
		if !ok || len(j.Unwrap()) != 2 || ReasonOf(j.Unwrap()[1]) != ReasonResidue {
			t.Fatalf("the teardown error is not joined: %v", err)
		}
		// Rules are kept while the project may remain, and the unit is broken.
		if r.nf.ruleCount() == 0 {
			t.Errorf("rules were removed although Down failed")
		}
		if err := r.s.Verify(context.Background(), "7"); ReasonOf(err) != ReasonNotConfirmed {
			t.Errorf("Verify of the stuck unit = %v", err)
		}
		if _, err := r.prepare("7", specHome); ReasonOf(err) != ReasonExists {
			t.Errorf("re-Prepare of the stuck unit = %v", err)
		}
	})
}

// TC-1218-09: on success the rules are restored and confirmed before Up,
// Verify runs after WaitReady, and the Attachment carries the networks, the
// proxy variables, exactly the NO_PROXY each switch opens, and the sysctl.
func TestTC1218_09_PrepareOrderAndAttachment(t *testing.T) {
	proxyEnv := map[string]string{"HTTP_PROXY": ProxyURL, "HTTPS_PROXY": ProxyURL, "http_proxy": ProxyURL, "https_proxy": ProxyURL}
	cases := []struct {
		name    string
		spec    Spec
		noProxy string // "" means unset
	}{
		{"alloff", specAllOff, ""},
		{"home", specHome, "192.168.1.0/24,192.168.1.1,192.168.1.22"},
		{"mesh", Spec{Mesh: true, EgressMode: ModeGitHub}, "100.64.0.0/10,100.64.0.2,100.64.0.22"},
		{"console", Spec{Console: true, EgressMode: ModeGitHub}, "100.64.0.1,192.168.1.10"},
		{"allon", Spec{Home: true, Mesh: true, Console: true, EgressMode: ModeGitHub},
			"100.64.0.0/10,100.64.0.1,100.64.0.2,100.64.0.22,192.168.1.0/24,192.168.1.1,192.168.1.10,192.168.1.22"},
		{"home narrowed", Spec{Home: true, HomeEntries: []string{"192.168.1.50:8080"}, EgressMode: ModeGitHub}, "192.168.1.1,192.168.1.22,192.168.1.50/32"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t, nil)
			a := r.mustPrepare("7", c.spec)
			calls := r.log.all()
			up := r.log.index("up ")
			ready := r.log.index("ready ")
			if r.log.index("restore4") != 0 || r.log.index("restore6") != 1 || r.log.index("check ") != 2 {
				t.Errorf("restores and confirms are not first: %v", calls[:3])
			}
			for i, x := range calls[:up] {
				if !strings.HasPrefix(x, "restore") && !strings.HasPrefix(x, "check ") {
					t.Errorf("call %d %q before Up", i, x)
				}
			}
			if ready != up+1 {
				t.Errorf("WaitReady is not right after Up: %v", calls)
			}
			after := calls[ready+1:]
			// TC-1219-08: with a switch on, the switch network is created
			// after the proxy is ready and before the final Verify.
			switchOn := c.spec.Home || c.spec.Mesh || c.spec.Console
			if n := r.log.count("create network "); n != map[bool]int{false: 0, true: 1}[switchOn] {
				t.Errorf("%d switch networks created, switch on %v", n, switchOn)
			}
			if switchOn {
				if len(after) == 0 || after[0] != "create network rrps7 "+LabelUnit+"=7" {
					t.Errorf("the switch network is not created right after WaitReady: %v", after)
				}
				after = after[1:]
			}
			if len(after) == 0 || !strings.HasPrefix(after[0], "check ") || after[len(after)-1] != "save6" {
				t.Errorf("Verify does not follow WaitReady: %v", after)
			}
			if a.Project != "rrp-7" || a.ComposePath != r.unitFile("7", "compose.json") {
				t.Errorf("Attachment %+v", a)
			}
			wantNets := []string{"rrpi7"}
			if c.spec.Home || c.spec.Mesh || c.spec.Console {
				wantNets = append(wantNets, "rrps7")
			}
			if !reflect.DeepEqual(a.Networks, wantNets) {
				t.Errorf("Networks %v, want %v", a.Networks, wantNets)
			}
			want := map[string]string{}
			for k, v := range proxyEnv {
				want[k] = v
			}
			if c.noProxy != "" {
				want["NO_PROXY"], want["no_proxy"] = c.noProxy, c.noProxy
			}
			if !reflect.DeepEqual(a.Env, want) {
				t.Errorf("Env %v\nwant %v", a.Env, want)
			}
			for _, never := range []string{"192.168.1.21", "100.64.0.21", "fd7a"} {
				if strings.Contains(a.Env["NO_PROXY"], never) {
					t.Errorf("NO_PROXY names %s, which no switch opens", never)
				}
			}
			if !reflect.DeepEqual(a.Sysctls, map[string]string{"net.ipv6.conf.all.disable_ipv6": "1"}) {
				t.Errorf("Sysctls %v", a.Sysctls)
			}
			if err := r.s.Verify(context.Background(), "7"); err != nil {
				t.Errorf("Verify after Prepare: %v", err)
			}
			if _, err := r.prepare("7", c.spec); ReasonOf(err) != ReasonExists {
				t.Errorf("second Prepare = %v, want exists", err)
			}
		})
	}
}

func changedRoster(t *testing.T) []byte {
	t.Helper()
	a := netip.MustParseAddr
	b, err := proto.RenderRosterFile([]proto.RosterEntry{
		{NodeID: "cp-1", Role: proto.RoleControlPlane, Addrs: []netip.Addr{a("192.168.1.10"), a("100.64.0.1")}},
		{NodeID: "fw-1", Role: proto.RoleFirewall, Addrs: []netip.Addr{a("192.168.1.1"), a("100.64.0.2")}},
		{NodeID: "c-1", Role: proto.RoleCompute, Addrs: []netip.Addr{a("192.168.1.21"), a("100.64.0.21")}},
		{NodeID: "c-3", Role: proto.RoleCompute, Addrs: []netip.Addr{a("192.168.1.23"), a("100.64.0.23")}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TC-1218-12: a roster change re-renders from the frozen policy in exactly
// one mangle restore, then verifies; an unchanged roster only verifies; an
// unreadable roster keeps the rules; failures call OnBroken; nothing can
// change a live unit's Policy.
func TestTC1218_12_RecheckNeverWidens(t *testing.T) {
	r := newRig(t, nil)
	r.mustPrepare("7", specHome)
	before := len(r.log.all())

	r.setRoster(changedRoster(t))
	r.lan = "10.9.9.0/24" // the node moved; the unit keeps its frozen prefix
	r.s.Recheck(context.Background())
	calls := r.log.all()[before:]
	if n := r.log.count("restore"); n != 3 { // restore4 and restore6 at Prepare, one now
		t.Fatalf("restores: %v", calls)
	}
	if calls[0] != "restore4chains" {
		t.Errorf("first Recheck call %q", calls[0])
	}
	if calls[len(calls)-1] != "save6" {
		t.Errorf("Verify does not follow: %v", calls)
	}
	in := r.nf.inputs["4chains"][0]
	for _, must := range []string{":RRP-e7 - [0:0]", ":RRP-w7 - [0:0]", "-A RRP-w7 -d 192.168.1.23/32 -p tcp -m tcp --dport 443 -j ACCEPT",
		"-A RRP-w7 -d 192.168.1.0/24 -j ACCEPT", "-A RRP-e7 -d 192.168.1.23/32 -j DROP"} {
		if !strings.Contains(in, must) {
			t.Errorf("re-render lacks %q:\n%s", must, in)
		}
	}
	for _, never := range []string{"192.168.1.22", "10.9.9.0", "-I ", "*raw", "PREROUTING", "FORWARD"} {
		if strings.Contains(in, never) {
			t.Errorf("re-render holds %q:\n%s", never, in)
		}
	}
	if err := r.s.Verify(context.Background(), "7"); err != nil {
		t.Errorf("Verify after re-render: %v", err)
	}

	mark := len(r.log.all())
	r.s.Recheck(context.Background())
	for _, c := range r.log.all()[mark:] {
		if strings.HasPrefix(c, "restore") {
			t.Errorf("an unchanged roster restored: %q", c)
		}
	}
	if r.log.count("save4") == 0 {
		t.Errorf("no Verify")
	}

	mark = len(r.log.all())
	r.setRoster(nil)
	r.s.Recheck(context.Background())
	if got := r.log.all()[mark:]; len(got) != 0 {
		t.Errorf("an unreadable roster ran commands: %v", got)
	}
	if len(r.rec.Matching(slog.LevelError, "roster unreadable")) != 1 {
		t.Errorf("no ERROR for the unreadable roster: %s", r.rec.Text())
	}
	if r.nf.ruleCount() == 0 {
		t.Errorf("the rules were dropped")
	}
	if _, err := r.prepare("8", specAllOff); ReasonOf(err) != ReasonNoInventory {
		t.Errorf("Prepare with no roster = %v", err)
	}

	t.Run("a failed re-render calls OnBroken", func(t *testing.T) {
		r := newRig(t, nil)
		r.mustPrepare("7", specHome)
		r.nf.failRestore["4chains"] = errors.New("iptables-restore: exit 1")
		r.setRoster(changedRoster(t))
		r.s.Recheck(context.Background())
		b := r.brokenCalls()
		if len(b) != 1 || b[0].id != "7" || ReasonOf(b[0].err) != ReasonRules {
			t.Fatalf("OnBroken %v", b)
		}
		if len(r.rec.Matching(slog.LevelError, "unit broken")) != 1 {
			t.Errorf("no ERROR: %s", r.rec.Text())
		}
		if err := r.s.Verify(context.Background(), "7"); ReasonOf(err) != ReasonNotConfirmed {
			t.Errorf("Verify of a broken unit = %v", err)
		}
	})
	t.Run("a failed verify calls OnBroken", func(t *testing.T) {
		r := newRig(t, nil)
		r.mustPrepare("7", specHome)
		r.nf.seed(IPv4, "mangle", "-A FORWARD -j ACCEPT", 0)
		r.s.Recheck(context.Background())
		b := r.brokenCalls()
		if len(b) != 1 || b[0].id != "7" || ReasonOf(b[0].err) != ReasonNotConfirmed {
			t.Fatalf("OnBroken %v", b)
		}
		if len(r.rec.Matching(slog.LevelError, "unit broken")) != 1 {
			t.Errorf("no ERROR: %s", r.rec.Text())
		}
	})

	var methods []string
	ty := reflect.TypeOf(&Service{})
	for i := 0; i < ty.NumMethod(); i++ {
		methods = append(methods, ty.Method(i).Name)
	}
	sort.Strings(methods)
	// Attachment (geekdojo/geekdojo-brain#1219) only reads what Prepare
	// returned.
	if want := []string{"Attachment", "Prepare", "Recheck", "Run", "Teardown", "Verify"}; !reflect.DeepEqual(methods, want) {
		t.Errorf("Service methods %v, want %v: nothing may change a live unit's Policy", methods, want)
	}
}

// TC-1218-13: Teardown runs Down and Leftovers before any delete; keeps every
// rule and the directory while anything remains; otherwise touches only the
// unit's names, removes duplicate jumps, is idempotent, needs no run
// directory, and reports residue left in the save output.
func TestTC1218_13_TeardownSafety(t *testing.T) {
	for _, c := range []struct {
		name  string
		setup func(r *rig)
		names string
	}{
		{"down fails", func(r *rig) { r.eng.errDown = errors.New("compose down failed") }, "compose project rrp-7"},
		{"a container remains", func(r *rig) { r.eng.leftovers = []string{"container rrp-7-worker"} }, "container rrp-7-worker"},
		{"a network remains", func(r *rig) { r.eng.leftovers = []string{"network rrpi7"} }, "network rrpi7"},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t, nil)
			r.mustPrepare("7", specHome)
			rules := r.nf.ruleCount()
			mark := len(r.log.all())
			c.setup(r)
			err := r.s.Teardown(context.Background(), "7")
			if ReasonOf(err) != ReasonResidue || !strings.Contains(err.Error(), c.names) {
				t.Fatalf("Teardown = %v", err)
			}
			got := r.log.all()[mark:]
			if !reflect.DeepEqual(got, []string{"down rrp-7", "remove network rrps7", "leftovers 7"}) {
				t.Errorf("calls %v, want Down, the switch network's remove and Leftovers only", got)
			}
			if r.nf.ruleCount() != rules {
				t.Errorf("rules changed")
			}
			if _, err := os.Stat(r.unitFile("7", "policy.json")); err != nil {
				t.Errorf("the directory was removed: %v", err)
			}
			errs := r.rec.Matching(slog.LevelError, "residue")
			if len(errs) != 1 || !strings.Contains(attr(t, errs[0], "objects"), c.names) {
				t.Errorf("residue ERROR: %s", r.rec.Text())
			}
		})
	}

	r := newRig(t, nil)
	r.mustPrepare("7", specHome)
	r.mustPrepare("e1", specAllOff)
	otherRules := r.nf.render(IPv4)
	// A duplicate jump, as a crashed agent could leave.
	r.nf.seed(IPv4, "mangle", "-A FORWARD -i rrpe7 -j RRP-e7", 0)
	mark := len(r.log.all())
	if err := r.s.Teardown(context.Background(), "7"); err != nil {
		t.Fatalf("Teardown: %v", err)
	}
	got := r.log.all()[mark:]
	if got[0] != "down rrp-7" || got[1] != "remove network rrps7" || got[2] != "leftovers 7" {
		t.Errorf("Teardown does not start with Down, the network's remove and Leftovers: %v", got[:3])
	}
	own := names("7")
	for _, c := range got {
		f := strings.Fields(c)
		switch f[0] {
		case "delete", "check":
			named := false
			for _, tok := range f {
				if own.has(tok) {
					named = true
				}
				if _, id, ok := decodeName(tok); ok && id != "7" {
					t.Errorf("%q names another unit", c)
				}
			}
			if !named {
				t.Errorf("%q names none of the unit's objects", c)
			}
		case "flush", "xchain":
			if f[2] != own.WorkerChain && f[2] != own.EgressChain {
				t.Errorf("%q touches a chain that is not the unit's", c)
			}
		}
	}
	if n := r.log.count("delete mangle -A FORWARD -i rrpe7"); n != 2 {
		t.Errorf("the duplicate jump was deleted %d times, want 2", n)
	}
	if res := residueIn([]byte(r.nf.render(IPv4)+r.nf.render(IPv6)), "7"); len(res) != 0 {
		t.Errorf("residue: %v", res)
	}
	// Unit e1's rules are untouched (F-1218-02).
	for _, l := range strings.Split(otherRules, "\n") {
		if strings.Contains(l, "e1") && !strings.Contains(r.nf.render(IPv4), l) {
			t.Errorf("unit e1 lost %q", l)
		}
	}
	if _, err := os.Stat(r.unitFile("7", "")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the directory remains")
	}
	if err := r.s.Verify(context.Background(), "7"); ReasonOf(err) != ReasonUnknownUnit {
		t.Errorf("Verify after Teardown = %v", err)
	}
	if err := r.s.Teardown(context.Background(), "7"); err != nil {
		t.Errorf("second Teardown: %v", err)
	}
	// An all-off unit has no worker chain, so its jump's -C cannot be asked.
	if err := r.s.Teardown(context.Background(), "e1"); err != nil {
		t.Errorf("Teardown of the all-off unit: %v", err)
	}
	if n := r.nf.ruleCount(); n != 0 {
		t.Errorf("%d rules remain after both teardowns", n)
	}

	t.Run("no run directory", func(t *testing.T) {
		r := newRig(t, nil)
		r.mustPrepare("7", specHome)
		if err := os.RemoveAll(r.runDir); err != nil {
			t.Fatal(err)
		}
		if err := r.s.Teardown(context.Background(), "7"); err != nil {
			t.Fatalf("Teardown: %v", err)
		}
		if r.nf.ruleCount() != 0 {
			t.Errorf("rules remain")
		}
	})
	t.Run("residue in the save output", func(t *testing.T) {
		r := newRig(t, nil)
		r.mustPrepare("7", specHome)
		r.nf.saveText[IPv6] = "*mangle\n:PREROUTING ACCEPT [0:0]\n-A PREROUTING -i rrpi7 -p tcp -j DROP\nCOMMIT\n"
		err := r.s.Teardown(context.Background(), "7")
		if ReasonOf(err) != ReasonResidue || !strings.Contains(err.Error(), "-i rrpi7 -p tcp") {
			t.Fatalf("Teardown = %v", err)
		}
	})
	t.Run("an invalid unit", func(t *testing.T) {
		r := newRig(t, nil)
		if err := r.s.Teardown(context.Background(), "Bad"); ReasonOf(err) != ReasonUnknownUnit {
			t.Fatalf("Teardown = %v", err)
		}
		if len(r.log.all()) != 0 {
			t.Errorf("commands ran")
		}
	})
	t.Run("a failed delete keeps the directory", func(t *testing.T) {
		r := newRig(t, nil)
		r.mustPrepare("7", specHome)
		r.nf.failDelete = errors.New("iptables: exit 4")
		if err := r.s.Teardown(context.Background(), "7"); ReasonOf(err) != ReasonResidue {
			t.Fatalf("Teardown = %v", err)
		}
		if _, err := os.Stat(r.unitFile("7", "policy.json")); err != nil {
			t.Errorf("the directory was removed: %v", err)
		}
	})
}

// TC-1218-14: reload of the run directory: the previous release's empty one,
// a unit Prepare wrote, and units whose policy.json is missing, unreadable
// or malformed.
func TestTC1218_14_StateReload(t *testing.T) {
	r := newRig(t, nil)
	if len(r.s.units) != 0 || len(r.log.all()) != 0 || len(r.brokenCalls()) != 0 {
		t.Fatalf("an empty run directory gave units or commands")
	}

	r.mustPrepare("7", specHome)
	// A restarted agent: a new Service over the same run directory and host.
	logger, rec := logkittest.New()
	o := r.opts
	o.Logger = logger
	s2, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	s2.setWatching(true)
	if err := s2.Verify(context.Background(), "7"); err != nil {
		t.Errorf("Verify of the reloaded unit: %v", err)
	}
	r.setRoster(changedRoster(t))
	s2.Recheck(context.Background())
	if in := r.nf.inputs["4chains"]; len(in) != 1 || !strings.Contains(in[0], "-A RRP-w7 -d 192.168.1.0/24 -j ACCEPT") {
		t.Errorf("Recheck did not render from the reloaded policy: %v", in)
	}
	if len(rec.AtLevel(slog.LevelError)) != 0 {
		t.Errorf("errors: %s", rec.Text())
	}

	// Broken units.
	b := newRig(t, func(r *rig, o *Options) {
		for _, id := range []string{"8", "9", "10"} {
			if err := os.MkdirAll(filepath.Join(r.runDir, "rrp-"+id), 0o700); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(filepath.Join(r.runDir, "rrp-10", "policy.json"), []byte("{not json"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(r.runDir, "rrp-9", "policy.json"), []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(r.runDir, "unrelated"), 0o700); err != nil {
			t.Fatal(err)
		}
		inner := o.ReadFile
		o.ReadFile = func(p string) ([]byte, error) {
			if strings.HasSuffix(p, filepath.Join("rrp-9", "policy.json")) {
				return nil, fs.ErrPermission
			}
			return inner(p)
		}
	})
	calls := b.brokenCalls()
	if len(calls) != 3 {
		t.Fatalf("OnBroken calls %v, want 3", calls)
	}
	errs := b.rec.AtLevel(slog.LevelError)
	if len(errs) != 3 {
		t.Fatalf("ERROR lines: %s", b.rec.Text())
	}
	seen := map[string]bool{}
	for _, e := range errs {
		seen[attr(t, e, "unit")] = true
		if attr(t, e, "err") == "" {
			t.Errorf("no error text")
		}
	}
	if !seen["8"] || !seen["9"] || !seen["10"] {
		t.Errorf("units named: %v", seen)
	}
	if len(b.log.all()) != 0 {
		t.Errorf("New ran commands: %v", b.log.all())
	}
	for _, id := range []UnitID{"8", "9", "10"} {
		if err := b.s.Verify(context.Background(), id); ReasonOf(err) != ReasonNotConfirmed {
			t.Errorf("Verify %s = %v", id, err)
		}
		if _, err := b.s.Prepare(context.Background(), id, &specAllOff, testScopeLabels); ReasonOf(err) != ReasonExists {
			t.Errorf("Prepare %s = %v", id, err)
		}
	}
	b.setRoster(changedRoster(t))
	b.s.Recheck(context.Background())
	if b.log.count("restore") != 0 {
		t.Errorf("Recheck touched a broken unit")
	}
	for _, id := range []UnitID{"8", "9", "10"} {
		if err := b.s.Teardown(context.Background(), id); err != nil {
			t.Errorf("Teardown %s: %v", id, err)
		}
		if _, err := os.Stat(filepath.Join(b.runDir, "rrp-"+string(id))); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("rrp-%s remains", id)
		}
		if err := b.s.Verify(context.Background(), id); ReasonOf(err) != ReasonUnknownUnit {
			t.Errorf("Verify after Teardown %s = %v", id, err)
		}
	}
}

// TC-1218-15: New refuses each missing collaborator and an unpinned or
// tag-only proxy image.
func TestTC1218_15_NewRefuses(t *testing.T) {
	r := newRig(t, nil)
	base := r.opts
	for name, mod := range map[string]func(o *Options){
		"NodeID":     func(o *Options) { o.NodeID = "" },
		"RosterPath": func(o *Options) { o.RosterPath = "" },
		"ReadFile":   func(o *Options) { o.ReadFile = nil },
		"LANPrefix":  func(o *Options) { o.LANPrefix = nil },
		"RunDir":     func(o *Options) { o.RunDir = "" },
		"Netfilter":  func(o *Options) { o.Netfilter = nil },
		"Engine":     func(o *Options) { o.Engine = nil },
		"Logger":     func(o *Options) { o.Logger = nil },
		"Now":        func(o *Options) { o.Now = nil },
		"UpBound":    func(o *Options) { o.UpBound = 0 },
		"ReadyBound": func(o *Options) { o.ReadyBound = 0 },
		"OnBroken":   func(o *Options) { o.OnBroken = nil },
		"no image":   func(o *Options) { o.ProxyImage = "" },
		"tag only":   func(o *Options) { o.ProxyImage = "ubuntu/squid:7.2-26.04_stable" },
		"bad digest": func(o *Options) { o.ProxyImage = "ubuntu/squid@sha256:abc" },
	} {
		o := base
		mod(&o)
		s, err := New(o)
		if err == nil || s != nil {
			t.Errorf("%s: New = %v, %v", name, s, err)
		}
	}
	o := base
	o.RunDir = filepath.Join(r.runDir, "file")
	if err := os.WriteFile(o.RunDir, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := New(o); err == nil {
		t.Errorf("an unreadable run directory was accepted")
	}
	o.RunDir = filepath.Join(r.runDir, "absent")
	if _, err := New(o); err != nil {
		t.Errorf("an absent run directory: %v", err)
	}
}

// TC-1218-16: Run returns and logs a failed subscription, leaving Prepare
// refused; each signal causes exactly one Recheck; a watch that ends stops
// the watch.
func TestTC1218_16_Run(t *testing.T) {
	r := newRig(t, nil)
	r.s.setWatching(false)
	failing := Signal(func(context.Context) (<-chan struct{}, error) { return nil, errors.New("synthetic subscribe failure") })
	if err := r.s.Run(context.Background(), failing); err == nil {
		t.Fatalf("Run with a failing subscription returned nil")
	}
	if len(r.rec.Matching(slog.LevelError, "could not subscribe")) != 1 {
		t.Errorf("no ERROR: %s", r.rec.Text())
	}
	if _, err := r.prepare("7", specAllOff); ReasonOf(err) != ReasonNotWatching {
		t.Errorf("Prepare = %v, want not_watching", err)
	}
	if err := r.s.Run(context.Background()); err == nil {
		t.Errorf("Run with no signal returned nil")
	}

	ch := make(chan struct{})
	sig := Signal(func(context.Context) (<-chan struct{}, error) { return ch, nil })
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	for len(r.reads) > 0 {
		<-r.reads
	}
	go func() { done <- r.s.Run(ctx, sig) }()
	reads := 0
	for i := 0; i < 3; i++ {
		ch <- struct{}{}
		select {
		case p := <-r.reads:
			if p != r.opts.RosterPath {
				t.Fatalf("read %s", p)
			}
			reads++
		case <-time.After(10 * time.Second):
			t.Fatalf("signal %d caused no Recheck", i)
		}
	}
	if _, err := r.prepare("7", specAllOff); err != nil {
		t.Errorf("Prepare while watching: %v", err)
	}
	for len(r.reads) > 0 {
		<-r.reads // Prepare's own roster read
	}
	cancel()
	if err := <-done; err != nil {
		t.Errorf("Run after cancel: %v", err)
	}
	if reads != 3 || len(r.reads) != 0 {
		t.Errorf("%d Rechecks for 3 signals (%d more pending)", reads, len(r.reads))
	}
	if _, err := r.prepare("8", specAllOff); ReasonOf(err) != ReasonNotWatching {
		t.Errorf("Prepare after Run ended = %v", err)
	}

	closed := make(chan struct{})
	close(closed)
	sig = func(context.Context) (<-chan struct{}, error) { return closed, nil }
	if err := r.s.Run(context.Background(), sig); err == nil {
		t.Errorf("Run with an ended watch returned nil")
	}
	if len(r.rec.Matching(slog.LevelError, "watch ended")) != 1 {
		t.Errorf("no ERROR for the ended watch")
	}
}

// TC-1218-19: the success INFO line and its fields, no entry value in any
// log line, a refusal's ERROR fields, and the residue ERROR.
func TestTC1218_19_Logging(t *testing.T) {
	r := newRig(t, nil)
	spec := Spec{Home: true, HomeEntries: []string{"192.168.1.50:8080", "192.168.1.60"}, EgressEntries: []string{"secret-host.example.org"}, EgressMode: ModeRegistries}
	r.mustPrepare("7", spec)
	infos := r.rec.Matching(slog.LevelInfo, "worker network prepared")
	if len(infos) != 1 {
		t.Fatalf("INFO lines: %s", r.rec.Text())
	}
	rec := infos[0]
	inv := fixtureInventory(t)
	want := map[string]string{
		"unit": "7", "home": "true", "mesh": "false", "console": "false", "mode": ModeRegistries,
		"home_entries": "2", "mesh_entries": "0", "egress_entries": "1",
		"fingerprint": inv.Fingerprint[:12],
		"rules":       fmt.Sprint(len(RenderRules("7", mustPolicy(t, spec), inv).Checks)),
		"duration":    (1500 * time.Millisecond).String(),
	}
	for k, v := range want {
		if got := attr(t, rec, k); got != v {
			t.Errorf("%s = %q, want %q", k, got, v)
		}
	}
	// A refusal of an entry: its ERROR carries the fields, never the entry.
	_, err := r.prepare("8", Spec{Home: true, HomeEntries: []string{"10.0.0.0/8"}, EgressMode: ModeGitHub})
	if ReasonOf(err) != ReasonInvalidPolicy || !strings.Contains(err.Error(), "10.0.0.0/8") {
		t.Fatalf("Prepare = %v", err)
	}
	// A rule refusal carries table and chain.
	r.nf.failCheck = func(rule Rule) (bool, error) { return rule.Chain != "RRP-w9", nil }
	if _, err := r.prepare("9", specHome); ReasonOf(err) != ReasonNotConfirmed {
		t.Fatalf("Prepare = %v", err)
	}
	r.nf.failCheck = nil
	var ruleErr *slog.Record
	for _, e := range r.rec.Matching(slog.LevelError, "not prepared") {
		if u, _ := logkittest.Attr(e, "unit"); u == "9" {
			e := e
			ruleErr = &e
		}
		for _, k := range []string{"unit", "reason", "step", "err"} {
			attr(t, e, k)
		}
	}
	if ruleErr == nil || attr(t, *ruleErr, "table") != "iptables mangle" || attr(t, *ruleErr, "chain") != "RRP-w9" {
		t.Errorf("rule refusal fields: %s", r.rec.Text())
	}
	// Residue.
	r.eng.leftovers = []string{"container rrp-7-worker"}
	if err := r.s.Teardown(context.Background(), "7"); ReasonOf(err) != ReasonResidue {
		t.Fatalf("Teardown = %v", err)
	}
	res := r.rec.Matching(slog.LevelError, "residue")
	if len(res) == 0 || !strings.Contains(attr(t, res[len(res)-1], "objects"), "container rrp-7-worker") {
		t.Errorf("residue ERROR: %s", r.rec.Text())
	}
	text := r.rec.Text()
	for _, never := range []string{"192.168.1.50", "192.168.1.60", "secret-host", "10.0.0.0/8"} {
		if strings.Contains(text, never) {
			t.Errorf("a log line carries the entry %q:\n%s", never, text)
		}
	}
}

// TC-1218-20: after Prepare the files are written through atrest with their
// modes, in a 0700 unit directory.
func TestTC1218_20_FileModes(t *testing.T) {
	r := newRig(t, nil)
	r.mustPrepare("7", specHome)
	for name, want := range map[string]fs.FileMode{"": 0o700, "squid.conf": 0o644, "compose.json": 0o600, "policy.json": 0o600} {
		st, err := os.Stat(r.unitFile("7", name))
		if err != nil {
			t.Fatal(err)
		}
		if st.Mode().Perm() != want {
			t.Errorf("%q mode %o, want %o", name, st.Mode().Perm(), want)
		}
	}
	conf, err := os.ReadFile(r.unitFile("7", "squid.conf"))
	if err != nil || !strings.HasPrefix(string(conf), "# Rasputin runner pool egress proxy") {
		t.Errorf("squid.conf: %v", err)
	}
}
