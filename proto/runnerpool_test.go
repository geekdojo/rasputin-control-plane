package proto

import (
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"strings"
	"testing"
)

// TC-1228-20: the pool subject round-trips through RunnerPoolCallNode, which
// refuses every other shape, the secret subject included.
func TestRunnerPoolCallSubject_TC1228_20(t *testing.T) {
	if got := RunnerPoolCallSubject("n1"); got != "rasputin.node.n1.relay.app.pool" {
		t.Errorf("RunnerPoolCallSubject = %q", got)
	}
	if RunnerPoolCallFilter != "rasputin.node.*.relay.app.pool" {
		t.Errorf("RunnerPoolCallFilter = %q", RunnerPoolCallFilter)
	}
	if node, ok := RunnerPoolCallNode(RunnerPoolCallSubject("n1")); !ok || node != "n1" {
		t.Errorf("RunnerPoolCallNode = %q, %v", node, ok)
	}
	for _, bad := range []string{
		"rasputin.node.a.b.relay.app.pool", "rasputin.node..relay.app.pool", "rasputin.node.*.relay.app.pool",
		"rasputin.node.>.relay.app.pool", "rasputin.node.n1.relay.app.pools", AppSecretCallSubject("n1"), "x",
	} {
		if _, ok := RunnerPoolCallNode(bad); ok {
			t.Errorf("RunnerPoolCallNode(%q) accepted", bad)
		}
	}
	// The secret helper, now sharing the parser, still refuses a pool subject.
	if _, ok := AppSecretCallNode(RunnerPoolCallSubject("n1")); ok {
		t.Error("AppSecretCallNode accepted a pool subject")
	}
}

// TC-1228-20: literal pins on the ops, codes, phases, egress modes and the
// mesh range (ARCH-ID). There is no upgrade_required code.
func TestRunnerPoolLiterals_TC1228_20(t *testing.T) {
	pins := [][2]string{
		{RunnerPoolCapacityOp, "pool.capacity"},
		{RunnerPoolReserveOp, "pool.reserve"},
		{RunnerPoolStartOp, "pool.start"},
		{RunnerPoolReleaseOp, "pool.release"},
		{RunnerPoolRetireOp, "pool.retire"},
		{RunnerPoolReservationsOp, "pool.reservations"},
		{RunnerPoolOK, "ok"},
		{RunnerPoolAccepted, "accepted"},
		{RunnerPoolInvalid, "invalid"},
		{RunnerPoolForbidden, "forbidden"},
		{RunnerPoolStaleGrantCode, "stale_grant"},
		{RunnerPoolUnbound, "unbound"},
		{RunnerPoolPaused, "paused"},
		{RunnerPoolStaleGeneration, "stale_generation"},
		{RunnerPoolAtLimit, "at_limit"},
		{RunnerPoolNoEligibleNode, "no_eligible_node"},
		{RunnerPoolOtherScope, "other_scope"},
		{RunnerPoolStarting, "starting"},
		{RunnerPoolConflict, "conflict"},
		{RunnerPoolNotFound, "not_found"},
		{RunnerPoolUnsupported, "unsupported"},
		{RunnerPoolUnsupportedVersion, "unsupported_version"},
		{RunnerPoolUnavailable, "unavailable"},
		{RunnerPoolTooLarge, "too_large"},
		{RunnerPoolMethodNotAllowed, "method_not_allowed"},
		{RunnerPoolPhaseReserved, "reserved"},
		{RunnerPoolPhaseAdmitted, "admitted"},
		{RunnerPoolPhaseStarting, "starting"},
		{RunnerPoolPhaseStarted, "started"},
		{RunnerPoolPhaseStartRefused, "start_refused"},
		{RunnerPoolPhaseReleasing, "releasing"},
		{RunnerPoolPhaseRetiring, "retiring"},
		{RunnerPoolPhaseExited, "exited"},
		{RunnerPoolPhaseReleased, "released"},
		{RunnerEgressGitHub, "github"},
		{RunnerEgressRegistries, "registries"},
		{RunnerEgressOpen, "open"},
		{RunnerMeshRange, "100.64.0.0/10"},
	}
	for _, p := range pins {
		if p[0] != p[1] {
			t.Errorf("literal %q, want %q", p[0], p[1])
		}
	}
	if RunnerPoolOpVersion != 1 {
		t.Errorf("RunnerPoolOpVersion = %d", RunnerPoolOpVersion)
	}
	src, err := os.ReadFile("runnerpool.go")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(src), "upgrade_required") {
		t.Error("runnerpool.go defines upgrade_required")
	}
}

// TC-1228-20: the call and the reply marshal with camelCase names.
func TestRunnerPoolJSON_TC1228_20(t *testing.T) {
	call, err := json.Marshal(RunnerPoolCall{Version: 1, AppID: "A", Op: RunnerPoolStartOp, PoolID: "P", Generation: 3, AttemptID: "T", TargetKey: "repo:1", AfterSeq: 9})
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"version":1,"appId":"A","op":"pool.start","poolId":"P","generation":3,"attemptId":"T","targetKey":"repo:1","afterSeq":9}`; string(call) != want {
		t.Errorf("call = %s\nwant %s", call, want)
	}
	reply, err := json.Marshal(RunnerPoolReply{
		Code: RunnerPoolOK, Message: "m", CorrelationID: "c", Generation: 2, Seq: 7,
		Capacity:          &RunnerPoolCapacity{PoolID: "P", Generation: 2, Limit: 1, Eligible: 0},
		Reservation:       &RunnerPoolReservation{AttemptID: "T", NodeID: "N", TargetKey: "repo:1", Phase: RunnerPoolPhaseReserved, Generation: 2},
		JobID:             "J",
		CurrentGeneration: 4,
		SupportedVersions: []int{1},
	})
	if err != nil {
		t.Fatal(err)
	}
	want := `{"code":"ok","message":"m","correlationId":"c","generation":2,"seq":7,` +
		`"capacity":{"poolId":"P","generation":2,"limit":1,"eligible":0},` +
		`"reservation":{"attemptId":"T","nodeId":"N","targetKey":"repo:1","phase":"reserved","nodeClean":false,"generation":2},` +
		`"jobId":"J","currentGeneration":4,"supportedVersions":[1]}`
	if string(reply) != want {
		t.Errorf("reply = %s\nwant %s", reply, want)
	}
}

// TC-1228-17 (the proto half of item 10): the moved parsers keep their
// sentences and their redacted log text, and Validate is the shape check.
func TestRunnerReachParsers_TC1228_17(t *testing.T) {
	lan := netip.MustParsePrefix("192.168.1.0/24")
	if _, err := ParseRunnerSwitchEntry("home", "Home network entry", 2, "192.168.1.10/24", lan, "the LAN range 192.168.1.0/24"); err == nil ||
		err.Error() != `Home network entry "192.168.1.10/24" has host bits set. Write it as 192.168.1.0/24.` {
		t.Errorf("host bits = %v", err)
	} else {
		var ee *RunnerEntryError
		if !errors.As(err, &ee) || ee.LogRedacted() != "home entry 2 was refused" || strings.Contains(ee.LogRedacted(), "192.168") {
			t.Errorf("LogRedacted = %v", err)
		}
	}
	if e, err := ParseRunnerSwitchEntry("mesh", "Mesh entry", 1, "100.64.0.0/24:22", netip.MustParsePrefix(RunnerMeshRange), "the mesh range"); err != nil ||
		e.Port != 22 || e.Prefix != netip.MustParsePrefix("100.64.0.0/24") {
		t.Errorf("mesh entry = %+v, %v", e, err)
	}
	if e, err := ParseRunnerEgressEntry(1, "*.Example.com.", RunnerEgressGitHub); err != nil || e != (RunnerEgressEntry{Kind: RunnerEgressKindWild, Value: "example.com"}) {
		t.Errorf("wildcard = %+v, %v", e, err)
	}
	if e, err := ParseRunnerEgressEntry(1, "192.0.2.7", RunnerEgressGitHub); err != nil || e != (RunnerEgressEntry{Kind: RunnerEgressKindIP, Value: "192.0.2.7"}) {
		t.Errorf("ip = %+v, %v", e, err)
	}
	var mode RunnerEntryError
	if (&RunnerEntryError{Field: "egress mode"}).LogRedacted() != "the egress mode was refused" || mode.Error() != "" {
		t.Error("the mode's redacted text changed")
	}
	if err := (RunnerWorkerReach{EgressMode: "github", HomeEntries: make([]string, RunnerWorkerMaxReachEntries+1)}).Validate(); err == nil {
		t.Error("Validate accepted 65 entries")
	}
	if err := (RunnerWorkerReach{EgressMode: "github", MeshEntries: []string{strings.Repeat("1", RunnerWorkerMaxReachEntryLen+1)}}).Validate(); err == nil {
		t.Error("Validate accepted a 65-character entry")
	}
	if err := (RunnerWorkerReach{EgressMode: "github"}).Validate(); err != nil {
		t.Errorf("Validate refused a default reach: %v", err)
	}
}

// TC-1229-57: what runs on a node, on the wire (geekdojo/geekdojo-brain#1229).
func TestNodeWorkload_TC1229_57(t *testing.T) {
	for _, c := range []struct{ got, want string }{
		{NodeWorkloadApp, "app"},
		{NodeWorkloadRunnerPoolCoordinator, "runner-pool-coordinator"},
		{NodeWorkloadRunnerPool, "runner-pool"},
		{NodeWorkloadBMCHost, "bmc-host"},
	} {
		if c.got != c.want {
			t.Errorf("TC-1229-57 kind %q, want %q", c.got, c.want)
		}
	}
	// The three states: not listed (absent), listed empty ([]) and listed.
	unset, _ := json.Marshal(Node{ID: "n"})
	if strings.Contains(string(unset), "running") {
		t.Errorf("TC-1229-57 a node not listed has running on the wire: %s", unset)
	}
	empty, _ := json.Marshal(Node{ID: "n", Running: []NodeWorkload{}})
	if !strings.Contains(string(empty), `"running":[]`) || strings.Contains(string(empty), "null") {
		t.Errorf("TC-1229-57 a node listed with nothing on it is not running:[]: %s", empty)
	}
	raw, _ := json.Marshal(Node{ID: "n", Running: []NodeWorkload{{Kind: NodeWorkloadBMCHost}, {Kind: NodeWorkloadRunnerPool, AppID: "a", Name: "ci", JobRunning: true}}})
	if !strings.Contains(string(raw), `"running":[{"kind":"bmc-host"},{"kind":"runner-pool","appId":"a","name":"ci","jobRunning":true}]`) {
		t.Errorf("TC-1229-57 running %s", raw)
	}
	var back Node
	if err := json.Unmarshal([]byte(`{"id":"n"}`), &back); err != nil || back.Running != nil {
		t.Errorf("TC-1229-57 a body with no running decodes to %v (%v), want nil (not listed)", back.Running, err)
	}
	var listed Node
	if err := json.Unmarshal(empty, &listed); err != nil || listed.Running == nil || len(listed.Running) != 0 {
		t.Errorf("TC-1229-57 running:[] decodes to %#v (%v), want an empty non-nil list (listed, empty)", listed.Running, err)
	}
	if again, _ := json.Marshal(listed); string(again) != string(empty) {
		t.Errorf("TC-1229-57 running:[] does not round-trip: %s", again)
	}
}
