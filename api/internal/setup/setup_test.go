package setup

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func newStore(t *testing.T) *Store {
	t.Helper()
	dir := t.TempDir()
	s, err := OpenStore(context.Background(), filepath.Join(dir, "setup.db"))
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

// ============================================================================
// Store: Get / Set / GetTime / SetTime
// ============================================================================

func TestStore_GetUnknownIsEmpty(t *testing.T) {
	s := newStore(t)
	v, err := s.Get(context.Background(), "no.such.key")
	if err != nil {
		t.Fatalf("Get unknown: %v", err)
	}
	if v != "" {
		t.Errorf("want empty string, got %q", v)
	}
}

func TestStore_SetGet_RoundTrip(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	if err := s.Set(ctx, "ui.theme", "rasputin"); err != nil {
		t.Fatalf("Set: %v", err)
	}
	got, err := s.Get(ctx, "ui.theme")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got != "rasputin" {
		t.Errorf("want %q, got %q", "rasputin", got)
	}
}

func TestStore_Set_UpsertsExistingKey(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	if err := s.Set(ctx, "ui.theme", "dark"); err != nil {
		t.Fatalf("first Set: %v", err)
	}
	if err := s.Set(ctx, "ui.theme", "rasputin"); err != nil {
		t.Fatalf("second Set: %v", err)
	}
	got, _ := s.Get(ctx, "ui.theme")
	if got != "rasputin" {
		t.Errorf("upsert lost: got %q", got)
	}
}

func TestStore_GetTime_UnsetIsNil(t *testing.T) {
	s := newStore(t)
	got, err := s.GetTime(context.Background(), "absent")
	if err != nil {
		t.Fatalf("GetTime absent: %v", err)
	}
	if got != nil {
		t.Errorf("want nil, got %v", got)
	}
}

func TestStore_SetTimeGetTime_RoundTrip(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	// Use a value with a clean ms boundary so the round-trip equals exactly.
	t0 := time.UnixMilli(1717000000000).UTC()
	if err := s.SetTime(ctx, KeyWizardCompletedAt, t0); err != nil {
		t.Fatalf("SetTime: %v", err)
	}
	got, err := s.GetTime(ctx, KeyWizardCompletedAt)
	if err != nil {
		t.Fatalf("GetTime: %v", err)
	}
	if got == nil {
		t.Fatal("GetTime returned nil for a set key")
	}
	if !got.Equal(t0) {
		t.Errorf("round trip: got %v want %v", got, t0)
	}
}

func TestStore_GetTime_GarbageValueErrors(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	// Manually plant a non-numeric value to exercise the parse-error path.
	if err := s.Set(ctx, "rogue.time", "not-a-number"); err != nil {
		t.Fatalf("Set garbage: %v", err)
	}
	_, err := s.GetTime(ctx, "rogue.time")
	if err == nil {
		t.Error("expected error parsing garbage time value")
	}
}

// ============================================================================
// Service: GetState across the various probe combinations.
//
// The Probes pattern lets each test close over local state without rebuilding
// the Service — mirrors the alerts test fixture.
// ============================================================================

type probesState struct {
	hasUsers        bool
	trustConfigured bool
	hasFirewallNode bool
	consoleRootSet  bool
	hasUsersErr     error
	consoleErr      error
}

func buildService(t *testing.T, ps *probesState, selfNodeID string) *Service {
	t.Helper()
	store := newStore(t)
	probes := Probes{
		HasUsers: func(ctx context.Context) (bool, error) {
			return ps.hasUsers, ps.hasUsersErr
		},
		TrustConfigured: func() bool { return ps.trustConfigured },
		HasFirewallNode: func(ctx context.Context) (bool, error) {
			return ps.hasFirewallNode, nil
		},
		ConsoleRootSet: func(ctx context.Context) (bool, error) {
			return ps.consoleRootSet, ps.consoleErr
		},
	}
	return NewService(store, probes, selfNodeID, "test1.local", "test1")
}

func findStep(steps []Step, id string) (Step, bool) {
	for _, s := range steps {
		if s.ID == id {
			return s, true
		}
	}
	return Step{}, false
}

func TestService_GetState_EmptyShowsAllStepsUndone(t *testing.T) {
	ps := &probesState{}
	svc := buildService(t, ps, "self-1")
	state, err := svc.GetState(context.Background())
	if err != nil {
		t.Fatalf("GetState: %v", err)
	}
	if state.Completed {
		t.Error("brand-new install should not report Completed")
	}
	if state.InstallName != "" {
		t.Errorf("InstallName should be empty, got %q", state.InstallName)
	}
	for _, id := range []string{StepAdminAccount, "install_name", "trust"} {
		st, ok := findStep(state.Steps, id)
		if !ok {
			t.Errorf("missing step %q", id)
			continue
		}
		if st.Done {
			t.Errorf("step %q should not be done", id)
		}
	}
}

func TestService_GetState_StepDoneFlagsTrackProbes(t *testing.T) {
	ctx := context.Background()
	ps := &probesState{hasUsers: true, trustConfigured: true}
	svc := buildService(t, ps, "self")
	// SetInstallName flips the install_name step to done.
	if err := svc.SetInstallName(ctx, "My Cluster"); err != nil {
		t.Fatalf("SetInstallName: %v", err)
	}

	state, err := svc.GetState(ctx)
	if err != nil {
		t.Fatalf("GetState: %v", err)
	}
	for _, id := range []string{StepAdminAccount, "install_name", "trust"} {
		st, _ := findStep(state.Steps, id)
		if !st.Done {
			t.Errorf("step %q should be done", id)
		}
	}
	if state.Completed {
		// Still not Completed because MarkCompleted hasn't been called.
		t.Error("Completed should remain false until MarkCompleted is recorded")
	}
}

func TestService_GetState_CompletedOnlyAfterMarkCompleted(t *testing.T) {
	ctx := context.Background()
	ps := &probesState{hasUsers: true, consoleRootSet: true}
	svc := buildService(t, ps, "self")
	if err := svc.SetInstallName(ctx, "X"); err != nil {
		t.Fatalf("SetInstallName: %v", err)
	}
	if err := svc.SetMode(ctx, string(ModeLANPeer)); err != nil {
		t.Fatalf("SetMode: %v", err)
	}
	// At this point all required steps are done but MarkCompleted is not yet
	// recorded — Completed must stay false to give the operator the chance
	// to click Finish.
	pre, _ := svc.GetState(ctx)
	if pre.Completed {
		t.Error("pre-Completed should be false")
	}
	if err := svc.MarkCompleted(ctx); err != nil {
		t.Fatalf("MarkCompleted: %v", err)
	}
	post, _ := svc.GetState(ctx)
	if !post.Completed {
		t.Errorf("post-MarkCompleted Completed should be true")
	}
	if post.CompletedAt == nil {
		t.Error("CompletedAt should be populated after MarkCompleted")
	}
}

func TestService_GetState_RequiredStepStillUndoneKeepsCompletedFalse(t *testing.T) {
	ctx := context.Background()
	// users probe is false → required step admin_account is undone.
	ps := &probesState{hasUsers: false}
	svc := buildService(t, ps, "self")
	if err := svc.SetInstallName(ctx, "X"); err != nil {
		t.Fatalf("SetInstallName: %v", err)
	}
	if err := svc.MarkCompleted(ctx); err != nil {
		t.Fatalf("MarkCompleted: %v", err)
	}
	st, _ := svc.GetState(ctx)
	if st.Completed {
		t.Error("Completed must remain false while required steps are undone")
	}
}

func TestService_GetState_NilProbesAreSafe(t *testing.T) {
	// Probes that the wiring code doesn't populate must default to false,
	// not panic. main wires them all in prod; tests shouldn't depend on it.
	store := newStore(t)
	svc := NewService(store, Probes{}, "self", "test1.local", "test1")
	st, err := svc.GetState(context.Background())
	if err != nil {
		t.Fatalf("GetState: %v", err)
	}
	if st.HasUsers || st.TrustConfigured {
		t.Errorf("nil probes should produce false flags, got %+v", st)
	}
}

// The UI mints every node seed from this value. It was hardcoded to
// "rasputin.local" in ui/lib/enroll.ts long after ADR-0003 shipped, so on a
// cluster named anything else the Add-node wizard produced seeds pointing at
// a host that does not exist and the node silently never joined. Nothing on
// either side of the wire asserted the plumbing, which is why it survived a
// green CI, a clean review, and a full Mode A bench.
func TestService_GetState_CarriesClusterHostname(t *testing.T) {
	store := newStore(t)
	svc := NewService(store, Probes{}, "self", "home1.local", "home1")
	st, err := svc.GetState(context.Background())
	if err != nil {
		t.Fatalf("GetState: %v", err)
	}
	if st.ClusterHostname != "home1.local" {
		t.Errorf("ClusterHostname = %q, want %q — the UI derives every seed's NATS URL from this", st.ClusterHostname, "home1.local")
	}
}

// A dev box has no RASPUTIN_CLUSTER_ID, so main passes "". The UI must see the
// empty string (and keep its own dev defaults) rather than a fabricated name.
func TestService_GetState_ClusterHostnameEmptyOnDev(t *testing.T) {
	store := newStore(t)
	svc := NewService(store, Probes{}, "self", "", "")
	st, err := svc.GetState(context.Background())
	if err != nil {
		t.Fatalf("GetState: %v", err)
	}
	if st.ClusterHostname != "" {
		t.Errorf("ClusterHostname = %q, want empty on a dev box", st.ClusterHostname)
	}
}

func TestService_SetInstallName_RejectsEmpty(t *testing.T) {
	ps := &probesState{}
	svc := buildService(t, ps, "self")
	err := svc.SetInstallName(context.Background(), "   ")
	if !errors.Is(err, ErrInstallNameEmpty) {
		t.Errorf("want ErrInstallNameEmpty, got %v", err)
	}
}

func TestService_SetInstallName_TrimsWhitespace(t *testing.T) {
	ctx := context.Background()
	ps := &probesState{}
	svc := buildService(t, ps, "self")
	if err := svc.SetInstallName(ctx, "  Rasputin Prime  "); err != nil {
		t.Fatalf("SetInstallName: %v", err)
	}
	st, _ := svc.GetState(ctx)
	if st.InstallName != "Rasputin Prime" {
		t.Errorf("want trimmed, got %q", st.InstallName)
	}
}

func TestService_SelfNodeIDAccessor(t *testing.T) {
	store := newStore(t)
	svc := NewService(store, Probes{}, "self-x", "test1.local", "test1")
	if svc.SelfNodeID() != "self-x" {
		t.Errorf("SelfNodeID: %q", svc.SelfNodeID())
	}
}

// ============================================================================
// Deployment mode (setup.mode) — the one stored-intent step. See mode.go and
// the wiki backlog (setup-wizard SW-1).
// ============================================================================

func TestService_SetMode_RejectsUnknownValue(t *testing.T) {
	svc := buildService(t, &probesState{}, "self")
	if err := svc.SetMode(context.Background(), "bananas"); !errors.Is(err, ErrInvalidMode) {
		t.Errorf("want ErrInvalidMode, got %v", err)
	}
}

func TestService_SetMode_LANPeerAlwaysAllowed(t *testing.T) {
	ctx := context.Background()
	// No firewall node — LAN-peer must still work (it needs no firewall).
	svc := buildService(t, &probesState{hasFirewallNode: false}, "self")
	if err := svc.SetMode(ctx, string(ModeLANPeer)); err != nil {
		t.Fatalf("SetMode(lan_peer): %v", err)
	}
	st, _ := svc.GetState(ctx)
	if st.Mode != ModeLANPeer {
		t.Errorf("Mode: want lan_peer, got %q", st.Mode)
	}
	step, _ := findStep(st.Steps, "deployment_mode")
	if !step.Done {
		t.Error("deployment_mode step should be done once a mode is set")
	}
}

func TestService_SetMode_FirewallModesGatedWithoutFirewallNode(t *testing.T) {
	ctx := context.Background()
	svc := buildService(t, &probesState{hasFirewallNode: false}, "self")
	for _, m := range []Mode{ModeRouter, ModeSubSegment} {
		if err := svc.SetMode(ctx, string(m)); !errors.Is(err, ErrModeNeedsFirewallNode) {
			t.Errorf("SetMode(%s) without firewall node: want ErrModeNeedsFirewallNode, got %v", m, err)
		}
	}
	// Nothing should have been persisted.
	st, _ := svc.GetState(ctx)
	if st.Mode != ModeUnset {
		t.Errorf("Mode should remain unset after gated failures, got %q", st.Mode)
	}
}

func TestService_SetMode_FirewallModesAllowedWithFirewallNode(t *testing.T) {
	ctx := context.Background()
	svc := buildService(t, &probesState{hasFirewallNode: true}, "self")
	if err := svc.SetMode(ctx, string(ModeRouter)); err != nil {
		t.Fatalf("SetMode(router) with firewall node: %v", err)
	}
	st, _ := svc.GetState(ctx)
	if st.Mode != ModeRouter {
		t.Errorf("Mode: want router, got %q", st.Mode)
	}
}

func TestService_GetState_FirewallCapableTracksProbe(t *testing.T) {
	for _, capable := range []bool{true, false} {
		svc := buildService(t, &probesState{hasFirewallNode: capable}, "self")
		st, _ := svc.GetState(context.Background())
		if st.FirewallCapable != capable {
			t.Errorf("FirewallCapable: want %v, got %v", capable, st.FirewallCapable)
		}
	}
}

func TestService_GetState_ModeStepRequiredAndBlocksCompletion(t *testing.T) {
	ctx := context.Background()
	// All other required steps satisfied, mode left unset.
	ps := &probesState{hasUsers: true}
	svc := buildService(t, ps, "self")
	if err := svc.SetInstallName(ctx, "X"); err != nil {
		t.Fatalf("SetInstallName: %v", err)
	}
	if err := svc.MarkCompleted(ctx); err != nil {
		t.Fatalf("MarkCompleted: %v", err)
	}
	st, _ := svc.GetState(ctx)
	step, ok := findStep(st.Steps, "deployment_mode")
	if !ok {
		t.Fatal("deployment_mode step missing")
	}
	if !step.Required {
		t.Error("deployment_mode step should be required")
	}
	if st.Completed {
		t.Error("Completed must stay false while the mode is unset")
	}
}

// A failing users probe fails GetState. Showing the administrator step as undone
// would present a configured installation as a fresh one.
func TestService_GetState_HasUsersProbeErrorFailsClosed(t *testing.T) {
	ps := &probesState{hasUsersErr: errors.New("db gone")}
	svc := buildService(t, ps, "self-1")
	state, err := svc.GetState(context.Background())
	if err == nil {
		t.Fatalf("want an error, got state %+v", state)
	}
	if state != nil {
		t.Fatal("GetState returned a state alongside the error")
	}
}

// ============================================================================
// The console root password step (geekdojo/geekdojo-brain#587, dec #558).
// No image ships a console password AND root's console login is locked until
// one is set, so a cluster that never sets one has no console password rather
// than a default one. The wizard therefore OFFERS the step — it is the
// out-of-band recovery path — but does not require it, and an installation
// that skips it is still finished.
// ============================================================================

func TestService_GetState_ConsoleRootStep(t *testing.T) {
	ctx := context.Background()
	ps := &probesState{hasUsers: true}
	svc := buildService(t, ps, "self")

	st, ok := findStep(mustSteps(t, svc, ctx), "console_root")
	if !ok {
		t.Fatal("the wizard has no console_root step")
	}
	if st.Done {
		t.Error("console_root reads as done with no password set")
	}
	if st.Required {
		t.Error("console_root should be optional — root's console login is locked until it is set, so skipping it leaves no password rather than a default one")
	}

	ps.consoleRootSet = true
	st, _ = findStep(mustSteps(t, svc, ctx), "console_root")
	if !st.Done {
		t.Error("console_root should be done once a password is set")
	}
}

// The console password does NOT gate completion: a cluster that skips the
// step has root's console locked, which is a safe resting state, so forcing
// it would make every such installation read "setup incomplete" over a risk
// that does not exist. ConsoleRootSet still reports the truth either way.
func TestService_GetState_ConsoleRootDoesNotGateCompletion(t *testing.T) {
	ctx := context.Background()
	ps := &probesState{hasUsers: true}
	svc := buildService(t, ps, "self")
	if err := svc.SetInstallName(ctx, "X"); err != nil {
		t.Fatal(err)
	}
	if err := svc.SetMode(ctx, string(ModeLANPeer)); err != nil {
		t.Fatal(err)
	}
	if err := svc.MarkCompleted(ctx); err != nil {
		t.Fatal(err)
	}
	state, err := svc.GetState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !state.Completed {
		t.Error("the wizard withheld completion over the optional console root step")
	}
	if state.ConsoleRootSet {
		t.Error("ConsoleRootSet is true with no password set")
	}
	ps.consoleRootSet = true
	state, err = svc.GetState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !state.Completed || !state.ConsoleRootSet {
		t.Errorf("state = %+v, want completed and ConsoleRootSet once the password is set", state)
	}
}

// Fail-closed like HasUsers: a probe error must not render an installation
// with no console password as one that has set it.
func TestService_GetState_ConsoleRootProbeErrorFailsClosed(t *testing.T) {
	ps := &probesState{hasUsers: true, consoleErr: errors.New("db is gone")}
	svc := buildService(t, ps, "self")
	if _, err := svc.GetState(context.Background()); err == nil {
		t.Fatal("a console probe error was swallowed")
	}
}

func mustSteps(t *testing.T, svc *Service, ctx context.Context) []Step {
	t.Helper()
	state, err := svc.GetState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return state.Steps
}

// ============================================================================
// TC-1023-14: the wizard's steps after geekdojo/geekdojo-brain#1023. The
// passkey step is the administrator account's, done when first run is over
// (HasUsers, register row C03); the remote-access step and its state are gone;
// and a cluster whose wizard an earlier release completed stays completed.
// ============================================================================

func TestService_GetState_TC1023_14_Steps(t *testing.T) {
	ctx := context.Background()
	for _, hasUsers := range []bool{false, true} {
		svc := buildService(t, &probesState{hasUsers: hasUsers}, "self-1")
		st, err := svc.GetState(ctx)
		if err != nil {
			t.Fatalf("GetState: %v", err)
		}
		var ids []string
		for _, s := range st.Steps {
			ids = append(ids, s.ID)
			for what, text := range map[string]string{"title": s.Title, "detail": s.Detail} {
				if strings.Contains(strings.ToLower(text), "passkey") {
					t.Errorf("step %s's %s names a passkey: %q", s.ID, what, text)
				}
			}
		}
		if want := []string{"admin_account", "install_name", "deployment_mode", "console_root", "trust"}; !slices.Equal(ids, want) {
			t.Fatalf("step ids %v, want %v", ids, want)
		}
		admin, _ := findStep(st.Steps, "admin_account")
		if admin.Title != "Administrator account" || admin.Detail != "The first account created is the administrator." || !admin.Required {
			t.Errorf("admin_account %+v", admin)
		}
		if admin.Done != hasUsers {
			t.Errorf("HasUsers %v: admin_account done %v", hasUsers, admin.Done)
		}
	}
}

// TC-1023-14: a HasUsers error fails GetState, so the administrator step is
// never shown undone on a configured installation.
func TestService_GetState_TC1023_14_HasUsersError(t *testing.T) {
	svc := buildService(t, &probesState{hasUsersErr: errors.New("db gone")}, "self-1")
	if st, err := svc.GetState(context.Background()); err == nil || st != nil {
		t.Fatalf("GetState = %+v, %v; want only an error", st, err)
	}
}

// TC-1023-14: a previous release's completed cluster (users, a name, a mode
// and completedAt in the settings table) is still completed, and the JSON
// carries no remote-access state.
func TestService_GetState_TC1023_14_UpgradeStaysCompleted(t *testing.T) {
	ctx := context.Background()
	store := newStore(t)
	for k, v := range map[string]string{KeyInstallName: "Mu", KeyMode: string(ModeLANPeer)} {
		if err := store.Set(ctx, k, v); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.SetTime(ctx, KeyWizardCompletedAt, time.UnixMilli(1717000000000).UTC()); err != nil {
		t.Fatal(err)
	}
	yes := func(context.Context) (bool, error) { return true, nil }
	svc := NewService(store, Probes{HasUsers: yes}, "cp-1", "mu.local", "mu")
	st, err := svc.GetState(ctx)
	if err != nil {
		t.Fatalf("GetState: %v", err)
	}
	if !st.Completed {
		t.Errorf("the upgraded cluster's wizard reads incomplete: %+v", st.Steps)
	}
	raw, err := json.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"meshEnrolled", "selfNodeId"} {
		if _, ok := m[k]; ok {
			t.Errorf("the state carries %q: %s", k, raw)
		}
	}
}
