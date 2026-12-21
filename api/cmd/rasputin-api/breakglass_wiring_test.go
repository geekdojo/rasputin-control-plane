package main

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/alerts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/auth"
	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/api/internal/breakglass"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/blankmarker"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/move"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/pwpolicy"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identitystate"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

type nopAlerts struct{}

func (nopAlerts) RaiseBreakGlassIssued(context.Context, string) error   { return nil }
func (nopAlerts) RaiseBreakGlassRedeemed(context.Context, string) error { return nil }
func (nopAlerts) RaiseBreakGlassReset(context.Context, string, string) error {
	return nil
}

type nopJobs struct{}

func (nopJobs) GetJob(context.Context, string) (*jobs.Job, error) { return nil, nil }

type hashStore struct{ id string }

func (h hashStore) CurrentHashID(context.Context) (string, error) { return h.id, nil }

// The subcommand is matched by its exact name only.
func TestIsRepairCode(t *testing.T) {
	for _, c := range []struct {
		args []string
		want bool
	}{
		{[]string{"rasputin-api", "repair-code"}, true}, {[]string{"rasputin-api"}, false},
		{[]string{"rasputin-api", "repair"}, false}, {[]string{"rasputin-api", "--repair-code"}, false},
	} {
		if got := isRepairCode(c.args); got != c.want {
			t.Errorf("%v: %v", c.args, got)
		}
	}
}

// nopRun is a systemctl that lists no unit.
func nopRun(context.Context, string, ...string) ([]byte, error) { return nil, nil }

// Off keycloak there is no identity.restart, and the break-glass service
// reports no sign-in service, with RESTART never enabled. TC-321-74 and
// TC-321-76: on arm64 the ways follow the BMC-host marker file and, without
// it, the serial gettys systemctl lists as active, read with TC-321-72's
// argv. On amd64 (F-321-62, F-321-63) the wiring passes the arch it is given,
// so serial is never listed and systemctl is never run, getty or not. A nil
// run is refused.
func TestWireBreakglass_IdentityOff(t *testing.T) {
	if r, err := identityRestartWiring(nil, nil, nil, nil); r != nil || err != nil {
		t.Fatalf("identityRestartWiring off keycloak = %v, %v", r, err)
	}
	const getty = "serial-getty@ttyAMA10.service loaded active running Serial Getty on ttyAMA10\n"
	argv := []string{"systemctl list-units --type=service --state=active --plain --no-legend serial-getty@*.service"}
	for _, c := range []struct {
		arch string
		// gettyWays and gettyCalls are the ways and the run calls without
		// the marker and with a getty active.
		gettyWays  int
		gettyCalls []string
	}{
		{"arm64", 3, argv},
		{"amd64", 2, nil},
	} {
		t.Run(c.arch, func(t *testing.T) {
			log, rec := logkittest.New()
			dir := t.TempDir()
			var calls []string
			listed := getty
			run := func(_ context.Context, name string, args ...string) ([]byte, error) {
				calls = append(calls, name+" "+strings.Join(args, " "))
				return []byte(listed), nil
			}
			deps := breakglassDeps{alerts: nopAlerts{}, jobs: nopJobs{}, audit: nopAudit{}, host: "ci.local",
				primaryIP: func() net.IP { return net.IPv4(192, 0, 2, 1) }, dataDir: dir, log: log, run: run, arch: c.arch}
			w, err := wireBreakglass(context.Background(), deps)
			if err != nil {
				t.Fatal(err)
			}
			st := w.svc.State(context.Background(), breakglass.Session{})
			if st.Actions[0].Enabled || st.Sentence != "Sign-in isn't installed on this control plane." {
				t.Errorf("state %+v", st)
			}
			if n := len(w.svc.Ways(context.Background()).Ways); n != c.gettyWays {
				t.Errorf("%d ways without the marker and with a getty active, want %d", n, c.gettyWays)
			}
			if !slices.Equal(calls, c.gettyCalls) {
				t.Errorf("run calls %q, want %q", calls, c.gettyCalls)
			}
			listed = ""
			if n := len(w.svc.Ways(context.Background()).Ways); n != 2 {
				t.Errorf("%d ways without the marker and with no getty active, want 2", n)
			}
			listed, calls = getty, nil
			if err := os.WriteFile(filepath.Join(dir, "bmc-host"), nil, 0o600); err != nil {
				t.Fatal(err)
			}
			if n := len(w.svc.Ways(context.Background()).Ways); n != 2 {
				t.Errorf("%d ways with the marker, want 2", n)
			}
			if len(calls) != 0 {
				t.Errorf("run called with the marker present: %q", calls)
			}
			noRun := deps
			noRun.run = nil
			if _, err := wireBreakglass(context.Background(), noRun); err == nil {
				t.Error("a nil run wired")
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if w.socket.Start(ctx) {
				t.Error("the socket was served with no identity CA")
			}
			if len(rec.Records()) == 0 {
				t.Error("the socket's refusal was not logged")
			}
		})
	}
	log, rec := logkittest.New()
	if _, err := wireBreakglass(context.Background(), breakglassDeps{}); err == nil {
		t.Error("an empty breakglassDeps wired")
	}
	// A dev run with no cluster id: no console origin, so break-glass is off
	// at INFO and the api still starts.
	off, err := wireBreakglass(context.Background(), breakglassDeps{alerts: nopAlerts{}, jobs: nopJobs{}, audit: nopAudit{},
		primaryIP: func() net.IP { return nil }, dataDir: t.TempDir(), log: log, run: nopRun})
	if err != nil || off.svc != nil || off.socket != nil {
		t.Errorf("no cluster id: %+v, %v; want off", off, err)
	}
	if len(rec.Matching(slog.LevelInfo, "break-glass off: no cluster id")) != 1 {
		t.Error("break-glass off was not logged at INFO")
	}
}

// TC-321-23 (the file): the warning shows with no console password and an
// authorized_keys that is absent, empty or holds only comment and invalid
// lines; it doesn't with a password or with one valid key line.
func TestLastResortAlerts_TC321_23(t *testing.T) {
	const valid = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIK2AcGjrl5kW bryce@laptop"
	dir := t.TempDir()
	now := time.Now()
	for name, c := range map[string]struct {
		body *string
		hash string
		want int
	}{
		"absent":                     {nil, "", 1},
		"empty":                      {ptr(""), "", 1},
		"comments and invalid lines": {ptr("# a comment\nnot a key\nssh-rsa\n\n"), "", 1},
		"one valid key line":         {ptr("# keys\n" + valid + "\n"), "", 0},
		"a console password":         {nil, "hash-1", 0},
	} {
		path := filepath.Join(dir, name)
		if c.body != nil {
			if err := os.WriteFile(path, []byte(*c.body), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if got := lastResortAlerts(hashStore{c.hash}, path)(context.Background(), now); len(got) != c.want {
			t.Errorf("%s: %d alerts, want %d", name, len(got), c.want)
		}
	}
	if _, err := authorizedKeyLines(dir)(); err == nil {
		t.Error("reading a directory as authorized_keys gave no error")
	}
}

// downAdmins is an administrators read that fails.
type downAdmins struct{}

func (downAdmins) Administrators(context.Context) ([]accounts.Account, error) {
	return nil, errors.New("identity down")
}
func (downAdmins) List(context.Context) ([]accounts.Designation, error) { return nil, nil }
func (downAdmins) Read(context.Context, string) (accounts.Person, error) {
	return accounts.Person{}, errors.New("identity down")
}
func (downAdmins) Check(secret.Value, string, string) (pwpolicy.Refusal, error) {
	return pwpolicy.Refusal{}, nil
}
func (downAdmins) SubmitFor(context.Context, authz.Submitter, string, any, func(string) error) (*jobs.Job, error) {
	return nil, errors.New("not here")
}

// c9Old, c9Records, c9Persons and c9Removed are C9's state: one pre-update
// operator, a move recorded, a realm with no person, nothing removed.
type c9Old struct{}

func (c9Old) CountUsers(context.Context) (int, error) { return 1, nil }
func (c9Old) ListUsers(context.Context) ([]*auth.User, error) {
	return []*auth.User{{ID: []byte{1}, Name: "bryce", CreatedAt: time.Unix(1, 0)}}, nil
}

type c9Records struct{}

func (c9Records) Recorded(context.Context) (bool, error)   { return true, nil }
func (c9Records) Record(context.Context, []move.Row) error { return errors.New("not here") }
func (c9Records) Rows(context.Context) ([]move.Row, error) {
	return []move.Row{{Handle: []byte{1}, AccountID: auth.MovedAccountID([]byte{1}), OldName: "bryce", NewName: "bryce"}}, nil
}

type c9Persons struct{}

func (c9Persons) People(context.Context) ([]accounts.Account, error) { return nil, nil }
func (c9Persons) Read(context.Context, string) (accounts.Person, error) {
	return accounts.Person{}, errors.New("not here")
}

type c9Removed struct{}

func (c9Removed) Removed(context.Context, string, string) (bool, error) { return false, nil }

// TC-321-52, as geekdojo/geekdojo-brain#1010 leaves it: under keycloak the
// service gets the reset (listed, disabled by the failed read) and never a
// move; off keycloak, or given a nil pointer, the reset is not wired.
//
// TC-1010-16 and TC-1010-22 (the break-glass half): with the monitor reading
// blank and C9's state holding in the move-state holder, the repair page
// shows the blank sentence and lists the restart and the reset and no move,
// and the lost-accounts alert still raises from the holder.
func TestWireBreakglass_TC321_52_ResetAndNoMove(t *testing.T) {
	resets, err := accounts.NewRepairResets(accounts.RepairResetsDeps{Admins: downAdmins{}, Designations: downAdmins{},
		Users: downAdmins{}, Checker: downAdmins{}, Runner: downAdmins{}, Held: accounts.NewHeld(), Log: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	// A monitor reading blank: the marker's latch is set.
	d := identityDeps(t, identityModeKeycloak, &identityCounts{})
	settings := openSetupStore(t)
	if err := settings.Set(t.Context(), blankmarker.KeyBlankBootID, "boot-1"); err != nil {
		t.Fatal(err)
	}
	d.blankMarker = testBlankMarker(t, settings, func() (string, error) { return "boot-1", nil })
	st, err := identityStateWiring(d)
	if err != nil {
		t.Fatal(err)
	}
	restarter, err := identityRestartWiring(st.monitor, noRestores{}, nopRun, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	wire := func(mode string, r *accounts.RepairResets) breakglass.StateView {
		t.Helper()
		log, _ := logkittest.New()
		w, err := wireBreakglass(context.Background(), breakglassDeps{monitor: st.monitor, restarter: restarter,
			alerts: nopAlerts{}, jobs: nopJobs{}, audit: nopAudit{}, host: "ci.local", primaryIP: func() net.IP { return nil }, dataDir: t.TempDir(),
			log: log, resets: r, mode: mode, run: nopRun, arch: "arm64"})
		if err != nil {
			t.Fatal(err)
		}
		return w.svc.State(context.Background(), breakglass.Session{})
	}
	listed := func(v breakglass.StateView, id string) *breakglass.Action {
		for i := range v.Actions {
			if v.Actions[i].ID == id {
				return &v.Actions[i]
			}
		}
		return nil
	}
	noMove := func(what string, v breakglass.StateView) {
		t.Helper()
		for _, a := range v.Actions {
			if a.ID == "move" || a.Kind == move.Kind {
				t.Errorf("%s: a move is listed: %+v", what, a)
			}
		}
	}
	v := wire(identityModeKeycloak, resets)
	if a := listed(v, "reset"); a == nil || a.Enabled || a.Reason == "" {
		t.Errorf("keycloak: reset %+v, want it listed and disabled by the failed read", a)
	}
	if a := listed(v, "restart"); a == nil {
		t.Errorf("keycloak: no restart: %+v", v.Actions)
	}
	noMove("keycloak", v)
	if want := identitystate.Blank.Sentence(); v.Sentence != want || !strings.HasSuffix(v.Sentence, "Restore a backup.") {
		t.Errorf("sentence %q, want the blank sentence %q", v.Sentence, want)
	}
	for name, c := range map[string]struct {
		mode string
		r    *accounts.RepairResets
	}{
		"off keycloak": {identityModeOff, resets},
		"nil pointer":  {identityModeKeycloak, nil},
	} {
		v := wire(c.mode, c.r)
		if listed(v, "reset") != nil {
			t.Errorf("%s: actions %+v", name, v.Actions)
		}
		noMove(name, v)
	}

	// The lost-accounts alert: nothing over an empty holder; C9's alert
	// over a holder whose state holds.
	holder := &moveStateHolder{}
	if got := lostAccountsAlerts(holder)(context.Background(), time.Now()); len(got) != 0 {
		t.Errorf("an empty holder raised %+v", got)
	}
	state, err := move.NewState(c9Old{}, c9Records{}, c9Persons{}, c9Removed{})
	if err != nil {
		t.Fatal(err)
	}
	holder.p.Store(state)
	got := lostAccountsAlerts(holder)(context.Background(), time.Now())
	if len(got) != 1 || got[0].ID != alerts.LostAccountsAlertID || !strings.HasSuffix(got[0].Title, "Restore a backup to bring them back.") {
		t.Errorf("C9 holding: alerts %+v", got)
	}
}
