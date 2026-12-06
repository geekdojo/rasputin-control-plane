package coldcopy

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	idclient "github.com/geekdojo/rasputin-control-plane/api/internal/identity/client"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identitystate"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
)

const (
	dbUnit = "keycloak-db.service"
	kcUnit = "keycloak.service"
)

// cmdLog is a fake RunFunc recording every command; isActive is what
// `systemctl is-active` prints.
type cmdLog struct {
	mu       sync.Mutex
	cmds     []string
	fail     map[string]error
	isActive string
}

func (c *cmdLog) run(_ context.Context, name string, args ...string) ([]byte, error) {
	cmd := name + " " + strings.Join(args, " ")
	c.mu.Lock()
	c.cmds = append(c.cmds, cmd)
	c.mu.Unlock()
	if strings.HasPrefix(cmd, "systemctl is-active ") {
		return []byte(c.isActive + "\n"), nil
	}
	return []byte("output"), c.fail[cmd]
}

type readyErr struct{ err error }

func (r readyErr) Ready(context.Context) error { return r.err }

// readierFunc answers /health/ready.
type readierFunc func(ctx context.Context) error

func (f readierFunc) Ready(ctx context.Context) error { return f(ctx) }

func newControl(t *testing.T, cl *cmdLog, rd Readiness, health idclient.Readier, marker func(context.Context) (string, error)) *Control {
	t.Helper()
	log, _ := logkittest.New()
	if rd == nil {
		rd = readyErr{}
	}
	if health == nil {
		health = readierFunc(func(context.Context) error { return nil })
	}
	if marker == nil {
		marker = func(context.Context) (string, error) { return "26.8.2", nil }
	}
	c, err := New(Deps{DBUnit: dbUnit, KCUnit: kcUnit, Run: cl.run, Readiness: rd,
		Quiesce: func(string) func() { return func() {} }, Health: health, Marker: marker, Log: log})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// TC-1008-24 (coldcopy half): Stop runs exactly the database unit's stop,
// Start exactly the identity service's start, WaitReady's liveness reads the
// identity service's unit, and nothing starts the database alone.
func TestControl_Commands(t *testing.T) {
	cl := &cmdLog{isActive: "active"}
	asked := 0
	c := newControl(t, cl, nil, readierFunc(func(context.Context) error {
		asked++
		if asked == 1 {
			return errors.New("not ready yet")
		}
		return nil
	}), nil)
	ctx := t.Context()
	if err := c.Stop(ctx); err != nil {
		t.Fatal(err)
	}
	if err := c.Start(ctx); err != nil {
		t.Fatal(err)
	}
	if err := c.WaitReady(ctx); err != nil {
		t.Fatal(err)
	}
	want := []string{"systemctl stop keycloak-db.service", "systemctl start keycloak.service", "systemctl is-active keycloak.service"}
	if !slices.Equal(cl.cmds, want) {
		t.Fatalf("commands %q, want %q", cl.cmds, want)
	}
	if slices.Contains(cl.cmds, "systemctl start keycloak-db.service") {
		t.Fatal("the database was started alone")
	}

	// A unit that stops during the wait ends it at once.
	cl = &cmdLog{isActive: "failed"}
	c = newControl(t, cl, nil, readierFunc(func(context.Context) error { return errors.New("refused") }), nil)
	if err := c.WaitReady(ctx); err == nil {
		t.Fatal("WaitReady returned nil with the unit failed")
	}

	// A failed systemctl is returned with its command.
	boom := errors.New("exit status 1")
	cl = &cmdLog{fail: map[string]error{"systemctl stop keycloak-db.service": boom, "systemctl start keycloak.service": boom}}
	c = newControl(t, cl, nil, nil, nil)
	if err := c.Stop(ctx); !errors.Is(err, boom) || !strings.Contains(err.Error(), "systemctl stop keycloak-db.service") {
		t.Fatalf("Stop err = %v", err)
	}
	if err := c.Start(ctx); !errors.Is(err, boom) {
		t.Fatalf("Start err = %v", err)
	}
}

// TC-1008-24: the readiness is the monitor's service-only one. The two
// features states pass, Starting refuses with its own sentence, and a
// reading that could not finish refuses.
func TestControl_ReadinessThroughServiceOnly(t *testing.T) {
	for name, tc := range map[string]struct {
		features   func(context.Context, string) (bool, error)
		healthErr  error
		cancel     bool
		wantClause string
		wantErr    bool
	}{
		"ready":              {features: func(context.Context, string) (bool, error) { return false, nil }},
		"features mismatch":  {features: func(context.Context, string) (bool, error) { return true, nil }},
		"features unchecked": {features: func(context.Context, string) (bool, error) { return false, errors.New("admin login refused") }},
		"starting": {features: func(context.Context, string) (bool, error) { return false, nil },
			healthErr: &idclient.Error{Op: "health", Kind: idclient.ErrUnreachable}, wantClause: identitystate.Starting.Sentence()},
		"read error": {features: func(context.Context, string) (bool, error) { return false, nil }, cancel: true, wantErr: true},
	} {
		t.Run(name, func(t *testing.T) {
			mon := newMonitor(t, tc.features, tc.healthErr)
			c := newControl(t, &cmdLog{}, mon.ServiceOnly(), nil, nil)
			ctx := t.Context()
			if tc.cancel {
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			clause, err := c.Readiness(ctx)
			if (err != nil) != tc.wantErr || clause != tc.wantClause {
				t.Fatalf("Readiness = (%q, %v), want (%q, error %v)", clause, err, tc.wantClause, tc.wantErr)
			}
		})
	}
}

// TC-1008-24: a marker that does not exist reads as no version; any other
// marker error refuses.
func TestControl_Version(t *testing.T) {
	c := newControl(t, &cmdLog{}, nil, nil, func(context.Context) (string, error) {
		return "", fmt.Errorf("reading the version marker: %w", fs.ErrNotExist)
	})
	if v, err := c.Version(t.Context()); v != "" || err != nil {
		t.Fatalf("missing marker: (%q, %v), want (\"\", nil)", v, err)
	}
	c = newControl(t, &cmdLog{}, nil, nil, func(context.Context) (string, error) { return "", fs.ErrPermission })
	if _, err := c.Version(t.Context()); !errors.Is(err, fs.ErrPermission) {
		t.Fatalf("unreadable marker: err = %v, want it refused", err)
	}
	c = newControl(t, &cmdLog{}, nil, nil, nil)
	if v, err := c.Version(t.Context()); v != "26.8.2" || err != nil {
		t.Fatalf("marker: (%q, %v)", v, err)
	}
}

// TC-1008-24: New refuses every nil collaborator and empty unit name.
func TestNew_RefusesNil(t *testing.T) {
	log, _ := logkittest.New()
	full := Deps{DBUnit: dbUnit, KCUnit: kcUnit, Run: (&cmdLog{}).run, Readiness: readyErr{},
		Quiesce: func(string) func() { return func() {} }, Health: readierFunc(func(context.Context) error { return nil }),
		Marker: func(context.Context) (string, error) { return "", nil }, Log: log}
	for name, clear := range map[string]func(*Deps){
		"DBUnit": func(d *Deps) { d.DBUnit = "" }, "KCUnit": func(d *Deps) { d.KCUnit = " " },
		"Run": func(d *Deps) { d.Run = nil }, "Readiness": func(d *Deps) { d.Readiness = nil },
		"Quiesce": func(d *Deps) { d.Quiesce = nil }, "Health": func(d *Deps) { d.Health = nil },
		"Marker": func(d *Deps) { d.Marker = nil }, "Log": func(d *Deps) { d.Log = nil },
	} {
		d := full
		clear(&d)
		if c, err := New(d); c != nil || err == nil {
			t.Errorf("%s: New = (%v, %v), want an error", name, c, err)
		}
	}
	quiesced := ""
	full.Quiesce = func(id string) func() { quiesced = id; return func() {} }
	c, err := New(full)
	if err != nil {
		t.Fatal(err)
	}
	c.Quiesce("job-1")()
	if quiesced != "job-1" {
		t.Errorf("Quiesce passed %q, want job-1", quiesced)
	}
}

// newMonitor is a real identity state monitor over stand-ins: both units
// active, no exits, health answering healthErr, and features as given.
func newMonitor(t *testing.T, features func(context.Context, string) (bool, error), healthErr error) *identitystate.Monitor {
	t.Helper()
	never := func(context.Context) (bool, error) { return false, nil }
	m, err := identitystate.New(identitystate.Deps{
		Units: func(context.Context) (identitystate.Units, error) {
			return identitystate.Units{
				KC: identitystate.Unit{ActiveState: "active", SubState: "running", InvocationID: "kc1"},
				DB: identitystate.Unit{ActiveState: "active", SubState: "running", InvocationID: "db1"},
			}, nil
		},
		Exits:      func(context.Context) (identitystate.ExitDir, error) { return identitystate.ExitDir{}, nil },
		RemoveExit: func(context.Context, string) error { return nil },
		Health: healthFunc(func(context.Context) (idclient.HealthReport, error) {
			return idclient.HealthReport{Status: "UP"}, healthErr
		}),
		Ledger:      noLedger{},
		ReadRecords: func(context.Context) {},
		StartHold:   func(context.Context) (identitystate.StartHold, error) { return identitystate.StartHold{}, nil },
		Marker:      func(context.Context) (string, error) { return "26.8.2", nil },
		Settings:    staticSettings{},
		JobRunning:  func(context.Context, string) (bool, error) { return false, nil },
		Blank:       never, AppsPaused: never, HistoryBehind: never,
		RealmReplaced: func(context.Context, string) (bool, error) { return false, nil },
		Features:      features,
		Now:           time.Now,
		Log:           slog.New(slog.DiscardHandler),
	})
	if err != nil {
		t.Fatal(err)
	}
	return m
}

type healthFunc func(context.Context) (idclient.HealthReport, error)

func (f healthFunc) Health(ctx context.Context) (idclient.HealthReport, error) { return f(ctx) }

type noLedger struct{}

func (noLedger) RecordFinishedJob(context.Context, *jobs.Job) (bool, error)       { return true, nil }
func (noLedger) ListJobsByKind(context.Context, string, int) ([]*jobs.Job, error) { return nil, nil }

type staticSettings struct{}

func (staticSettings) Get(context.Context, string) (string, error) { return "26.8.2", nil }
func (staticSettings) Set(context.Context, string, string) error   { return nil }
