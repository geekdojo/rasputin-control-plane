// Package coldcopy is the identity service's control for a cold copy of its
// data (geekdojo/geekdojo-brain#1008): the OS update's pre-update copy, and
// #1006's backup capture after it. It is storage.IdentitySource.
//
// The stop and the start are the production commands, exactly: the copy
// stops the database unit, which stops the identity service with it
// (Requires=), and starts the identity service's unit, which starts the
// database first. It never starts the database alone, which would leave the
// identity service stopped (lifecycle §1.3). The ready wait ends on
// /health/ready's answer or on the unit no longer being active, never on a
// clock (idclient.WaitReady).
package coldcopy

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"strings"

	idclient "github.com/geekdojo/rasputin-control-plane/api/internal/identity/client"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identitystate"
	"github.com/geekdojo/rasputin-control-plane/api/internal/sysunit"
)

// RunFunc runs one command and returns its combined output
// (execrun.CombinedOutput).
type RunFunc func(ctx context.Context, name string, args ...string) ([]byte, error)

// Readiness is the identity state monitor's service-only readiness
// (identitystate.Monitor.ServiceOnly): the features states read as ready.
type Readiness interface {
	Ready(ctx context.Context) error
}

// Deps are the control's collaborators. New refuses a nil one and an empty
// unit name.
type Deps struct {
	// DBUnit and KCUnit are the database's and the identity service's units.
	DBUnit, KCUnit string
	Run            RunFunc
	Readiness      Readiness
	// Quiesce holds the service quiesced for a job (Monitor.Quiesce).
	Quiesce func(jobID string) (release func())
	// Health answers /health/ready (*idclient.Client).
	Health idclient.Readier
	// Marker reads the version marker (identitystate.MarkerFile).
	Marker func(ctx context.Context) (string, error)
	Log    *slog.Logger
}

// Control is the identity service's cold-copy control.
type Control struct{ d Deps }

// New checks d and returns the control. It does no I/O.
func New(d Deps) (*Control, error) {
	missing := ""
	switch {
	case strings.TrimSpace(d.DBUnit) == "":
		missing = "DBUnit is empty"
	case strings.TrimSpace(d.KCUnit) == "":
		missing = "KCUnit is empty"
	case d.Run == nil:
		missing = "Run is nil"
	case d.Readiness == nil:
		missing = "Readiness is nil"
	case d.Quiesce == nil:
		missing = "Quiesce is nil"
	case d.Health == nil:
		missing = "Health is nil"
	case d.Marker == nil:
		missing = "Marker is nil"
	case d.Log == nil:
		missing = "Log is nil"
	}
	if missing != "" {
		return nil, errors.New("coldcopy: Deps." + missing)
	}
	return &Control{d: d}, nil
}

// Readiness is "" when the service can be copied, or the state's own
// sentence when it cannot. A reading that could not finish is an error.
func (c *Control) Readiness(ctx context.Context) (string, error) {
	err := c.d.Readiness.Ready(ctx)
	if err == nil {
		return "", nil
	}
	var nr *identitystate.NotReadyError
	if errors.As(err, &nr) {
		return nr.State.Sentence(), nil
	}
	return "", fmt.Errorf("coldcopy: reading whether sign-in is ready: %w", err)
}

// Version is the version marker's value, or "" when there is no marker
// (no member is written for it then). Any other read error is returned.
func (c *Control) Version(ctx context.Context) (string, error) {
	v, err := c.d.Marker(ctx)
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("coldcopy: %w", err)
	}
	return v, nil
}

// Stop stops the database unit, and the identity service with it.
func (c *Control) Stop(ctx context.Context) error {
	return c.systemctl(ctx, "stop", c.d.DBUnit)
}

// Start starts the identity service's unit, which starts the database
// first.
func (c *Control) Start(ctx context.Context) error {
	return c.systemctl(ctx, "start", c.d.KCUnit)
}

// WaitReady returns once /health/ready answers ready, or as soon as the
// identity service's unit is no longer active, or when ctx ends.
func (c *Control) WaitReady(ctx context.Context) error {
	return idclient.WaitReady(ctx, c.d.Health, func(ctx context.Context) (bool, error) {
		return sysunit.IsActive(ctx, c.d.Run, c.d.KCUnit)
	})
}

// Quiesce holds the service quiesced for jobID, so a watcher reads paused,
// not down, until release.
func (c *Control) Quiesce(jobID string) (release func()) { return c.d.Quiesce(jobID) }

// systemctl runs one systemctl verb on unit. A failure is returned with
// systemctl's output, which the copier puts in the job feed and its ERROR
// record; a success is one INFO record.
func (c *Control) systemctl(ctx context.Context, verb, unit string) error {
	out, err := c.d.Run(ctx, "systemctl", verb, unit)
	if err != nil {
		return fmt.Errorf("systemctl %s %s: %w: %s", verb, unit, err, strings.TrimSpace(string(out)))
	}
	c.d.Log.LogAttrs(ctx, slog.LevelInfo, "identity cold copy: unit "+verb,
		slog.String("component", "identity"), slog.String("event", "identity.cold_copy_"+verb), slog.String("unit", unit))
	return nil
}
