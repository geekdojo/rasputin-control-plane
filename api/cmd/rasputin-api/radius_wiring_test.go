package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"log/slog"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/lanaddr"
	"github.com/geekdojo/rasputin-control-plane/api/internal/radius"
	"github.com/geekdojo/rasputin-control-plane/api/internal/tlsca"
	"github.com/geekdojo/rasputin-control-plane/api/internal/tlsca/tlscatest"
	"github.com/geekdojo/rasputin-control-plane/proto"
)

// radiusFakeRunner records registrations and submissions.
type radiusFakeRunner struct {
	workflows []jobs.Workflow
	submitted []string
}

func (r *radiusFakeRunner) Register(w jobs.Workflow) { r.workflows = append(r.workflows, w) }

func (r *radiusFakeRunner) Submit(_ context.Context, kind string, _ any, _ string) (*jobs.Job, error) {
	r.submitted = append(r.submitted, kind)
	return &jobs.Job{}, nil
}

func (r *radiusFakeRunner) SubmitChild(_ context.Context, kind string, _ any, _, _ string) (*jobs.Job, error) {
	r.submitted = append(r.submitted, kind)
	return &jobs.Job{}, nil
}

// radiusFakeLAN delivers snapshots to its subscriber by hand.
type radiusFakeLAN struct {
	cur lanaddr.Snapshot
	fn  func(prev, next lanaddr.Snapshot)
}

func (l *radiusFakeLAN) Snapshot() lanaddr.Snapshot { return l.cur }

func (l *radiusFakeLAN) Subscribe(fn func(prev, next lanaddr.Snapshot)) {
	l.fn = fn
	fn(lanaddr.Snapshot{}, l.cur)
}

func (l *radiusFakeLAN) change(next lanaddr.Snapshot) {
	prev := l.cur
	l.cur = next
	l.fn(prev, next)
}

type radiusFakeAlerts struct {
	fn func(ctx context.Context, now time.Time) []proto.Alert
}

func (a *radiusFakeAlerts) SetRadiusAlerts(fn func(ctx context.Context, now time.Time) []proto.Alert) {
	a.fn = fn
}

func radiusSnap(ips ...string) lanaddr.Snapshot {
	var addrs []lanaddr.Addr
	for _, ip := range ips {
		addrs = append(addrs, lanaddr.Addr{IP: net.ParseIP(ip), Link: "eth0", Index: 2, Bits: 24})
	}
	return lanaddr.Select(addrs)
}

// TC-1042-19: the five workflows (converge alone System), the radius leaf
// consumer, the alert source, and a converge at subscribe and on each
// LinkIPs change only.
func TestWireRadius(t *testing.T) {
	dir := t.TempDir()
	cp := tlscatest.Controlplane(t, filepath.Join(dir, "cp"))
	sweeper := tlsca.NewLeafSweeper(cp)
	runner := &radiusFakeRunner{}
	lan := &radiusFakeLAN{cur: radiusSnap("192.168.1.10")}
	al := &radiusFakeAlerts{}
	w := radiusWiringDefaults(radiusWiring{
		dbPath: filepath.Join(dir, "rasputin.db"), dataDir: dir, trustDir: filepath.Join(dir, "trust"), clusterID: "home1",
		runner: runner, lan: lan, cpCA: cp, sweeper: sweeper, alerts: al, caDeps: tlscatest.Deps(),
		run: func(context.Context, string, ...string) ([]byte, error) {
			return nil, errors.New("no docker in this test")
		},
		stream: radius.ExecStream, rand: rand.Reader, log: slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil)),
	})
	if w.runDir != "/run/rasputin/radius" || w.owner.UID != radius.ApplianceUID || w.chown == nil {
		t.Errorf("appliance defaults %+v", w)
	}
	if err := wireRadius(t.Context(), w); err != nil {
		t.Fatal(err)
	}
	kinds := map[string]bool{}
	for _, wf := range runner.workflows {
		kinds[wf.Kind] = wf.System
	}
	want := map[string]bool{radius.KindEnable: false, radius.KindDisable: false, radius.KindSetPasswordWiFi: false,
		radius.KindSetWiFiNames: false, radius.KindConverge: true}
	if len(kinds) != len(want) {
		t.Errorf("workflows %v", kinds)
	}
	for k, sys := range want {
		if got, ok := kinds[k]; !ok || got != sys {
			t.Errorf("%s registered %v System %v, want System %v", k, ok, got, sys)
		}
	}
	if err := verifyLeafConsumers(sweeper.RegisteredNames(), []string{radius.LeafConsumerName}); err != nil {
		t.Errorf("startup check: %v", err)
	}
	if al.fn == nil {
		t.Error("no radius alert source")
	} else if a := al.fn(t.Context(), time.Now()); len(a) != 0 {
		t.Errorf("disabled RADIUS raised %v", a)
	}
	count := func() int { return strings.Count(strings.Join(runner.submitted, " "), radius.KindConverge) }
	if count() != 1 {
		t.Fatalf("converges after subscribe = %d, want 1", count())
	}
	lan.change(radiusSnap("192.168.1.10")) // equal LinkIPs
	if count() != 1 {
		t.Errorf("an unchanged LinkIPs submitted a converge (%d)", count())
	}
	lan.change(radiusSnap("192.168.1.11"))
	if count() != 2 {
		t.Errorf("a LinkIPs change: %d converges, want 2", count())
	}
}
