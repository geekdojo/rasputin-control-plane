package secrets_test

import (
	"errors"
	"log/slog"
	"strings"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/secrets"
)

// TC-1045-18 (F-1045-11): the device rule. DeviceActor("radius") reads,
// creates, replaces and deletes devices/radius/<id>, and nothing else: not
// another device kind, not an app's secret, runtime entry or key, never
// Exists, never a key op. Every other actor stays refused on a device
// secret with the existing reason. The zero Ref and the zero Actor are still
// refused first. Each refusal is one WARN secrets.denied with actor and
// device_kind and no repository call; each change is one INFO with
// actor=device; no device write sets the switch marker.
func TestService_DeviceRule_TC1045_18(t *testing.T) {
	radius := secrets.DeviceActor("radius")
	dev := deviceRef(t, "radius", "0123456789abcdef")

	t.Run("the radius registry on its own devices", func(t *testing.T) {
		repo, _ := mockRepo(t)
		rg := newRig(t, repo, nil)
		for _, name := range []string{"create", "read", "replace", "delete"} {
			if err := rg.keep(op(rg, name, radius, dev)); err != nil {
				t.Errorf("radius %s on %s = %v, want allowed", name, dev, err)
			}
		}
		if n := rg.repo.marks(); n != 0 {
			t.Errorf("a device write set the switch marker %d times, want 0", n)
		}
		infos := rg.rec.AtLevel(slog.LevelInfo)
		if len(infos) != 3 { // created, replaced, deleted; a read writes none
			t.Fatalf("%d INFO records, want 3: %s", len(infos), rg.rec.Text())
		}
		for _, rec := range infos {
			a := attrs(rec)
			if a["actor"] != "device" || a["device_kind"] != "radius" || a["ref"] != dev.String() {
				t.Errorf("INFO %q attrs = %v, want actor=device device_kind=radius ref=%s", rec.Message, a, dev)
			}
		}
		if n := len(rg.rec.AtLevel(slog.LevelWarn)); n != 0 {
			t.Errorf("%d WARN records on allowed calls, want 0", n)
		}
		rg.assertNoSentinel()
	})

	t.Run("the radius registry anywhere else", func(t *testing.T) {
		repo, _ := mockRepo(t)
		rg := newRig(t, repo, nil)
		refused := 0
		check := func(what string, err error) {
			t.Helper()
			refused++
			if !errors.Is(rg.keep(err), secrets.ErrForbidden) {
				t.Errorf("%s = %v, want ErrForbidden", what, err)
			}
		}
		for _, r := range []secrets.Ref{
			deviceRef(t, "bmc", "x"),
			appRef(t, appX, "db-pass"),
			runtimeRef(t, appX, "token"),
		} {
			for _, name := range []string{"read", "create", "replace", "delete", "exists"} {
				check("radius "+name+" on "+r.String(), op(rg, name, radius, r))
			}
		}
		check("radius exists on its own device", op(rg, "exists", radius, dev))
		for _, name := range []string{"key.create", "key.encrypt", "key.decrypt", "key.destroy"} {
			check("radius "+name+" on an app key", keyOp(rg, name, radius, keyRef(t, appX, "k")))
			check("radius "+name+" on its own device", keyOp(rg, name, radius, dev))
		}
		other := secrets.DeviceActor("bmc")
		for _, name := range []string{"read", "create", "replace", "delete"} {
			check("bmc registry "+name+" on devices/radius", op(rg, name, other, dev))
		}
		if rg.repo.callCount() != 0 || len(rg.keys.seen()) != 0 {
			t.Errorf("refused calls reached the store: %v %v", rg.repo.calls, rg.keys.seen())
		}
		warns := rg.rec.AtLevel(slog.LevelWarn)
		if len(warns) != refused || len(rg.rec.Records()) != refused {
			t.Fatalf("%d WARN of %d records, want one WARN per refusal (%d)", len(warns), len(rg.rec.Records()), refused)
		}
		for _, rec := range warns {
			a := attrs(rec)
			if rec.Message != "secret access denied" || a["actor"] != "device" || a["device_kind"] == "" {
				t.Errorf("WARN %q attrs = %v, want secret access denied with actor=device and device_kind", rec.Message, a)
			}
		}
		rg.assertNoSentinel()
	})

	t.Run("every other actor on a device secret", func(t *testing.T) {
		repo, _ := mockRepo(t)
		rg := newRig(t, repo, nil)
		actors := map[string]secrets.Actor{
			"operator": secrets.OperatorActor("u1"),
			"deploy":   secrets.DeployActor(appX, nodeN),
			"check":    secrets.CheckActor(),
			"runtime":  secrets.RuntimeActor(appX, nodeN),
		}
		n := 0
		for who, a := range actors {
			for _, name := range []string{"read", "create", "replace", "delete", "exists"} {
				n++
				if err := op(rg, name, a, dev); !errors.Is(rg.keep(err), secrets.ErrForbidden) ||
					!strings.Contains(err.Error(), "device secrets have no consumer yet") {
					t.Errorf("%s %s on %s = %v, want the existing device refusal", who, name, dev, err)
				}
			}
		}
		if rg.repo.callCount() != 0 {
			t.Errorf("refused calls reached the repository: %v", rg.repo.calls)
		}
		if got := len(rg.rec.AtLevel(slog.LevelWarn)); got != n {
			t.Errorf("%d WARN records, want %d", got, n)
		}
		rg.assertNoSentinel()
	})

	t.Run("zero Ref and zero Actor still first", func(t *testing.T) {
		repo, _ := mockRepo(t)
		rg := newRig(t, repo, nil)
		if err := op(rg, "read", radius, secrets.Ref{}); !errors.Is(err, secrets.ErrInvalidRef) {
			t.Errorf("radius read of the zero Ref = %v, want ErrInvalidRef", err)
		}
		if err := op(rg, "read", secrets.DeviceActor(""), dev); !errors.Is(err, secrets.ErrForbidden) {
			t.Errorf("DeviceActor(\"\") read = %v, want ErrForbidden (the zero Actor)", err)
		}
		if err := op(rg, "read", secrets.Actor{}, dev); !errors.Is(err, secrets.ErrForbidden) {
			t.Errorf("zero Actor read = %v, want ErrForbidden", err)
		}
		recs := rg.rec.AtLevel(slog.LevelWarn)
		if len(recs) != 3 || attrs(recs[2])["reason"] != "no actor" || attrs(recs[1])["reason"] != "no actor" {
			t.Errorf("refusals = %s, want the zero Ref, then no actor twice", rg.rec.Text())
		}
		if rg.repo.callCount() != 0 {
			t.Errorf("refused calls reached the repository: %v", rg.repo.calls)
		}
	})
}
