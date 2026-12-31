package storemigrate

import (
	"context"
	"log/slog"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/osoutcome"
	"github.com/geekdojo/rasputin-control-plane/api/internal/secrets"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
)

func devRef(t *testing.T, kind, id string) secrets.Ref {
	t.Helper()
	r, err := secrets.DeviceSecret(kind, id)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// withDevices puts a RADIUS device's and an outside app's secret in f's old
// tree and lists both, with a third device the store holds no secret for. It
// returns the whole tree the migration must keep.
func (f *fx) withDevices() map[string]string {
	f.t.Helper()
	gear, nas := devRef(f.t, "radius", "0123456789abcdef"), devRef(f.t, "outside-apps", "ext-1")
	f.repo.tree[gear.String()] = []byte("gear-secret")
	f.repo.tree[nas.String()] = []byte("client-secret")
	f.devices.refs = []secrets.Ref{gear, devRef(f.t, "radius", "00000000000000ff"), nas}
	want := map[string]string{}
	for k, v := range f.repo.tree {
		want[k] = string(v)
	}
	return want
}

// assertTree checks the live tree is exactly want.
func (f *fx) assertTree(want map[string]string) {
	f.t.Helper()
	for ref, v := range want {
		if got, ok := f.repo.value(ref); !ok || string(got) != v {
			f.t.Errorf("%s: present %t, value kept %t", ref, ok, string(got) == v)
		}
	}
	if len(f.repo.tree) != len(want) {
		f.t.Errorf("the store holds %d entries, want %d", len(f.repo.tree), len(want))
	}
}

// TC-1189-47 (F-1189-52): for author absent and stale, every app, RADIUS
// device and outside-app secret is in the store with its value after the job
// commits and the root step has dropped the old tree. The list is taken under
// the Hold; migrate_started counts the device references, one with no secret
// as not found.
func TestRollForward_CarriesDeviceSecrets_TC1189_47(t *testing.T) {
	for _, author := range []string{osoutcome.AuthorAbsent, osoutcome.AuthorStale} {
		t.Run(author, func(t *testing.T) {
			f := newFx(t)
			f.records.prov.Author = author
			want := f.withDevices()
			f.devices.onList = func() {
				if on, _ := f.hold.Held(); !on {
					t.Error("the devices were listed with the Hold off")
				}
			}
			if err := f.run(context.Background()); err != nil {
				t.Fatal(err)
			}
			f.rootStep() // the next store start: commit, so the old tree goes
			if f.records.migrate.Outcome != "finished" || f.repo.old != nil {
				t.Fatalf("root step says %q, old tree kept %t; want it finished and dropped", f.records.migrate.Outcome, f.repo.old != nil)
			}
			f.assertTree(want)
			f.assertLetGo()
			recs := f.rec.Matching(slog.LevelInfo, "read the entries to copy")
			if len(recs) != 1 {
				t.Fatalf("want one migrate_started record:\n%s", f.rec.Text())
			}
			// Three app secrets and one gone; two device secrets and one gone;
			// and each app's GitHub credential, both absent (#1223).
			for k, v := range map[string]string{"candidates": "9", "found": "5", "not_found": "4"} {
				if got, _ := logkittest.Attr(recs[0], k); got != v {
					t.Errorf("%s = %q, want %s", k, got, v)
				}
			}
		})
	}
}

// TC-1189-48 (F-1189-52): a device list that fails, and a device read that
// fails with anything but not found, stop the job in its read step with the
// step's own sentence, before the marker, the request or the store is
// touched. The list's two sources are the composition root's
// (TestDeviceSecretInventory_ListFailures_TC1189_48).
func TestRead_DeviceFailureChangesNothing_TC1189_48(t *testing.T) {
	for name, set := range map[string]func(*fx){
		"the list fails": func(f *fx) { f.devices.err = errBoom },
		"a RADIUS read fails": func(f *fx) {
			f.repo.getErr = map[string]error{"devices/radius/0123456789abcdef": errBoom}
		},
		"an outside-app read fails": func(f *fx) {
			f.repo.getErr = map[string]error{"devices/outside-apps/ext-1": errBoom}
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFx(t)
			want := f.withDevices()
			set(f)
			err := f.run(context.Background())
			if err == nil || err.Error() != "The secret store upgrade stopped before changing anything: the secrets to copy could not all be read. Nothing was changed." {
				t.Fatalf("err = %v, want the read step's refusal", err)
			}
			for _, c := range []string{"quiesce", "rebase", "write_file " + NameRequest, "stop", "start"} {
				if f.calls.has(c) {
					t.Errorf("the refusal went on to %s: %v", c, f.calls.list())
				}
			}
			if f.repo.writes != 0 || f.present(NameRequest) {
				t.Error("an entry was written, or a request armed")
			}
			f.assertTree(want)
			f.assertLetGo()
			recs := f.rec.Matching(slog.LevelError, "stopped before its commit")
			if len(recs) != 1 {
				t.Fatalf("want one migrate_aborted record:\n%s", f.rec.Text())
			}
			if got, _ := logkittest.Attr(recs[0], "step"); got != "read" {
				t.Errorf("step = %q, want read", got)
			}
		})
	}
}

// TC-1189-48: New refuses a nil device inventory on an otherwise complete
// Deps.
func TestNew_RefusesNilDevices_TC1189_48(t *testing.T) {
	d := newFx(t).m.d
	if _, err := New(d); err != nil {
		t.Fatalf("the complete Deps is refused: %v", err)
	}
	d.Devices = nil
	if m, err := New(d); err == nil || m != nil {
		t.Errorf("New with a nil Devices = %v, %v; want a refusal", m, err)
	}
}
