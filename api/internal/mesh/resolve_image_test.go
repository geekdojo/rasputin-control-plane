package mesh

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// captureHandler keeps every record ResolveImage writes, with its attributes.
type captureHandler struct {
	mu   sync.Mutex
	recs []map[string]string
}

func (h *captureHandler) Enabled(context.Context, slog.Level) bool { return true }
func (h *captureHandler) Handle(_ context.Context, r slog.Record) error {
	attrs := map[string]string{"msg": r.Message, "level": r.Level.String()}
	r.Attrs(func(a slog.Attr) bool { attrs[a.Key] = a.Value.String(); return true })
	h.mu.Lock()
	h.recs = append(h.recs, attrs)
	h.mu.Unlock()
	return nil
}
func (h *captureHandler) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h *captureHandler) WithGroup(string) slog.Handler      { return h }

// TC-1042-21: on a fake runner, a loaded baked ID is returned with
// source=baked and no pull; a recorded ID that is not loaded leads to a pull
// of the digest ref, whose ID is returned with source=pull; a locally present
// ref is returned with source=local; a failed pull returns an error. Every
// record goes through the injected logger and carries image and id.
func TestResolveImage_TC1042_21(t *testing.T) {
	const ref = "freeradius/freeradius-server:3.2.10-alpine@sha256:01b0"
	for _, tc := range []struct {
		name       string
		record     string          // the loaded-ids.tsv ID for ref, "" for none
		known      map[string]bool // what `docker image inspect` finds
		pullFails  bool
		wantErr    bool
		wantRef    string
		wantID     string
		wantSource string
		wantPull   bool
	}{
		{name: "baked", record: "sha256:baked", known: map[string]bool{"sha256:baked": true},
			wantRef: "sha256:baked", wantID: "sha256:baked", wantSource: "baked"},
		{name: "baked but not loaded", record: "sha256:neverloaded", known: map[string]bool{},
			wantRef: ref, wantID: "sha256:pulled", wantSource: "pull", wantPull: true},
		{name: "local", known: map[string]bool{ref: true},
			wantRef: ref, wantID: "sha256:local", wantSource: "local"},
		{name: "pull fails", known: map[string]bool{}, pullFails: true, wantErr: true, wantPull: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "loaded-ids.tsv")
			if tc.record != "" {
				if err := os.WriteFile(path, []byte(ref+"\t"+tc.record+"\n"), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			t.Setenv(BakedImageIDsEnv, path)

			var pulls []string
			pulled := false
			run := func(_ context.Context, _ string, args ...string) ([]byte, error) {
				switch args[0] {
				case "image":
					name := args[len(args)-1]
					switch {
					case name == ref && pulled:
						return []byte("sha256:pulled\n"), nil
					case tc.known[name] && name == ref:
						return []byte("sha256:local\n"), nil
					case tc.known[name]:
						return []byte(name + "\n"), nil
					}
					return []byte("Error: No such image"), errors.New("exit 1")
				case "pull":
					pulls = append(pulls, args[len(args)-1])
					if tc.pullFails {
						return nil, errors.New("pull refused")
					}
					pulled = true
					return nil, nil
				}
				return nil, errors.New("unexpected docker " + args[0])
			}
			h := &captureHandler{}
			gotRef, gotID, err := ResolveImage(t.Context(), run, "docker", ref, time.Minute, slog.New(h))

			if tc.wantPull != (len(pulls) > 0) {
				t.Errorf("pulls = %v, want a pull: %v", pulls, tc.wantPull)
			}
			for _, p := range pulls {
				if p != ref {
					t.Errorf("pulled %q, want the digest ref", p)
				}
			}
			if tc.wantErr {
				if err == nil {
					t.Fatal("a failed pull returned no error")
				}
				return
			}
			if err != nil || gotRef != tc.wantRef || gotID != tc.wantID {
				t.Fatalf("= %q %q %v, want %q %q", gotRef, gotID, err, tc.wantRef, tc.wantID)
			}
			if len(h.recs) == 0 {
				t.Fatal("no record")
			}
			for _, r := range h.recs {
				if r["image"] != ref {
					t.Errorf("record %v: image is not the ref", r)
				}
				if _, ok := r["id"]; !ok {
					t.Errorf("record %v: no id field", r)
				}
			}
			last := h.recs[len(h.recs)-1]
			if last["source"] != tc.wantSource || last["id"] != tc.wantID {
				t.Errorf("last record %v, want source=%s id=%s", last, tc.wantSource, tc.wantID)
			}
		})
	}
}
