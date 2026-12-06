package updater

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// spaceBody is the update every free-space test downloads.
var spaceBody = []byte("SPACE-CHECK-BUNDLE-BYTES")

func spaceSHA() string {
	s := sha256.Sum256(spaceBody)
	return hex.EncodeToString(s[:])
}

// freeOf is a free-space reading of exactly n bytes that records the dir.
func freeOf(n uint64, dirs *[]string) FreeSpace {
	return func(dir string) (uint64, error) {
		if dirs != nil {
			*dirs = append(*dirs, dir)
		}
		return n, nil
	}
}

// spaceBackend is one backend under test, built over free.
type spaceBackend struct {
	name string
	// build returns the backend and its state dir, logging to logger.
	build func(t *testing.T, free FreeSpace, logger *slog.Logger) (Backend, string)
	// sig is whether Download takes a .sig URL.
	sig bool
}

func spaceBackends() []spaceBackend {
	return []spaceBackend{
		{name: "rauc", build: func(t *testing.T, free FreeSpace, logger *slog.Logger) (Backend, string) {
			dir := t.TempDir()
			b, err := newRAUCBackend(dir, "/bin/true", trustNoTLS, free, logger)
			if err != nil {
				t.Fatal(err)
			}
			return b, dir
		}},
		{name: "openwrt-ab", sig: true, build: func(t *testing.T, free FreeSpace, logger *slog.Logger) (Backend, string) {
			dir := t.TempDir()
			b, err := NewOpenWrtABBackend(dir, trustNoTLS, free, &fakeMedia{}, &fakeMods{}, fakeFS{list: procFilesystemsWithVFAT}, logger)
			if err != nil {
				t.Fatal(err)
			}
			return b, dir
		}},
	}
}

// bundleFiles lists the bundle store.
func bundleFiles(t *testing.T, stateDir string) []string {
	t.Helper()
	ents, err := os.ReadDir(filepath.Join(stateDir, "bundles"))
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range ents {
		out = append(out, e.Name())
	}
	return out
}

func (sb spaceBackend) download(b Backend, as *artifactServer, size int64) error {
	sig := ""
	if sb.sig {
		sig = as.sigURL()
	}
	_, _, err := b.Download(context.Background(), "b1", as.bundleURL(), sig, spaceSHA(), size, nil)
	return err
}

// TC-1008-01: one byte short of the size plus the 256 MiB reserve refuses
// with a sentence naming the free space, the size and the reserve, before
// any request, and writes no file.
func TestDownload_RefusesWhenShortOfSpace(t *testing.T) {
	for _, sb := range spaceBackends() {
		t.Run(sb.name, func(t *testing.T) {
			size := int64(len(spaceBody))
			var dirs []string
			b, stateDir := sb.build(t, freeOf(uint64(size)+bundleSpaceReserve-1, &dirs), discardLogger())
			as := newArtifactServer(t, spaceBody, []byte("sig"))
			before := bundleFiles(t, stateDir)
			err := sb.download(b, as, size)
			want := "This node has 256.0 MiB free, and the update needs 0.0 MiB plus a reserve of 256.0 MiB, so nothing was downloaded or installed. Free some space on this node and run the update again."
			if err == nil || err.Error() != want {
				t.Fatalf("err = %v, want %q", err, want)
			}
			if n := as.bundleHits.Load() + as.sigHits.Load(); n != 0 {
				t.Errorf("server counted %d request(s), want 0", n)
			}
			if after := bundleFiles(t, stateDir); !slices.Equal(before, after) {
				t.Errorf("bundle store %v → %v, want unchanged", before, after)
			}
			if len(dirs) != 1 || dirs[0] != filepath.Join(stateDir, "bundles") {
				t.Errorf("free space read for %v, want the bundle store", dirs)
			}
		})
	}
}

// TC-1008-02: free space equal to the size plus the reserve passes, and the
// download makes exactly its requests (OpenWrt: one .sig and one artifact).
func TestDownload_PassesAtTheBoundary(t *testing.T) {
	for _, sb := range spaceBackends() {
		t.Run(sb.name, func(t *testing.T) {
			size := int64(len(spaceBody))
			b, _ := sb.build(t, freeOf(uint64(size)+bundleSpaceReserve, nil), discardLogger())
			as := newArtifactServer(t, spaceBody, []byte("sig"))
			if err := sb.download(b, as, size); err != nil {
				t.Fatalf("Download: %v", err)
			}
			if n := as.bundleHits.Load(); n != 1 {
				t.Errorf("artifact requests = %d, want 1", n)
			}
			wantSig := int32(0)
			if sb.sig {
				wantSig = 1
			}
			if n := as.sigHits.Load(); n != wantSig {
				t.Errorf(".sig requests = %d, want %d", n, wantSig)
			}
		})
	}
}

// TC-1008-03: an unreadable free space, a size of 0 and a size of -1 each
// refuse with a sentence before any request, and write no file.
func TestDownload_FreeSpaceFailurePaths(t *testing.T) {
	errStatfs := errors.New("statfs: input/output error")
	for _, sb := range spaceBackends() {
		for name, tc := range map[string]struct {
			free FreeSpace
			size int64
			want string
		}{
			"free unreadable": {free: func(string) (uint64, error) { return 0, errStatfs }, size: int64(len(spaceBody)),
				want: "This node could not read how much space is free for the update, so nothing was downloaded or installed. The node's agent log names the cause."},
			"size 0":  {free: freeOf(1<<50, nil), size: 0, want: "The control plane did not say how large this update is, so this node could not check it has room for it. Nothing was downloaded or installed."},
			"size -1": {free: freeOf(1<<50, nil), size: -1, want: "The control plane did not say how large this update is, so this node could not check it has room for it. Nothing was downloaded or installed."},
		} {
			t.Run(sb.name+"/"+name, func(t *testing.T) {
				var lc logCapture
				b, stateDir := sb.build(t, tc.free, lc.logger())
				as := newArtifactServer(t, spaceBody, []byte("sig"))
				err := sb.download(b, as, tc.size)
				if err == nil || err.Error() != tc.want {
					t.Fatalf("err = %v, want %q", err, tc.want)
				}
				// F-1008-13: the cause the sentence leaves out goes to the
				// agent's structured log, naming the bundle and the dir.
				if name == "free unreadable" {
					recs := lc.records(t)
					if len(recs) != 1 || recs[0]["level"] != "ERROR" || recs[0]["event"] != "updater.bundle_space_unreadable" ||
						recs[0]["bundle_id"] != "b1" || recs[0]["dir"] != filepath.Join(stateDir, "bundles") || recs[0]["err"] != errStatfs.Error() {
						t.Errorf("log records = %v, want one ERROR updater.bundle_space_unreadable naming b1, the bundle store and the cause", recs)
					}
				}
				if n := as.bundleHits.Load() + as.sigHits.Load(); n != 0 {
					t.Errorf("server counted %d request(s), want 0", n)
				}
				if files := bundleFiles(t, stateDir); len(files) != 0 {
					t.Errorf("bundle store holds %v, want nothing", files)
				}
			})
		}
	}
}

// TC-1008-04: OpenWrt short of space never asks for the .sig.
func TestOpenWrtDownload_SpaceCheckPrecedesTheSignature(t *testing.T) {
	sb := spaceBackends()[1]
	b, _ := sb.build(t, freeOf(0, nil), discardLogger())
	as := newArtifactServer(t, spaceBody, []byte("sig"))
	if err := sb.download(b, as, int64(len(spaceBody))); err == nil {
		t.Fatal("Download passed with no free space")
	}
	if n := as.sigHits.Load(); n != 0 {
		t.Errorf(".sig requests = %d, want 0", n)
	}
}

// TC-1008-05 (constructor half): a backend given no free-space reading
// cannot be built.
func TestBackends_RefuseANilFreeSpace(t *testing.T) {
	if b, err := newRAUCBackend(t.TempDir(), "/bin/true", trustNoTLS, nil, discardLogger()); b != nil || !errors.Is(err, errNoFreeSpace) {
		t.Errorf("newRAUCBackend(nil free) = (%v, %v), want errNoFreeSpace", b, err)
	}
	if b, err := NewOpenWrtABBackend(t.TempDir(), trustNoTLS, nil, &fakeMedia{}, &fakeMods{}, fakeFS{list: procFilesystemsWithVFAT}, discardLogger()); b != nil || !errors.Is(err, errNoFreeSpace) {
		t.Errorf("NewOpenWrtABBackend(nil free) = (%v, %v), want errNoFreeSpace", b, err)
	}
}
