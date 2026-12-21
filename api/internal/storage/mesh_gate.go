package storage

import (
	"archive/tar"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/geekdojo/rasputin-control-plane/api/internal/atrest"
	"github.com/geekdojo/rasputin-control-plane/api/internal/mesh"
	"github.com/geekdojo/rasputin-control-plane/api/internal/releases"
	"github.com/geekdojo/rasputin-control-plane/backupxfer/fsat"
)

// The private network coordinator's data version check
// (geekdojo/geekdojo-brain#1037, Identity 8.3): Identity 5.6's rollback gate
// for the identity data, in Go, for the data Headscale keeps. Headscale
// refuses a minor downgrade of its database itself, so a fallback to an
// older release that runs an older Headscale would hold the private network
// down. Before every container start the supervisor performs, the gate reads
// the data's marker (the coordinator version that last ran on it) and either
// lets the start go ahead, puts the pre-update copy back, or holds the start.
//
// The rows, in order; each ends in exactly one outcome:
//
//  1. The slot's version is not X.Y.Z: failed.
//  2. Work directories: a leftover data.rollback-old whose marker is newer
//     than the slot is failed (an earlier put-back was interrupted), with
//     nothing changed; otherwise any data.rollback-old and data.rollback-new
//     are removed and the gate continues. A removal that fails is failed.
//  3. Empty or absent data: current; the marker is set to the slot.
//  4. Data and no marker: current, adopted; the marker is set to the slot.
//  5. A marker that cannot be parsed: failed.
//  6. The marker equals the slot, is older, or is a newer patch in the same
//     minor: current; the marker is set to the slot.
//  7. The marker is newer at minor level: the copy is checked and put back
//     (restored), or the start is refused, with the data byte-identical.
//
// Every marker write that fails is failed. Refused and failed return a
// *mesh.StartRefused, so the container is not started.

// The gate's outcome words, as the record and the osoutcome source spell
// them.
const (
	meshOutcomeCurrent  = "current"
	meshOutcomeRestored = "restored"
	meshOutcomeRefused  = "refused"
	meshOutcomeFailed   = "failed"
)

// meshRestoredSentence is the restored outcome's reason.
const meshRestoredSentence = "The private network's data had been upgraded by a newer release, so the copy taken before that update was put back. Devices added since that update must be added again; the newer data is kept in a set-aside copy until the next update commits."

// meshFailedSentence is a failed outcome's sentence for what failed.
func meshFailedSentence(what string) string {
	return what + " failed, so the private network was not started. It starts once the cause is fixed."
}

// meshRefusedSentence is the refused outcome's sentence: the data's version,
// the slot's, and why the copy cannot be used.
func meshRefusedSentence(dataVersion, slot, why string) string {
	return "The private network's data was last used by a newer coordinator version (" + dataVersion +
		") than this release's (" + slot + "), and there is no usable copy from before that update (" + why +
		"), so the private network was not started and its data was left untouched. Reflash this control plane with the release that took your latest backup, then restore that backup."
}

// MeshDataGateDeps is everything the gate needs. NewMeshDataGate refuses a
// nil or empty one.
type MeshDataGateDeps struct {
	// DataDir is the coordinator's data directory, bind-mounted into its
	// container; its work directories sit beside it.
	DataDir string
	// MarkerPath holds the coordinator version that last ran on DataDir.
	MarkerPath string
	// CopyPath is the pre-update copy the mesh copier published; the gate
	// only reads it. AsidePath is where a put-back sets the live data aside.
	CopyPath, AsidePath string
	// RecordPath is the outcome record osoutcome reads as mesh.version_check.
	RecordPath string
	// BootID is this boot's id; "" is a boot id that could not be read,
	// which fails the record write and nothing else.
	BootID func() string
	// Recorded is told after each record write: the outcome reader's
	// ReadKind("mesh.version_check").
	Recorded func(ctx context.Context) error
	Log      *slog.Logger
}

// MeshDataGate is the version check. It satisfies mesh.DataGate.
type MeshDataGate struct {
	d MeshDataGateDeps
	// rename is os.Rename, a seam so a test can fail the put-back's swap.
	rename func(oldpath, newpath string) error
}

// NewMeshDataGate checks d and returns the gate. It does no I/O.
func NewMeshDataGate(d MeshDataGateDeps) (*MeshDataGate, error) {
	missing := ""
	switch {
	case strings.TrimSpace(d.DataDir) == "":
		missing = "DataDir is empty"
	case strings.TrimSpace(d.MarkerPath) == "":
		missing = "MarkerPath is empty"
	case strings.TrimSpace(d.CopyPath) == "":
		missing = "CopyPath is empty"
	case strings.TrimSpace(d.AsidePath) == "":
		missing = "AsidePath is empty"
	case strings.TrimSpace(d.RecordPath) == "":
		missing = "RecordPath is empty"
	case d.BootID == nil:
		missing = "BootID is nil"
	case d.Recorded == nil:
		missing = "Recorded is nil"
	case d.Log == nil:
		missing = "Log is nil"
	}
	if missing != "" {
		return nil, errors.New("storage: NewMeshDataGate: Deps." + missing)
	}
	return &MeshDataGate{d: d, rename: os.Rename}, nil
}

// meshVerdict is one run's outcome.
type meshVerdict struct {
	outcome, reason string
	// dataVersion is the marker as found; copyVersion the copy's, when one
	// was read.
	dataVersion, copyVersion string
	// cause is the failure or refusal's own error, for the log only.
	cause error
}

// BeforeStart runs the rows for slot, records the outcome, and returns nil
// for current and restored or a *mesh.StartRefused for refused and failed.
func (g *MeshDataGate) BeforeStart(ctx context.Context, slot string) error {
	v := g.decide(slot)
	g.log(ctx, slot, v)
	g.record(ctx, v)
	if v.outcome == meshOutcomeRefused || v.outcome == meshOutcomeFailed {
		return &mesh.StartRefused{Outcome: v.outcome, Sentence: v.reason}
	}
	return nil
}

// semverX is the X.Y.Z shape the slot and the marker must have.
var semverX = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`)

// minorOf is X.Y.0 of an X.Y.Z version.
func minorOf(v string) string {
	parts := strings.SplitN(v, ".", 3)
	return parts[0] + "." + parts[1] + ".0"
}

// cmpSemver compares two X.Y.Z versions already checked by semverX.
func cmpSemver(a, b string) int {
	c, err := releases.Compare(releases.SchemeSemver, a, b)
	if err != nil {
		// Unreachable for semverX-checked input; treat as newer so the
		// caller refuses rather than deletes.
		return 1
	}
	return c
}

func (g *MeshDataGate) failed(what string, cause error, data string) meshVerdict {
	return meshVerdict{outcome: meshOutcomeFailed, reason: meshFailedSentence(what), dataVersion: data, cause: cause}
}

// decide runs the rows.
func (g *MeshDataGate) decide(slot string) meshVerdict {
	// Row 1.
	if !semverX.MatchString(slot) {
		return g.failed("Reading this release's coordinator version", fmt.Errorf("slot version %q is not X.Y.Z", slot), "")
	}
	marker, markerErr := readMeshMarker(g.d.MarkerPath)
	if markerErr != nil {
		return g.failed("Reading the private network data's version", markerErr, "")
	}
	markerOK := semverX.MatchString(marker)

	// Row 2.
	old, fresh := g.d.DataDir+".rollback-old", g.d.DataDir+".rollback-new"
	if _, err := os.Lstat(old); err == nil {
		if markerOK && cmpSemver(marker, slot) > 0 {
			return g.failed("Finishing an earlier, interrupted put-back of the private network's data",
				errors.New("a data.rollback-old is left from a put-back that did not finish"), marker)
		}
	}
	for _, p := range []string{old, fresh} {
		if err := os.RemoveAll(p); err != nil {
			return g.failed("Removing a leftover working copy of the private network's data", err, marker)
		}
	}

	// Row 3.
	empty, err := dirEmpty(g.d.DataDir)
	if err != nil {
		return g.failed("Reading the private network's data", err, marker)
	}
	if empty {
		return g.current(slot, marker, "The private network has no data yet; this release's coordinator starts it.")
	}
	// Row 4.
	if marker == "" {
		return g.current(slot, marker, "The private network's data was adopted: it had no version recorded, so this release's coordinator version is recorded for it.")
	}
	// Row 5.
	if !markerOK {
		return g.failed("Reading the private network data's version", fmt.Errorf("the marker holds %d byte(s) that are not X.Y.Z", len(marker)), "")
	}
	// Row 6.
	if cmpSemver(minorOf(marker), minorOf(slot)) <= 0 {
		return g.current(slot, marker, "The private network's data is from version "+marker+", which this release's coordinator ("+slot+") opens.")
	}
	// Row 7.
	return g.putBack(slot, marker)
}

// current sets the marker to slot and gives current, or failed when the
// marker cannot be written.
func (g *MeshDataGate) current(slot, marker, reason string) meshVerdict {
	if marker != slot {
		if err := writeMeshMarker(g.d.MarkerPath, slot); err != nil {
			return g.failed("Recording the private network data's version", err, marker)
		}
	}
	return meshVerdict{outcome: meshOutcomeCurrent, reason: reason, dataVersion: marker}
}

// putBack is row 7: check the copy, then set the live data aside, extract
// the copy, swap it in, and set the marker. The copy is never modified.
func (g *MeshDataGate) putBack(slot, marker string) meshVerdict {
	refused := func(why string, cause error, copyVersion string) meshVerdict {
		return meshVerdict{outcome: meshOutcomeRefused, reason: meshRefusedSentence(marker, slot, why),
			dataVersion: marker, copyVersion: copyVersion, cause: cause}
	}
	copyVersion, files, err := checkMeshCopy(g.d.CopyPath)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return refused("there is no copy", err, "")
	case errors.Is(err, errMeshCopyUnreadable):
		return refused("the copy could not be read", err, "")
	case errors.Is(err, errMeshCopyNotTar):
		return refused("the copy is not a copy of this data", err, "")
	case errors.Is(err, errMeshCopyNoVersion):
		return refused("the copy does not say which version wrote it", err, "")
	case err != nil:
		return refused("the copy could not be read", err, "")
	}
	if copyVersion != slot {
		return refused("the copy is from version "+copyVersion+", not "+slot, fmt.Errorf("copy version %q", copyVersion), copyVersion)
	}
	if files == 0 {
		return refused("the copy is not a copy of this data", errors.New("the copy holds no data file"), copyVersion)
	}

	// The live data goes aside first, complete, 0600.
	partial := g.d.AsidePath + ".partial"
	if err := os.Remove(partial); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return g.failed("Setting the private network's newer data aside", err, marker)
	}
	if _, err := stageColdCopy(partial, g.d.DataDir, meshCopyLayout(marker)); err != nil {
		_ = os.Remove(partial)
		return g.failed("Setting the private network's newer data aside", err, marker)
	}
	if err := publishCopy(partial, g.d.AsidePath); err != nil {
		_ = os.Remove(partial)
		return g.failed("Setting the private network's newer data aside", err, marker)
	}

	old, fresh := g.d.DataDir+".rollback-old", g.d.DataDir+".rollback-new"
	if err := extractMeshCopy(g.d.CopyPath, fresh); err != nil {
		_ = os.RemoveAll(fresh)
		return g.failed("Putting back the private network's copy", err, marker)
	}
	if err := g.rename(g.d.DataDir, old); err != nil {
		_ = os.RemoveAll(fresh)
		return g.failed("Putting back the private network's copy", err, marker)
	}
	if err := g.rename(fresh, g.d.DataDir); err != nil {
		// Put the original data back where it was.
		if rerr := g.rename(old, g.d.DataDir); rerr != nil {
			err = errors.Join(err, fmt.Errorf("putting the original data back: %w", rerr))
		}
		_ = os.RemoveAll(fresh)
		return g.failed("Putting back the private network's copy", err, marker)
	}
	if err := syncDir(filepath.Dir(g.d.DataDir)); err != nil {
		return g.failed("Putting back the private network's copy", err, marker)
	}
	if err := writeMeshMarker(g.d.MarkerPath, copyVersion); err != nil {
		return g.failed("Recording the private network data's version", err, marker)
	}
	if err := os.RemoveAll(old); err != nil {
		return g.failed("Removing a leftover working copy of the private network's data", err, copyVersion)
	}
	return meshVerdict{outcome: meshOutcomeRestored, reason: meshRestoredSentence, dataVersion: marker, copyVersion: copyVersion}
}

// The copy checks' causes, which the refused sentence names.
var (
	errMeshCopyUnreadable = errors.New("the copy could not be read")
	errMeshCopyNotTar     = errors.New("the copy is not a tar of the coordinator's data")
	errMeshCopyNoVersion  = errors.New("the copy has no mesh/headscale-version member")
)

// meshVersionLimit bounds the version member's size.
const meshVersionLimit = 64

// checkMeshCopy reads the whole copy at p without extracting it: every
// member must be a regular file under mesh/data/ with a path a restore
// accepts, or the version member, which must be X.Y.Z. It returns the
// version and the data file count. The copy is opened as openStaged opens a
// staged copy: no-follow, a regular file only.
func checkMeshCopy(p string) (version string, files int, err error) {
	f, err := openStaged(p)
	if errors.Is(err, fs.ErrNotExist) {
		return "", 0, err
	}
	if err != nil {
		return "", 0, fmt.Errorf("%w: %v", errMeshCopyUnreadable, err)
	}
	defer func() { _ = f.Close() }()
	tr := tar.NewReader(f)
	seen := false
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			var pe *fs.PathError
			if errors.As(err, &pe) {
				return "", 0, fmt.Errorf("%w: %v", errMeshCopyUnreadable, err)
			}
			return "", 0, fmt.Errorf("%w: %v", errMeshCopyNotTar, err)
		}
		switch {
		case hdr.Name == meshVersionArchivePath && hdr.Typeflag == tar.TypeReg:
			b, err := io.ReadAll(io.LimitReader(tr, meshVersionLimit+1))
			if err != nil {
				return "", 0, fmt.Errorf("%w: %v", errMeshCopyUnreadable, err)
			}
			version = strings.TrimSpace(string(b))
			if len(b) > meshVersionLimit || !semverX.MatchString(version) {
				return "", 0, fmt.Errorf("%w: the version member holds no X.Y.Z", errMeshCopyNotTar)
			}
			seen = true
		case strings.HasPrefix(hdr.Name, meshDataArchivePrefix+"/") && hdr.Typeflag == tar.TypeReg:
			if err := validateRestorePath(hdr.Name); err != nil {
				return "", 0, fmt.Errorf("%w: %v", errMeshCopyNotTar, err)
			}
			// The copy is an uncompressed tar on this disk, so a member is
			// at most its declared size, which the tar reader enforces;
			// CopyN states that bound.
			if _, err := io.CopyN(io.Discard, tr, hdr.Size); err != nil {
				return "", 0, fmt.Errorf("%w: %v", errMeshCopyUnreadable, err)
			}
			files++
		default:
			return "", 0, fmt.Errorf("%w: unexpected member %q", errMeshCopyNotTar, hdr.Name)
		}
	}
	if !seen {
		return "", 0, errMeshCopyNoVersion
	}
	return version, files, nil
}

// extractMeshCopy writes the copy's data members into dst, a new directory:
// files 0600 and directories 0700, each file synced, then each directory.
// checkMeshCopy has passed on the same file. Nothing is opened by a joined
// path: dst's parent is the one path-based open, and every directory and
// file under it is made one component at a time, fd-relative and no-follow
// (fsat), so a member name cannot reach outside dst whatever it holds.
func extractMeshCopy(p, dst string) error {
	f, err := openStaged(p)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	parent, err := fsat.OpenRoot(filepath.Dir(dst))
	if err != nil {
		return err
	}
	defer func() { _ = parent.Close() }()
	if ok, err := fsat.Exists(parent, filepath.Base(dst)); err != nil {
		return err
	} else if ok {
		return fmt.Errorf("%s already exists", dst)
	}
	top, err := fsat.MkdirOpen(parent, filepath.Base(dst))
	if err != nil {
		return err
	}
	dirs := map[string]*os.File{"": top}
	defer func() {
		for _, d := range dirs {
			_ = d.Close()
		}
	}()
	tr := tar.NewReader(f)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		if hdr.Name == meshVersionArchivePath {
			continue
		}
		if err := validateRestorePath(hdr.Name); err != nil {
			return err
		}
		parts := strings.Split(strings.TrimPrefix(hdr.Name, meshDataArchivePrefix+"/"), "/")
		at, rel := top, ""
		for _, seg := range parts[:len(parts)-1] {
			rel += "/" + seg
			d, ok := dirs[rel]
			if !ok {
				if d, err = fsat.MkdirOpen(at, seg); err != nil {
					return err
				}
				dirs[rel] = d
			}
			at = d
		}
		if err := writeSyncedAt(at, parts[len(parts)-1], tr, hdr.Size); err != nil {
			return err
		}
	}
	for _, d := range dirs {
		if err := d.Sync(); err != nil {
			return err
		}
	}
	return parent.Sync()
}

// writeSyncedAt creates name under dir exclusively, no-follow, 0600, with
// the size bytes r holds, and syncs it.
func writeSyncedAt(dir *os.File, name string, r io.Reader, size int64) error {
	f, err := fsat.CreateExclusive(dir, name)
	if err != nil {
		return err
	}
	_, werr := io.CopyN(f, r, size)
	if werr == nil {
		werr = f.Sync()
	}
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	return werr
}

// readSmall reads at most limit+1 bytes of the regular file at p, opened
// no-follow under its directory (fsat), so a caller can tell an oversized
// file from one that fits.
func readSmall(p string, limit int64) ([]byte, error) {
	dir, err := fsat.OpenRoot(filepath.Dir(p))
	if err != nil {
		return nil, err
	}
	defer func() { _ = dir.Close() }()
	f, err := fsat.OpenFile(dir, filepath.Base(p))
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return io.ReadAll(io.LimitReader(f, limit+1))
}

// dirEmpty reports whether dir is absent or holds nothing.
func dirEmpty(dir string) (bool, error) {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	return len(entries) == 0, nil
}

// readMeshMarker reads the data's version marker, trimmed; "" when there is
// none. An error is a marker that exists and could not be read.
func readMeshMarker(p string) (string, error) {
	b, err := readSmall(p, meshVersionLimit)
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if len(b) > meshVersionLimit {
		return string(b[:meshVersionLimit+1]), nil
	}
	return strings.TrimSpace(string(b)), nil
}

// writeMeshMarker writes v to the marker, atomically and 0600, through the
// api's one at-rest writer.
func writeMeshMarker(p, v string) error { return atrest.WriteSecretFile(p, []byte(v+"\n")) }

// log writes the outcome's record: current INFO, restored WARN, refused and
// failed ERROR with the cause.
func (g *MeshDataGate) log(ctx context.Context, slot string, v meshVerdict) {
	attrs := []slog.Attr{slog.String("component", "mesh"), slog.String("event", "mesh.version_check"),
		slog.String("outcome", v.outcome), slog.String("slot_version", slot),
		slog.String("data_version", v.dataVersion), slog.String("reason", v.reason)}
	level, msg := slog.LevelInfo, "private network data version checked; the coordinator may start"
	switch v.outcome {
	case meshOutcomeRestored:
		level, msg = slog.LevelWarn, "private network data put back from its pre-update copy"
		attrs = append(attrs, slog.String("copy_version", v.copyVersion))
	case meshOutcomeRefused, meshOutcomeFailed:
		level, msg = slog.LevelError, "private network held stopped by its data version check"
		if v.copyVersion != "" {
			attrs = append(attrs, slog.String("copy_version", v.copyVersion))
		}
		attrs = append(attrs, slog.String("err", fmt.Sprint(v.cause)))
	}
	g.d.Log.LogAttrs(ctx, level, msg, attrs...)
}

// record writes the outcome record and tells Recorded. Within one boot a
// current never replaces a restored (the alert must stand), but does replace
// a refused or failed. A write that fails is logged and changes nothing
// about the start.
func (g *MeshDataGate) record(ctx context.Context, v meshVerdict) {
	boot := g.d.BootID()
	fail := func(err error) {
		g.d.Log.LogAttrs(ctx, slog.LevelError, "private network data version check not recorded",
			slog.String("component", "mesh"), slog.String("event", "mesh.version_check_record"),
			slog.String("outcome", v.outcome), slog.String("err", err.Error()))
	}
	if boot == "" {
		fail(errors.New("this boot's id could not be read"))
		return
	}
	if v.outcome == meshOutcomeCurrent {
		if prev, prevBoot := readMeshRecord(g.d.RecordPath); prevBoot == boot && prev != meshOutcomeRefused && prev != meshOutcomeFailed {
			return
		}
	}
	body := "outcome=" + v.outcome + "\nboot_id=" + boot + "\nreason=" + oneLine(v.reason) + "\n"
	// atrest makes a missing directory 0700 and writes the record 0600,
	// atomically; it is read only by this root process.
	if err := atrest.WriteSecretFile(g.d.RecordPath, []byte(body)); err != nil {
		fail(err)
		return
	}
	if err := g.d.Recorded(ctx); err != nil {
		fail(err)
	}
}

// readMeshRecord reads a previous record's outcome and boot id; both "" when
// there is none or it cannot be read.
func readMeshRecord(p string) (outcome, boot string) {
	b, err := readSmall(p, 4096)
	if err != nil || len(b) > 4096 {
		return "", ""
	}
	for _, line := range strings.Split(string(b), "\n") {
		k, val, _ := strings.Cut(line, "=")
		switch k {
		case "outcome":
			outcome = val
		case "boot_id":
			boot = val
		}
	}
	return outcome, boot
}

// oneLine keeps a reason on its record line.
func oneLine(s string) string { return strings.NewReplacer("\n", " ", "\r", " ").Replace(s) }

// Compile-time: the gate is what the supervisor takes.
var _ mesh.DataGate = (*MeshDataGate)(nil)
