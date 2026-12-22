//go:build unix

package atrest_test

import (
	"context"
	"crypto/rand"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/busauth"
	"github.com/geekdojo/rasputin-control-plane/api/internal/bustls"
	"github.com/geekdojo/rasputin-control-plane/api/internal/dbutil"
	"github.com/geekdojo/rasputin-control-plane/api/internal/mesh"
	"github.com/geekdojo/rasputin-control-plane/api/internal/radius"
	"github.com/geekdojo/rasputin-control-plane/api/internal/storage"
	"github.com/geekdojo/rasputin-control-plane/api/internal/tlsca"
	"github.com/geekdojo/rasputin-control-plane/api/internal/tlsca/tlscatest"
	"github.com/geekdojo/rasputin-control-plane/proto"
)

// The at-rest inventory: every secret file and secret directory the api
// writes, produced by the real code path that writes it, with the mode it
// must have. It is the unit-level seed of the at-rest gate in the QEMU smoke
// test (geekdojo/geekdojo-brain#494), which asserts the same modes on an
// image. A new secret file joins this table in the change that adds it.
//
// Two files the api writes are asserted in their own packages, because the
// code that writes them is not exported: the observability compose file
// (api/internal/obs, TestAtRestModes) and the matched-set seeds written by
// rasputin-provision (api/cmd/rasputin-provision, TestGenerate_AtRestModes).
//
// Every row runs twice. "fresh" starts from an empty data dir, under a zero
// umask, so a loose create mode would show. "existing install" first lays
// the same paths down the way an older api did (directories 0755, files
// 0644) and checks that the next start brings them to the rule.

type want struct {
	rel  string
	mode fs.FileMode
}

type row struct {
	name string
	// seed lays down what an older api left behind, for the existing-install
	// run. Paths are relative to the data dir.
	seedDirs  []string
	seedFiles []string
	// write runs the api code path that owns the files.
	write func(t *testing.T, dataDir string)
	want  []want
}

const (
	dirMode    fs.FileMode = 0o700
	secretMode fs.FileMode = 0o600
	publicMode fs.FileMode = 0o644
)

func rows() []row {
	return []row{
		{
			name:     "bus issuer seed",
			seedDirs: []string{"bus"},
			write: func(t *testing.T, d string) {
				if _, err := busauth.EnsureIssuer(filepath.Join(d, "bus")); err != nil {
					t.Fatal(err)
				}
			},
			want: []want{{"bus", dirMode}, {"bus/" + busauth.IssuerFileName, secretMode}},
		},
		{
			name:     "bus TLS key",
			seedDirs: []string{"bus"},
			write: func(t *testing.T, d string) {
				if _, _, err := bustls.EnsureKey(filepath.Join(d, "bus")); err != nil {
					t.Fatal(err)
				}
			},
			want: []want{{"bus", dirMode}, {"bus/" + bustls.KeyFileName, secretMode}},
		},
		{
			// An existing key laid down 0644 (a seed consumer that forgot the
			// mode) is tightened on load, never replaced.
			name:     "bus TLS key, loosened by a seed consumer",
			seedDirs: []string{"bus"},
			write: func(t *testing.T, d string) {
				dir := filepath.Join(d, "bus")
				if _, _, err := bustls.EnsureKey(dir); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(filepath.Join(dir, bustls.KeyFileName), 0o644); err != nil {
					t.Fatal(err)
				}
				if _, generated, err := bustls.EnsureKey(dir); err != nil || generated {
					t.Fatalf("reload: generated=%v err=%v", generated, err)
				}
			},
			want: []want{{"bus", dirMode}, {"bus/" + bustls.KeyFileName, secretMode}},
		},
		{
			name:     "controlplane agent token",
			seedDirs: []string{"bus"},
			write: func(t *testing.T, d string) {
				st := openBusStore(t, d)
				if _, err := st.EnsureAgentToken(context.Background(), filepath.Join(d, "bus", proto.BusAgentTokenFileName), "cp-1"); err != nil {
					t.Fatal(err)
				}
			},
			want: []want{{"bus/" + proto.BusAgentTokenFileName, secretMode}},
		},
		{
			name:     "revocation tombstones",
			seedDirs: []string{"bus"},
			write: func(t *testing.T, d string) {
				from := filepath.Join(t.TempDir(), "archive-revoked.json")
				if err := os.WriteFile(from, []byte(`{"version":1,"tombstones":[{"hash":"abc","revokedAt":"2026-09-19T00:00:00Z"}]}`), 0o600); err != nil {
					t.Fatal(err)
				}
				if _, err := busauth.MergeTombstoneFiles(filepath.Join(d, "bus", busauth.TombstoneFileName), from); err != nil {
					t.Fatal(err)
				}
			},
			want: []want{{"bus/" + busauth.TombstoneFileName, secretMode}},
		},
		{
			// TC-741-26: both CAs through the one tlsca path, as main's ensureCAs runs
			// them, beside each other in trust/.
			name:     "controlplane CA and store CA",
			seedDirs: []string{"trust"},
			write: func(t *testing.T, d string) {
				for _, cfg := range []tlsca.Config{tlsca.ControlplaneConfig(), tlsca.StoreConfig()} {
					if _, err := tlsca.Ensure(cfg, filepath.Join(d, "trust"), "test", tlscatest.Deps()); err != nil {
						t.Fatal(err)
					}
				}
			},
			want: []want{
				{"trust", dirMode},
				{"trust/" + tlsca.ControlplaneKeyFile, secretMode},
				{"trust/" + tlsca.ControlplaneCertFile, publicMode}, // a certificate: public by construction
				{"trust/" + tlsca.StoreKeyFile, secretMode},
				{"trust/" + tlsca.StoreCertFile, publicMode},
			},
		},
		{
			name:     "api HTTPS leaf and collector leaves",
			seedDirs: []string{"tls", "tls/api", "tls/collectors", "tls/collectors/n1"},
			write: func(t *testing.T, d string) {
				ca := meshCA(t)
				for _, sub := range []string{"tls/api", "tls/collectors/n1"} {
					if _, err := ca.MintLeafToDisk(filepath.Join(d, sub), tlsca.LeafSpec{Usage: tlsca.UsageServer, CommonName: "x", DNSNames: []string{"x"}}); err != nil {
						t.Fatal(err)
					}
				}
			},
			want: []want{
				{"tls/api", dirMode},
				{"tls/api/leaf.key", secretMode},
				{"tls/api/leaf.pem", publicMode},
				{"tls/collectors/n1", dirMode},
				{"tls/collectors/n1/leaf.key", secretMode},
			},
		},
		{
			// TC-758-25: the secret store's two leaves, minted under the store
			// CA with the specs rasputin-api's wireSecretStore registers
			// (geekdojo/geekdojo-brain#758).
			name:     "secret store leaves",
			seedDirs: []string{"tls", "tls/openbao-server", "tls/openbao-client"},
			write: func(t *testing.T, d string) {
				ca, err := tlsca.Ensure(tlsca.StoreConfig(), t.TempDir(), "test", tlscatest.Deps())
				if err != nil {
					t.Fatal(err)
				}
				for sub, spec := range map[string]tlsca.LeafSpec{
					"tls/openbao-server": {Usage: tlsca.UsageServer, CommonName: "rasputin secret store", IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}},
					"tls/openbao-client": {Usage: tlsca.UsageClient, CommonName: "rasputin-api"},
				} {
					if _, err := ca.MintLeafToDisk(filepath.Join(d, sub), spec); err != nil {
						t.Fatal(err)
					}
				}
			},
			want: []want{
				{"tls/openbao-server", dirMode},
				{"tls/openbao-server/leaf.key", secretMode},
				{"tls/openbao-server/leaf.pem", publicMode},
				{"tls/openbao-client", dirMode},
				{"tls/openbao-client/leaf.key", secretMode},
				{"tls/openbao-client/leaf.pem", publicMode},
			},
		},
		{
			name:     "app leaf",
			seedDirs: []string{"tls", "tls/apps", "tls/apps/web"},
			write: func(t *testing.T, d string) {
				cert, key, err := meshCA(t).MintLeaf(tlsca.LeafSpec{Usage: tlsca.UsageServer, CommonName: "web", DNSNames: []string{"web"}})
				if err != nil {
					t.Fatal(err)
				}
				if err := mesh.CommitAppLeaf(filepath.Join(d, "tls/apps/web"), cert, key); err != nil {
					t.Fatal(err)
				}
			},
			want: []want{{"tls/apps/web", dirMode}, {"tls/apps/web/leaf.key", secretMode}},
		},
		{
			// The RADIUS bridge key (geekdojo/geekdojo-brain#1043): the key
			// FreeRADIUS presents to the api's node listener. The directory is
			// the composition root's (radius_wiring.go). Besides the modes, the
			// key file must be a regular file, not a symlink, owned by the
			// api's own user.
			name:     "RADIUS bridge key",
			seedDirs: []string{"tls", "tls/radius-bridge"},
			write: func(t *testing.T, d string) {
				k, err := radius.EnsureBridgeKey(filepath.Join(d, "tls/radius-bridge"), rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				k.Key.Destroy()
				p := filepath.Join(d, "tls/radius-bridge/key.pem")
				info, err := os.Lstat(p)
				if err != nil {
					t.Fatal(err)
				}
				if !info.Mode().IsRegular() {
					t.Errorf("%s: mode %v, want a regular file, not a symlink", p, info.Mode())
				}
				if perm := info.Mode().Perm(); perm&0o077 != 0 {
					t.Errorf("%s: mode %#o, want 0600 or tighter", p, perm)
				}
				st, ok := info.Sys().(*syscall.Stat_t)
				if !ok || int(st.Uid) != os.Getuid() {
					t.Errorf("%s: owner %v, want the api's own uid %d", p, info.Sys(), os.Getuid())
				}
			},
			want: []want{
				{"tls/radius-bridge", dirMode},
				{"tls/radius-bridge/key.pem", secretMode},
				{"tls/radius-bridge/cert.pem", publicMode}, // the key's self-signed wrapper: public
			},
		},
		{
			name:     "mock mesh state (pre-auth keys)",
			seedDirs: []string{"mesh"},
			write: func(t *testing.T, d string) {
				if _, err := mesh.NewMockClient(filepath.Join(d, "mesh")); err != nil {
					t.Fatal(err)
				}
			},
			want: []want{{"mesh", dirMode}, {"mesh/headscale.json", secretMode}},
		},
		{
			name:      "database, WAL and SHM",
			seedFiles: []string{"rasputin.db", "rasputin.db-wal", "rasputin.db-shm"},
			write: func(t *testing.T, d string) {
				p := filepath.Join(d, "rasputin.db")
				// A leftover -wal/-shm pair from an older api is garbage to
				// SQLite unless it matches the database; drop the seeded bytes
				// but keep the files and their loose mode.
				for _, s := range []string{"", "-wal", "-shm"} {
					if _, err := os.Stat(p + s); err == nil {
						if err := os.Truncate(p+s, 0); err != nil {
							t.Fatal(err)
						}
					}
				}
				db, err := dbutil.Open(context.Background(), p, `CREATE TABLE IF NOT EXISTS t (x TEXT)`, "test")
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = db.Close() })
				if _, err := db.Exec(`INSERT INTO t VALUES ('secret')`); err != nil {
					t.Fatal(err)
				}
			},
			// Asserted while the handle is open: -wal and -shm exist only then.
			want: []want{
				{"rasputin.db", secretMode},
				{"rasputin.db-wal", secretMode},
				{"rasputin.db-shm", secretMode},
			},
		},
		{
			name:     "database snapshot for a backup",
			seedDirs: []string{"staging"},
			write: func(t *testing.T, d string) {
				db, err := dbutil.Open(context.Background(), filepath.Join(t.TempDir(), "live.db"), `CREATE TABLE IF NOT EXISTS t (x TEXT)`, "test")
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = db.Close() }()
				if _, err := db.Exec(`INSERT INTO t VALUES ('secret')`); err != nil {
					t.Fatal(err)
				}
				if err := storage.EnsureStagingDir(filepath.Join(d, "staging")); err != nil {
					t.Fatal(err)
				}
				if _, err := storage.SnapshotDB(context.Background(), db, filepath.Join(d, "staging", "snap.db")); err != nil {
					t.Fatal(err)
				}
			},
			want: []want{{"staging/snap.db", secretMode}},
		},
	}
}

func TestAtRestModes(t *testing.T) {
	old := syscall.Umask(0)
	defer syscall.Umask(old)

	for _, r := range rows() {
		for _, existing := range []bool{false, true} {
			name := r.name + "/fresh"
			if existing {
				name = r.name + "/existing install"
			}
			t.Run(name, func(t *testing.T) {
				d := t.TempDir()
				if existing {
					for _, sd := range r.seedDirs {
						if err := os.MkdirAll(filepath.Join(d, sd), 0o755); err != nil {
							t.Fatal(err)
						}
						if err := os.Chmod(filepath.Join(d, sd), 0o755); err != nil {
							t.Fatal(err)
						}
					}
					for _, sf := range r.seedFiles {
						p := filepath.Join(d, sf)
						if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
							t.Fatal(err)
						}
						if err := os.WriteFile(p, []byte("left by an older api"), 0o644); err != nil {
							t.Fatal(err)
						}
					}
				}
				r.write(t, d)
				for _, w := range r.want {
					info, err := os.Lstat(filepath.Join(d, w.rel))
					if err != nil {
						t.Fatalf("%s: %v", w.rel, err)
					}
					if got := info.Mode().Perm(); got != w.mode {
						t.Errorf("%s: mode %#o, want %#o", w.rel, got, w.mode)
					}
				}
			})
		}
	}
}

func openBusStore(t *testing.T, dataDir string) *busauth.Store {
	t.Helper()
	st, err := busauth.OpenStore(context.Background(), filepath.Join(dataDir, "rasputin.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func meshCA(t *testing.T) *tlsca.CA {
	t.Helper()
	ca, err := tlsca.Ensure(tlsca.ControlplaneConfig(), t.TempDir(), "test", tlscatest.Deps())
	if err != nil {
		t.Fatal(err)
	}
	return ca
}
