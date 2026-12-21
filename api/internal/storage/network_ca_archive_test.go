package storage

import (
	"archive/tar"
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/tlsca"
	"github.com/geekdojo/rasputin-control-plane/proto"
)

// assembleTrust assembles an archive over trustDir and returns its manifest
// paths and its tar members' bytes.
func assembleTrust(t *testing.T, trustDir string) (map[string]bool, map[string][]byte) {
	t.Helper()
	dir := t.TempDir()
	if err := os.MkdirAll(trustDir, 0o700); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filepath.Join(trustDir, tlsca.ControlplaneKeyFile), "CONTROLPLANE-CA-KEY")
	writeTestFile(t, filepath.Join(trustDir, tlsca.ControlplaneCertFile), "CONTROLPLANE-CA-CERT")
	snap := filepath.Join(dir, "snap.db")
	writeTestFile(t, snap, "SNAP")
	var buf bytes.Buffer
	m, err := Assemble(&buf, AssembleOptions{
		Sources: IdentitySources{TrustDir: trustDir}, SnapshotPath: snap, GenerationID: "g1", Scope: proto.BackupScopeFull,
	})
	if err != nil {
		t.Fatalf("Assemble: %v", err)
	}
	manifest := map[string]bool{}
	for _, e := range m.Entries {
		manifest[e.Path] = true
	}
	members := map[string][]byte{}
	tr := tar.NewReader(&buf)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(tr)
		if err != nil {
			t.Fatal(err)
		}
		members[hdr.Name] = b
	}
	return manifest, members
}

// TC-1042-17: the network-access CA is backed up and restored both or
// neither, and an archive without it stays valid.
func TestNetworkCA_BackupAndRestore(t *testing.T) {
	trust := filepath.Join(t.TempDir(), "trust")
	if err := os.MkdirAll(trust, 0o700); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filepath.Join(trust, tlsca.NetworkAccessKeyFile), "NETWORK-CA-KEY")
	writeTestFile(t, filepath.Join(trust, tlsca.NetworkAccessCertFile), "NETWORK-CA-CERT")
	manifest, members := assembleTrust(t, trust)
	for _, p := range []string{networkCAKeyArchivePath, networkCACertArchivePath} {
		if !manifest[p] || members[p] == nil {
			t.Errorf("%s: manifest %v, member %v", p, manifest[p], members[p] != nil)
		}
	}

	t.Run("absent", func(t *testing.T) {
		manifest, members := assembleTrust(t, filepath.Join(t.TempDir(), "trust"))
		for _, p := range []string{networkCAKeyArchivePath, networkCACertArchivePath} {
			if manifest[p] || members[p] != nil {
				t.Errorf("%s present with no network CA", p)
			}
		}
	})

	t.Run("restore puts both back", func(t *testing.T) {
		dataDir := t.TempDir()
		staged := map[string]string{
			networkCAKeyArchivePath:  string(members[networkCAKeyArchivePath]),
			networkCACertArchivePath: string(members[networkCACertArchivePath]),
		}
		stagePending(t, dataDir, staged, []string{networkCAKeyArchivePath, networkCACertArchivePath})
		if _, applied, err := ApplyPendingRestore(RestoreLayout{DataDir: dataDir}); err != nil || !applied {
			t.Fatalf("ApplyPendingRestore: applied=%v err=%v", applied, err)
		}
		if got := readString(t, filepath.Join(dataDir, "trust", tlsca.NetworkAccessKeyFile)); got != "NETWORK-CA-KEY" {
			t.Errorf("key = %q", got)
		}
		if got := readString(t, filepath.Join(dataDir, "trust", tlsca.NetworkAccessCertFile)); got != "NETWORK-CA-CERT" {
			t.Errorf("cert = %q", got)
		}
	})

	t.Run("one half is refused", func(t *testing.T) {
		dataDir := t.TempDir()
		staged := map[string]string{networkCAKeyArchivePath: "NETWORK-CA-KEY"}
		stagePending(t, dataDir, staged, []string{networkCAKeyArchivePath})
		_, applied, err := ApplyPendingRestore(RestoreLayout{DataDir: dataDir})
		if applied || !errors.Is(err, ErrRestoreApplyFailed) || !strings.Contains(err.Error(), "network-access CA") {
			t.Fatalf("apply = %v, %v; want a refusal naming the network-access CA", applied, err)
		}
		for _, f := range []string{tlsca.NetworkAccessKeyFile, tlsca.NetworkAccessCertFile} {
			if _, err := os.Stat(filepath.Join(dataDir, "trust", f)); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("%s written: %v", f, err)
			}
		}
		assertRefusedWithNoResidue(t, dataDir, staged)
	})

	t.Run("neither restores, and keeps none", func(t *testing.T) {
		dataDir := t.TempDir()
		stagePending(t, dataDir, map[string]string{"rasputin.db": "DB"}, []string{"rasputin.db"})
		if _, applied, err := ApplyPendingRestore(RestoreLayout{DataDir: dataDir}); err != nil || !applied {
			t.Fatalf("ApplyPendingRestore: applied=%v err=%v", applied, err)
		}
		if _, err := os.Stat(filepath.Join(dataDir, "trust", tlsca.NetworkAccessCertFile)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("a network CA appeared: %v", err)
		}
	})
}
