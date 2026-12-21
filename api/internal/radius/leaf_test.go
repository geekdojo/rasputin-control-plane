package radius

import (
	"context"
	"crypto/x509"
	"errors"
	"path/filepath"
	"slices"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/tlsca"
	"github.com/geekdojo/rasputin-control-plane/api/internal/tlsca/tlscatest"
)

// TC-1042-14: the server leaf, and its sweep consumer.
func TestServerLeaf(t *testing.T) {
	cp := tlscatest.Controlplane(t, "")
	spec := ServerLeafSpec("home1")
	if spec.Usage != tlsca.UsageServer || spec.CommonName != "radius.home1.internal" ||
		!slices.Equal(spec.DNSNames, []string{"radius.home1.internal"}) || len(spec.IPAddresses) != 0 || !spec.ExactDNSNames {
		t.Errorf("spec = %+v", spec)
	}
	dir := filepath.Join(t.TempDir(), "radius")
	paths, err := cp.MintLeafToDisk(dir, cp.Fit(spec))
	if err != nil {
		t.Fatal(err)
	}
	c := readCert(t, paths.CertPath)
	if !slices.Equal(c.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}) || !slices.Equal(c.DNSNames, []string{"radius.home1.internal"}) || len(c.IPAddresses) != 0 {
		t.Errorf("leaf EKU %v, DNS %v, IPs %v", c.ExtKeyUsage, c.DNSNames, c.IPAddresses)
	}

	store := newStoreForTest(t)
	submitted := 0
	lc := LeafConsumer(store, cp, dir, "home1", func(context.Context) error { submitted++; return nil })
	if lc.Name != "radius" || lc.Dir != dir {
		t.Errorf("consumer %s %s", lc.Name, lc.Dir)
	}
	if _, err := lc.Spec(); !errors.Is(err, tlsca.ErrLeafNotWanted) {
		t.Errorf("disabled Spec err = %v", err)
	}
	if err := store.SetEnabled(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	if got, err := lc.Spec(); err != nil || got.CommonName != "radius.home1.internal" {
		t.Errorf("enabled Spec = %+v, %v", got, err)
	}
	if err := lc.Reload(context.Background(), paths); err != nil || submitted != 1 {
		t.Errorf("Reload = %v, submitted %d", err, submitted)
	}
}
