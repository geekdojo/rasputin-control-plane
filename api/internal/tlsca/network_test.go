package tlsca

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// The network-access CA (geekdojo/geekdojo-brain#1042): its config, Load's
// refusals, and the sweep's ErrLeafNotWanted.

// TC-1042-15: NetworkAccessConfig is client-only, lives 10 years, and keeps
// network-ca.{pem,key}; a server leaf is refused.
func TestNetworkAccessConfig(t *testing.T) {
	cfg := NetworkAccessConfig()
	if cfg.Name != "network-access" || cfg.CertFile != "network-ca.pem" || cfg.KeyFile != "network-ca.key" {
		t.Errorf("config = %+v", cfg)
	}
	if !slices.Equal(cfg.Usages, []Usage{UsageClient}) {
		t.Errorf("usages = %v, want client only", cfg.Usages)
	}
	if cfg.Lifetime != 10*365*24*time.Hour {
		t.Errorf("lifetime = %v, want 10 years", cfg.Lifetime)
	}
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	d := testDeps()
	d.Now = func() time.Time { return now }
	ca := mustEnsure(t, cfg, t.TempDir(), d)
	if ca.Cert.Subject.CommonName != "Rasputin Network Access CA (test-install)" {
		t.Errorf("subject = %q", ca.Cert.Subject.CommonName)
	}
	if !ca.Cert.NotAfter.Equal(now.Add(cfg.Lifetime)) {
		t.Errorf("NotAfter = %v, want now+10y", ca.Cert.NotAfter)
	}
	if _, _, err := ca.MintLeaf(serverSpec("radius.local")); err == nil || !strings.Contains(err.Error(), "does not issue server leaves") {
		t.Errorf("MintLeaf(server) = %v, want refused", err)
	}
	if _, key, err := ca.MintLeaf(clientSpec("device-1")); err != nil {
		t.Errorf("MintLeaf(client) = %v", err)
	} else {
		key.Destroy()
	}
}

// TC-1042-15: Load of an absent CA is ErrCAAbsent and writes nothing; half a
// CA is refused; an existing CA loads the same certificate.
func TestLoad(t *testing.T) {
	cfg := NetworkAccessConfig()
	t.Run("absent", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "trust")
		if _, err := Load(cfg, dir, testDeps()); !errors.Is(err, ErrCAAbsent) {
			t.Fatalf("Load = %v, want ErrCAAbsent", err)
		}
		if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("Load created the trust dir: %v", err)
		}
		existing := t.TempDir()
		before := dirState(t, existing)
		if _, err := Load(cfg, existing, testDeps()); !errors.Is(err, ErrCAAbsent) {
			t.Fatalf("Load = %v, want ErrCAAbsent", err)
		}
		if !sameState(before, dirState(t, existing)) {
			t.Error("Load wrote into the trust dir")
		}
	})
	for _, keep := range []string{NetworkAccessCertFile, NetworkAccessKeyFile} {
		t.Run("half: only "+keep, func(t *testing.T) {
			dir := t.TempDir()
			mustEnsure(t, cfg, dir, testDeps())
			for _, f := range []string{NetworkAccessCertFile, NetworkAccessKeyFile} {
				if f != keep {
					if err := os.Remove(filepath.Join(dir, f)); err != nil {
						t.Fatal(err)
					}
				}
			}
			before := dirState(t, dir)
			_, err := Load(cfg, dir, testDeps())
			if err == nil || errors.Is(err, ErrCAAbsent) || !strings.Contains(err.Error(), "partial CA state") {
				t.Errorf("Load = %v, want the partial state refused", err)
			}
			if !sameState(before, dirState(t, dir)) {
				t.Error("Load wrote into the trust dir")
			}
		})
	}
	t.Run("existing", func(t *testing.T) {
		dir := t.TempDir()
		created := mustEnsure(t, cfg, dir, testDeps())
		before := dirState(t, dir)
		loaded, err := Load(cfg, dir, testDeps())
		if err != nil {
			t.Fatalf("Load = %v", err)
		}
		if !loaded.Cert.Equal(created.Cert) {
			t.Error("Load returned another certificate")
		}
		if !sameState(before, dirState(t, dir)) {
			t.Error("Load wrote into the trust dir")
		}
		if _, key, err := loaded.MintLeaf(clientSpec("device-1")); err != nil {
			t.Errorf("a loaded CA cannot mint: %v", err)
		} else {
			key.Destroy()
		}
	})
	t.Run("deps refused", func(t *testing.T) {
		if _, err := Load(cfg, t.TempDir(), Deps{}); err == nil {
			t.Error("Load with no Deps succeeded")
		}
		if _, err := Load(cfg, "", testDeps()); err == nil {
			t.Error("Load with no dir succeeded")
		}
		if _, err := Load(Config{}, t.TempDir(), testDeps()); err == nil {
			t.Error("Load with an empty config succeeded")
		}
	})
}

// TC-1042-15: a consumer whose Spec says ErrLeafNotWanted is counted neither
// failed nor renewed, logs nothing, and the others are still swept.
func TestLeafSweep_NotWantedIsSkippedSilently(t *testing.T) {
	ca := sweepTestCA(t)
	s := NewLeafSweeper(ca)
	offDir := t.TempDir()
	for _, c := range []LeafConsumer{
		{Name: "a-off", Dir: offDir, Spec: func() (LeafSpec, error) { return LeafSpec{}, ErrLeafNotWanted }},
		{Name: "b-on", Dir: t.TempDir(), Spec: func() (LeafSpec, error) {
			return LeafSpec{Usage: UsageServer, CommonName: "on.local", DNSNames: []string{"on.local"}}, nil
		}},
	} {
		if err := s.Register(c); err != nil {
			t.Fatal(err)
		}
	}
	var lines []string
	rep := s.Sweep(context.Background(), func(_, msg string) { lines = append(lines, msg) })
	if slices.Contains(rep.Failed, "a-off") || slices.Contains(rep.Renewed, "a-off") {
		t.Errorf("report = %+v, want a-off neither failed nor renewed", rep)
	}
	if !slices.Equal(rep.Renewed, []string{"b-on"}) {
		t.Errorf("renewed = %v, want [b-on]", rep.Renewed)
	}
	for _, l := range lines {
		if strings.Contains(l, "a-off") {
			t.Errorf("the sweep logged %q for a consumer that wants no leaf", l)
		}
	}
	if st := dirState(t, offDir); len(st) != 0 {
		t.Errorf("the sweep wrote %v for a consumer that wants no leaf", st)
	}
}
