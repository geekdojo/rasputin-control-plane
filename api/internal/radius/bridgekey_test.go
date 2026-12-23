package radius

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/proto"
)

// TC-1043-25: the bridge key is an ECDSA P-256 key at mode 0600, kept
// across calls, whose SPKI hash is the wrapper's; a corrupt key is an error
// and is never replaced.
func TestEnsureBridgeKey_TC1043_25(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "radius-bridge")
	a, err := EnsureBridgeKey(dir, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Key.Destroy()
	block, _ := pem.Decode(a.Key.Reveal())
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	ec, ok := k.(*ecdsa.PrivateKey)
	if !ok || ec.Curve != elliptic.P256() {
		t.Fatalf("the key is %T, want ECDSA P-256", k)
	}
	info, err := os.Stat(filepath.Join(dir, bridgeKeyFile))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("key file mode = %v, %v; want 0600", info.Mode().Perm(), err)
	}
	cblock, _ := pem.Decode(a.CertPEM)
	cert, err := x509.ParseCertificate(cblock.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if a.SPKI != proto.NodeKeySPKIHashForDER(cert.RawSubjectPublicKeyInfo) {
		t.Error("the SPKI is not the wrapper's")
	}
	if !slices.Contains(cert.ExtKeyUsage, x509.ExtKeyUsageClientAuth) {
		t.Error("the wrapper is not for client auth")
	}
	b, err := EnsureBridgeKey(dir, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Key.Destroy()
	if b.SPKI != a.SPKI || string(b.CertPEM) != string(a.CertPEM) {
		t.Error("a second call made a new key or wrapper")
	}
	// A wrapper that went missing is made again over the same key.
	if err := os.Remove(filepath.Join(dir, bridgeCertFile)); err != nil {
		t.Fatal(err)
	}
	c, err := EnsureBridgeKey(dir, rand.Reader)
	if err != nil || c.SPKI != a.SPKI {
		t.Errorf("after the wrapper went: %v, SPKI kept %v", err, c.SPKI == a.SPKI)
	}
	c.Key.Destroy()
	// A corrupt key.
	keyPath := filepath.Join(dir, bridgeKeyFile)
	if err := os.WriteFile(keyPath, []byte("not a key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := EnsureBridgeKey(dir, rand.Reader); err == nil {
		t.Fatal("a corrupt key was accepted")
	} else if strings.Contains(err.Error(), "not a key") {
		t.Error("the error carries the file's content")
	}
	if got, _ := os.ReadFile(keyPath); string(got) != "not a key" {
		t.Error("the corrupt key was replaced")
	}
}

// TC-1043-26: converge ensures and registers the key before it renders;
// a registration that fails is failed/bridge with the crit alert's text.
func TestConverge_RegistersTheBridgeKey_TC1043_26(t *testing.T) {
	ctx := testCtx(t)
	r := newRig(t)
	r.enable()
	var order []string
	r.register = func(_ context.Context, spki string) error {
		order = append(order, "register")
		if _, err := os.Stat(filepath.Join(r.runDir)); err == nil {
			if g := r.generations(); len(g) != 0 {
				t.Errorf("a generation %v was rendered before the key was registered", g)
			}
		}
		return nil
	}
	if err := r.conv.Converge(ctx); err != nil {
		t.Fatal(err)
	}
	if len(r.registered) != 1 || len(order) != 1 {
		t.Fatalf("registered %v, want one SPKI", r.registered)
	}
	key, err := EnsureBridgeKey(filepath.Join(filepath.Dir(r.leafDir), "radius-bridge"), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key.Key.Destroy()
	if r.registered[0] != key.SPKI {
		t.Error("the registered SPKI is not the bridge key's")
	}
	for _, name := range []string{"tls/bridge.pem", "tls/bridge.key", "tls/controlplane-ca.pem", "mods/rest"} {
		if _, err := os.Stat(filepath.Join(r.runDir, r.state().Hash[:16], name)); err != nil {
			t.Errorf("the generation has no %s: %v", name, err)
		}
	}

	r2 := newRig(t)
	r2.enable()
	r2.register = func(context.Context, string) error { return errors.New("radius: no self node id") }
	if err := r2.conv.Converge(ctx); err == nil {
		t.Fatal("Converge succeeded")
	}
	st := r2.state()
	if st.Outcome != OutcomeFailed || st.Reason != reasonBridge {
		t.Errorf("state = %+v, want failed/bridge", st)
	}
	if slices.Contains(r2.docker.Calls(), "run") {
		t.Error("a container ran without a registered key")
	}
	a := r2.conv.Alerts(ctx, t0)
	if len(a) != 1 || a[0].Severity != proto.AlertCrit ||
		a[0].Detail != "RADIUS couldn't register its key with the control plane. To try again, turn Enable RADIUS off and on again in Accounts → SIGN-IN POLICY." {
		t.Errorf("alerts = %+v", a)
	}
}

// An api with no node listener: every converge is refused, with its alert,
// and nothing runs.
func TestConverge_NoNodeListener(t *testing.T) {
	ctx := testCtx(t)
	r := newRig(t)
	r.noListener = true
	r.build()
	r.enable()
	if err := r.conv.Converge(ctx); err == nil {
		t.Fatal("Converge succeeded")
	}
	if st := r.state(); st.Outcome != OutcomeRefused || st.Reason != reasonNoNodeListener {
		t.Errorf("state = %+v, want refused/no_node_listener", st)
	}
	if len(r.docker.Calls()) != 0 || len(r.registered) != 0 {
		t.Errorf("calls %v, registered %v; want none", r.docker.Calls(), r.registered)
	}
	if a := r.conv.Alerts(ctx, t0); len(a) != 1 || a[0].Detail != reasonDetails[reasonNoNodeListener] {
		t.Errorf("alerts = %+v", a)
	}
}
