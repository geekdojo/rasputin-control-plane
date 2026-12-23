package signingkey

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"
)

// reimportRig is the rig after a rotation recorded devices A and B.
func reimportRig(t *testing.T) *rig {
	t.Helper()
	r := newRig(t)
	r.kc.clients = []fclient{{ClientID: "https://a.example/saml", Name: "A", Protocol: "saml"}, {ClientID: "https://b.example/saml", Name: "B", Protocol: "saml"}}
	r.settings.m[RecordKey] = record{Kid: r.ours.Kid, CertSHA256: r.ours.CertSHA256, Reimport: []string{"https://a.example/saml", "https://b.example/saml"}}.encode()
	r.check(t)
	if !r.alerted() {
		t.Fatal("the alert is not raised with devices to update")
	}
	return r
}

// TC-1032-15: each acknowledgement drops its device; the last clears the
// alert with no converge between; an unlisted id writes nothing; an absent
// or malformed record fails with its sentence and an ERROR; a key that is
// not the recorded one keeps the alert; the ack holds the realm lock.
func TestAcknowledge_TC1032_15(t *testing.T) {
	r := reimportRig(t)
	if got, err := r.k.Reimport(t.Context()); err != nil || len(got) != 2 || got[0].Name != "A" {
		t.Fatalf("Reimport = %v, %v", got, err)
	}
	if err := r.k.AcknowledgeJob(t.Context(), "j1", "https://a.example/saml"); err != nil {
		t.Fatal(err)
	}
	if got := r.record(t).Reimport; !slices.Equal(got, []string{"https://b.example/saml"}) || !r.alerted() {
		t.Errorf("after A: reimport %v alerted %v", got, r.alerted())
	}
	if err := r.k.AcknowledgeJob(t.Context(), "j2", "https://b.example/saml"); err != nil {
		t.Fatal(err)
	}
	if got := r.record(t).Reimport; len(got) != 0 || r.alerted() {
		t.Errorf("after B: reimport %v alerted %v", got, r.alerted())
	}
	recs := r.rec.Matching(slog.LevelInfo, "A device imported the new signing certificate.")
	if len(recs) != 2 || !strings.Contains(r.rec.Text(), "remaining=0") {
		t.Errorf("records:\n%s", r.rec.Text())
	}
	sets := r.settings.sets
	if err := r.k.AcknowledgeJob(t.Context(), "j3", "https://c.example/saml"); err != nil || r.settings.sets != sets {
		t.Errorf("an unlisted id: err %v, %d writes", err, r.settings.sets-sets)
	}

	for name, v := range map[string]string{"absent": "", "malformed": "{"} {
		r := reimportRig(t)
		r.settings.m[RecordKey] = v
		sets := r.settings.sets
		err := r.k.AcknowledgeJob(t.Context(), "j", "https://a.example/saml")
		if err == nil || err.Error() != "The signing key's record can't be read, so nothing was changed." || r.settings.sets != sets {
			t.Errorf("%s: %v, %d writes", name, err, r.settings.sets-sets)
		}
		if len(r.rec.AtLevel(slog.LevelError)) != 1 {
			t.Errorf("%s: records\n%s", name, r.rec.Text())
		}
	}

	r = reimportRig(t)
	r.kc.comp(ComponentName).cfg["kid"] = []string{"other-kid"}
	for _, id := range []string{"https://a.example/saml", "https://b.example/saml"} {
		if err := r.k.AcknowledgeJob(t.Context(), "j", id); err != nil {
			t.Fatal(err)
		}
	}
	if !r.alerted() {
		t.Error("the alert cleared while the active key is not the recorded one")
	}

	r = reimportRig(t)
	r.kc.lock = r.lock
	r.lock.Lock()
	done := make(chan error, 1)
	go func() { done <- r.k.AcknowledgeJob(t.Context(), "j", "https://a.example/saml") }()
	select {
	case err := <-done:
		t.Fatalf("the ack ran while the realm lock was held: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	r.lock.Unlock()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the ack never ran once the realm lock was free")
	}
	if r.kc.unlocked != 0 {
		t.Errorf("%d Admin calls outside the realm lock", r.kc.unlocked)
	}
}

// TC-1032-33 (the keeper's half; R119): the certificate is the recorded key's
// public certificate as PEM CERTIFICATE blocks, never a private key, and
// ErrKeyNotRecorded whenever the check would not pass.
func TestCertificate_TC1032_33(t *testing.T) {
	r := newRig(t)
	pemBody, err := r.k.Certificate(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	rest, n := pemBody, 0
	for {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		n++
		if blk.Type != "CERTIFICATE" {
			t.Errorf("block type %s", blk.Type)
		}
		if _, err := x509.ParseCertificate(blk.Bytes); err != nil {
			t.Errorf("block %d: %v", n, err)
		}
		if n == 1 {
			sum := sha256.Sum256(blk.Bytes)
			if hex.EncodeToString(sum[:]) != r.ours.CertSHA256 {
				t.Error("the first block is not the recorded certificate")
			}
		}
	}
	if n == 0 || len(bytes.TrimSpace(rest)) != 0 {
		t.Fatalf("%d blocks, %d trailing bytes", n, len(rest))
	}
	if bytes.Contains(pemBody, []byte("PRIVATE KEY")) || bytes.Contains(pemBody, r.ours.Key.Reveal()) {
		t.Error("the body holds private key material")
	}
	for _, c := range r.kc.calls {
		if strings.Contains(c.path, "/components/") {
			t.Errorf("a component was read for the certificate: %s", c.path)
		}
	}

	cases := map[string]func(r *rig){
		"record absent":    func(r *rig) { r.settings.m[RecordKey] = "" },
		"record malformed": func(r *rig) { r.settings.m[RecordKey] = "{" },
		"kid differs":      func(r *rig) { r.kc.comp(ComponentName).cfg["kid"] = []string{"other"} },
		"hash differs": func(r *rig) {
			r.settings.m[RecordKey] = record{Kid: r.ours.Kid, CertSHA256: strings.Repeat("0", 64)}.encode()
		},
		"not active": func(r *rig) { r.kc.comp(ComponentName).cfg["active"] = []string{"false"} },
		"two enabled": func(r *rig) {
			r.kc.comps = append(r.kc.comps, signingComp("k-two", "second", ProviderID, mint(t)))
		},
		"fallback present": func(r *rig) {
			r.kc.comps = append(r.kc.comps, &fcomp{id: "k-fb", name: "fallback-RS256", providerID: "rsa-generated", cfg: map[string][]string{"enabled": {"false"}}})
		},
	}
	for name, change := range cases {
		r := newRig(t)
		change(r)
		if b, err := r.k.Certificate(t.Context()); !errors.Is(err, ErrKeyNotRecorded) || b != nil {
			t.Errorf("%s: %d bytes, %v; want ErrKeyNotRecorded", name, len(b), err)
		}
	}
	r = newRig(t)
	r.kc.fail[httpGet+base+"/keys"] = errors.New("unreachable")
	if b, err := r.k.Certificate(t.Context()); !errors.Is(err, ErrKeyNotRecorded) || b != nil {
		t.Errorf("the realm unreadable: %v, want ErrKeyNotRecorded", err)
	}
}

const httpGet = "GET "
