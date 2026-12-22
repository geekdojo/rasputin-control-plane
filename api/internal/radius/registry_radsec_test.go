package radius

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/x509"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/tlsca"
	"github.com/geekdojo/rasputin-control-plane/api/internal/tlsca/tlscatest"
	"github.com/geekdojo/rasputin-control-plane/secret"
	pkcs12 "software.sslmate.com/src/go-pkcs12"
)

// regImportPw is the rig's synthetic import password.
const regImportPw = "imp-SENTINEL-1045"

// radsecInput is a valid RadSec add at addr.
func radsecInput(name, addr, pw string) DeviceInput {
	return DeviceInput{Name: name, Address: addr, Uses: Uses{Access: true}, Transport: string(TransportRadSec),
		ImportPassword: secret.New([]byte(pw))}
}

// networkCA makes the rig's network-access CA, as radius.enable does.
func (r *regRig) networkCA() *tlsca.CA {
	r.t.Helper()
	ca, err := tlsca.Ensure(tlsca.NetworkAccessConfig(), r.trustDir, "home1", tlscatest.Deps())
	if err != nil {
		r.t.Fatal(err)
	}
	return ca
}

// pbes2OID is PBES2's DER object identifier, 1.2.840.113549.1.5.13: the
// Modern2023 encoding's key and certificate bags.
var pbes2OID = []byte{0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0d}

// TC-1045-21 (F-1045-01): the RadSec add's gear certificate and its
// one-time encrypted file.
func TestRegistry_RadSecGearFile_TC1045_21(t *testing.T) {
	r := newRegRig(t)
	ca := r.networkCA()
	if _, err := r.reg.CheckAdd(t.Context(), regAdmin, radsecInput("ap", "192.168.1.30", "short7!")); refusal(err) != sentenceImportPassword {
		t.Errorf("a 7-character import password = %v, want %q", err, sentenceImportPassword)
	}
	j := r.add(radsecInput("ap", "192.168.1.30", regImportPw))
	id := r.deviceID(j)
	if got := r.sec.callLog(); slices.ContainsFunc(got, func(c string) bool { return strings.HasPrefix(c, "create") }) {
		t.Errorf("a RadSec add wrote a store entry: %v", got)
	}
	if row := r.rows()[id]; row.Transport != TransportRadSec || row.Address.String() != "192.168.1.30/32" {
		t.Errorf("row %+v", row)
	}
	other := person("someone-else", "admin")
	otherSession := regAdmin.Session
	otherSession.SID = "sid-other"
	if _, ok := r.reg.TakeDownload(j.ID, other.Sub, regAdmin.Session); ok {
		t.Error("another account fetched the file")
	}
	if _, ok := r.reg.TakeDownload(j.ID, regAdmin.Sub, otherSession); ok {
		t.Error("another session fetched the file")
	}
	f, ok := r.reg.TakeDownload(j.ID, regAdmin.Sub, regAdmin.Session)
	if !ok {
		t.Fatal("the owner's session got no file")
	}
	if _, again := r.reg.TakeDownload(j.ID, regAdmin.Sub, regAdmin.Session); again {
		t.Error("a second fetch got the file")
	}
	if f.FileName != "rasputin-radsec-"+id+".p12" || f.ContentType != "application/x-pkcs12" {
		t.Errorf("file %q %q", f.FileName, f.ContentType)
	}
	if _, _, _, err := pkcs12.DecodeChain(f.Body, "wrong-password"); err == nil {
		t.Error("the file decoded with a wrong password")
	}
	key, leaf, cas, err := pkcs12.DecodeChain(f.Body, regImportPw)
	if err != nil {
		t.Fatal(err)
	}
	if leaf.Subject.CommonName != "nas."+id || !slices.Equal(leaf.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}) ||
		!leaf.NotAfter.Equal(ca.Cert.NotAfter) || leaf.CheckSignatureFrom(ca.Cert) != nil {
		t.Errorf("leaf CN %q EKU %v NotAfter %v (CA %v), signed by the CA: %v", leaf.Subject.CommonName, leaf.ExtKeyUsage,
			leaf.NotAfter, ca.Cert.NotAfter, leaf.CheckSignatureFrom(ca.Cert))
	}
	if len(cas) != 1 || !cas[0].Equal(r.cp.Cert) {
		t.Errorf("the file's CA certificates: %d, want the controlplane CA alone", len(cas))
	}
	ek, ok := key.(*ecdsa.PrivateKey)
	if !ok || !ek.PublicKey.Equal(leaf.PublicKey) {
		t.Fatalf("the file's key %T does not match the leaf", key)
	}
	der, err := x509.MarshalPKCS8PrivateKey(ek)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(f.Body, der) || bytes.Contains(f.Body, []byte("PRIVATE KEY")) {
		t.Error("the answered bytes carry the key unencrypted")
	}
	if !bytes.Contains(f.Body, pbes2OID) {
		t.Error("the file is not PBES2-encrypted (deviceP12Encoder, Modern2023)")
	}
	if strings.Contains(r.recordJSON(j.ID), regImportPw) || strings.Contains(r.log.String(), regImportPw) {
		t.Error("the import password is in the job record or a log")
	}
	if r.kids.count() != 1 || r.reg.holds.size() != 0 {
		t.Errorf("children %d, held %d; want one converge and nothing held", r.kids.count(), r.reg.holds.size())
	}
	// A gear certificate never joins Wi-Fi (the decider's gear_cert).
	if _, refusal := ParseCertCN(leaf.Subject.CommonName); refusal != reasonGearCert {
		t.Errorf("ParseCertCN(%s) refusal %q, want gear_cert", leaf.Subject.CommonName, refusal)
	}
}

// TC-1045-36 (F-1045-04): a RadSec add before the network-access CA exists
// is refused at the check, and refused by the job when the CA is gone by
// then: no leaf, no file, no row.
func TestRegistry_RadSecBeforeCA_TC1045_36(t *testing.T) {
	r := newRegRig(t)
	_, err := r.reg.CheckAdd(t.Context(), regAdmin, radsecInput("ap", "192.168.1.30", regImportPw))
	if refusal(err) != sentenceRadSecCA {
		t.Errorf("CheckAdd with no CA = %v, want %q", err, sentenceRadSecCA)
	}
	if js, _ := r.jstore.ListJobsByKind(t.Context(), KindDeviceAdd, 100); len(js) != 0 {
		t.Errorf("%d jobs submitted", len(js))
	}
	r.networkCA()
	pl, err := r.reg.CheckAdd(t.Context(), regAdmin, radsecInput("ap", "192.168.1.30", regImportPw))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(r.trustDir); err != nil {
		t.Fatal(err)
	}
	j, err := r.reg.Submit(t.Context(), regAdmin, KindDeviceAdd, pl)
	if err != nil {
		t.Fatal(err)
	}
	if j = r.wait(j.ID); j.Status != jobs.StatusFailed || j.Error != sentenceRadSecCA {
		t.Errorf("the job: %s %q, want failed with %q", j.Status, j.Error, sentenceRadSecCA)
	}
	logs := r.log.String()
	if strings.Count(logs, "radius.job.failed") != 1 || !strings.Contains(logs, "level=WARN") || !strings.Contains(logs, "cause=ca") {
		t.Errorf("no one WARN radius.job.failed with cause ca: %s", logs)
	}
	if _, ok := r.reg.TakeDownload(j.ID, regAdmin.Sub, regAdmin.Session); ok || len(r.rows()) != 0 || r.kids.count() != 0 {
		t.Errorf("after the refusal: a file %v, rows %v, converges %d", ok, r.rows(), r.kids.count())
	}
}
