package radius

import (
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"regexp"
	"strings"
	"testing"

	pkcs12 "software.sslmate.com/src/go-pkcs12"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

// pwHeld and issueHeld are the values an action holds beside a job.
func pwHeld(pw string) *held { return &held{password: secret.New([]byte(pw))} }

func issueHeld(p Platform, name, importPw string) *held {
	return &held{issue: IssueRequest{Platform: p, Name: name, ImportPassword: secret.New([]byte(importPw))},
		session: person(credAlice).Session}
}

// failedWith asserts j failed with sentence.
func failedWith(t *testing.T, what string, j *jobs.Job, sentence string) {
	t.Helper()
	if j.Status != jobs.StatusFailed || j.Error != sentence {
		t.Errorf("%s: %s %q, want failed %q", what, j.Status, j.Error, sentence)
	}
}

// TC-1044-07: set and issue submitted for one's own account with a hold but
// no fresh mark, as POST /api/jobs would, each fail with the fresh
// sentence; nothing is written and no file is held.
func TestCredentialJobs_NoFreshMark_TC1044_07(t *testing.T) {
	r := newCredRig(t)
	r.enable()
	r.ids.setGrants(credAlice, LevelJoin, LevelGearRead)
	failedWith(t, "set", r.submit(person(credAlice), accounts.KindSetNetworkPassword, ownSpec(credAlice),
		pwHeld("a-valid-network-password"), false), sentenceFresh)
	failedWith(t, "issue", r.submit(person(credAlice), accounts.KindIssueDeviceCertificate, ownSpec(credAlice),
		issueHeld(PlatformLinux, "laptop", "import-pw-1"), false), sentenceFresh)
	if n := r.ids.writeCount(); n != 0 || r.dl.size() != 0 {
		t.Errorf("%d writes, %d files held", n, r.dl.size())
	}
}

// TC-1044-08: a fresh mark with the held values gone, as after a restart,
// fails with the held sentence and writes nothing.
func TestCredentialJobs_HoldLost_TC1044_08(t *testing.T) {
	r := newCredRig(t)
	r.enable()
	r.ids.setGrants(credAlice, LevelJoin, LevelGearRead)
	failedWith(t, "set", r.submit(person(credAlice), accounts.KindSetNetworkPassword, ownSpec(credAlice), nil, true), sentenceHeld)
	failedWith(t, "issue", r.submit(person(credAlice), accounts.KindIssueDeviceCertificate, ownSpec(credAlice), nil, true), sentenceHeld)
	if n := r.ids.writeCount(); n != 0 || r.dl.size() != 0 {
		t.Errorf("%d writes, %d files held", n, r.dl.size())
	}
}

// TC-1044-09: the grant, or RADIUS, gone between the request and the job:
// each job fails with the request's refusal sentence, and nothing is
// written or held.
func TestCredentialJobs_GrantRechecked_TC1044_09(t *testing.T) {
	r := newCredRig(t)
	r.enable()
	r.ids.setGrants(credAlice)
	failedWith(t, "set, no grant", r.submit(person(credAlice), accounts.KindSetNetworkPassword, ownSpec(credAlice),
		pwHeld("a-valid-network-password"), true), sentenceNoGrantForPassword)
	failedWith(t, "issue, no join", r.submit(person(credAlice), accounts.KindIssueDeviceCertificate, ownSpec(credAlice),
		issueHeld(PlatformLinux, "laptop", "import-pw-1"), true), sentenceNoJoin)
	r.ids.setGrants(credAlice, LevelJoin)
	if err := r.store.SetEnabled(t.Context(), false); err != nil {
		t.Fatal(err)
	}
	failedWith(t, "issue, RADIUS off", r.submit(person(credAlice), accounts.KindIssueDeviceCertificate, ownSpec(credAlice),
		issueHeld(PlatformLinux, "laptop", "import-pw-1"), true), sentenceRadiusOff)
	failedWith(t, "set, join with password Wi-Fi off", r.submit(person(credAlice), accounts.KindSetNetworkPassword,
		ownSpec(credAlice), pwHeld("a-valid-network-password"), true), sentencePasswordWiFiOff)
	a := r.ids.get(credAlice)
	if n := r.ids.writeCount(); n != 0 || a.verifier != nil || len(a.devices) != 0 || r.dl.size() != 0 {
		t.Errorf("%d writes, verifier %v, devices %v, %d files", n, a.verifier != nil, a.devices, r.dl.size())
	}
}

// TC-1044-10: the set job writes a verifier ParseVerifier reads and the
// checker matches to P alone, forgets the cleared record, and records
// exactly {"outcome":"set"}, with neither P nor the PHC string in the
// job's record. The verifier's format is TC-1043-30's.
func TestCredentialJobs_SetPassword_TC1044_10(t *testing.T) {
	r := newCredRig(t)
	const pw = "a-valid-network-password"
	r.ids.setGrants(credAlice, LevelGearRead)
	if err := r.store.RecordCleared(t.Context(), credAlice, "alice"); err != nil {
		t.Fatal(err)
	}
	j := r.submit(person(credAlice), accounts.KindSetNetworkPassword, ownSpec(credAlice), pwHeld(pw), true)
	if j.Status != jobs.StatusSucceeded {
		t.Fatalf("set: %s %s", j.Status, j.Error)
	}
	phc := r.ids.get(credAlice).verifier
	v, err := ParseVerifier(secret.New(phc))
	if err != nil {
		t.Fatalf("ParseVerifier: %v", err)
	}
	if !(Argon2Checker{}).Check(v, secret.New([]byte(pw))) || (Argon2Checker{}).Check(v, secret.New([]byte(pw+"x"))) {
		t.Error("the verifier does not match P alone")
	}
	cleared, err := r.store.Cleared(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cleared {
		if c.ID == credAlice {
			t.Error("the cleared record stays")
		}
	}
	steps, err := r.jstore.ListSteps(t.Context(), j.ID)
	if err != nil || string(steps[len(steps)-1].Result) != `{"outcome":"set"}` {
		t.Errorf("result %s, %v", steps[len(steps)-1].Result, err)
	}
	rec := r.recordJSON(j.ID)
	if strings.Contains(rec, pw) || strings.Contains(rec, string(phc)) {
		t.Error("the job's record holds the password or the PHC string")
	}
}

var hex16 = regexp.MustCompile(`^[0-9a-f]{16}$`)

// TC-1044-11 and TC-1044-12 (Linux): the issued leaf, the device record,
// the result, and the file. The leaf is the network-access CA's client
// leaf for <sub>.<deviceId> with the CA's NotAfter; its serial is the
// record's; the record round-trips a name holding ':'. The file decodes
// with the import password alone into the leaf and its key, with no CA
// certificate. TC-1044-13's half here: the job's record holds no file
// bytes.
func TestCredentialJobs_Issue_TC1044_11(t *testing.T) {
	r := newCredRig(t)
	ca := r.enable()
	const name, importPw = "Alice's laptop: work", "import-pw-1"
	j := r.issue(person(credAlice), PlatformLinux, name, importPw)
	if j.Status != jobs.StatusSucceeded {
		t.Fatalf("issue: %s %s", j.Status, j.Error)
	}
	res := r.result(j)
	deviceID := res["deviceId"]
	if len(res) != 2 || res["outcome"] != "issued" || !hex16.MatchString(deviceID) || !ValidDeviceID(deviceID) {
		t.Fatalf("result %v", res)
	}
	devices := r.ids.get(credAlice).devices
	if len(devices) != 1 {
		t.Fatalf("records %v", devices)
	}
	rec, ok := parseDeviceRecord(devices[0])
	parts := strings.SplitN(devices[0], ":", 5)
	if !ok || rec.ID != deviceID || len(parts) != 5 || parts[2] != string(PlatformLinux) || parts[4] != name {
		t.Fatalf("record %q (%+v, %v)", devices[0], rec, ok)
	}
	f, ok := r.dl.Take(j.ID, credAlice, person(credAlice).Session)
	if !ok || f.ContentType != ContentTypePKCS12 || f.FileName != "rasputin-wifi.p12" {
		t.Fatalf("download %+v, %v", f.FileName, ok)
	}
	key, leaf, cas, err := pkcs12.DecodeChain(f.Body, importPw)
	if err != nil {
		t.Fatalf("DecodeChain: %v", err)
	}
	if len(cas) != 0 {
		t.Errorf("the file carries %d CA certificates", len(cas))
	}
	ek, ok := key.(*ecdsa.PrivateKey)
	if !ok || !ek.PublicKey.Equal(leaf.PublicKey) {
		t.Error("the key is not the leaf's")
	}
	cn, reason := ParseCertCN(leaf.Subject.CommonName)
	if reason != "" || cn.Account != credAlice || cn.Device != deviceID || leaf.Subject.CommonName != credAlice+"."+deviceID {
		t.Errorf("CN %q: %+v %s", leaf.Subject.CommonName, cn, reason)
	}
	if err := leaf.CheckSignatureFrom(ca.Cert); err != nil || !leaf.NotAfter.Equal(ca.Cert.NotAfter) {
		t.Errorf("issuer %v, NotAfter %v want %v", err, leaf.NotAfter, ca.Cert.NotAfter)
	}
	if len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth {
		t.Errorf("EKU %v", leaf.ExtKeyUsage)
	}
	if leaf.SerialNumber.Cmp(rec.Serial) != 0 {
		t.Errorf("serial %x, record %x", leaf.SerialNumber, rec.Serial)
	}
	if _, _, _, err := pkcs12.DecodeChain(f.Body, importPw+"x"); err == nil {
		t.Error("a wrong import password decoded the file")
	}
	recJSON := r.recordJSON(j.ID)
	if strings.Contains(recJSON, base64.StdEncoding.EncodeToString(f.Body[:48])) || strings.Contains(recJSON, hex.EncodeToString(f.Body[:48])) ||
		strings.Contains(recJSON, importPw) || strings.Contains(recJSON, name) {
		t.Error("the job's record holds the file, the import password or the device name")
	}
	if logs := r.log.String(); strings.Contains(logs, importPw) || strings.Contains(logs, name) {
		t.Error("a log record holds the import password or the device name")
	}
}

// TC-1044-15: RADIUS on with no network-access CA: the issue job fails with
// the RADIUS-off sentence and cause ca, and writes and holds nothing.
func TestCredentialJobs_CAAbsent_TC1044_15(t *testing.T) {
	r := newCredRig(t)
	if err := r.store.SetEnabled(t.Context(), true); err != nil {
		t.Fatal(err)
	}
	failedWith(t, "issue", r.submit(person(credAlice), accounts.KindIssueDeviceCertificate, ownSpec(credAlice),
		issueHeld(PlatformLinux, "laptop", "import-pw-1"), true), sentenceRadiusOff)
	if !strings.Contains(r.log.String(), "level=ERROR") || !strings.Contains(r.log.String(), "cause=ca") {
		t.Errorf("log:\n%s", r.log.String())
	}
	if n := r.ids.writeCount(); n != 0 || r.dl.size() != 0 {
		t.Errorf("%d writes, %d files", n, r.dl.size())
	}
}

// TC-1044-16: a write the identity service did not keep: the issue job
// fails with its retry sentence and holds no file; the set job leaves no
// verifier.
func TestCredentialJobs_WriteNotKept_TC1044_16(t *testing.T) {
	r := newCredRig(t)
	r.enable()
	r.ids.setGrants(credAlice, LevelJoin, LevelGearRead)
	r.ids.writeErr = accounts.ErrNotKept
	failedWith(t, "issue", r.submit(person(credAlice), accounts.KindIssueDeviceCertificate, ownSpec(credAlice),
		issueHeld(PlatformWindows, "laptop", "import-pw-1"), true), sentenceDeviceSave)
	failedWith(t, "set", r.submit(person(credAlice), accounts.KindSetNetworkPassword, ownSpec(credAlice),
		pwHeld("a-valid-network-password"), true), sentencePasswordSet)
	if a := r.ids.get(credAlice); a.verifier != nil || len(a.devices) != 0 || r.dl.size() != 0 {
		t.Errorf("verifier %v, devices %v, %d files", a.verifier != nil, a.devices, r.dl.size())
	}
}

// logLines are the records whose text holds every one of want.
func logLines(out string, want ...string) []string {
	var got []string
	for _, l := range strings.Split(out, "\n") {
		ok := l != ""
		for _, w := range want {
			ok = ok && strings.Contains(l, w)
		}
		if ok {
			got = append(got, l)
		}
	}
	return got
}

// TC-1044-17: each failure is one radius.job.failed record with the kind,
// the cause and the job id, WARN for fresh, held and grant and ERROR for
// ca, sign, encode and write; success is one INFO line with the outcome and
// the device id; no record holds a password, the import password, the
// device name, the PHC string or file bytes. sign and encode are driven by
// a randomness source that fails once the CA is loaded.
func TestCredentialJobs_Logs_TC1044_17(t *testing.T) {
	const pw, importPw, name = "a-valid-network-password", "import-pw-secret-1", "device-name-secret"
	type run struct {
		cause, level string
		setup        func(r *credRig)
		kind         string
		hold         *held
		fresh        bool
	}
	issue := func() *held { return issueHeld(PlatformLinux, name, importPw) }
	runs := []run{
		{"fresh", "WARN", func(r *credRig) {}, accounts.KindSetNetworkPassword, pwHeld(pw), false},
		{"held", "WARN", func(r *credRig) {}, accounts.KindSetNetworkPassword, nil, true},
		{"grant", "WARN", func(r *credRig) { r.ids.setGrants(credAlice) }, accounts.KindSetNetworkPassword, pwHeld(pw), true},
		{"ca", "ERROR", func(r *credRig) { _ = r.store.SetEnabled(r.t.Context(), true) }, accounts.KindIssueDeviceCertificate, issue(), true},
		{"write", "ERROR", func(r *credRig) { r.enable(); r.ids.writeErr = errFake }, accounts.KindIssueDeviceCertificate, issue(), true},
		{"read", "ERROR", func(r *credRig) { r.ids.readErr = errFake }, accounts.KindSetNetworkPassword, pwHeld(pw), true},
	}
	for _, tc := range runs {
		r := newCredRig(t)
		r.ids.setGrants(credAlice, LevelJoin, LevelGearRead)
		tc.setup(r)
		j := r.submit(person(credAlice), tc.kind, ownSpec(credAlice), tc.hold, tc.fresh)
		if j.Status != jobs.StatusFailed {
			t.Errorf("%s: %s", tc.cause, j.Status)
		}
		got := logLines(r.log.String(), "event=radius.job.failed")
		if len(got) != 1 || !strings.Contains(got[0], "level="+tc.level) || !strings.Contains(got[0], "cause="+tc.cause) ||
			!strings.Contains(got[0], "kind="+tc.kind) || !strings.Contains(got[0], "job_id="+j.ID) {
			t.Errorf("%s: records %q", tc.cause, got)
		}
		for _, s := range []string{pw, importPw, name} {
			if strings.Contains(r.log.String(), s) {
				t.Errorf("%s: a record holds %q", tc.cause, s)
			}
		}
	}
	// sign and encode: the CA is loaded, then the key's or the file's
	// randomness fails.
	for _, tc := range []struct {
		cause string
		after int // reads that succeed before the failure
	}{{"sign", 0}, {"encode", 2}} {
		r := newCredRig(t)
		r.enable()
		r.c.d.Rand = &failingRand{after: tc.after}
		j := r.submit(person(credAlice), accounts.KindIssueDeviceCertificate, ownSpec(credAlice), issue(), true)
		got := logLines(r.log.String(), "event=radius.job.failed")
		if j.Status != jobs.StatusFailed || len(got) != 1 || !strings.Contains(got[0], "level=ERROR") ||
			!strings.Contains(got[0], "cause="+tc.cause) {
			t.Errorf("%s: %s %q", tc.cause, j.Status, got)
		}
		if r.ids.writeCount() != 0 || r.dl.size() != 0 {
			t.Errorf("%s: wrote or held a file", tc.cause)
		}
	}
	// Success: one INFO step line with the outcome and the device id, and
	// no secret.
	r := newCredRig(t)
	r.enable()
	j := r.issue(person(credAlice), PlatformWindows, name, importPw)
	f, _ := r.dl.Take(j.ID, credAlice, person(credAlice).Session)
	got := logLines(r.log.String(), "outcome=issued")
	if len(got) != 1 || !strings.Contains(got[0], "level=INFO") || !strings.Contains(got[0], "device_id="+r.result(j)["deviceId"]) {
		t.Errorf("success records %q", got)
	}
	out := r.log.String()
	if strings.Contains(out, importPw) || strings.Contains(out, name) || strings.Contains(out, base64.StdEncoding.EncodeToString(f.Body[:48])) {
		t.Error("a success record holds a secret or the file")
	}
	r = newCredRig(t)
	r.ids.setGrants(credAlice, LevelGearRead)
	r.submit(person(credAlice), accounts.KindSetNetworkPassword, ownSpec(credAlice), pwHeld(pw), true)
	if out := r.log.String(); strings.Contains(out, pw) || strings.Contains(out, string(r.ids.get(credAlice).verifier)) ||
		len(logLines(out, "outcome=set", "level=INFO")) != 1 {
		t.Errorf("set records:\n%s", out)
	}
}

// failingRand reads zeros for its first after reads, then fails.
type failingRand struct{ after, n int }

func (f *failingRand) Read(p []byte) (int, error) {
	if f.n >= f.after {
		return 0, errFake
	}
	f.n++
	clear(p)
	for i := range p {
		p[i] = byte(i + f.n)
	}
	return len(p), nil
}

// TC-1044-20: clear, and revoke of another person's device, each without a
// mark fail with the fresh sentence and write nothing; revoke of one's own
// device needs no mark and removes only that record.
func TestCredentialJobs_IAMMarks_TC1044_20(t *testing.T) {
	r := newCredRig(t)
	r.ids.accounts[credBob].verifier = []byte("phc")
	r.ids.accounts[credBob].devices = []string{"0123456789abcdef:0a:linux:1800000000:bob"}
	r.ids.accounts[credAlice].devices = []string{"aaaaaaaaaaaaaaaa:01:linux:1800000000:one", "bbbbbbbbbbbbbbbb:02:apple:1800000000:two"}
	adm := person(credAdmin, "admin")
	failedWith(t, "clear", r.submit(adm, accounts.KindClearNetworkPassword, ownSpec(credBob), nil, false), sentenceFresh)
	failedWith(t, "revoke Bob's", r.submit(adm, accounts.KindRevokeDeviceCertificate,
		accounts.DeviceSpec{AccountID: credBob, DeviceID: "0123456789abcdef"}, nil, false), sentenceFresh)
	if r.ids.writeCount() != 0 {
		t.Fatalf("%d writes without a mark", r.ids.writeCount())
	}
	j := r.submit(person(credAlice), accounts.KindRevokeDeviceCertificate,
		accounts.DeviceSpec{AccountID: credAlice, DeviceID: "aaaaaaaaaaaaaaaa"}, nil, false)
	if j.Status != jobs.StatusSucceeded || r.result(j)["outcome"] != "revoked" {
		t.Fatalf("own revoke: %s %s", j.Status, j.Error)
	}
	if got := r.ids.get(credAlice).devices; len(got) != 1 || got[0] != "bbbbbbbbbbbbbbbb:02:apple:1800000000:two" {
		t.Errorf("records after %v", got)
	}
	// With the mark, the administrator's two succeed.
	if j := r.submit(adm, accounts.KindClearNetworkPassword, ownSpec(credBob), nil, true); j.Status != jobs.StatusSucceeded ||
		r.ids.get(credBob).verifier != nil {
		t.Errorf("clear with a mark: %s %s", j.Status, j.Error)
	}
	if j := r.submit(adm, accounts.KindRevokeDeviceCertificate, accounts.DeviceSpec{AccountID: credBob, DeviceID: "0123456789abcdef"},
		nil, true); j.Status != jobs.StatusSucceeded || len(r.ids.get(credBob).devices) != 0 {
		t.Errorf("revoke with a mark: %s %s", j.Status, j.Error)
	}
}

// TC-1044-21: after each of the four workflows succeeds or fails, nothing
// is held and no mark is left.
func TestCredentialJobs_Terminal_TC1044_21(t *testing.T) {
	r := newCredRig(t)
	r.enable()
	r.ids.setGrants(credAlice, LevelJoin, LevelGearRead)
	adm := person(credAdmin, "admin")
	runs := []struct {
		p     string
		kind  string
		spec  any
		hold  *held
		fresh bool
	}{
		{credAlice, accounts.KindSetNetworkPassword, ownSpec(credAlice), pwHeld("a-valid-network-password"), true},
		{credAlice, accounts.KindSetNetworkPassword, ownSpec(credAlice), pwHeld("short"), false},
		{credAlice, accounts.KindIssueDeviceCertificate, ownSpec(credAlice), issueHeld(PlatformLinux, "x", "import-pw-1"), true},
		{credAlice, accounts.KindIssueDeviceCertificate, ownSpec(credAlice), issueHeld(PlatformLinux, "x", "import-pw-1"), false},
		{credAdmin, accounts.KindClearNetworkPassword, ownSpec(credBob), nil, true},
		{credAdmin, accounts.KindClearNetworkPassword, ownSpec(credBob), pwHeld("stray-value"), false},
		{credAdmin, accounts.KindRevokeDeviceCertificate, accounts.DeviceSpec{AccountID: credBob, DeviceID: "0123456789abcdef"}, nil, true},
		{credAlice, accounts.KindRevokeDeviceCertificate, accounts.DeviceSpec{AccountID: credAlice, DeviceID: "0123456789abcdef"}, nil, true},
	}
	for _, tc := range runs {
		p := person(tc.p)
		if tc.p == credAdmin {
			p = adm
		}
		j := r.submit(p, tc.kind, tc.spec, tc.hold, tc.fresh)
		if j.Status != jobs.StatusSucceeded && j.Status != jobs.StatusFailed {
			t.Errorf("%s: %s", tc.kind, j.Status)
		}
		if r.c.holds.size() != 0 || r.fresh.Take(j.ID) {
			t.Errorf("%s (%s): %d held, or a mark left", tc.kind, j.Status, r.c.holds.size())
		}
	}
}

// TC-1044-35: two certificates issued to one account from one session
// before either is fetched: each download is its own file, whose leaf
// serial is its own job's device record, and each is fetched once.
func TestCredentialJobs_FilesByJob_TC1044_35(t *testing.T) {
	r := newCredRig(t)
	r.enable()
	a := r.issue(person(credAlice), PlatformWindows, "one", "import-pw-1")
	b := r.issue(person(credAlice), PlatformWindows, "two", "import-pw-2")
	serialOf := map[string]string{}
	for _, d := range r.ids.get(credAlice).devices {
		parts := strings.SplitN(d, ":", 5)
		serialOf[parts[0]] = parts[1]
	}
	for _, tc := range []struct {
		j  *jobs.Job
		pw string
	}{{a, "import-pw-1"}, {b, "import-pw-2"}} {
		f, ok := r.dl.Take(tc.j.ID, credAlice, person(credAlice).Session)
		if !ok {
			t.Fatalf("%s: no file", tc.j.ID)
		}
		_, leaf, _, err := pkcs12.DecodeChain(f.Body, tc.pw)
		if err != nil {
			t.Fatal(err)
		}
		if got := leaf.SerialNumber.Text(16); got != serialOf[r.result(tc.j)["deviceId"]] {
			t.Errorf("%s: serial %s, record %s", tc.j.ID, got, serialOf[r.result(tc.j)["deviceId"]])
		}
		if _, again := r.dl.Take(tc.j.ID, credAlice, person(credAlice).Session); again {
			t.Errorf("%s: fetched twice", tc.j.ID)
		}
	}
}
