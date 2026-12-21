package radius

import (
	"crypto/rand"
	"encoding/hex"
	"strings"
	"testing"

	"golang.org/x/crypto/argon2"

	"github.com/geekdojo/rasputin-control-plane/secret"
)

// TC-1043-30: a NewVerifier string round-trips through ParseVerifier and
// Argon2Checker, the library meets a published known-answer vector, and
// every other form is refused.
func TestVerifier_TC1043_30(t *testing.T) {
	pw := secret.New([]byte("correct horse"))
	v, err := NewVerifier(pw, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(v.Reveal()), "$argon2id$v=19$m=65536,t=3,p=1$") {
		t.Errorf("verifier prefix %.32q", v.Reveal())
	}
	parsed, err := ParseVerifier(v)
	if err != nil {
		t.Fatal(err)
	}
	var c Argon2Checker
	if !c.Check(parsed, pw) {
		t.Error("the right password does not check")
	}
	if c.Check(parsed, secret.New([]byte("correct horsf"))) {
		t.Error("a wrong password checks")
	}
	// The reference implementation's Argon2id vector (phc-winner-argon2
	// src/test.c): "password", "somesalt", t=2, m=2^16, p=1.
	got := argon2.IDKey([]byte("password"), []byte("somesalt"), 2, 1<<16, 1, 32)
	if hex.EncodeToString(got) != "09316115d5cf24ed5a15a31a3ba326e5cf32edc24702987c02b6566f61913cf7" {
		t.Errorf("the known-answer vector gives %x", got)
	}
	good := string(v.Reveal())
	salt, hash := strings.Split(good, "$")[4], strings.Split(good, "$")[5]
	for name, s := range map[string]string{
		"other m":          "$argon2id$v=19$m=32768,t=3,p=1$" + salt + "$" + hash,
		"other t":          "$argon2id$v=19$m=65536,t=2,p=1$" + salt + "$" + hash,
		"other p":          "$argon2id$v=19$m=65536,t=3,p=4$" + salt + "$" + hash,
		"other version":    "$argon2id$v=16$m=65536,t=3,p=1$" + salt + "$" + hash,
		"argon2i":          "$argon2i$v=19$m=65536,t=3,p=1$" + salt + "$" + hash,
		"argon2d":          "$argon2d$v=19$m=65536,t=3,p=1$" + salt + "$" + hash,
		"bad base64":       "$argon2id$v=19$m=65536,t=3,p=1$" + salt + "$" + hash[:len(hash)-1] + "!",
		"padded base64":    "$argon2id$v=19$m=65536,t=3,p=1$" + salt + "==$" + hash,
		"a short salt":     "$argon2id$v=19$m=65536,t=3,p=1$" + salt[:10] + "$" + hash,
		"a long salt":      "$argon2id$v=19$m=65536,t=3,p=1$" + salt + "AAAA$" + hash,
		"no hash":          "$argon2id$v=19$m=65536,t=3,p=1$" + salt,
		"a short hash":     "$argon2id$v=19$m=65536,t=3,p=1$" + salt + "$" + hash[:20],
		"empty":            "",
		"a JSON-escaped $": `\u0024argon2id$v=19$m=65536,t=3,p=1$` + salt + "$" + hash,
	} {
		if _, err := ParseVerifier(secret.New([]byte(s))); err == nil {
			t.Errorf("%s accepted", name)
		} else if strings.Contains(err.Error(), salt) {
			t.Errorf("%s: the error carries the verifier", name)
		}
	}
}

// TC-1043-30's decider half: a refused verifier gives Dummy, a 401 and an
// ERROR naming the account id.
func TestDecidePassword_UnusableVerifier_TC1043_30(t *testing.T) {
	r := newDrig(t)
	r.accounts.setVerifier(aliceID, []byte("$argon2i$v=19$m=65536,t=3,p=1$AAAA$AAAA"))
	d := r.pap("alice", rightPassword)
	checks, dummies := r.checker.counts()
	if d.Outcome != OutcomeRefuse || d.Reason != reasonVerifier || checks != 0 || dummies != 1 {
		t.Errorf("decision %+v %q, %d checks %d dummies; want verifier_unusable after Dummy", d.Answer, d.Reason, checks, dummies)
	}
	if countLines(r.log.String(), "ERROR", "verifier is unusable") != 1 || !strings.Contains(r.log.String(), "account_id="+aliceID) {
		t.Errorf("want one ERROR naming the account:\n%s", r.log.String())
	}
}

// TC-1043-31: the Custom allowlist refuses every denied name, an unknown
// name and a value of the wrong type.
func TestCheckCustomAttr_TC1043_31(t *testing.T) {
	for _, name := range []string{"EAP-Message", "Message-Authenticator", "State", "Proxy-State", "MS-MPPE-Send-Key",
		"MS-MPPE-Recv-Key", "Tunnel-Password", "Class", "Session-Timeout", "Termination-Action", "Idle-Timeout",
		"Acct-Interim-Interval", "Event-Timestamp"} {
		if err := CheckCustomAttr(Attr{Name: name, Value: "1"}); err == nil || !strings.Contains(err.Error(), "set by RADIUS itself") {
			t.Errorf("%s: %v, want refused as denied", name, err)
		}
	}
	for _, a := range []Attr{
		{"Vendor-Specific", "x"}, {"Made-Up", "x"},
		{"Service-Type", "Superuser"}, {"Framed-MTU", "-1"}, {"Framed-MTU", "1e3"}, {"Framed-MTU", "01"},
		{"Framed-IP-Address", "fe80::1"}, {"Framed-IP-Address", "nope"}, {"Filter-Id", ""},
		{"Filter-Id", strings.Repeat("a", 254)}, {"Reply-Message", "line\nbreak"},
	} {
		if err := CheckCustomAttr(a); err == nil {
			t.Errorf("%+v accepted", a)
		}
	}
	for _, a := range []Attr{
		{"Service-Type", "NAS-Prompt-User"}, {"Service-Type", "6"}, {"Framed-MTU", "1500"},
		{"Framed-IP-Address", "10.0.0.9"}, {"Filter-Id", "readers"}, {"Reply-Message", "%{User-Password}"},
	} {
		if err := CheckCustomAttr(a); err != nil {
			t.Errorf("%+v refused: %v", a, err)
		}
	}
}

// The parsers at the boundary.
func TestParsers(t *testing.T) {
	for raw, want := range map[string]Username{"Alice": "alice", " bob.s ": "bob.s", "x&inner=1&device=other": "", "a": "", "1abc": ""} {
		got, ok := ParseUsername(raw)
		if got != want || ok != (want != "") {
			t.Errorf("ParseUsername(%q) = %q, %v; want %q", raw, got, ok, want)
		}
	}
	for _, id := range []string{"gear-1", "a", "switch-0123456789abcdefghij-xyz"} {
		if !ValidDeviceID(id) {
			t.Errorf("%q refused", id)
		}
	}
	for _, id := range []string{"", "-a", "Gear", "a_b", "a.b", strings.Repeat("a", 33)} {
		if ValidDeviceID(id) {
			t.Errorf("device id %q accepted", id)
		}
	}
	for s, want := range map[string]int64{"0a1b": 0xa1b, "a1b": 0xa1b, "0x0A1B": 0xa1b, "00": 0} {
		n, err := ParseSerial(s)
		if err != nil || n.Int64() != want {
			t.Errorf("ParseSerial(%q) = %v, %v; want %d", s, n, err, want)
		}
	}
	for _, s := range []string{"", "xyz", "-1", "+1", "1_0", strings.Repeat("f", 41)} {
		if _, err := ParseSerial(s); err == nil {
			t.Errorf("ParseSerial(%q) accepted", s)
		}
	}
	if n, r := ParseCertCN(aliceID + ".phone"); r != "" || n.Account != aliceID || n.Device != "phone" {
		t.Errorf("ParseCertCN = %+v, %q", n, r)
	}
	for cn, reason := range map[string]string{
		"nas.switch-1": reasonGearCert, "phone": reasonBadCN, aliceID: reasonBadCN, aliceID + ".": reasonBadCN,
		aliceID + ".phone.x": reasonBadCN, aliceID + ".phone&inner=1&device=other": reasonBadCN, "ALICE.phone": reasonBadCN,
	} {
		if _, r := ParseCertCN(cn); r != reason {
			t.Errorf("ParseCertCN(%q) refusal %q, want %q", cn, r, reason)
		}
	}
}
