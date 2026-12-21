package radius

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/big"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/secret"
)

// TC-1043-01: every refusal is the same Decision answer, and each costs
// exactly one Argon2id-cost call: Dummy where there is nothing to check
// (including both waiting rows and the locked row), Check otherwise.
func TestDecidePassword_EveryRefusalIsTheSame_TC1043_01(t *testing.T) {
	ctx := context.Background()
	long := strings.Repeat("x", maxPasswordBytes+1)
	type row struct {
		name  string
		setup func(r *drig) (PasswordRequest, string)
		dummy bool
	}
	gear := func(name, pw string) func(r *drig) (PasswordRequest, string) {
		return func(*drig) (PasswordRequest, string) { return pap("gear-1", name, pw), "" }
	}
	inWait := func(pw string) func(r *drig) (PasswordRequest, string) {
		return func(r *drig) (PasswordRequest, string) {
			for i := 0; i < failureWaitAfter; i++ {
				r.pap("alice", wrongPassword)
			}
			r.now = t0.Add(10 * time.Second)
			return pap("gear-1", "alice", pw), reasonWaiting
		}
	}
	rows := []row{
		{"wrong password", gear("alice", wrongPassword), false},
		{"unknown user", gear("nobody", rightPassword), true},
		{"invalid username", func(*drig) (PasswordRequest, string) {
			return PasswordRequest{Device: "gear-1", Password: secret.New([]byte(rightPassword))}, reasonInvalidName
		}, true},
		{"disabled", gear("dis", rightPassword), true},
		{"no verifier", gear("nov", rightPassword), true},
		{"no grant", gear("nogrant", rightPassword), false},
		{"gear-admin with the right password", gear("admin", rightPassword), false},
		{"access-only device on PAP", func(*drig) (PasswordRequest, string) { return pap("ap-1", "alice", rightPassword), "" }, true},
		{"inner with password Wi-Fi off", func(*drig) (PasswordRequest, string) {
			req := pap("ap-1", "alice", rightPassword)
			req.Inner = true
			return req, ""
		}, true},
		{"a password over 128 bytes", gear("alice", long), true},
		{"the right password in a wait", inWait(rightPassword), true},
		{"a wrong password in a wait", inWait(wrongPassword), true},
		{"the right password while locked", func(r *drig) (PasswordRequest, string) {
			r.accounts.clearErr = errBoom
			sum := verifierSum(secret.New(verifierFor(t, rightPassword)))
			for i := 0; i < clearAt; i++ {
				if _, err := r.store.Miss(ctx, aliceID, sum, t0); err != nil {
					t.Fatal(err)
				}
			}
			return pap("gear-1", "alice", rightPassword), reasonLocked
		}, true},
	}
	want := Answer{Outcome: OutcomeRefuse}
	for _, c := range rows {
		t.Run(c.name, func(t *testing.T) {
			r := newDrig(t)
			req, reason := c.setup(r)
			r.checker.reset()
			d := r.dec.DecidePassword(ctx, self, req)
			if !reflect.DeepEqual(d.Answer, want) {
				t.Errorf("answer = %+v, want the one refusal %+v", d.Answer, want)
			}
			if reason != "" && d.Reason != reason {
				t.Errorf("reason = %q, want %q", d.Reason, reason)
			}
			checks, dummies := r.checker.counts()
			if checks+dummies != 1 {
				t.Errorf("%d checks and %d dummies, want exactly one Argon2id-cost call", checks, dummies)
			}
			if c.dummy != (dummies == 1) {
				t.Errorf("dummies = %d, checks = %d; want Dummy %v", dummies, checks, c.dummy)
			}
		})
	}
}

// attrValue is the value of the attribute name in attrs, and whether it
// is there.
func attrValue(attrs []Attr, name string) (string, bool) {
	for _, a := range attrs {
		if a.Name == name {
			return a.Value, true
		}
	}
	return "", false
}

// TC-1043-05: each accept's shape: Session-Timeout from
// radiusSessionLifetime, Termination-Action on network access only, and
// the list each is written to.
func TestAccept_Shapes_TC1043_05(t *testing.T) {
	ctx := context.Background()
	r := newDrig(t)
	r.state.st.PasswordWiFi = true
	r.accounts.setVerifier(aliceID, verifierFor(t, rightPassword))
	r.accounts.mu.Lock()
	r.accounts.accounts[aliceID].devices = []DeviceRecord{{ID: "phone", Serial: big.NewInt(0x0a1b)}}
	r.accounts.mu.Unlock()
	inner := pap("ap-1", "alice", rightPassword)
	inner.Inner = true
	cases := []struct {
		name        string
		d           Decision
		list        string
		termination bool
	}{
		{"gear PAP", r.pap("alice", rightPassword), ListReply, false},
		{"inner TTLS", r.dec.DecidePassword(ctx, self, inner), ListOuterSessionState, true},
		{"certificate", r.dec.DecideCertificate(ctx, self, CertificateRequest{Device: "ap-1",
			Name: CertName{Account: aliceID, Device: "phone"}, Serial: big.NewInt(0x0a1b)}), ListReply, true},
	}
	want := "604800"
	if s := int64(radiusSessionLifetime / time.Second); s != 604800 {
		t.Fatalf("radiusSessionLifetime is %d s, want 604800", s)
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if c.d.Outcome != OutcomeAccept {
				t.Fatalf("decision %+v, want an accept", c.d)
			}
			var body map[string]restValue
			if err := json.Unmarshal(EncodeAnswer(c.d), &body); err != nil {
				t.Fatal(err)
			}
			if got := body[c.list+":Session-Timeout"]; got.Value != want {
				t.Errorf("%s:Session-Timeout = %v, want %s (%v)", c.list, got.Value, want, body)
			}
			_, hasTerm := body[c.list+":Termination-Action"]
			if hasTerm != c.termination {
				t.Errorf("Termination-Action present %v, want %v", hasTerm, c.termination)
			}
			for k := range body {
				if !strings.HasPrefix(k, c.list+":") {
					t.Errorf("attribute %s is not in %s", k, c.list)
				}
			}
		})
	}
	if v, _ := attrValue(cases[0].d.Attrs, "Service-Type"); v != "NAS-Prompt-User" {
		t.Errorf("gear-read's Standard Service-Type = %q, want NAS-Prompt-User", v)
	}
}

// TC-1043-11: over the cap, and a second check of a name in flight, are
// silence at once; once the decision in flight ends, the next is decided.
func TestDecidePassword_CapAndOneCheckPerAccount_TC1043_11(t *testing.T) {
	for _, c := range []struct {
		name   string
		cap    int
		second string
	}{
		{"the cap is full", 1, "bob"},
		{"the same name is in flight", 2, "alice"},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newDrig(t)
			r.cap = c.cap
			r.checker.entered, r.checker.block = make(chan struct{}), make(chan struct{})
			r.build()
			done := make(chan Decision)
			go func() { done <- r.pap("alice", rightPassword) }()
			<-r.checker.entered
			if d := r.pap(c.second, rightPassword); d.Outcome != OutcomeBusy {
				t.Errorf("a request while %s = %+v, want busy", c.name, d.Answer)
			}
			if !strings.Contains(r.log.String(), "level=WARN") {
				t.Error("busy logged no WARN")
			}
			r.checker.block <- struct{}{}
			if d := <-done; d.Outcome != OutcomeAccept {
				t.Errorf("the request in flight = %+v, want accept", d.Answer)
			}
			r.checker.mu.Lock()
			r.checker.block = nil
			r.checker.mu.Unlock()
			if d := r.pap(c.second, rightPassword); d.Outcome != OutcomeAccept {
				t.Errorf("the next request = %+v, want accept", d.Answer)
			}
		})
	}
}

// TC-1043-12: every dependency failure is silence, never a 401 or an
// accept, at the level its meaning calls for.
func TestDecide_DependencyFailuresAreSilence_TC1043_12(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		name  string
		setup func(r *drig)
		level string
	}{
		{"DeviceInfo fails", func(r *drig) { r.devices.err = errBoom }, "ERROR"},
		{"State.Get fails", func(r *drig) { r.state.err = errBoom }, "ERROR"},
		{"the identity service fails", func(r *drig) { r.accounts.err = errIdentityUnavailable }, "WARN"},
		{"Failures fails", func(r *drig) { r.failures.failuresErr = errBoom }, "ERROR"},
		{"Miss fails", func(r *drig) { r.failures.missErr = errBoom }, "ERROR"},
		{"the reset fails", func(r *drig) { r.failures.resetErr = errBoom }, "ERROR"},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newDrig(t)
			c.setup(r)
			r.build()
			pw := rightPassword
			if c.name == "Miss fails" {
				pw = wrongPassword
			}
			if d := r.pap("alice", pw); d.Outcome != OutcomeUnavailable {
				t.Errorf("decision = %+v, want unavailable", d.Answer)
			}
			if countLines(r.log.String(), c.level, "radius:") != 1 || !strings.Contains(r.log.String(), "correlation_id=corr-1") {
				t.Errorf("want one %s record with the correlation id:\n%s", c.level, r.log.String())
			}
			if c.level == "WARN" && !strings.Contains(r.log.String(), "radius: identity unavailable") {
				t.Errorf("the identity record is not radius: identity unavailable:\n%s", r.log.String())
			}
		})
	}
	r := newDrig(t)
	r.devices.err = errBoom
	r.build()
	if d := r.dec.DecideCertificate(ctx, self, CertificateRequest{Device: "ap-1"}); d.Outcome != OutcomeUnavailable {
		t.Errorf("a certificate with a failing device lookup = %+v, want unavailable", d.Answer)
	}
}

// TC-1043-13: 99 checked misses keep the verifier; the 100th clears it,
// resets the count, records the cleared row and logs one WARN with the
// account id and no name.
func TestDecidePassword_HundredFailuresClear_TC1043_13(t *testing.T) {
	r := newDrig(t)
	r.missPastWaits(99)
	if checks, _ := r.checker.counts(); checks != 99 {
		t.Errorf("%d checks for 99 misses, want 99", checks)
	}
	if n, _ := r.failuresOf(aliceID); n != 99 {
		t.Errorf("count = %d, want 99", n)
	}
	if !r.accounts.hasVerifier(aliceID) || r.accounts.clears != 0 {
		t.Fatal("the verifier went before the 100th miss")
	}
	_, last := r.failuresOf(aliceID)
	r.now = last.Add(waitFor(99))
	d := r.pap("alice", wrongPassword)
	if d.Outcome != OutcomeRefuse || d.Reason != reasonWrongPassword {
		t.Errorf("the 100th = %+v %q, want a refusal, wrong_password", d.Answer, d.Reason)
	}
	if r.accounts.clears != 1 || r.accounts.hasVerifier(aliceID) {
		t.Errorf("%d clears, verifier present %v; want one clear and none", r.accounts.clears, r.accounts.hasVerifier(aliceID))
	}
	if n, _ := r.failuresOf(aliceID); n != 0 {
		t.Errorf("count = %d after the clear, want 0", n)
	}
	if c := r.cleared(); len(c) != 1 || c[0].ID != aliceID {
		t.Errorf("cleared rows %v, want alice's", c)
	}
	log := r.log.String()
	if countLines(log, "WARN", "radius: network password cleared after 100 failures") != 1 ||
		!strings.Contains(log, "account_id="+aliceID) || strings.Contains(log, "alice") {
		t.Errorf("want one WARN with the account id and no name:\n%s", log)
	}
}

// TC-1043-14: a new verifier restarts the count and the wait: inside the
// old verifier's running 1 h wait, a miss is checked and counts 1, the
// next attempt is checked too, and the right password is accepted.
func TestDecidePassword_NewVerifierRestarts_TC1043_14(t *testing.T) {
	r := newDrig(t)
	r.missPastWaits(50)
	if err := r.store.RecordCleared(context.Background(), aliceID, "alice"); err != nil {
		t.Fatal(err)
	}
	r.accounts.setVerifier(aliceID, verifierFor(t, "password-b"))
	r.checker.right = map[string]bool{"password-b": true}
	r.checker.reset()
	sumB := verifierSum(secret.New(verifierFor(t, "password-b")))
	for i, want := range []int{1, 2} {
		if d := r.pap("alice", wrongPassword); d.Reason != reasonWrongPassword {
			t.Errorf("miss %d against B = %q, want wrong_password (checked, not waiting)", i+1, d.Reason)
		}
		if n, _, _ := r.store.Failures(context.Background(), aliceID, sumB); n != want {
			t.Errorf("count against B = %d, want %d", n, want)
		}
	}
	if checks, dummies := r.checker.counts(); checks != 2 || dummies != 0 {
		t.Errorf("%d checks, %d dummies; want 2 checks", checks, dummies)
	}
	if d := r.pap("alice", "password-b"); d.Outcome != OutcomeAccept {
		t.Errorf("the right password for B = %+v %q, want accept", d.Answer, d.Reason)
	}
	if n, _, _ := r.store.Failures(context.Background(), aliceID, sumB); n != 0 {
		t.Errorf("count = %d after the accept, want 0", n)
	}
	if c := r.cleared(); len(c) != 0 {
		t.Errorf("cleared rows %v after the accept, want none", c)
	}
}

// TC-1043-15: a clear that fails keeps the count at 100 and stays closed:
// the next request, inside the wait the 100th miss set, is refused as
// locked (not waiting) without a check, and retries the clear until one
// succeeds.
func TestDecidePassword_FailedClearStaysClosed_TC1043_15(t *testing.T) {
	r := newDrig(t)
	r.accounts.clearErr = errBoom
	r.missPastWaits(100)
	if n, _ := r.failuresOf(aliceID); n != 100 {
		t.Fatalf("count = %d after a failed clear, want 100", n)
	}
	if countLines(r.log.String(), "ERROR", "radius: could not turn off a network password") != 1 {
		t.Errorf("want one ERROR for the failed clear:\n%s", r.log.String())
	}
	for i := 0; i < 2; i++ {
		r.checker.reset()
		d := r.pap("alice", rightPassword)
		checks, dummies := r.checker.counts()
		if d.Outcome != OutcomeRefuse || d.Reason != reasonLocked || checks != 0 || dummies != 1 {
			t.Errorf("attempt %d: %+v %q, %d checks %d dummies; want locked, Dummy only", i+1, d.Answer, d.Reason, checks, dummies)
		}
		if r.accounts.clears != 2+i {
			t.Errorf("attempt %d: %d clears, want the clear retried", i+1, r.accounts.clears)
		}
	}
	r.accounts.clearErr = nil
	r.pap("alice", rightPassword)
	if r.accounts.hasVerifier(aliceID) {
		t.Error("a successful retry left the verifier")
	}
	if n, _ := r.failuresOf(aliceID); n != 0 {
		t.Errorf("count = %d after the clear, want 0", n)
	}
	if c := r.cleared(); len(c) != 1 {
		t.Errorf("cleared rows %v, want one", c)
	}
}

// TC-1043-16: the warning, on a fact; it goes once a decision finds a new
// verifier; JoinAlerts returns both sources'.
func TestAlerts_PasswordCleared_TC1043_16(t *testing.T) {
	ctx := context.Background()
	r := newDrig(t)
	if err := r.store.RecordCleared(ctx, aliceID, "alice"); err != nil {
		t.Fatal(err)
	}
	got := r.dec.Alerts(ctx, t0)
	if len(got) != 1 {
		t.Fatalf("alerts %+v, want one", got)
	}
	a := got[0]
	if a.ID != "radius:password-cleared:"+aliceID || a.Title != "A network password was turned off after 100 wrong attempts." ||
		a.Detail != "alice's network password was turned off after 100 wrong attempts in a row. It works again once they set a new one." ||
		a.Severity != "warn" {
		t.Errorf("alert %+v", a)
	}
	joined := JoinAlerts(r.dec.Alerts, r.dec.Alerts)(ctx, t0)
	if len(joined) != 2 {
		t.Errorf("JoinAlerts gave %d alerts, want both sources' 2", len(joined))
	}
	r.accounts.setVerifier(aliceID, verifierFor(t, rightPassword))
	if d := r.pap("alice", rightPassword); d.Outcome != OutcomeAccept {
		t.Fatalf("decision %+v", d.Answer)
	}
	if got := r.dec.Alerts(ctx, t0); len(got) != 0 {
		t.Errorf("alerts %+v after a decision found the new verifier, want none", got)
	}
}

// TC-1043-18: the certificate decision. The serial compares as an integer,
// and a running password wait does not touch a certificate.
func TestDecideCertificate_TC1043_18(t *testing.T) {
	ctx := context.Background()
	r := newDrig(t)
	serial, _ := ParseSerial("0a1b2c")
	r.accounts.mu.Lock()
	r.accounts.accounts[aliceID].devices = []DeviceRecord{{ID: "phone", Serial: serial}}
	r.accounts.mu.Unlock()
	for i := 0; i < failureWaitAfter; i++ {
		r.pap("alice", wrongPassword)
	}
	cert := func(cn, serialHex string) CertificateRequest {
		name, refusal := ParseCertCN(cn)
		s, err := ParseSerial(serialHex)
		if err != nil {
			t.Fatal(err)
		}
		return CertificateRequest{Device: "ap-1", Name: name, NameRefusal: refusal, Serial: s}
	}
	if d := r.dec.DecideCertificate(ctx, self, cert(aliceID+".phone", "0a1b2c")); d.Outcome != OutcomeAccept {
		t.Errorf("the device's own certificate in a password wait = %+v %q, want accept", d.Answer, d.Reason)
	}
	if d := r.dec.DecideCertificate(ctx, self, cert(aliceID+".phone", "a1b2c")); d.Outcome != OutcomeAccept {
		t.Errorf("the serial without its leading 0 = %+v, want accept", d.Answer)
	}
	r.accounts.add(fakeAccount{id: disID, enabled: false, grants: []Level{LevelJoin}, devices: []DeviceRecord{{ID: "phone", Serial: serial}}})
	r.accounts.add(fakeAccount{id: noGrantID, enabled: true, devices: []DeviceRecord{{ID: "phone", Serial: serial}}})
	want := Answer{Outcome: OutcomeRefuse}
	for name, c := range map[string]struct {
		req    CertificateRequest
		reason string
	}{
		"a nas. CN":          {cert("nas.x", "0a1b2c"), reasonGearCert},
		"a malformed CN":     {cert("not-a-cn", "0a1b2c"), reasonBadCN},
		"no device record":   {cert(aliceID+".tablet", "0a1b2c"), reasonSerial},
		"a disabled account": {cert(disID+".phone", "0a1b2c"), reasonDisabled},
		"no join":            {cert(noGrantID+".phone", "0a1b2c"), reasonGrantMissing},
		"a serial mismatch":  {cert(aliceID+".phone", "0a1b2d"), reasonSerial},
	} {
		if d := r.dec.DecideCertificate(ctx, self, c.req); !reflect.DeepEqual(d.Answer, want) || d.Reason != c.reason {
			t.Errorf("%s = %+v %q, want the one refusal, %q", name, d.Answer, d.Reason, c.reason)
		}
	}
}

// TC-1043-40: the wait schedule, never negative or zero above the cap.
func TestWaitFor_TC1043_40(t *testing.T) {
	for n, want := range map[int]time.Duration{
		1: 0, 2: 0, 3: 0, 4: 0,
		5: 30 * time.Second, 6: 60 * time.Second, 7: 120 * time.Second, 8: 240 * time.Second,
		9: 480 * time.Second, 10: 960 * time.Second, 11: 1920 * time.Second,
		12: time.Hour, 13: time.Hour, 64: time.Hour, 1 << 30: time.Hour, math.MaxInt: time.Hour,
	} {
		if got := waitFor(n); got != want {
			t.Errorf("waitFor(%d) = %v, want %v", n, got, want)
		}
	}
}

// TC-1043-40: refusal without a check during a wait, nothing counted, the
// wait kept across a restart, and the exact boundary.
func TestDecidePassword_GrowingWaits_TC1043_40(t *testing.T) {
	r := newDrig(t)
	for i := 0; i < 4; i++ {
		r.pap("alice", wrongPassword)
	}
	if checks, _ := r.checker.counts(); checks != 4 {
		t.Fatalf("%d of 4 misses at one instant checked, want all: no wait below 5", checks)
	}
	r.pap("alice", wrongPassword) // the 5th, at t0
	r.checker.reset()
	r.now = t0.Add(30*time.Second - time.Millisecond)
	d := r.pap("alice", rightPassword)
	checks, dummies := r.checker.counts()
	if d.Outcome != OutcomeRefuse || d.Reason != reasonWaiting || checks != 0 || dummies != 1 {
		t.Errorf("right password at t0+29.999 s = %+v %q, %d checks %d dummies; want waiting, Dummy 1, Check 0",
			d.Answer, d.Reason, checks, dummies)
	}
	if n, last := r.failuresOf(aliceID); n != 5 || !last.Equal(t0) {
		t.Errorf("Failures = %d, %v; want 5, t0", n, last)
	}
	r.checker.reset()
	for i := 0; i < 1000; i++ {
		r.now = t0.Add(time.Duration(i) * 29 * time.Millisecond)
		pw := rightPassword
		if i%2 == 1 {
			pw = wrongPassword
		}
		if d := r.pap("alice", pw); d.Reason != reasonWaiting {
			t.Fatalf("attempt %d in the wait: %q, want waiting", i, d.Reason)
		}
	}
	if checks, _ := r.checker.counts(); checks != 0 {
		t.Errorf("%d checks during the wait, want none", checks)
	}
	if n, last := r.failuresOf(aliceID); n != 5 || !last.Equal(t0) {
		t.Errorf("after 1000 attempts in the wait, Failures = %d, %v; want 5, t0", n, last)
	}
	// An api restart: a new decider over the same database file, reopened.
	r.openStore()
	r.build()
	r.now = t0.Add(10 * time.Second)
	if d := r.pap("alice", rightPassword); d.Reason != reasonWaiting {
		t.Errorf("after a restart, %q, want still waiting", d.Reason)
	}
	// The exact boundary: from t0+30 s the password is checked.
	for _, c := range []struct {
		pw     string
		accept bool
	}{{rightPassword, true}, {wrongPassword, false}} {
		r2 := newDrig(t)
		for i := 0; i < failureWaitAfter; i++ {
			r2.pap("alice", wrongPassword)
		}
		if err := r2.store.RecordCleared(context.Background(), aliceID, "alice"); err != nil {
			t.Fatal(err)
		}
		r2.now = t0.Add(30 * time.Second)
		d := r2.pap("alice", c.pw)
		if c.accept {
			if d.Outcome != OutcomeAccept {
				t.Errorf("the right password at exactly t0+30 s = %+v %q, want accept", d.Answer, d.Reason)
			}
			if n, _ := r2.failuresOf(aliceID); n != 0 || len(r2.cleared()) != 0 {
				t.Errorf("after the accept, count %d and %d cleared rows; want 0 and none", n, len(r2.cleared()))
			}
			continue
		}
		n, last := r2.failuresOf(aliceID)
		if d.Reason != reasonWrongPassword || n != 6 || !last.Equal(t0.Add(30*time.Second)) || waitFor(n) != time.Minute {
			t.Errorf("a 6th miss at t0+30 s: %q, count %d at %v; want a 60 s wait from t0+30 s", d.Reason, n, last)
		}
		r2.now = t0.Add(89 * time.Second)
		if d := r2.pap("alice", rightPassword); d.Reason != reasonWaiting {
			t.Errorf("at t0+89 s, %q, want waiting", d.Reason)
		}
	}
}

// F-1043-19: a clock that reads earlier than the last failure is not a
// wait.
func TestWaiting_ClockBehindTheLastFailure(t *testing.T) {
	if waiting(t0.Add(-time.Second), t0, 20) {
		t.Error("a clock behind the last failure reads as a wait")
	}
	if !waiting(t0.Add(time.Second), t0, 20) || waiting(t0, t0, 4) {
		t.Error("the wait is wrong at count 20 or 4")
	}
}

// The caller check: only the control plane's own node, on every route.
func TestDecide_OnlyTheSelfNode(t *testing.T) {
	ctx := context.Background()
	r := newDrig(t)
	other := Caller{NodeID: "c02"}
	if d := r.dec.DecidePassword(ctx, other, pap("gear-1", "alice", rightPassword)); d.Outcome != OutcomeForbidden {
		t.Errorf("password from another node = %v", d.Outcome)
	}
	if d := r.dec.DecideCertificate(ctx, other, CertificateRequest{}); d.Outcome != OutcomeForbidden {
		t.Errorf("certificate from another node = %v", d.Outcome)
	}
	if d := r.dec.Account(ctx, other, AccountingRequest{}); d.Outcome != OutcomeForbidden {
		t.Errorf("accounting from another node = %v", d.Outcome)
	}
	if d := r.dec.Account(ctx, self, AccountingRequest{Device: "ap-1"}); d.Outcome != OutcomeAccept {
		t.Errorf("accounting = %v, want accept", d.Outcome)
	}
}

// TC-1043-38's constructor half: a nil collaborator is an error.
func TestNewDecider_RefusesAMissingCollaborator(t *testing.T) {
	r := newDrig(t)
	base := DeciderDeps{Accounts: r.accounts, Clearer: r.accounts, Checker: r.checker, Devices: r.devices,
		Failures: r.failures, State: r.state, Now: time.Now, Cap: 1, Rand: strings.NewReader(strings.Repeat("x", 64)), Log: r.log.logger()}
	for name, mut := range map[string]func(*DeciderDeps){
		"Accounts": func(d *DeciderDeps) { d.Accounts = nil }, "Clearer": func(d *DeciderDeps) { d.Clearer = nil },
		"Checker": func(d *DeciderDeps) { d.Checker = nil }, "Devices": func(d *DeciderDeps) { d.Devices = nil },
		"Failures": func(d *DeciderDeps) { d.Failures = nil }, "State": func(d *DeciderDeps) { d.State = nil },
		"Now": func(d *DeciderDeps) { d.Now = nil }, "Rand": func(d *DeciderDeps) { d.Rand = nil },
		"Log": func(d *DeciderDeps) { d.Log = nil }, "Cap": func(d *DeciderDeps) { d.Cap = 0 },
	} {
		d := base
		mut(&d)
		if _, err := NewDecider(d); err == nil {
			t.Errorf("no %s accepted", name)
		}
	}
	if _, err := NewDecider(base); err != nil {
		t.Errorf("every collaborator present: %v", err)
	}
}

// The failure records' values are each one line: a device id, or an error
// quoting a request field, holding CR/LF cannot forge a second record
// (CodeQL go/log-injection).
func TestDecide_FailureRecordsAreOneLine(t *testing.T) {
	const forged = "x\r\nlevel=ERROR msg=forged"
	r := newDrig(t)
	r.devices.err = errors.New("boom" + forged)
	r.build()
	if d := r.dec.DecideCertificate(context.Background(), self, CertificateRequest{Device: "ap-1" + forged}); d.Outcome != OutcomeUnavailable {
		t.Fatalf("decision = %+v, want unavailable", d.Answer)
	}
	r2 := newDrig(t)
	r2.accounts.err = fmt.Errorf("%w: %s", errIdentityUnavailable, forged)
	r2.build()
	if d := r2.pap("alice", rightPassword); d.Outcome != OutcomeUnavailable {
		t.Fatalf("decision = %+v, want unavailable", d.Answer)
	}
	for _, log := range []string{r.log.String(), r2.log.String()} {
		lines := strings.Split(strings.TrimSuffix(log, "\n"), "\n")
		if len(lines) != 1 || strings.Contains(log, "\r") || strings.Contains(log, `\r`) || strings.Contains(log, `\n`) {
			t.Errorf("want one record with no line break, raw or escaped:\n%q", log)
		}
		if !strings.Contains(log, "xlevel=ERROR msg=forged") {
			t.Errorf("the value is not kept on its one line:\n%q", log)
		}
	}
}
