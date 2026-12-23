package radius

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/dbutil"
)

// schema94 is the previous release's schema (Identity 9.4,
// geekdojo/geekdojo-brain#1045): today's, before the sessions table.
var schema94 = strings.Split(schema, "CREATE TABLE IF NOT EXISTS radius_sessions")[0]

// TC-1046-23: a 9.4 database gains radius_sessions and its account index,
// keeps its state, device and failure rows, and a second open changes
// nothing.
func TestStore_UpgradeFrom94_TC1046_23(t *testing.T) {
	ctx := testCtx(t)
	path := filepath.Join(t.TempDir(), "rasputin.db")
	old, err := dbutil.Open(ctx, path, schema94, "radius")
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`UPDATE radius_state SET enabled = 1, hash = 'h', outcome = 'ok' WHERE id = 1`,
		`INSERT INTO radius_devices (id, name, address) VALUES ('d1', 'Hall AP', '192.0.2.10/32')`,
		`INSERT INTO radius_failures (account_id, verifier_sum, count, last_failure_ms) VALUES ('a', 's', 3, 7)`,
	} {
		if _, err := old.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	_ = old.Close()
	for i := range 2 {
		s, err := OpenStore(ctx, path)
		if err != nil {
			t.Fatalf("open %d: %v", i+1, err)
		}
		var n int
		if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE name IN ('radius_sessions', 'radius_sessions_account')`).Scan(&n); err != nil || n != 2 {
			t.Errorf("open %d: the table and its index: %d, %v", i+1, n, err)
		}
		st, err := s.Get(ctx)
		if err != nil || !st.Enabled || st.Hash != "h" {
			t.Errorf("open %d: state %+v, %v", i+1, st, err)
		}
		if d, err := s.GetDevice(ctx, "d1"); err != nil || d.Name != "Hall AP" || d.DisconnectPort != DefaultDisconnectPort {
			t.Errorf("open %d: device %+v, %v", i+1, d, err)
		}
		if c, _, err := s.Failures(ctx, "a", "s"); err != nil || c != 3 {
			t.Errorf("open %d: failures %d, %v", i+1, c, err)
		}
		if i == 0 {
			if err := s.UpsertSession(ctx, Session{SessionKey: SessionKey{Device: "d1", NASIP: "192.0.2.10", SessionID: "S1"},
				AccountID: "a", Level: LevelJoin, Updated: dcNow}); err != nil {
				t.Fatal(err)
			}
		} else if got, err := s.SessionsFor(ctx, "a"); err != nil || len(got) != 1 {
			t.Errorf("the second open lost a session: %v, %v", got, err)
		}
		_ = s.Close()
	}
}

// TC-1046-24: removing a device removes its sessions in the same
// transaction; a transaction that fails keeps both.
func TestStore_DeleteDeviceSessions_TC1046_24(t *testing.T) {
	r := newDCRig(t)
	r.device("d1", "AP one", "192.0.2.10/32", 3799)
	r.device("d2", "AP two", "192.0.2.11/32", 3799)
	r.session("d1", "192.0.2.10", "S-0001", dcAlice, LevelJoin, "")
	r.session("d2", "192.0.2.11", "S-0002", dcAlice, LevelJoin, "")
	if err := r.store.DeleteDevice(testCtx(t), "d1"); err != nil {
		t.Fatal(err)
	}
	rows := r.rows()
	if _, ok := rows["S-0001"]; ok || len(rows) != 1 {
		t.Errorf("rows %v, want only d2's", rows)
	}
	if _, err := r.store.db.ExecContext(testCtx(t),
		`CREATE TRIGGER fail_delete BEFORE DELETE ON radius_devices BEGIN SELECT RAISE(ABORT, 'refused'); END`); err != nil {
		t.Fatal(err)
	}
	if err := r.store.DeleteDevice(testCtx(t), "d2"); err == nil {
		t.Fatal("the failing delete succeeded")
	}
	if _, err := r.store.GetDevice(testCtx(t), "d2"); err != nil {
		t.Errorf("the device went: %v", err)
	}
	if rows := r.rows(); len(rows) != 1 {
		t.Errorf("rows %v, want d2's session kept", rows)
	}
}

// TC-1046-20: every accept carries the Class tag exactly once, in its
// accept's list: gear PAP and EAP-TLS in the reply, the inner tunnel in the
// outer session-state. A refusal has no body. The goldens are the accepts
// as the decider makes them.
func TestAccept_ClassTag_TC1046_20(t *testing.T) {
	ctx := testCtx(t)
	r := newDrig(t)
	r.state.st.PasswordWiFi = true
	serial, _ := ParseSerial("0a1b2c")
	r.accounts.mu.Lock()
	r.accounts.accounts[aliceID].devices = []DeviceRecord{{ID: "phone", Serial: serial}}
	r.accounts.mu.Unlock()
	inner := pap("ap-1", "alice", rightPassword)
	inner.Inner = true
	name, _ := ParseCertCN(aliceID + ".phone")
	for _, c := range []struct {
		golden, list, class string
		d                   Decision
	}{
		{"class-gear", ListReply, "rasputin:gear-read:" + bobID + ":", r.dec.DecidePassword(ctx, self, pap("gear-1", "bob", rightPassword))},
		{"class-inner", ListOuterSessionState, "rasputin:join:" + aliceID + ":", r.dec.DecidePassword(ctx, self, inner)},
		{"class-tls", ListReply, "rasputin:join:" + aliceID + ":phone",
			r.dec.DecideCertificate(ctx, self, CertificateRequest{Device: "ap-1", Name: name, Serial: serial})},
	} {
		if c.d.Outcome != OutcomeAccept {
			t.Fatalf("%s: %+v %q", c.golden, c.d.Answer, c.d.Reason)
		}
		got := EncodeAnswer(c.d)
		var pretty bytes.Buffer
		if err := json.Indent(&pretty, got, "", "  "); err != nil {
			t.Fatal(err)
		}
		pretty.WriteByte('\n')
		golden := filepath.Join("testdata", "rlmrest", c.golden+".golden.json")
		if *update {
			if err := os.WriteFile(golden, pretty.Bytes(), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if want, err := os.ReadFile(golden); err != nil || !bytes.Equal(want, pretty.Bytes()) {
			t.Errorf("%s differs from %s (%v):\n%s", c.golden, golden, err, pretty.Bytes())
		}
		var body map[string]map[string]any
		if err := json.Unmarshal(got, &body); err != nil {
			t.Fatal(err)
		}
		if v := body[c.list+":Class"]; v == nil || v["value"] != c.class {
			t.Errorf("%s: %s:Class = %v, want %q", c.golden, c.list, v, c.class)
		}
		classes := 0
		for _, a := range c.d.Attrs {
			if a.Name == "Class" {
				classes++
			}
		}
		if classes != 1 {
			t.Errorf("%s: %d Class attributes", c.golden, classes)
		}
	}
	if d := r.pap("bob", wrongPassword); d.Outcome != OutcomeRefuse || EncodeAnswer(d) != nil {
		t.Errorf("a refusal: %+v", d)
	}
}

// TC-1046-21: the rendered accounting data carries the session fields, each
// through urlquote; the authorize and authenticate data are unchanged.
func TestRestTemplate_AccountingData_TC1046_21(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("testdata", "render", "registry", "mods", "rest"))
	if err != nil {
		t.Fatal(err)
	}
	conf := string(b)
	for _, want := range []string{
		`data = "device=%{urlquote:%{client:shortname}}&status=%{urlquote:%{Acct-Status-Type}}&session=%{urlquote:%{Acct-Session-Id}}&station=%{urlquote:%{Calling-Station-Id}}&user=%{urlquote:%{User-Name}}&class=%{urlquote:%{Class}}&src=%{urlquote:%{Packet-Src-IP-Address}}"`,
		`data = "device=%{urlquote:%{client:shortname}}&serial=%{urlquote:%{TLS-Client-Cert-Serial}}&cn=%{urlquote:%{TLS-Client-Cert-Common-Name}}"`,
		`data = "device=%{urlquote:%{client:shortname}}"`,
		`data = "device=%{urlquote:%{client:shortname}}&inner=1"`,
	} {
		if strings.Count(conf, want) != 1 {
			t.Errorf("the rendered rest module holds %d of %s", strings.Count(conf, want), want)
		}
	}
}

// ParseAccounting's tag: the decoded hex form and the raw form both read;
// anything else is no tag.
func TestParseClass(t *testing.T) {
	tag := classTag(LevelJoin, aliceID, "phone")
	for v, ok := range map[string]bool{
		tag: true, "0x" + hexOf(tag): true, "0x" + hexOf("rasputin:gear-read:"+aliceID+":"): true,
		"other:join:a:": false, "rasputin:root:a:": false, "0xzz": false, "rasputin:join:a": false, "rasputin:join::": false,
		"rasputin:join:a:BAD ID": false,
	} {
		if _, _, _, got := parseClass(v); got != ok {
			t.Errorf("parseClass(%q) = %v, want %v", v, got, ok)
		}
	}
}

func hexOf(s string) string { return hex.EncodeToString([]byte(s)) }
