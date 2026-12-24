package radius

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"layeh.com/radius"
	"layeh.com/radius/rfc2865"
	"layeh.com/radius/rfc2866"
	"layeh.com/radius/rfc2869"
	"layeh.com/radius/rfc3576"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/lanaddr"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

// Identity 9.5's sign-off (geekdojo/geekdojo-brain#1046): every packet goes
// to a real layeh PacketServer on 127.0.0.1, over a real SQLite store.

// cleanLog is TC-1046-25 for one captured log: no User-Name,
// Calling-Station-Id, Acct-Session-Id or shared secret appears, and every
// disconnect record carries its device, account, result and the job id its
// step's context carried: one of jobIDs, dcJob when none is given.
func cleanLog(t *testing.T, log string, jobIDs ...string) {
	t.Helper()
	if len(jobIDs) == 0 {
		jobIDs = []string{dcJob}
	}
	for _, bad := range []string{"alice@S-", "02-00-00-00-00-", "S-00", daeSecret} {
		if strings.Contains(log, bad) {
			t.Errorf("TC-1046-25: the log holds %q:\n%s", bad, log)
		}
	}
	for _, l := range logLines(log, "event=radius.disconnect") {
		for _, f := range []string{"device_id=", "account_id=", "result="} {
			if !strings.Contains(l, f) {
				t.Errorf("TC-1046-25: a disconnect record lacks %s: %s", f, l)
			}
		}
		if !slices.ContainsFunc(jobIDs, func(id string) bool { return strings.Contains(l, "job_id="+id+" ") }) {
			t.Errorf("TC-1046-25: a disconnect record carries none of the job ids %v: %s", jobIDs, l)
		}
	}
}

// TC-1046-01: disabling a person sends a Disconnect to each capable device
// and records each answer; both sessions are gone.
func TestNetworkHook_Disable_TC1046_01(t *testing.T) {
	r := newDCRig(t)
	s1, s2 := newDAEServer(t, daeACK), newDAEServer(t, daeACK)
	r.device("d1", "AP one", "192.0.2.10/32", s1.port())
	r.device("d2", "AP two", "192.0.2.11/32", s2.port())
	r.session("d1", "127.0.0.1", "S-0001", dcAlice, LevelJoin, "")
	r.session("d2", "127.0.0.1", "S-0002", dcAlice, LevelGearRead, "")
	f := newCredFake()
	h, err := NewNetworkHook(f, f, &sync.Mutex{}, r.d)
	if err != nil {
		t.Fatal(err)
	}
	out, err := h.Revoke(jobCtx(t), dcAlice, accounts.Disable)
	if err != nil || out.Outcome != hookEnded {
		t.Fatalf("outcome %+v, %v; want ended", out, err)
	}
	want := map[string]accounts.Result{"radius-device:d1": accounts.Delivered, "radius-device:d2": accounts.Delivered}
	if got := targets(out); !reflect.DeepEqual(got, want) || len(out.Targets) != 2 {
		t.Errorf("targets %v, want %v", out.Targets, want)
	}
	if s1.count() != 1 || s2.count() != 1 {
		t.Errorf("packets %d and %d, want one each", s1.count(), s2.count())
	}
	if rows := r.rows(); len(rows) != 0 {
		t.Errorf("rows left %v", rows)
	}
	cleanLog(t, r.log.String())
}

// TC-1046-02: an unanswered device is unreachable after one packet, the row
// is marked for the person, and the warning names the device and the
// person; nothing is sent again.
func TestSignOff_NoAnswer_TC1046_02(t *testing.T) {
	r := newDCRig(t)
	srv := newDAEServer(t, daeSilent)
	r.device("d1", "Hall AP", "192.0.2.10/32", srv.port())
	r.session("d1", "127.0.0.1", "S-0001", dcAlice, LevelJoin, "")
	out, err := r.signOff(dcAlice)
	if err != nil || out.Outcome != hookEnded || targets(out)["radius-device:d1"] != accounts.Unreachable {
		t.Fatalf("outcome %+v, %v; want ended with d1 unreachable", out, err)
	}
	if n := srv.count(); n != 1 {
		t.Errorf("packets %d, want exactly 1", n)
	}
	row := r.rows()["S-0001"]
	if !row.Unconfirmed.Equal(dcNow) || row.Person != "alice" {
		t.Errorf("row %+v, want marked at %v for alice", row, dcNow)
	}
	if got := logLines(r.log.String(), "level=WARN", "result=no_answer", "device_id=d1"); len(got) != 1 {
		t.Errorf("WARN no_answer lines %v", got)
	}
	want := []proto.Alert{{ID: "radius:disconnect-unconfirmed:d1:" + dcAlice, Severity: proto.AlertWarn, Source: proto.AlertSourceSecurity,
		Title:  "A network device did not confirm it signed someone out.",
		Detail: "Hall AP did not confirm it ended alice's session. It ends when they sign out, when the device restarts, or within 7 days.",
		Since:  dcNow, RelatedKind: "network-device", RelatedID: "d1"}}
	if got := r.d.Alerts(testCtx(t), dcNow); !reflect.DeepEqual(got, want) {
		t.Errorf("alerts\n got %+v\nwant %+v", got, want)
	}
	time.Sleep(2 * r.reply)
	if n := srv.count(); n != 1 {
		t.Errorf("after the bound, packets %d: something sent again", n)
	}
	cleanLog(t, r.log.String())
}

// TC-1046-03: a NAK with Error-Cause 503 means the session is already gone.
func TestSignOff_NAK503_TC1046_03(t *testing.T) {
	r := newDCRig(t)
	srv := newDAEServer(t, daeNAK)
	srv.nakWith(rfc3576.ErrorCause_Value_SessionContextNotFound)
	r.device("d1", "Hall AP", "192.0.2.10/32", srv.port())
	r.session("d1", "127.0.0.1", "S-0001", dcAlice, LevelJoin, "")
	out, err := r.signOff(dcAlice)
	if err != nil || targets(out)["radius-device:d1"] != accounts.Refused {
		t.Fatalf("outcome %+v, %v; want refused", out, err)
	}
	if rows := r.rows(); len(rows) != 0 {
		t.Errorf("rows %v, want the session deleted", rows)
	}
	if a := r.d.Alerts(testCtx(t), dcNow); len(a) != 0 {
		t.Errorf("alerts %+v, want none", a)
	}
	cleanLog(t, r.log.String())
}

// TC-1046-04: any other NAK, here 404 (Invalid-Request), is refused,
// marked, logged with its cause and warned of.
func TestSignOff_NAK404_TC1046_04(t *testing.T) {
	r := newDCRig(t)
	srv := newDAEServer(t, daeNAK)
	srv.nakWith(rfc3576.ErrorCause_Value_InvalidRequest)
	r.device("d1", "Hall AP", "192.0.2.10/32", srv.port())
	r.session("d1", "127.0.0.1", "S-0001", dcAlice, LevelJoin, "")
	out, err := r.signOff(dcAlice)
	if err != nil || targets(out)["radius-device:d1"] != accounts.Refused {
		t.Fatalf("outcome %+v, %v; want refused", out, err)
	}
	if row := r.rows()["S-0001"]; !row.Unconfirmed.Equal(dcNow) || row.Person != "alice" {
		t.Errorf("row %+v, want marked", row)
	}
	if got := logLines(r.log.String(), "level=WARN", "result=nak", "error_cause=404"); len(got) != 1 {
		t.Errorf("WARN error_cause=404 lines %v", got)
	}
	if a := r.d.Alerts(testCtx(t), dcNow); len(a) != 1 {
		t.Errorf("alerts %+v, want the warning", a)
	}
}

// TC-1046-05: an ACK signed with another secret, and an ACK altered after
// signing, are never counted: each ends unreachable at the bound.
func TestSignOff_UnauthenticAnswer_TC1046_05(t *testing.T) {
	for name, mode := range map[string]daeMode{"wrong secret": daeWrongSecret, "one byte changed": daeTampered} {
		t.Run(name, func(t *testing.T) {
			r := newDCRig(t)
			srv := newDAEServer(t, mode)
			r.device("d1", "Hall AP", "192.0.2.10/32", srv.port())
			r.session("d1", "127.0.0.1", "S-0001", dcAlice, LevelJoin, "")
			start := time.Now()
			out, err := r.signOff(dcAlice)
			if err != nil || targets(out)["radius-device:d1"] != accounts.Unreachable {
				t.Fatalf("outcome %+v, %v; want unreachable", out, err)
			}
			if took := time.Since(start); took < r.reply {
				t.Errorf("answered in %s, before the bound %s: the answer was counted", took, r.reply)
			}
			if row, ok := r.rows()["S-0001"]; !ok || !row.Unconfirmed.Equal(dcNow) {
				t.Errorf("row %+v %v, want kept and marked", row, ok)
			}
			if a := r.d.Alerts(testCtx(t), dcNow); len(a) != 1 {
				t.Errorf("alerts %+v, want the warning", a)
			}
		})
	}
}

// freeUDPPort is a 127.0.0.1 port nothing listens on.
func freeUDPPort(t *testing.T) int {
	t.Helper()
	c, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := c.LocalAddr().(*net.UDPAddr).Port
	_ = c.Close()
	return p
}

// TC-1046-06: a closed port is unreachable, and the other device is still
// sent.
func TestSignOff_ClosedPort_TC1046_06(t *testing.T) {
	r := newDCRig(t)
	srv := newDAEServer(t, daeACK)
	r.device("d1", "Closed AP", "192.0.2.10/32", freeUDPPort(t))
	r.device("d2", "AP two", "192.0.2.11/32", srv.port())
	r.session("d1", "127.0.0.1", "S-0001", dcAlice, LevelJoin, "")
	r.session("d2", "127.0.0.1", "S-0002", dcAlice, LevelJoin, "")
	out, err := r.signOff(dcAlice)
	got := targets(out)
	if err != nil || got["radius-device:d1"] != accounts.Unreachable || got["radius-device:d2"] != accounts.Delivered {
		t.Fatalf("outcome %+v, %v", out, err)
	}
	if row := r.rows()["S-0001"]; !row.Unconfirmed.Equal(dcNow) {
		t.Errorf("d1's row %+v, want marked", row)
	}
	if srv.count() != 1 {
		t.Errorf("d2's packets %d, want 1", srv.count())
	}
	cleanLog(t, r.log.String())
}

// TC-1046-07: the packet's bytes and its Message-Authenticator, against
// vectors computed outside Go. With the secret dae-test-shared-secret-1046
// and Identifier 0x2a (from the injected Rand), the bytes before the
// authenticators are built by hand and hashed with openssl:
//
//	HDR=282a0048 Z=00000000000000000000000000000000
//	A=0107616c696365 2c08532d30303031 1f1330322d30302d30302d30302d30302d3031 (spaces removed)
//	MA=$(echo -n "$HDR$Z${A}5012$Z" | xxd -r -p | openssl dgst -md5 -mac HMAC -macopt key:dae-test-shared-secret-1046 -r)
//	RA=$( (echo -n "$HDR$Z${A}5012$MA" | xxd -r -p; printf %s dae-test-shared-secret-1046) | openssl dgst -md5 -r)
//
// The wire is HDR RA A 5012 MA. The no-station packet drops the
// Calling-Station-Id and is 0x35 long.
func TestDisconnectPacket_Vectors_TC1046_07(t *testing.T) {
	const (
		full      = "282a004854d378bf69d59f66b0ddea7fd42d8f330107616c6963652c08532d303030311f1330322d30302d30302d30302d30302d303150120c95e87b2f4e056bf0cc38216096ed55"
		noStation = "282a0035937121386106a8ca16c3739109d2078b0107616c6963652c08532d303030315012f11b20a166961758c7ae10be8d5e4b7a"
	)
	id := identifierFrom(t, 0x2a)
	for name, c := range map[string]struct {
		s    Session
		want string
	}{
		"with a station": {Session{SessionKey: SessionKey{SessionID: "S-0001"}, UserName: "alice", Station: "02-00-00-00-00-01"}, full},
		"no station":     {Session{SessionKey: SessionKey{SessionID: "S-0001"}, UserName: "alice"}, noStation},
	} {
		p, err := disconnectPacket(id, []byte(daeSecret), c.s)
		if err != nil {
			t.Fatal(err)
		}
		wire, err := p.Encode()
		if err != nil {
			t.Fatal(err)
		}
		if got := hex.EncodeToString(wire); got != c.want {
			t.Errorf("%s:\n got %s\nwant %s", name, got, c.want)
		}
		back, err := radius.Parse(wire, []byte(daeSecret))
		if err != nil {
			t.Fatal(err)
		}
		mas, _ := rfc2869.MessageAuthenticator_Gets(back)
		if len(mas) != 1 || rfc2865.UserName_GetString(back) != "alice" || rfc2866.AcctSessionID_GetString(back) != "S-0001" {
			t.Errorf("%s: attributes %+v", name, back.Attributes)
		}
		stations, _ := rfc2865.CallingStationID_GetStrings(back)
		if (c.s.Station == "") != (len(stations) == 0) {
			t.Errorf("%s: Calling-Station-Id %v", name, stations)
		}
	}
}

// identifierFrom draws the packet Identifier as SignOff does, from a Rand
// that yields b.
func identifierFrom(t *testing.T, b byte) byte {
	t.Helper()
	r := newDCRig(t)
	r.d.d.Rand = strings.NewReader(string([]byte{b}))
	id, err := r.d.identifier()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// TC-1046-08: RADIUS off does nothing at all, a failing read fails closed
// with no packet, and an account that is gone is still signed off.
func TestSignOff_OffAndFailures_TC1046_08(t *testing.T) {
	setup := func(t *testing.T, mode daeMode) (*dcRig, *daeServer) {
		r := newDCRig(t)
		srv := newDAEServer(t, mode)
		r.device("d1", "Hall AP", "192.0.2.10/32", srv.port())
		r.session("d1", "127.0.0.1", "S-0001", dcAlice, LevelJoin, "")
		r.devices.calls = 0
		return r, srv
	}
	t.Run("a RADIUS off", func(t *testing.T) {
		r, srv := setup(t, daeACK)
		r.state.st.Enabled = false
		out, err := r.signOff(dcAlice)
		if err != nil || out.Outcome != hookNotNeeded || len(out.Targets) != 0 {
			t.Errorf("outcome %+v, %v", out, err)
		}
		if r.sessions.calls+r.ids.readCount()+r.devices.calls+len(r.secrets.callLog())+srv.count() != 0 {
			t.Errorf("calls: sessions %d, accounts %d, devices %d, secrets %v, packets %d", r.sessions.calls, r.ids.readCount(),
				r.devices.calls, r.secrets.callLog(), srv.count())
		}
	})
	for name, fail := range map[string]func(*dcRig){
		"b the state read fails":    func(r *dcRig) { r.state.err = errDC },
		"c the sessions read fails": func(r *dcRig) { r.sessions.err = errDC },
		"d the account read fails":  func(r *dcRig) { r.ids.err = errDC },
	} {
		t.Run(name, func(t *testing.T) {
			r, srv := setup(t, daeACK)
			fail(r)
			if _, err := r.signOff(dcAlice); !errors.Is(err, errDC) {
				t.Errorf("err %v, want the read's", err)
			}
			if srv.count() != 0 {
				t.Errorf("packets %d, want none", srv.count())
			}
		})
	}
	t.Run("e the account is gone", func(t *testing.T) {
		r, srv := setup(t, daeSilent)
		delete(r.ids.acct, dcAlice)
		if out, err := r.signOff(dcAlice); err != nil || targets(out)["radius-device:d1"] != accounts.Unreachable {
			t.Fatalf("outcome %+v, %v", out, err)
		}
		if srv.count() != 1 {
			t.Errorf("packets %d, want 1", srv.count())
		}
		if row := r.rows()["S-0001"]; row.Person != "a person whose account was deleted" {
			t.Errorf("row person %q", row.Person)
		}
		if a := r.d.Alerts(testCtx(t), dcNow); len(a) != 1 || !strings.Contains(a[0].Detail, "ended a person whose account was deleted's session") {
			t.Errorf("alerts %+v", a)
		}
	})
}

// TC-1046-09: no recorded session is not_needed, with no account read.
func TestSignOff_NoSessions_TC1046_09(t *testing.T) {
	r := newDCRig(t)
	out, err := r.signOff(dcAlice)
	if err != nil || out.Outcome != hookNotNeeded || len(out.Targets) != 0 || r.ids.readCount() != 0 {
		t.Errorf("outcome %+v, %v, account reads %d", out, err, r.ids.readCount())
	}
}

// TC-1046-10: a RadSec device and a port-0 device are named as lasting until
// Session-Timeout and sent nothing, and alone never make the outcome ended
// (F-1046-07, F-1046-18).
func TestSignOff_CantSend_TC1046_10(t *testing.T) {
	setup := func(t *testing.T) (*dcRig, *daeServer) {
		r := newDCRig(t)
		srv := newDAEServer(t, daeACK)
		r.deviceWith(DeviceRow{ID: "rs", Name: "RadSec AP", Address: netip.MustParsePrefix("192.0.2.20/32"), Uses: Uses{Access: true},
			Transport: TransportRadSec, DisconnectPort: srv.port()})
		r.device("p0", "No-port AP", "192.0.2.21/32", 0)
		r.session("rs", "127.0.0.1", "S-0001", dcAlice, LevelJoin, "")
		r.session("p0", "127.0.0.1", "S-0002", dcAlice, LevelJoin, "")
		return r, srv
	}
	t.Run("a beside a capable device", func(t *testing.T) {
		r, srv := setup(t)
		ok := newDAEServer(t, daeACK)
		r.device("d3", "AP three", "192.0.2.22/32", ok.port())
		r.session("d3", "127.0.0.1", "S-0003", dcAlice, LevelJoin, "")
		out, err := r.signOff(dcAlice)
		want := map[string]accounts.Result{"radius-device:rs": UntilSessionTimeout, "radius-device:p0": UntilSessionTimeout,
			"radius-device:d3": accounts.Delivered}
		if err != nil || out.Outcome != hookEnded || !reflect.DeepEqual(targets(out), want) {
			t.Fatalf("outcome %+v, %v", out, err)
		}
		if srv.count() != 0 || ok.count() != 1 {
			t.Errorf("packets: radsec's port %d, d3 %d", srv.count(), ok.count())
		}
		if got := logLines(r.log.String(), "level=INFO", "result=until_session_timeout"); len(got) != 2 {
			t.Errorf("INFO until_session_timeout lines %v", got)
		}
		rows := r.rows()
		if !rows["S-0001"].Unconfirmed.IsZero() || !rows["S-0002"].Unconfirmed.IsZero() {
			t.Errorf("rows marked %+v", rows)
		}
		if a := r.d.Alerts(testCtx(t), dcNow); len(a) != 0 {
			t.Errorf("alerts %+v", a)
		}
		cleanLog(t, r.log.String())
	})
	t.Run("b alone", func(t *testing.T) {
		r, srv := setup(t)
		out, err := r.signOff(dcAlice)
		want := map[string]accounts.Result{"radius-device:rs": UntilSessionTimeout, "radius-device:p0": UntilSessionTimeout}
		if err != nil || out.Outcome != hookNotNeeded || !reflect.DeepEqual(targets(out), want) || srv.count() != 0 {
			t.Errorf("outcome %+v, %v, packets %d", out, err, srv.count())
		}
	})
}

// TC-1046-11: one unreadable secret makes that device unreachable, with one
// ERROR record, and the other device is still delivered; no secret is
// logged.
func TestSignOff_UnreadableSecret_TC1046_11(t *testing.T) {
	r := newDCRig(t)
	s1, s2 := newDAEServer(t, daeACK), newDAEServer(t, daeACK)
	r.device("d1", "AP one", "192.0.2.10/32", s1.port())
	r.device("d2", "AP two", "192.0.2.11/32", s2.port())
	r.session("d1", "127.0.0.1", "S-0001", dcAlice, LevelJoin, "")
	r.session("d2", "127.0.0.1", "S-0002", dcAlice, LevelJoin, "")
	r.secrets.failWith("read", "d1", errDC)
	out, err := r.signOff(dcAlice)
	got := targets(out)
	if err != nil || got["radius-device:d1"] != accounts.Unreachable || got["radius-device:d2"] != accounts.Delivered || out.Outcome != hookEnded {
		t.Fatalf("outcome %+v, %v", out, err)
	}
	if lines := logLines(r.log.String(), "level=ERROR", "device_id=d1", "ref=devices/radius/d1", "err="); len(lines) != 1 {
		t.Errorf("ERROR lines %v", lines)
	}
	if s1.count() != 0 || s2.count() != 1 {
		t.Errorf("packets %d and %d", s1.count(), s2.count())
	}
	cleanLog(t, r.log.String())
}

// TC-1046-12: every Disconnect is bound to the primary LAN address; no
// address is no packet (F-1046-20: the outcome is still ended).
func TestSignOff_SourceAddress_TC1046_12(t *testing.T) {
	setup := func(t *testing.T, lan func() lanaddr.Snapshot) (*dcRig, *daeServer) {
		r := newDCRig(t)
		r.lan = lan
		r.build()
		srv := newDAEServer(t, daeACK)
		r.device("d1", "Hall AP", "192.0.2.10/32", srv.port())
		r.session("d1", "127.0.0.1", "S-0001", dcAlice, LevelJoin, "")
		return r, srv
	}
	t.Run("a the primary is the source", func(t *testing.T) {
		r, srv := setup(t, loopbackLAN("127.0.0.1"))
		if _, err := r.signOff(dcAlice); err != nil {
			t.Fatal(err)
		}
		_, from := srv.received()
		if len(from) != 1 || !from[0].(*net.UDPAddr).IP.Equal(net.IPv4(127, 0, 0, 1)) {
			t.Errorf("sources %v", from)
		}
	})
	t.Run("b a primary not on the host", func(t *testing.T) {
		r, srv := setup(t, loopbackLAN("192.0.2.1"))
		out, err := r.signOff(dcAlice)
		if err != nil || out.Outcome != hookEnded || targets(out)["radius-device:d1"] != accounts.Unreachable || srv.count() != 0 {
			t.Errorf("outcome %+v, %v, packets %d", out, err, srv.count())
		}
		if lines := logLines(r.log.String(), "level=WARN", "result=no_answer", "reason=bind"); len(lines) != 1 {
			t.Errorf("bind WARN lines %v", lines)
		}
		cleanLog(t, r.log.String())
	})
	t.Run("c no LAN address", func(t *testing.T) {
		r, srv := setup(t, func() lanaddr.Snapshot { return lanaddr.Snapshot{} })
		out, err := r.signOff(dcAlice)
		if err != nil || out.Outcome != hookEnded || targets(out)["radius-device:d1"] != accounts.Unreachable || srv.count() != 0 {
			t.Errorf("outcome %+v, %v, packets %d", out, err, srv.count())
		}
		if lines := logLines(r.log.String(), "level=WARN", "reason=no_lan_address"); len(lines) != 1 {
			t.Errorf("no_lan_address WARN lines %v", lines)
		}
		if row := r.rows()["S-0001"]; !row.Unconfirmed.Equal(dcNow) {
			t.Errorf("row %+v, want marked", row)
		}
		cleanLog(t, r.log.String())
	})
}

// TC-1046-13: two sessions on one device give one target, the worst.
func TestSignOff_WorstPerDevice_TC1046_13(t *testing.T) {
	r := newDCRig(t)
	srv := newDAEServer(t, daeACK)
	srv.silence("S-0002")
	r.device("d1", "Hall AP", "192.0.2.10/32", srv.port())
	r.session("d1", "127.0.0.1", "S-0001", dcAlice, LevelJoin, "")
	r.session("d1", "127.0.0.1", "S-0002", dcAlice, LevelGearRead, "")
	out, err := r.signOff(dcAlice)
	if err != nil || len(out.Targets) != 1 || out.Targets[0] != (accounts.TargetResult{Target: "radius-device:d1", Result: accounts.Unreachable}) {
		t.Fatalf("outcome %+v, %v", out, err)
	}
	rows := r.rows()
	if _, ok := rows["S-0001"]; ok {
		t.Error("the ACKed row is still there")
	}
	if !rows["S-0002"].Unconfirmed.Equal(dcNow) {
		t.Errorf("the unanswered row %+v, want marked", rows["S-0002"])
	}
	cleanLog(t, r.log.String())
}

// TC-1046-14: mustDisconnect, keyed on today's values.
func TestMustDisconnect_TC1046_14(t *testing.T) {
	v := secret.New([]byte("phc"))
	rec := []DeviceRecord{{ID: "phone"}}
	cert := Session{Level: LevelJoin, RecordID: "phone"}
	ttls := Session{Level: LevelJoin}
	gear := Session{Level: LevelGearRead}
	acct := func(enabled bool, verifier secret.Value, devices []DeviceRecord, grants ...Level) NetworkAccount {
		return NetworkAccount{ID: dcAlice, Enabled: enabled, Grants: grants, Verifier: verifier, Devices: devices}
	}
	for _, c := range []struct {
		name  string
		a     NetworkAccount
		found bool
		s     Session
		want  bool
	}{
		{"account not found", NetworkAccount{}, false, gear, true},
		{"disabled", acct(false, v, rec, LevelJoin, LevelGearRead), true, cert, true},
		{"certificate, join removed", acct(true, v, rec, LevelGearRead), true, cert, true},
		{"certificate, record removed, join held", acct(true, v, nil, LevelJoin), true, cert, true},
		{"EAP-TTLS, join removed", acct(true, v, nil, LevelGearRead), true, ttls, true},
		{"gear-read, gear-read removed", acct(true, v, nil, LevelJoin), true, gear, true},
		// geekdojo/geekdojo-brain#1292: a stored gear-admin is ignored.
		{"gear-read holder with a stored gear-admin", acct(true, v, nil, LevelGearRead, levelRetired), true, gear, false},
		{"gear-read, no verifier, gear-read held", acct(true, secret.Value{}, nil, LevelGearRead), true, gear, true},
		{"EAP-TTLS, no verifier, join held", acct(true, secret.Value{}, nil, LevelJoin), true, ttls, true},
		{"certificate kept, join held, verifier", acct(true, v, rec, LevelJoin), true, cert, false},
		{"certificate kept, join held, no verifier", acct(true, secret.Value{}, rec, LevelJoin), true, cert, false},
		{"EAP-TTLS, join held, verifier", acct(true, v, nil, LevelJoin), true, ttls, false},
		{"gear-read held, verifier", acct(true, v, nil, LevelGearRead), true, gear, false},
		{"remove_access-shaped, certificate", acct(true, v, rec, LevelJoin, LevelGearRead), true, cert, false},
		{"remove_access-shaped, EAP-TTLS", acct(true, v, rec, LevelJoin, LevelGearRead), true, ttls, false},
		{"remove_access-shaped, gear-read", acct(true, v, rec, LevelJoin, LevelGearRead), true, gear, false},
	} {
		if got := mustDisconnect(c.a, c.found, c.s); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

// TC-1046-15: the network step over SignOff, for every kind it runs.
func TestNetworkHook_SignOff_TC1046_15(t *testing.T) {
	delivered := []accounts.TargetResult{{Target: "radius-device:d1", Result: accounts.Delivered}}
	fixed := func(out accounts.Outcome, err error) signOffFunc {
		return func(context.Context, string) (accounts.Outcome, error) { return out, err }
	}
	hook := func(t *testing.T, f *credFake, s signOffer) *NetworkHook {
		h, err := NewNetworkHook(f, f, &sync.Mutex{}, s)
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	for name, kind := range map[string]accounts.RevokeKind{"a disable": accounts.Disable, "b delete (account gone)": accounts.Delete} {
		t.Run(name, func(t *testing.T) {
			out, err := hook(t, newCredFake(), fixed(accounts.Outcome{Outcome: hookEnded, Targets: delivered}, nil)).Revoke(testCtx(t), dcAlice, kind)
			if err != nil || out.Outcome != hookEnded || !reflect.DeepEqual(out.Targets, delivered) {
				t.Errorf("outcome %+v, %v", out, err)
			}
		})
	}
	t.Run("c network change, join removed", func(t *testing.T) {
		r := newDCRig(t)
		srv := newDAEServer(t, daeACK)
		r.device("d1", "Hall AP", "192.0.2.10/32", srv.port())
		r.session("d1", "127.0.0.1", "S-0001", dcAlice, LevelJoin, "aaaaaaaaaaaaaaaa")
		f := newCredFake()
		f.add(dcAlice, LevelGearRead)
		f.accounts[dcAlice].devices = []string{"aaaaaaaaaaaaaaaa:01:linux:1800000000:phone"}
		f.accounts[dcAlice].verifier = []byte("phc")
		r.accts = f
		r.build()
		out, err := hook(t, f, r.d).Revoke(jobCtx(t), dcAlice, accounts.NetworkChange)
		want := []accounts.TargetResult{{Target: targetDevices, Result: accounts.Delivered}, {Target: "radius-device:d1", Result: accounts.Delivered}}
		if err != nil || out.Outcome != hookRemoved || !reflect.DeepEqual(out.Targets, want) || srv.count() != 1 {
			t.Errorf("outcome %+v, %v, packets %d", out, err, srv.count())
		}
	})
	t.Run("d network change, gear-read removed", func(t *testing.T) {
		r := newDCRig(t)
		srv := newDAEServer(t, daeACK)
		r.device("d1", "Switch", "192.0.2.10/32", srv.port())
		r.session("d1", "127.0.0.1", "S-0001", dcAlice, LevelGearRead, "")
		f := newCredFake()
		f.add(dcAlice, LevelJoin)
		f.accounts[dcAlice].verifier = []byte("phc")
		r.accts = f
		r.build()
		out, err := hook(t, f, r.d).Revoke(jobCtx(t), dcAlice, accounts.NetworkChange)
		if err != nil || out.Outcome != hookEnded || targets(out)["radius-device:d1"] != accounts.Delivered || srv.count() != 1 {
			t.Errorf("outcome %+v, %v, packets %d", out, err, srv.count())
		}
	})
	t.Run("e remove_access, grants intact", func(t *testing.T) {
		r := newDCRig(t)
		srv := newDAEServer(t, daeACK)
		r.device("d1", "Hall AP", "192.0.2.10/32", srv.port())
		r.session("d1", "127.0.0.1", "S-0001", dcAlice, LevelJoin, "")
		r.session("d1", "127.0.0.1", "S-0002", dcAlice, LevelGearRead, "")
		f := newCredFake()
		f.add(dcAlice, LevelJoin, LevelGearRead)
		f.accounts[dcAlice].verifier = []byte("phc")
		r.accts = f
		r.build()
		out, err := hook(t, f, r.d).Revoke(jobCtx(t), dcAlice, accounts.RemoveAccess)
		if err != nil || out.Outcome != hookNotNeeded || srv.count() != 0 {
			t.Errorf("outcome %+v, %v, packets %d", out, err, srv.count())
		}
	})
	t.Run("f the accounts lock is free", func(t *testing.T) {
		lock := &sync.Mutex{}
		free := false
		f := newCredFake()
		f.add(dcAlice)
		h, err := NewNetworkHook(f, f, lock, signOffFunc(func(context.Context, string) (accounts.Outcome, error) {
			if free = lock.TryLock(); free {
				lock.Unlock()
			}
			return accounts.Outcome{Outcome: hookNotNeeded}, nil
		}))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := h.Revoke(testCtx(t), dcAlice, accounts.NetworkChange); err != nil || !free {
			t.Errorf("err %v, lock free during SignOff %v", err, free)
		}
	})
	t.Run("g a sign-off error", func(t *testing.T) {
		// The revoker wraps every hook error in hookSentence[StepNetwork],
		// "Rasputin couldn't end this person's network access. Try again."
		// (accounts' TestRevoke_Hooks); the hook returns it plain.
		_, err := hook(t, newCredFake(), fixed(accounts.Outcome{}, errDC)).Revoke(testCtx(t), dcAlice, accounts.Disable)
		var se *accounts.StepError
		if !errors.Is(err, errDC) || errors.As(err, &se) {
			t.Errorf("err %v (%T), want the plain wrapped error", err, err)
		}
	})
	t.Run("h only until_session_timeout targets", func(t *testing.T) {
		until := []accounts.TargetResult{{Target: "radius-device:p0", Result: UntilSessionTimeout}}
		out, err := hook(t, newCredFake(), fixed(accounts.Outcome{Outcome: hookNotNeeded, Targets: until}, nil)).Revoke(testCtx(t), dcAlice, accounts.Disable)
		if err != nil || out.Outcome != hookNotNeeded || !reflect.DeepEqual(out.Targets, until) {
			t.Errorf("outcome %+v, %v", out, err)
		}
	})
}

// TC-1046-29 (the hook's half): the network step's result is the hook's
// Outcome, which the revoker records as it is (accounts' TestRevoke_Hooks
// proves the recording); a Disable's carries both devices' results and
// ended.
func TestNetworkHook_ResultJSON_TC1046_29(t *testing.T) {
	r := newDCRig(t)
	ok, silent := newDAEServer(t, daeACK), newDAEServer(t, daeSilent)
	r.device("d1", "AP one", "192.0.2.10/32", ok.port())
	r.device("d2", "AP two", "192.0.2.11/32", silent.port())
	r.session("d1", "127.0.0.1", "S-0001", dcAlice, LevelJoin, "")
	r.session("d2", "127.0.0.1", "S-0002", dcAlice, LevelJoin, "")
	f := newCredFake()
	h, err := NewNetworkHook(f, f, &sync.Mutex{}, r.d)
	if err != nil {
		t.Fatal(err)
	}
	out, err := h.Revoke(jobCtx(t), dcAlice, accounts.Disable)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(out)
	want := `{"outcome":"ended","targets":[{"target":"radius-device:d1","result":"delivered"},{"target":"radius-device:d2","result":"unreachable"}]}`
	if string(b) != want {
		t.Errorf("result\n got %s\nwant %s", b, want)
	}
}

// TC-1046-22: the warning clears on each fact, and 7 days after the mark;
// an Interim-Update keeps it; a read error is one ERROR and no alert. The
// facts reach the store through the decider's accounting, as the NAS's
// requests do.
func TestUnconfirmedAlert_Clears_TC1046_22(t *testing.T) {
	const dev = "gear-1"
	mark := func(t *testing.T) (*drig, *dcRig) {
		dr := newDrig(t)
		r := newDCRigOn(t, dr.store)
		srv := newDAEServer(t, daeSilent)
		r.device(dev, "Hall AP", "192.0.2.10/32", srv.port())
		r.session(dev, "127.0.0.1", "S-0001", dcAlice, LevelJoin, "")
		if _, err := r.signOff(dcAlice); err != nil || len(r.d.Alerts(testCtx(t), dcNow)) != 1 {
			t.Fatalf("no warning to clear (%v)", err)
		}
		return dr, r
	}
	account := func(t *testing.T, dr *drig, status string) {
		if d := dr.dec.Account(testCtx(t), self, AccountingRequest{Device: dev, Status: status, NASIP: "127.0.0.1", SessionID: "S-0001",
			Tagged: true, Level: LevelJoin, AccountID: dcAlice}); d.Outcome != OutcomeAccept {
			t.Fatalf("%s: %+v", status, d)
		}
	}
	for _, status := range []string{acctStop, acctOn, acctOff} {
		t.Run("cleared by "+status, func(t *testing.T) {
			dr, r := mark(t)
			account(t, dr, status)
			if a := r.d.Alerts(testCtx(t), dcNow); len(a) != 0 {
				t.Errorf("alerts %+v", a)
			}
		})
	}
	t.Run("cleared by the device's removal", func(t *testing.T) {
		_, r := mark(t)
		if err := r.store.DeleteDevice(testCtx(t), dev); err != nil {
			t.Fatal(err)
		}
		if a := r.d.Alerts(testCtx(t), dcNow); len(a) != 0 {
			t.Errorf("alerts %+v", a)
		}
	})
	t.Run("cleared by a later ACKed sign-off", func(t *testing.T) {
		_, r := mark(t)
		srv := newDAEServer(t, daeACK)
		row, err := r.store.GetDevice(testCtx(t), dev)
		if err != nil {
			t.Fatal(err)
		}
		row.DisconnectPort = srv.port()
		if err := r.store.UpdateDevice(testCtx(t), row); err != nil {
			t.Fatal(err)
		}
		if _, err := r.signOff(dcAlice); err != nil {
			t.Fatal(err)
		}
		if a := r.d.Alerts(testCtx(t), dcNow); len(a) != 0 {
			t.Errorf("alerts %+v", a)
		}
	})
	t.Run("the 7-day bound runs from the mark", func(t *testing.T) {
		_, r := mark(t)
		if _, err := r.store.db.ExecContext(testCtx(t), `UPDATE radius_sessions SET updated_ms = ?`,
			dcNow.Add(-30*24*time.Hour).UnixMilli()); err != nil {
			t.Fatal(err)
		}
		if a := r.d.Alerts(testCtx(t), dcNow.Add(radiusSessionLifetime-time.Millisecond)); len(a) != 1 {
			t.Errorf("a millisecond before the bound, alerts %+v", a)
		}
		if a := r.d.Alerts(testCtx(t), dcNow.Add(radiusSessionLifetime)); len(a) != 0 {
			t.Errorf("at the bound, alerts %+v", a)
		}
	})
	t.Run("an Interim-Update keeps it", func(t *testing.T) {
		dr, r := mark(t)
		account(t, dr, acctInterim)
		if a := r.d.Alerts(testCtx(t), dcNow); len(a) != 1 {
			t.Errorf("alerts %+v", a)
		}
	})
	t.Run("a store read error", func(t *testing.T) {
		_, r := mark(t)
		r.sessions.unconfErr = errDC
		if a := r.d.Alerts(testCtx(t), dcNow); a != nil {
			t.Errorf("alerts %+v", a)
		}
		if lines := logLines(r.log.String(), "level=ERROR", "unconfirmed sign-offs"); len(lines) != 1 {
			t.Errorf("ERROR lines %v", lines)
		}
	})
}

// TC-1046-32: the decider's own clear after 100 wrong passwords signs no one
// off (RK-2): the verifier is cleared, no packet is sent, and the session
// row stays unmarked. The decider has no sign-off collaborator at all.
func TestDecider_ClearSignsNobodyOff_TC1046_32(t *testing.T) {
	dr := newDrig(t)
	r := newDCRigOn(t, dr.store)
	srv := newDAEServer(t, daeACK)
	r.device("gear-1", "Switch", "192.0.2.10/32", srv.port())
	r.session("gear-1", "127.0.0.1", "S-0001", aliceID, LevelGearRead, "")
	dr.missPastWaits(clearAt)
	if dr.accounts.hasVerifier(aliceID) {
		t.Fatal("the 100th failure kept the verifier")
	}
	if srv.count() != 0 {
		t.Errorf("packets %d, want none", srv.count())
	}
	if row := r.rows()["S-0001"]; !row.Unconfirmed.IsZero() {
		t.Errorf("row %+v, want unmarked", row)
	}
	so := reflect.TypeOf((*signOffer)(nil)).Elem()
	disc := reflect.TypeOf(&Disconnector{})
	ty := reflect.TypeOf(DeciderDeps{})
	for i := range ty.NumField() {
		f := ty.Field(i)
		if f.Type.Kind() == reflect.Interface && (f.Type.Implements(so) || (f.Type.NumMethod() > 0 && disc.Implements(f.Type))) {
			t.Errorf("DeciderDeps.%s can sign someone off", f.Name)
		}
	}
}

// TC-1046-33: a Disconnect goes to the session's NAS address, never the
// device's registered prefix (F-1046-17).
func TestSignOff_NASAddressNotPrefix_TC1046_33(t *testing.T) {
	r := newDCRig(t)
	srv := newDAEServer(t, daeACK)
	// The registry's form refuses loopback; the store takes it.
	r.device("d1", "Range", "127.0.0.0/24", srv.port())
	r.session("d1", "127.0.0.1", "S-0001", dcAlice, LevelJoin, "")
	out, err := r.signOff(dcAlice)
	if err != nil || targets(out)["radius-device:d1"] != accounts.Delivered || srv.count() != 1 {
		t.Errorf("outcome %+v, %v, packets %d", out, err, srv.count())
	}
	if rows := r.rows(); len(rows) != 0 {
		t.Errorf("rows %v", rows)
	}
	cleanLog(t, r.log.String())
}

// TC-1046-26 (the constructors): NewDisconnector refuses each missing
// collaborator, and NewNetworkHook and NewCredentials a missing sign-off.
func TestConstructors_TC1046_26(t *testing.T) {
	r := newDCRig(t)
	full := r.d.d
	v := reflect.ValueOf(&full).Elem()
	for i := range v.NumField() {
		d := full
		reflect.ValueOf(&d).Elem().Field(i).Set(reflect.Zero(v.Type().Field(i).Type))
		if _, err := NewDisconnector(d); err == nil {
			t.Errorf("NewDisconnector accepted a missing %s", v.Type().Field(i).Name)
		}
	}
	if _, err := NewDisconnector(full); err != nil {
		t.Errorf("full deps: %v", err)
	}
	f := newCredFake()
	if _, err := NewNetworkHook(f, f, &sync.Mutex{}, nil); err == nil {
		t.Error("NewNetworkHook accepted no sign-off")
	}
	c := newCredRig(t).c.d
	c.SignOff = nil
	if _, err := NewCredentials(c); err == nil {
		t.Error("NewCredentials accepted no sign-off")
	}
}
