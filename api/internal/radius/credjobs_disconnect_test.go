package radius

import (
	"encoding/json"
	"net/netip"
	"slices"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
)

// The credential jobs' disconnect step (geekdojo/geekdojo-brain#1046): the
// real Disconnector over the rig's store, each device a real layeh
// PacketServer on 127.0.0.1.

// daeDevice registers a UDP device answering as mode, with the test secret,
// and returns its server.
func (r *credRig) daeDevice(id, address string, mode daeMode) *daeServer {
	r.t.Helper()
	srv := newDAEServer(r.t, mode)
	if err := r.store.InsertDevice(testCtx(r.t), DeviceRow{ID: id, Name: id, Address: netip.MustParsePrefix(address),
		Uses: Uses{Gear: true, Access: true}, Transport: TransportUDP, DisconnectPort: srv.port()}); err != nil {
		r.t.Fatal(err)
	}
	r.secrets.mu.Lock()
	r.secrets.vals["devices/radius/"+id] = []byte(daeSecret)
	r.secrets.mu.Unlock()
	return srv
}

// session records a session for account on device from 127.0.0.1.
func (r *credRig) session(device, id, account string, level Level, record string) {
	r.t.Helper()
	if err := r.store.UpsertSession(testCtx(r.t), Session{SessionKey: SessionKey{Device: device, NASIP: "127.0.0.1", SessionID: id},
		AccountID: account, Level: level, RecordID: record, UserName: "alice@" + id, Updated: dcNow}); err != nil {
		r.t.Fatal(err)
	}
}

// sessionIDs are account's recorded sessions' ids.
func (r *credRig) sessionIDs(account string) []string {
	r.t.Helper()
	got, err := r.store.SessionsFor(testCtx(r.t), account)
	if err != nil {
		r.t.Fatal(err)
	}
	var ids []string
	for _, s := range got {
		ids = append(ids, s.SessionID)
	}
	slices.Sort(ids)
	return ids
}

// steps are the job's step names, and its disconnect step's outcome.
func (r *credRig) steps(j *jobs.Job) ([]string, accounts.Outcome) {
	r.t.Helper()
	steps, err := r.jstore.ListSteps(testCtx(r.t), j.ID)
	if err != nil {
		r.t.Fatal(err)
	}
	var (
		names []string
		out   accounts.Outcome
	)
	for _, s := range steps {
		names = append(names, s.Name)
		if s.Name == "disconnect" && len(s.Result) > 0 {
			if err := json.Unmarshal(s.Result, &out); err != nil {
				r.t.Fatal(err)
			}
		}
	}
	return names, out
}

// TC-1046-16: revoking certificate R1 signs off R1's session only; a failed
// account read at disconnect fails the job with its own sentence and one
// ERROR carrying the job id; the re-run completes and sends R1's.
func TestCredentialJobs_RevokeSignsOff_TC1046_16(t *testing.T) {
	r := newCredRig(t)
	r.enable()
	r.ids.add(credAlice, LevelJoin, LevelGearRead)
	r.ids.accounts[credAlice].verifier = []byte("phc")
	r.ids.accounts[credAlice].devices = []string{"aaaaaaaaaaaaaaaa:01:linux:1800000000:one", "bbbbbbbbbbbbbbbb:02:apple:1800000000:two"}
	d1 := r.daeDevice("d1", "192.0.2.10/32", daeACK)
	d2 := r.daeDevice("d2", "192.0.2.11/32", daeACK)
	d3 := r.daeDevice("d3", "192.0.2.12/32", daeACK)
	r.session("d1", "S-0001", credAlice, LevelJoin, "aaaaaaaaaaaaaaaa")
	r.session("d2", "S-0002", credAlice, LevelJoin, "bbbbbbbbbbbbbbbb")
	r.session("d3", "S-0003", credAlice, LevelGearRead, "")
	spec := accounts.DeviceSpec{AccountID: credAlice, DeviceID: "aaaaaaaaaaaaaaaa"}

	r.ids.readErr = errFake
	j := r.submit(person(credAlice), accounts.KindRevokeDeviceCertificate, spec, nil, false)
	failedWith(t, "the revoke with the account unreadable", j, sentenceRevokeSignOff)
	if r.result(j)["outcome"] != outcomeRevoked {
		t.Errorf("apply %v, want revoked", r.result(j))
	}
	if lines := logLines(r.log.String(), "level=ERROR", "event=radius.job.failed", "cause=disconnect", "job_id="+j.ID); len(lines) != 1 {
		t.Errorf("ERROR lines %v", lines)
	}
	if d1.count()+d2.count()+d3.count() != 0 {
		t.Errorf("packets sent with the account unreadable")
	}

	r.ids.readErr = nil
	j = r.submit(person(credAlice), accounts.KindRevokeDeviceCertificate, spec, nil, false)
	names, out := r.steps(j)
	if j.Status != jobs.StatusSucceeded || !slices.Equal(names, []string{"authorize", "apply", "disconnect"}) || r.result(j)["outcome"] != outcomeAbsent {
		t.Fatalf("the re-run: %s %q, steps %v, apply %v", j.Status, j.Error, names, r.result(j))
	}
	if d1.count() != 1 || d2.count() != 0 || d3.count() != 0 {
		t.Errorf("packets d1 %d, d2 %d, d3 %d; want R1's only", d1.count(), d2.count(), d3.count())
	}
	if got := targets(out); len(got) != 1 || got["radius-device:d1"] != accounts.Delivered {
		t.Errorf("disconnect %+v", out)
	}
	if ids := r.sessionIDs(credAlice); !slices.Equal(ids, []string{"S-0002", "S-0003"}) {
		t.Errorf("sessions left %v, want R2's and the PAP one", ids)
	}
	cleanLog(t, r.log.String(), j.ID)
}

// TC-1046-31: an administrator's clear of a network password signs off the
// sessions that password opened, PAP and EAP-TTLS, and leaves the
// certificate's alone (Epic session 2026-12-22, F-1046-12).
func TestCredentialJobs_ClearSignsOff_TC1046_31(t *testing.T) {
	r := newCredRig(t)
	r.enable()
	r.ids.add(credAlice, LevelJoin, LevelGearRead)
	r.ids.accounts[credAlice].verifier = []byte("phc")
	r.ids.accounts[credAlice].devices = []string{"aaaaaaaaaaaaaaaa:01:linux:1800000000:one"}
	pap := r.daeDevice("d1", "192.0.2.10/32", daeACK)
	ttls := r.daeDevice("d2", "192.0.2.11/32", daeACK)
	tls := r.daeDevice("d3", "192.0.2.12/32", daeACK)
	record := func() {
		r.session("d1", "S-0001", credAlice, LevelGearRead, "")
		r.session("d2", "S-0002", credAlice, LevelJoin, "")
		r.session("d3", "S-0003", credAlice, LevelJoin, "aaaaaaaaaaaaaaaa")
	}
	record()
	adm := person(credAdmin, "admin")

	r.ids.readErr = errFake
	j := r.submit(adm, accounts.KindClearNetworkPassword, ownSpec(credAlice), nil, true)
	failedWith(t, "the clear with the account unreadable", j, sentenceClearSignOff)
	if r.result(j)["outcome"] != outcomeCleared {
		t.Errorf("apply %v, want cleared", r.result(j))
	}
	if lines := logLines(r.log.String(), "level=ERROR", "event=radius.job.failed", "cause=disconnect", "job_id="+j.ID); len(lines) != 1 {
		t.Errorf("ERROR lines %v", lines)
	}
	if pap.count()+ttls.count()+tls.count() != 0 {
		t.Error("packets sent with the account unreadable")
	}

	r.ids.readErr = nil
	j = r.submit(adm, accounts.KindClearNetworkPassword, ownSpec(credAlice), nil, true)
	names, out := r.steps(j)
	if j.Status != jobs.StatusSucceeded || !slices.Equal(names, []string{"authorize", "apply", "disconnect"}) || r.result(j)["outcome"] != outcomeCleared {
		t.Fatalf("the re-run: %s %q, steps %v, apply %v", j.Status, j.Error, names, r.result(j))
	}
	if pap.count() != 1 || ttls.count() != 1 || tls.count() != 0 {
		t.Errorf("packets PAP %d, EAP-TTLS %d, EAP-TLS %d", pap.count(), ttls.count(), tls.count())
	}
	want := map[string]accounts.Result{"radius-device:d1": accounts.Delivered, "radius-device:d2": accounts.Delivered}
	if got := targets(out); len(got) != 2 || got["radius-device:d1"] != want["radius-device:d1"] || got["radius-device:d2"] != want["radius-device:d2"] {
		t.Errorf("disconnect %+v", out)
	}
	if ids := r.sessionIDs(credAlice); !slices.Equal(ids, []string{"S-0003"}) {
		t.Errorf("sessions left %v, want the certificate's", ids)
	}

	cleanLog(t, r.log.String(), j.ID)

	if err := r.store.SetEnabled(testCtx(t), false); err != nil {
		t.Fatal(err)
	}
	record()
	j = r.submit(adm, accounts.KindClearNetworkPassword, ownSpec(credAlice), nil, true)
	if _, out := r.steps(j); j.Status != jobs.StatusSucceeded || out.Outcome != hookNotNeeded || pap.count() != 1 || ttls.count() != 1 {
		t.Errorf("with RADIUS off: %s, disconnect %+v, packets %d %d", j.Status, out, pap.count(), ttls.count())
	}
}
