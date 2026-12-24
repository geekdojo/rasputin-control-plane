package radius

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/secrets"
	"github.com/geekdojo/rasputin-control-plane/api/internal/secretstore"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

// refusal is err's *Refused sentence, or "".
func refusal(err error) string {
	var r *Refused
	if errors.As(err, &r) {
		return r.Sentence
	}
	return ""
}

// TC-1045-01 (issue TC-01, unit half; LOG-SECRETS): a UDP device added,
// edited with a new secret and removed through the three workflows. Neither
// needle is in any spec, output, step record, event, log record, error
// string or page of the SQLite file; each is only in the fake store's write
// for devices/radius/<id>.
func TestRegistry_SecretOnlyInTheStore_TC1045_01(t *testing.T) {
	r := newRegRig(t)
	add := r.add(udpInput("core switch", "192.168.1.5", regSecret))
	id := r.deviceID(add)
	edit := r.edit(id, udpInput("core switch", "192.168.1.5", regSecret2))
	if edit.Status != jobs.StatusSucceeded {
		t.Fatalf("edit: %s %s", edit.Status, edit.Error)
	}
	rm := r.remove(id)
	if rm.Status != jobs.StatusSucceeded {
		t.Fatalf("remove: %s %s", rm.Status, rm.Error)
	}
	var ledger strings.Builder
	for _, j := range []*jobs.Job{add, edit, rm} {
		ledger.WriteString(r.recordJSON(j.ID))
		ledger.WriteString(j.Error)
	}
	var db []byte
	for _, suffix := range []string{"", "-wal"} {
		b, err := os.ReadFile(r.db + suffix)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
		db = append(db, b...)
	}
	for _, needle := range []string{regSecret, regSecret2} {
		if strings.Contains(ledger.String(), needle) {
			t.Errorf("%s is in a job's spec, output, step or event", needle)
		}
		if strings.Contains(r.log.String(), needle) {
			t.Errorf("%s is in a log record", needle)
		}
		if bytes.Contains(db, []byte(needle)) {
			t.Errorf("%s is in a page of the SQLite file", needle)
		}
		hits := 0
		for _, w := range r.sec.writes {
			if bytes.Equal(w, []byte(needle)) {
				hits++
			}
		}
		if hits != 1 {
			t.Errorf("%s is in %d store writes, want 1", needle, hits)
		}
	}
	for _, a := range r.sec.actors {
		if a != secrets.DeviceActor("radius") {
			t.Errorf("a store call ran as %v, want DeviceActor(radius)", a)
		}
	}
	if r.reg.holds.size() != 0 {
		t.Errorf("%d held values remain after the jobs ended", r.reg.holds.size())
	}
}

// TC-1045-03 (unit half): a pasted 12-character secret is refused with its
// sentence, and no job is submitted.
func TestRegistry_ShortSecretRefused_TC1045_03(t *testing.T) {
	r := newRegRig(t)
	_, err := r.reg.CheckAdd(testCtx(t), regAdmin, udpInput("sw", "192.168.1.5", "Ab3dE6gH9jK2"))
	if got := refusal(err); got != "A shared secret must be at least 16 characters." {
		t.Fatalf("CheckAdd = %v (%q), want the short sentence", err, got)
	}
	if js, err := r.jstore.ListJobsByKind(testCtx(t), KindDeviceAdd, 100); err != nil || len(js) != 0 {
		t.Errorf("jobs after a refused add = %d, %v; want none", len(js), err)
	}
}

// TC-1045-04: CheckSharedSecret's bounds, characters and deny list, and the
// one character predicate: across all 256 byte values, sharedSecretByte
// accepts exactly the bytes secretLine renders.
func TestCheckSharedSecret_TC1045_04(t *testing.T) {
	r := newRegRig(t)
	deny := r.reg.d.Deny
	const chars = "A shared secret can use only letters, digits and printable symbols other than spaces, quotation marks, backslashes, $ and %."
	base := "Zq7Lr2Vt9Xm4Kp8" // 15
	printable := strings.Repeat("aB3~!#&'()*+,-./:;<=>?@[]^_`{|}", 5)[:128]
	for _, c := range []struct {
		name, in, want string
	}{
		{"15 bytes", base, "A shared secret must be at least 16 characters."},
		{"16 alphanumerics", base + "N", ""},
		{"128 printable", printable, ""},
		{"129", printable + "x", "A shared secret must be at most 128 characters."},
		{"a space", base + " ", chars},
		{"a quotation mark", base + `"`, chars},
		{"a backslash", base + `\`, chars},
		{"a dollar", base + "$", chars},
		{"a percent", base + "%", chars},
		{"DEL", base + "\x7f", chars},
		{"a control byte", base + "\x01", chars},
		{"non-ASCII", base + "é", chars},
		{"deny-listed", regDenied, "That shared secret is too common. Choose another."},
	} {
		got, err := CheckSharedSecret(secret.New([]byte(c.in)), deny)
		if err != nil || got != c.want {
			t.Errorf("%s: %q, %v; want %q", c.name, got, err, c.want)
		}
	}
	for b := 0; b < 256; b++ {
		_, err := secretLine(secret.New(append([]byte("Zq7Lr2Vt9Xm4"), byte(b))))
		if sharedSecretByte(byte(b)) != (err == nil) {
			t.Errorf("byte 0x%02x: sharedSecretByte %v, secretLine error %v", b, sharedSecretByte(byte(b)), err)
		}
	}
}

// TC-1045-05 (unit half, ERR-CLOSED): a deny list that cannot be read
// refuses the add with ErrDenyListUnreadable, one ERROR record
// pwpolicy.list_unreadable, and no job.
func TestRegistry_DenyListUnreadable_TC1045_05(t *testing.T) {
	r := newRegRig(t)
	if err := os.RemoveAll(r.listDir); err != nil {
		t.Fatal(err)
	}
	_, err := r.reg.CheckAdd(testCtx(t), regAdmin, udpInput("sw", "192.168.1.5", regSecret))
	if !errors.Is(err, ErrDenyListUnreadable) {
		t.Fatalf("CheckAdd = %v, want ErrDenyListUnreadable", err)
	}
	if n := strings.Count(r.log.String(), "event=pwpolicy.list_unreadable"); n != 1 ||
		!strings.Contains(r.log.String(), "level=ERROR") {
		t.Errorf("%d pwpolicy.list_unreadable records, want one ERROR: %s", n, r.log.String())
	}
	if js, _ := r.jstore.ListJobsByKind(testCtx(t), KindDeviceAdd, 100); len(js) != 0 {
		t.Errorf("%d jobs submitted, want none", len(js))
	}
}

// TC-1045-06: address parsing.
func TestParseDeviceAddress_TC1045_06(t *testing.T) {
	for in, want := range map[string]string{
		"192.168.1.5": "192.168.1.5/32", "192.168.1.5/32": "192.168.1.5/32", "192.168.1.0/24": "192.168.1.0/24",
	} {
		if p, ok := ParseDeviceAddress(in); !ok || p.String() != want {
			t.Errorf("%q = %v, %v; want %s", in, p, ok, want)
		}
	}
	r := newRegRig(t)
	for _, in := range []string{"192.168.0.0/23", "192.168.1.5/24", "2001:db8::1", "0.0.0.0", "127.0.0.1",
		"224.0.0.1", "169.254.1.1", "", "not-an-address"} {
		if _, ok := ParseDeviceAddress(in); ok {
			t.Errorf("%q accepted", in)
		}
		_, err := r.reg.CheckAdd(testCtx(t), regAdmin, udpInput("sw", in, regSecret))
		if got := refusal(err); got != "Enter the device's IPv4 address, or a range of up to 256 addresses written like 192.168.1.0/24." {
			t.Errorf("CheckAdd %q = %v, want the address sentence", in, err)
		}
	}
}

// TC-1045-07: a duplicate address is refused at check and in the insert:
// of two concurrent adds of one new address, exactly one row is inserted,
// the other job fails with the same sentence and its secret is deleted, and
// the generation moves once. A /24 over an existing /32 is accepted.
func TestRegistry_DuplicateAddress_TC1045_07(t *testing.T) {
	const taken = "Another RADIUS device already uses this address."
	r := newRegRig(t)
	r.deviceID(r.add(udpInput("a", "192.168.1.5", regSecret)))
	if _, err := r.reg.CheckAdd(testCtx(t), regAdmin, udpInput("b", "192.168.1.5", regSecret2)); refusal(err) != taken {
		t.Errorf("CheckAdd of a taken address = %v, want %q", err, taken)
	}
	gen := r.generation()
	var pls []*DevicePayload
	for i, s := range []string{regSecret, regSecret2} {
		pl, err := r.reg.CheckAdd(testCtx(t), regAdmin, udpInput("c"+string(rune('0'+i)), "192.168.1.6", s))
		if err != nil {
			t.Fatal(err)
		}
		pls = append(pls, pl)
	}
	var wg sync.WaitGroup
	ids := make([]string, 2)
	for i, pl := range pls {
		wg.Go(func() {
			j, err := r.reg.Submit(testCtx(t), regAdmin, KindDeviceAdd, pl)
			if err != nil {
				t.Error(err)
				return
			}
			ids[i] = j.ID
		})
	}
	wg.Wait()
	var ok, failed int
	for i, id := range ids {
		j := r.wait(id)
		switch {
		case j.Status == jobs.StatusSucceeded:
			ok++
		case j.Error == taken:
			failed++
			if r.sec.has(pls[i].Spec.DeviceID) {
				t.Errorf("the refused add's secret was not deleted")
			}
		default:
			t.Errorf("add %d: %s %q", i, j.Status, j.Error)
		}
	}
	n := 0
	for _, row := range r.rows() {
		if row.Address.String() == "192.168.1.6/32" {
			n++
		}
	}
	if ok != 1 || failed != 1 || n != 1 || r.generation() != gen+1 {
		t.Errorf("concurrent adds: %d ok, %d refused, %d rows, generation %d→%d; want 1, 1, 1 and +1", ok, failed, n, gen, r.generation())
	}
	if j := r.add(udpInput("range", "192.168.1.0/24", regSecret)); j.Status != jobs.StatusSucceeded {
		t.Errorf("a /24 over an existing /32: %s %q, want accepted", j.Status, j.Error)
	}
}

// TC-1045-08 (unit half): every other validation sentence, exactly; an
// unknown attribute's name is never echoed. Port 0 and 3799 are accepted.
func TestRegistry_ValidationSentences_TC1045_08(t *testing.T) {
	r := newRegRig(t)
	port := func(n int) *int { return &n }
	with := func(f func(*DeviceInput)) DeviceInput {
		in := udpInput("sw", "192.168.1.5", regSecret)
		f(&in)
		return in
	}
	const unknownName = "Rasputin-Not-An-Attribute"
	cases := []struct {
		name string
		in   DeviceInput
		want string
	}{
		{"no use", with(func(in *DeviceInput) { in.Uses = Uses{} }), "Choose at least one use for this device: signing in to it, or putting devices on the network."},
		{"tcp", with(func(in *DeviceInput) { in.Transport = "tcp" }), "Choose udp or radsec as the device's transport."},
		{"port 70000", with(func(in *DeviceInput) { in.DisconnectPort = port(70000) }), "The Disconnect port must be a number from 1 to 65535, or off."},
		{"port -1", with(func(in *DeviceInput) { in.DisconnectPort = port(-1) }), "The Disconnect port must be a number from 1 to 65535, or off."},
		{"bad name", with(func(in *DeviceInput) { in.Name = "a\x01b" }), sentenceDeviceName},
		{"empty name", with(func(in *DeviceInput) { in.Name = "" }), sentenceDeviceName},
		{"level", with(func(in *DeviceInput) {
			in.Profile = map[string][]Attr{"superuser": {{Name: "Filter-Id", Value: "x"}}}
		}), "A device profile sets attributes only for join or gear-read."},
		// TC-1292-05: the retired level is refused as any unknown level is.
		{"gear-admin level", with(func(in *DeviceInput) {
			in.Profile = map[string][]Attr{"gear-admin": {{Name: "Service-Type", Value: "Administrative-User"}}}
		}), "A device profile sets attributes only for join or gear-read."},
		{"denied", with(func(in *DeviceInput) {
			in.Profile = map[string][]Attr{"gear-read": {{Name: "Session-Timeout", Value: "5"}}}
		}), "Session-Timeout is set by RADIUS itself, so a device profile can't set it."},
		{"unknown", with(func(in *DeviceInput) {
			in.Profile = map[string][]Attr{"gear-read": {{Name: unknownName, Value: "x"}}}
		}), "That isn't a reply attribute a device profile can set."},
		{"not a number", with(func(in *DeviceInput) {
			in.Profile = map[string][]Attr{"gear-read": {{Name: "Framed-MTU", Value: "big"}}}
		}), "The value for Framed-MTU isn't one it can take."},
		{"not IPv4", with(func(in *DeviceInput) {
			in.Profile = map[string][]Attr{"join": {{Name: "Framed-IP-Address", Value: "::1"}}}
		}), "The value for Framed-IP-Address isn't one it can take."},
		{"too long", with(func(in *DeviceInput) {
			in.Profile = map[string][]Attr{"join": {{Name: "Filter-Id", Value: strings.Repeat("x", 254)}}}
		}), "The value for Filter-Id isn't one it can take."},
		{"control character", with(func(in *DeviceInput) {
			in.Profile = map[string][]Attr{"join": {{Name: "Reply-Message", Value: "a\nb"}}}
		}), "The value for Reply-Message isn't one it can take."},
	}
	for _, c := range cases {
		_, err := r.reg.CheckAdd(testCtx(t), regAdmin, c.in)
		got := refusal(err)
		if got != c.want {
			t.Errorf("%s: %v (%q), want %q", c.name, err, got, c.want)
		}
		if strings.Contains(got, "radius:") || strings.Contains(got, unknownName) {
			t.Errorf("%s: the sentence %q carries internal text or the submitted name", c.name, got)
		}
	}
	for _, p := range []int{0, 3799} {
		if _, err := r.reg.CheckAdd(testCtx(t), regAdmin, with(func(in *DeviceInput) { in.DisconnectPort = port(p) })); err != nil {
			t.Errorf("port %d: %v, want accepted", p, err)
		}
	}
}

// TC-1045-09: the add (UDP) workflow.
func TestRegistry_AddWorkflow_TC1045_09(t *testing.T) {
	t.Run("store entry, then row, then converge", func(t *testing.T) {
		r := newRegRig(t)
		gen := r.generation()
		j := r.add(udpInput("sw", "192.168.1.5", regSecret))
		id := r.deviceID(j)
		if len(id) != 16 || !ValidDeviceID(id) {
			t.Errorf("deviceId %q, want 16 hex", id)
		}
		cr := &credRig{t: t, jstore: r.jstore}
		if out := cr.result(j); out["outcome"] != "added" || len(out) != 2 {
			t.Errorf("output %v, want {outcome: added, deviceId}", out)
		}
		if got := r.sec.callLog(); !slices.Equal(got, []string{"create devices/radius/" + id, "insert " + id}) {
			t.Errorf("calls %v, want the store's create before the insert", got)
		}
		if r.generation() != gen+1 || r.kids.count() != 1 || r.kids.kids[0] != KindConverge+" "+j.ID {
			t.Errorf("generation %d→%d, children %v; want +1 and one radius.converge child", gen, r.generation(), r.kids.kids)
		}
		if r.reg.holds.size() != 0 {
			t.Error("the held secret is still held after the job ended")
		}
	})
	t.Run("a failed insert deletes the secret", func(t *testing.T) {
		r := newRegRig(t)
		r.store.insertErr = errors.New("disk I/O error")
		j := r.add(udpInput("sw", "192.168.1.5", regSecret))
		if j.Status != jobs.StatusFailed || j.Error != "RADIUS couldn't save the device. Try again." {
			t.Errorf("job %s %q", j.Status, j.Error)
		}
		log := r.sec.callLog()
		if len(log) != 3 || !strings.HasPrefix(log[2], "delete devices/radius/") || len(r.sec.vals) != 0 {
			t.Errorf("calls %v, store %v; want the secret deleted after the failed insert", log, r.sec.vals)
		}
		if r.kids.count() != 0 {
			t.Error("a converge was submitted after a failed add")
		}
	})
	t.Run("a failed store create inserts no row", func(t *testing.T) {
		r := newRegRig(t)
		r.sec.failWith("create", "", errSealed)
		j := r.add(udpInput("sw", "192.168.1.5", regSecret))
		if j.Error != "RADIUS couldn't save the device's shared secret in the secret store. Check that the secret store is running, then try again." {
			t.Errorf("job %s %q", j.Status, j.Error)
		}
		if len(r.rows()) != 0 {
			t.Error("a row was inserted after the store refused the secret")
		}
		if !strings.Contains(r.log.String(), "level=ERROR") || !strings.Contains(r.log.String(), "cause=secret") ||
			!strings.Contains(r.log.String(), "devices/radius/") {
			t.Errorf("no ERROR naming the reference: %s", r.log.String())
		}
	})
	t.Run("nothing held, or the generic route", func(t *testing.T) {
		r := newRegRig(t)
		spec := DeviceSpec{DeviceID: "0123456789abcdef", Name: "sw", Address: "192.168.1.5/32", Gear: true,
			Transport: TransportUDP, DisconnectPort: 3799}
		j := r.generic(KindDeviceAdd, spec)
		if j.Status != jobs.StatusFailed || j.Error != sentenceHeld {
			t.Errorf("job %s %q, want sentenceHeld", j.Status, j.Error)
		}
		if got := r.sec.callLog(); len(got) != 0 {
			t.Errorf("store calls %v, want none", got)
		}
		if !strings.Contains(r.log.String(), "level=WARN") || !strings.Contains(r.log.String(), "cause=held") {
			t.Errorf("no WARN held refusal: %s", r.log.String())
		}
	})
	t.Run("a terminal state destroys the held value", func(t *testing.T) {
		r := newRegRig(t)
		v := secret.New([]byte(regSecret))
		r.reg.holds.put("j1", held{password: v})
		r.reg.terminal(testCtx(t), "j1", false, "")
		if r.reg.holds.size() != 0 || v.Len() != 0 {
			t.Errorf("after terminal: %d held, value length %d; want 0 and 0", r.reg.holds.size(), v.Len())
		}
	})
}

// TC-1045-10: the edit workflow.
func TestRegistry_EditWorkflow_TC1045_10(t *testing.T) {
	r := newRegRig(t)
	id := r.deviceID(r.add(udpInput("sw", "192.168.1.5", regSecret)))

	gen := r.generation()
	if j := r.edit(id, udpInput("renamed", "192.168.1.7", "")); j.Status != jobs.StatusSucceeded {
		t.Fatalf("edit with no secret: %s %q", j.Status, j.Error)
	}
	if r.sec.value(id) != regSecret || r.rows()[id].Name != "renamed" || r.rows()[id].Address.String() != "192.168.1.7/32" {
		t.Errorf("after an edit with no secret: secret kept %v, row %+v", r.sec.value(id) == regSecret, r.rows()[id])
	}
	if r.generation() != gen+1 {
		t.Errorf("generation %d→%d, want +1", gen, r.generation())
	}

	kids := r.kids.count()
	if j := r.edit(id, udpInput("renamed", "192.168.1.7", regSecret2)); j.Status != jobs.StatusSucceeded {
		t.Fatalf("edit with a secret: %s %q", j.Status, j.Error)
	}
	if r.sec.value(id) != regSecret2 || r.kids.count() != kids+1 || r.generation() != gen+2 {
		t.Errorf("after an edit with a secret: replaced %v, children %d→%d, generation %d", r.sec.value(id) == regSecret2, kids, r.kids.count(), r.generation())
	}
	log := r.sec.callLog()
	if log[len(log)-2] != "replace devices/radius/"+id || log[len(log)-1] != "update "+id {
		t.Errorf("calls end %v, want replace then update", log[len(log)-2:])
	}

	// The store answers not found: the edit creates the entry.
	r.sec.mu.Lock()
	delete(r.sec.vals, "devices/radius/"+id)
	r.sec.mu.Unlock()
	if j := r.edit(id, udpInput("renamed", "192.168.1.7", regSecret)); j.Status != jobs.StatusSucceeded || r.sec.value(id) != regSecret {
		t.Errorf("edit over an absent entry: %s %q, value set %v", j.Status, j.Error, r.sec.value(id) == regSecret)
	}

	in := udpInput("renamed", "192.168.1.7", "")
	in.Transport = string(TransportRadSec)
	if _, err := r.reg.CheckEdit(testCtx(t), regAdmin, id, in); refusal(err) != "A device's transport can't be changed. Remove the device and add it again." {
		t.Errorf("a transport change = %v", err)
	}
	var ref *Refused
	if _, err := r.reg.CheckEdit(testCtx(t), regAdmin, "0000000000000000", udpInput("x", "192.168.1.9", "")); !errors.As(err, &ref) ||
		ref.Code != CodeDeviceNotFound || ref.Sentence != "There's no RADIUS device with this id." {
		t.Errorf("an unknown id = %v, want device_not_found with its sentence", err)
	}

	// The row is removed after the check: the job refuses and changes nothing.
	pl, err := r.reg.CheckEdit(testCtx(t), regAdmin, id, udpInput("late", "192.168.1.8", regSecret2))
	if err != nil {
		t.Fatal(err)
	}
	if err := r.store.Store.DeleteDevice(testCtx(t), id); err != nil {
		t.Fatal(err)
	}
	before := len(r.sec.callLog())
	j, err := r.reg.Submit(testCtx(t), regAdmin, KindDeviceEdit, pl)
	if err != nil {
		t.Fatal(err)
	}
	if j = r.wait(j.ID); j.Error != "There's no RADIUS device with this id." || len(r.sec.callLog()) != before {
		t.Errorf("edit of a removed row: %q, calls %v", j.Error, r.sec.callLog()[before:])
	}
	if !strings.Contains(r.log.String(), "cause=unknown_device") {
		t.Errorf("no WARN unknown_device refusal: %s", r.log.String())
	}

	spec := DeviceSpec{DeviceID: id, Name: "sw", Address: "192.168.1.5/32", Gear: true, Transport: TransportUDP}
	if j := r.generic(KindDeviceEdit, spec); j.Error != sentenceHeld {
		t.Errorf("an edit through POST /api/jobs: %q, want sentenceHeld", j.Error)
	}
}

// TC-1045-11 (F-1045-03, F-1045-13): the remove workflow, its re-run and an
// unknown id.
func TestRegistry_RemoveWorkflow_TC1045_11(t *testing.T) {
	r := newRegRig(t)
	id := r.deviceID(r.add(udpInput("sw", "192.168.1.5", regSecret)))
	r.sec.failWith("delete", id, errSealed)
	before := len(r.sec.callLog())
	kids := r.kids.count()
	j := r.remove(id)
	if j.Error != "The device was removed, but its shared secret couldn't be deleted from the secret store. Remove the device again to finish." {
		t.Errorf("remove with the delete failing: %s %q", j.Status, j.Error)
	}
	if got := r.sec.callLog()[before:]; !slices.Equal(got, []string{"deleterow " + id, "delete devices/radius/" + id}) {
		t.Errorf("calls %v, want the row deleted before the secret", got)
	}
	if !strings.Contains(r.log.String(), "level=ERROR") || !strings.Contains(r.log.String(), "devices/radius/"+id) {
		t.Errorf("no ERROR naming the reference: %s", r.log.String())
	}
	if r.kids.count() != kids {
		t.Error("a converge was submitted after a failed remove")
	}

	r.sec.failWith("delete", id, nil)
	if j := r.remove(id); j.Status != jobs.StatusSucceeded || r.sec.has(id) || r.kids.count() != kids+1 {
		t.Errorf("the re-run: %s %q, secret left %v, children %d", j.Status, j.Error, r.sec.has(id), r.kids.count())
	}

	// A RadSec device holds no entry; the delete still runs and succeeds.
	const radsecID = "00000000000000aa"
	if err := r.store.Store.InsertDevice(testCtx(t), DeviceRow{ID: radsecID, Name: "ap", Address: netip.MustParsePrefix("192.168.1.9/32"),
		Uses: Uses{Access: true}, Transport: TransportRadSec}); err != nil {
		t.Fatal(err)
	}
	if j := r.remove(radsecID); j.Status != jobs.StatusSucceeded || !slices.Contains(r.sec.callLog(), "delete devices/radius/"+radsecID) {
		t.Errorf("a RadSec remove: %s %q, calls %v", j.Status, j.Error, r.sec.callLog())
	}

	before = len(r.sec.callLog())
	if j := r.remove("00000000000000ff"); j.Status != jobs.StatusSucceeded {
		t.Errorf("an id with neither row nor secret: %s %q, want a no-op success", j.Status, j.Error)
	}
	if got := r.sec.callLog()[before:]; !slices.Contains(got, "delete devices/radius/00000000000000ff") {
		t.Errorf("calls %v, want the delete called", got)
	}
	if len(r.rows()) != 0 {
		t.Errorf("rows left: %v", r.rows())
	}
}

// TC-1045-12 (F-1045-08): Devices() leaves out a device whose read is
// absent or refused (nil error), and one whose read is unavailable (a
// partial list wrapped in ErrStoreUnavailable), raising its warning each
// time; the next good read brings it back and clears the warning. radsec
// follows the RadSec device, which causes no store read.
func TestRegistry_Devices_TC1045_12(t *testing.T) {
	r := newRegRig(t)
	a := r.deviceID(r.add(udpInput("switch A", "192.168.1.5", regSecret)))
	b := r.deviceID(r.add(udpInput("switch B", "192.168.1.6", regSecret2)))
	const c = "00000000000000cc"
	if err := r.store.Store.InsertDevice(testCtx(t), DeviceRow{ID: c, Name: "ap C", Address: netip.MustParsePrefix("192.168.1.7/32"),
		Uses: Uses{Access: true}, Transport: TransportRadSec}); err != nil {
		t.Fatal(err)
	}
	ids := func(cs []Client) []string {
		var out []string
		for _, cl := range cs {
			out = append(out, cl.ID)
		}
		slices.Sort(out)
		return out
	}
	want := []string{b, c}
	slices.Sort(want)
	leftAlert := alertLeftOutPrefix + a
	for _, cse := range []struct {
		name        string
		err         error
		unavailable bool
	}{
		{"absent", secretstore.ErrNotFound, false},
		{"refused", secrets.ErrForbidden, false},
		{"sealed", secretstore.ErrSealed, true},
		{"uninitialised", secretstore.ErrUninitialised, true},
		{"unreachable", secretstore.ErrUnreachable, true},
		{"cancelled", context.Canceled, true},
	} {
		t.Run(cse.name, func(t *testing.T) {
			r.sec.failWith("read", a, cse.err)
			calls := len(r.sec.callLog())
			_, got, radsec, err := r.reg.Devices(testCtx(t))
			if !slices.Equal(ids(got), want) || !radsec {
				t.Errorf("devices %v radsec %v, want %v and true", ids(got), radsec, want)
			}
			if errors.Is(err, ErrStoreUnavailable) != cse.unavailable || (!cse.unavailable && err != nil) {
				t.Errorf("err %v, want ErrStoreUnavailable %v", err, cse.unavailable)
			}
			reads := r.sec.callLog()[calls:]
			if slices.Contains(reads, "read devices/radius/"+c) || len(reads) != 2 {
				t.Errorf("reads %v, want A's and B's only", reads)
			}
			al := r.reg.Alerts(testCtx(t), time.Now())
			if len(al) != 1 || al[0].ID != leftAlert || al[0].Severity != proto.AlertWarn || al[0].RelatedKind != "network-device" ||
				!strings.Contains(al[0].Detail, "switch A") || !strings.Contains(al[0].Detail, "192.168.1.5") ||
				!strings.Contains(al[0].Detail, "turn Enable RADIUS off and on again in Accounts → SIGN-IN POLICY") {
				t.Errorf("alerts %+v, want the one left-out warning naming switch A and its address", al)
			}
			if !strings.Contains(r.log.String(), "radius: a device was left out: its shared secret could not be read") ||
				!strings.Contains(r.log.String(), "device_id="+a) || !strings.Contains(r.log.String(), "ref=devices/radius/"+a) {
				t.Errorf("no left-out WARN with device_id and ref: %s", r.log.String())
			}
			destroyClients(got)
		})
	}
	r.sec.failWith("read", a, nil)
	_, got, _, err := r.reg.Devices(testCtx(t))
	if err != nil || len(got) != 3 || len(r.reg.Alerts(testCtx(t), time.Now())) != 0 {
		t.Errorf("the next good read: %d devices, %v, alerts %v; want 3, nil, none", len(got), err, r.alertIDs())
	}
	if j := r.remove(c); j.Status != jobs.StatusSucceeded {
		t.Fatal(j.Error)
	}
	if _, _, radsec, _ := r.reg.Devices(testCtx(t)); radsec {
		t.Error("radsec is still true with no RadSec device")
	}
}

// TC-1045-22 (registry half): NewRegistry refuses each missing dependency.
func TestNewRegistry_RefusesMissing_TC1045_22(t *testing.T) {
	r := newRegRig(t)
	full := r.reg.d
	for name, clear := range map[string]func(*RegistryDeps){
		"Store": func(d *RegistryDeps) { d.Store = nil }, "Secrets": func(d *RegistryDeps) { d.Secrets = nil },
		"Deny": func(d *RegistryDeps) { d.Deny = nil }, "Runner": func(d *RegistryDeps) { d.Runner = nil },
		"Jobs": func(d *RegistryDeps) { d.Jobs = nil }, "Downloads": func(d *RegistryDeps) { d.Downloads = nil },
		"NetworkCA": func(d *RegistryDeps) { d.NetworkCA = nil }, "ControlplaneCA": func(d *RegistryDeps) { d.ControlplaneCA = nil },
		"LAN": func(d *RegistryDeps) { d.LAN = nil }, "Rand": func(d *RegistryDeps) { d.Rand = nil },
		"Now": func(d *RegistryDeps) { d.Now = nil }, "Log": func(d *RegistryDeps) { d.Log = nil },
	} {
		d := full
		clear(&d)
		if _, err := NewRegistry(d); err == nil {
			t.Errorf("NewRegistry with no %s: nil error", name)
		}
	}
	if _, err := NewRegistry(full); err != nil {
		t.Errorf("NewRegistry with everything: %v", err)
	}
}

// The decider's device lookup (TC-1045-16's registry half): a registered
// device is its row's Device; an unknown id is ErrDeviceNotFound.
func TestRegistry_DeviceInfo(t *testing.T) {
	r := newRegRig(t)
	id := r.deviceID(r.add(udpInput("sw", "192.168.1.5", regSecret)))
	d, err := r.reg.DeviceInfo(testCtx(t), id)
	if err != nil || d.ID != id || !d.Uses.Gear || d.Uses.Access {
		t.Errorf("DeviceInfo(%s) = %+v, %v", id, d, err)
	}
	if _, err := r.reg.DeviceInfo(testCtx(t), "00000000000000ff"); !errors.Is(err, ErrDeviceNotFound) {
		t.Errorf("an unknown id = %v, want ErrDeviceNotFound", err)
	}
}
