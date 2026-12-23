package radius

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
	"log"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"layeh.com/radius"
	"layeh.com/radius/rfc2866"
	"layeh.com/radius/rfc3576"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/lanaddr"
)

// daeMode is how a test DAE server answers a Disconnect-Request.
type daeMode int

const (
	daeACK daeMode = iota
	daeNAK
	daeSilent
	// daeWrongSecret answers an ACK signed with another secret.
	daeWrongSecret
	// daeTampered answers an ACK with one attribute byte changed after
	// signing.
	daeTampered
)

// daeSecret is every test device's shared secret: synthetic.
const daeSecret = "dae-test-shared-secret-1046"

// daeServer is a real layeh PacketServer on 127.0.0.1 answering
// Disconnect-Requests as its mode says, recording each packet that
// arrived authentic, and where from.
type daeServer struct {
	conn net.PacketConn
	srv  *radius.PacketServer
	mode daeMode
	mu   sync.Mutex
	// cause is a NAK's Error-Cause; silentIDs are Acct-Session-Ids it never
	// answers whatever the mode. A case sets them with nakWith and silence:
	// the packets that read them reach serve over UDP, which the race
	// detector cannot see as an ordering.
	cause     rfc3576.ErrorCause
	silentIDs map[string]bool
	packets   []*radius.Packet
	sources   []net.Addr
}

// nakWith sets the Error-Cause a daeNAK server answers with.
func (d *daeServer) nakWith(c rfc3576.ErrorCause) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.cause = c
}

// silence makes the server never answer the session id.
func (d *daeServer) silence(id string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.silentIDs[id] = true
}

// newDAEServer starts a server on 127.0.0.1 itself, never a wildcard.
func newDAEServer(t *testing.T, mode daeMode) *daeServer {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	d := &daeServer{conn: conn, mode: mode, silentIDs: map[string]bool{}}
	d.srv = &radius.PacketServer{
		SecretSource: radius.StaticSecretSource([]byte(daeSecret)),
		Handler:      radius.HandlerFunc(d.serve),
		ErrorLog:     log.New(io.Discard, "", 0),
	}
	go func() { _ = d.srv.Serve(conn) }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = d.srv.Shutdown(ctx)
	})
	return d
}

func (d *daeServer) port() int { return d.conn.LocalAddr().(*net.UDPAddr).Port }

func (d *daeServer) serve(w radius.ResponseWriter, r *radius.Request) {
	d.mu.Lock()
	d.packets = append(d.packets, r.Packet)
	d.sources = append(d.sources, r.RemoteAddr)
	silent := d.silentIDs[rfc2866.AcctSessionID_GetString(r.Packet)]
	cause := d.cause
	d.mu.Unlock()
	if silent {
		return
	}
	switch d.mode {
	case daeACK:
		_ = w.Write(r.Response(radius.CodeDisconnectACK))
	case daeNAK:
		resp := r.Response(radius.CodeDisconnectNAK)
		_ = rfc3576.ErrorCause_Add(resp, cause)
		_ = w.Write(resp)
	case daeWrongSecret:
		resp := r.Response(radius.CodeDisconnectACK)
		resp.Secret = []byte("another-secret-entirely")
		_ = w.Write(resp)
	case daeTampered:
		resp := r.Response(radius.CodeDisconnectACK)
		_ = rfc2866.AcctSessionID_AddString(resp, "x")
		wire, err := resp.Encode()
		if err != nil {
			return
		}
		wire[len(wire)-1] ^= 0xff
		_, _ = d.conn.WriteTo(wire, r.RemoteAddr)
	case daeSilent:
	}
}

func (d *daeServer) count() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.packets)
}

func (d *daeServer) received() ([]*radius.Packet, []net.Addr) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]*radius.Packet(nil), d.packets...), append([]net.Addr(nil), d.sources...)
}

// loopbackLAN is a LAN snapshot whose primary is ip, built as a snapshot
// (Select drops loopback).
func loopbackLAN(ip string) func() lanaddr.Snapshot {
	return func() lanaddr.Snapshot {
		return lanaddr.Snapshot{Usable: []lanaddr.Addr{{IP: net.ParseIP(ip).To4(), Link: "lo", Index: 1, Bits: 8}}}
	}
}

// dcFake is the identity service as the Disconnector reads it: one account
// by id, a not-found, or an error; reads counts the calls.
type dcFake struct {
	mu    sync.Mutex
	acct  map[string]NetworkAccount
	err   error
	reads int
}

func (f *dcFake) ByID(_ context.Context, id string) (NetworkAccount, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reads++
	if f.err != nil {
		return NetworkAccount{}, f.err
	}
	a, ok := f.acct[id]
	if !ok {
		return NetworkAccount{}, ErrAccountNotFound
	}
	return a, nil
}

func (f *dcFake) readCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.reads
}

// countingState counts State reads and can fail them.
type countingState struct {
	st  State
	err error
	n   int
}

func (s *countingState) Get(context.Context) (State, error) { s.n++; return s.st, s.err }

// countingSessions counts every session call and can fail SessionsFor and
// Unconfirmed.
type countingSessions struct {
	*Store
	err, unconfErr error
	calls          int
}

func (c *countingSessions) Unconfirmed(ctx context.Context) ([]MarkedSession, error) {
	if c.unconfErr != nil {
		return nil, c.unconfErr
	}
	return c.Store.Unconfirmed(ctx)
}

func (c *countingSessions) SessionsFor(ctx context.Context, id string) ([]Session, error) {
	c.calls++
	if c.err != nil {
		return nil, c.err
	}
	return c.Store.SessionsFor(ctx, id)
}

// countingDevices counts device reads.
type countingDevices struct {
	*Store
	calls int
}

func (c *countingDevices) GetDevice(ctx context.Context, id string) (DeviceRow, error) {
	c.calls++
	return c.Store.GetDevice(ctx, id)
}

// The Disconnector rig's people.
const (
	dcAlice = "a11ce000-0000-4000-8000-0000000010a6"
	dcJob   = "job-1046"
)

var dcNow = time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)

// dcRig is a Disconnector over a real store, the fake secrets service and
// the fake identity service, with a captured log.
type dcRig struct {
	t        *testing.T
	store    *Store
	state    *countingState
	sessions *countingSessions
	devices  *countingDevices
	ids      *dcFake
	// accts is the account reader the Disconnector is built over: ids
	// unless a case gives another.
	accts   credAccounts
	secrets *fakeSecrets
	lan     func() lanaddr.Snapshot
	log     *recLog
	reply   time.Duration
	d       *Disconnector
}

func newDCRig(t *testing.T) *dcRig { t.Helper(); return newDCRigOn(t, newStoreForTest(t)) }

// newDCRigOn is the rig over st, a store a case shares with a decider.
func newDCRigOn(t *testing.T, st *Store) *dcRig {
	t.Helper()
	r := &dcRig{t: t, store: st, state: &countingState{st: State{Enabled: true}}, sessions: &countingSessions{Store: st},
		devices: &countingDevices{Store: st}, secrets: newFakeSecrets(), lan: loopbackLAN("127.0.0.1"), log: &recLog{},
		reply: 300 * time.Millisecond,
		ids: &dcFake{acct: map[string]NetworkAccount{dcAlice: {ID: dcAlice, Username: "alice", Enabled: false,
			Grants: []Level{LevelGearRead, LevelJoin}}}}}
	r.accts = r.ids
	r.build()
	return r
}

func (r *dcRig) build() {
	r.t.Helper()
	d, err := NewDisconnector(DisconnectorDeps{State: r.state, Sessions: r.sessions, Devices: r.devices, Accounts: r.accts,
		Secrets: r.secrets, LAN: r.lan, Now: func() time.Time { return dcNow }, Rand: rand.Reader, Log: r.log.logger(),
		Reply: r.reply})
	if err != nil {
		r.t.Fatal(err)
	}
	r.d = d
}

// device registers a UDP device named name at address, with the test
// secret, whose Disconnect port is port (0 is off).
func (r *dcRig) device(id, name, address string, port int) {
	r.deviceWith(DeviceRow{ID: id, Name: name, Address: netip.MustParsePrefix(address), Uses: Uses{Gear: true, Access: true},
		Transport: TransportUDP, DisconnectPort: port})
}

func (r *dcRig) deviceWith(row DeviceRow) {
	r.t.Helper()
	if err := r.store.InsertDevice(testCtx(r.t), row); err != nil {
		r.t.Fatal(err)
	}
	if row.Transport == TransportUDP {
		r.secrets.mu.Lock()
		r.secrets.vals["devices/radius/"+row.ID] = []byte(daeSecret)
		r.secrets.mu.Unlock()
	}
}

// session records one session for account on device, from nas.
func (r *dcRig) session(device, nas, id, account string, level Level, record string) Session {
	r.t.Helper()
	s := Session{SessionKey: SessionKey{Device: device, NASIP: nas, SessionID: id}, AccountID: account, Level: level,
		RecordID: record, UserName: "alice@" + id, Station: "02-00-00-00-00-" + id[len(id)-2:], Updated: dcNow.Add(-time.Hour)}
	if err := r.store.UpsertSession(testCtx(r.t), s); err != nil {
		r.t.Fatal(err)
	}
	return s
}

// rows is every recorded session, by Acct-Session-Id.
func (r *dcRig) rows() map[string]Session {
	r.t.Helper()
	rows, err := r.store.db.QueryContext(testCtx(r.t), `SELECT `+sessionColumns+` FROM radius_sessions`)
	if err != nil {
		r.t.Fatal(err)
	}
	defer rows.Close()
	out := map[string]Session{}
	for rows.Next() {
		s, err := scanSession(rows)
		if err != nil {
			r.t.Fatal(err)
		}
		out[s.SessionID] = s
	}
	return out
}

// signOff runs SignOff for account in a job's context.
func (r *dcRig) signOff(account string) (accounts.Outcome, error) {
	r.t.Helper()
	return r.d.SignOff(jobCtx(r.t), account)
}

// targets is the outcome's targets by name.
func targets(out accounts.Outcome) map[string]accounts.Result {
	m := map[string]accounts.Result{}
	for _, tr := range out.Targets {
		m[tr.Target] = tr.Result
	}
	return m
}

// signOffFunc is a signOffer from a function.
type signOffFunc func(ctx context.Context, id string) (accounts.Outcome, error)

func (f signOffFunc) SignOff(ctx context.Context, id string) (accounts.Outcome, error) {
	return f(ctx, id)
}

// noSignOff signs nobody off.
var noSignOff = signOffFunc(func(context.Context, string) (accounts.Outcome, error) {
	return accounts.Outcome{Outcome: hookNotNeeded}, nil
})

var errDC = errors.New("dc: the read failed")

// jobCtx is a step's context: bounded, carrying the job id.
func jobCtx(t testing.TB) context.Context {
	return jobs.ContextWithJobID(testCtx(t), dcJob)
}
