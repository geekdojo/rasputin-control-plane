package roster

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"maps"
	"sort"
	"sync"
	"testing"

	"github.com/nats-io/nats.go"

	"github.com/geekdojo/rasputin-control-plane/api/internal/inventory"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/mesh"
	"github.com/geekdojo/rasputin-control-plane/proto"
)

// newAgent is an agent version that answers roster.install; oldAgent one
// that predates it.
const (
	newAgent = "2026.12.2-dev.254"
	oldAgent = "2026.12.1"
)

// fakeNodes is inventory: nodes with their presence already set.
type fakeNodes struct {
	mu      sync.Mutex
	nodes   map[string]*proto.Node
	listErr error
}

func newFakeNodes(ns ...*proto.Node) *fakeNodes {
	f := &fakeNodes{nodes: map[string]*proto.Node{}}
	for _, n := range ns {
		f.put(n)
	}
	return f
}

func (f *fakeNodes) put(n *proto.Node) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if n.Metadata == nil {
		n.Metadata = map[string]any{}
	}
	f.nodes[n.ID] = n
}

func (f *fakeNodes) setMeta(id, key string, v any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.nodes[id].Metadata[key] = v
}

func (f *fakeNodes) List(context.Context) ([]*proto.Node, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.listErr != nil {
		return nil, f.listErr
	}
	ids := make([]string, 0, len(f.nodes))
	for id := range f.nodes {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	out := make([]*proto.Node, 0, len(ids))
	for _, id := range ids {
		c := *f.nodes[id]
		c.Metadata = maps.Clone(c.Metadata)
		out = append(out, &c)
	}
	return out, nil
}

func (f *fakeNodes) Presence(context.Context, []*proto.Node) {}

func (f *fakeNodes) ExplainNoResponder(_ context.Context, subject string) inventory.NoResponder {
	id, verb, _ := proto.CmdSubjectVerb(subject)
	return inventory.NoResponder{NodeID: id, Verb: verb, Kind: inventory.SilenceUnexplained, Status: proto.StatusOnline}
}

type fakeMesh struct {
	nodes []mesh.HSNode
	err   error
}

func (f *fakeMesh) ListNodes(context.Context) ([]mesh.HSNode, error) { return f.nodes, f.err }

type fakeDevices struct {
	devs []*mesh.Device
	err  error
}

func (f *fakeDevices) ListDevices(context.Context) ([]*mesh.Device, error) { return f.devs, f.err }

// fakeBMCHost is the configured BMC host setting: id, or err on a failed
// read.
type fakeBMCHost struct {
	mu  sync.Mutex
	id  string
	err error
}

func (f *fakeBMCHost) Host(context.Context) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.id, f.err
}

func (f *fakeBMCHost) set(id string, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.id, f.err = id, err
}

// fakeRequester answers roster.install per node and records each send.
type fakeRequester struct {
	mu     sync.Mutex
	answer func(node string, cmd proto.RosterInstallCmd) (proto.RosterInstallAck, error)
	sent   []string
	files  map[string][]byte
}

func (f *fakeRequester) RequestWithContext(_ context.Context, subj string, data []byte) (*nats.Msg, error) {
	id, _, _ := proto.CmdSubjectVerb(subj)
	var cmd proto.RosterInstallCmd
	if err := json.Unmarshal(data, &cmd); err != nil {
		return nil, err
	}
	f.mu.Lock()
	f.sent = append(f.sent, id)
	if f.files == nil {
		f.files = map[string][]byte{}
	}
	f.files[id] = cmd.File
	f.mu.Unlock()
	ack, err := f.answer(id, cmd)
	if err != nil {
		return nil, err
	}
	b, _ := json.Marshal(ack)
	return &nats.Msg{Data: b}, nil
}

func (f *fakeRequester) sends() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := append([]string(nil), f.sent...)
	sort.Strings(out)
	return out
}

// okAck acknowledges the roster it was sent.
func okAck(node string, cmd proto.RosterInstallCmd) (proto.RosterInstallAck, error) {
	return proto.RosterInstallAck{NodeID: node, OK: true, Fingerprint: proto.RosterFingerprint(cmd.File), GuardState: "applied"}, nil
}

// fakeSubmitter records submissions.
type fakeSubmitter struct {
	mu    sync.Mutex
	specs []Spec
	n     int
	ch    chan string
	err   error
}

func (f *fakeSubmitter) Submit(_ context.Context, kind string, spec any, _ string) (*jobs.Job, error) {
	if f.err != nil {
		return nil, f.err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if kind != ConvergeKind {
		return nil, errors.New("wrong kind " + kind)
	}
	f.specs = append(f.specs, spec.(Spec))
	f.n++
	id := "job-" + string(rune('a'+f.n-1))
	if f.ch != nil {
		f.ch <- id
	}
	return &jobs.Job{ID: id, Kind: kind}, nil
}

func (f *fakeSubmitter) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.n
}

// syncBuf is a log buffer safe to write from the pass's goroutines.
type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func newLog() (*slog.Logger, *syncBuf) {
	b := &syncBuf{}
	return slog.New(slog.NewTextHandler(b, nil)), b
}

func node(id string, role proto.NodeRole, lan, agent string, status proto.NodeStatus, meta map[string]any) *proto.Node {
	return &proto.Node{ID: id, Role: role, LANIP: lan, AgentVersion: agent, Status: status, Metadata: meta}
}

func mustService(t *testing.T, nodes *fakeNodes, m *fakeMesh, d *fakeDevices, sub Submitter, log *slog.Logger) *Service {
	t.Helper()
	if m == nil {
		m = &fakeMesh{}
	}
	if d == nil {
		d = &fakeDevices{}
	}
	s, err := New(Options{Nodes: nodes, Mesh: m, Devices: d, BMC: &fakeBMCHost{}, Jobs: sub, Log: log})
	if err != nil {
		t.Fatal(err)
	}
	return s
}
