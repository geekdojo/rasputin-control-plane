package runnerworker

import (
	"context"
	"encoding/json"
	"log/slog"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/proto"
	natsserver "github.com/nats-io/nats-server/v2/server"
	"github.com/nats-io/nats.go"
)

// recordingVerbs counts calls and answers OK.
type recordingVerbs struct {
	mu       sync.Mutex
	admits   []proto.RunnerWorkerAdmitCmd
	preloads []proto.RunnerWorkerPreloadCmd
	starts   []proto.RunnerWorkerStartCmd
	removes  []proto.RunnerWorkerRemoveCmd
	lists    []proto.RunnerWorkerListCmd
}

func (r *recordingVerbs) Remove(_ context.Context, c proto.RunnerWorkerRemoveCmd) proto.RunnerWorkerRemoveAck {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.removes = append(r.removes, c)
	return proto.RunnerWorkerRemoveAck{OK: true, CorrelationID: c.CorrelationID}
}

func (r *recordingVerbs) List(_ context.Context, c proto.RunnerWorkerListCmd) proto.RunnerWorkerListAck {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.lists = append(r.lists, c)
	return proto.RunnerWorkerListAck{OK: true}
}

func (r *recordingVerbs) Start(_ context.Context, c proto.RunnerWorkerStartCmd) proto.RunnerWorkerStartAck {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.starts = append(r.starts, c)
	return proto.RunnerWorkerStartAck{OK: true}
}

func (r *recordingVerbs) Admit(_ context.Context, c proto.RunnerWorkerAdmitCmd) proto.RunnerWorkerAdmitAck {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.admits = append(r.admits, c)
	return proto.RunnerWorkerAdmitAck{OK: true, ContainerID: "c"}
}

func (r *recordingVerbs) Preload(_ context.Context, c proto.RunnerWorkerPreloadCmd) proto.RunnerWorkerPreloadAck {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.preloads = append(r.preloads, c)
	return proto.RunnerWorkerPreloadAck{OK: true}
}

func discardLog() *slog.Logger { return slog.New(slog.DiscardHandler) }

func admitBody(t *testing.T, extra map[string]any) []byte {
	t.Helper()
	b, _ := json.Marshal(testCmd(5))
	return withExtra(t, b, extra)
}

func preloadBody(t *testing.T, extra map[string]any) []byte {
	t.Helper()
	b, _ := json.Marshal(testPreload())
	return withExtra(t, b, extra)
}

func withExtra(t *testing.T, b []byte, extra map[string]any) []byte {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	for k, v := range extra {
		if v == nil {
			delete(m, k)
			continue
		}
		m[k] = v
	}
	out, _ := json.Marshal(m)
	return out
}

// deleteKey marks a key for removal in withExtra.
var deleteKey any

// TC-1217-05: the version is read first; anything but 1 is unsupported, a
// non-number is malformed, and the service is not called.
func TestHandlerVersion(t *testing.T) {
	rows := []struct {
		name  string
		extra map[string]any
		want  proto.RunnerWorkerRefusal
	}{
		{"version 2 with privileged", map[string]any{"version": 2, "privileged": true}, proto.RunnerWorkerUnsupportedVersion},
		{"no version", map[string]any{"version": deleteKey}, proto.RunnerWorkerUnsupportedVersion},
		{"version 0", map[string]any{"version": 0}, proto.RunnerWorkerUnsupportedVersion},
		{"version 1.5", map[string]any{"version": 1.5}, proto.RunnerWorkerUnsupportedVersion},
		{"version string", map[string]any{"version": "1"}, proto.RunnerWorkerMalformed},
		{"version bool", map[string]any{"version": true}, proto.RunnerWorkerMalformed},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			v := &recordingVerbs{}
			a := handleAdmit(ctx, tNode, v, discardLog(), admitBody(t, r.extra))
			p := handlePreload(ctx, tNode, v, discardLog(), preloadBody(t, r.extra))
			for verb, got := range map[string]struct {
				refusal proto.RunnerWorkerRefusal
				sup     []int
			}{"admit": {a.Refusal, a.SupportedVersions}, "preload": {p.Refusal, p.SupportedVersions}} {
				if got.refusal != r.want {
					t.Errorf("%s: refusal %s, want %s", verb, got.refusal, r.want)
				}
				if r.want == proto.RunnerWorkerUnsupportedVersion && !slices.Equal(got.sup, []int{1}) {
					t.Errorf("%s: SupportedVersions %v", verb, got.sup)
				}
			}
			if len(v.admits)+len(v.preloads) != 0 {
				t.Fatal("the service was called")
			}
		})
	}
	t.Run("null version", func(t *testing.T) {
		v := &recordingVerbs{}
		body := strings.Replace(string(admitBody(t, nil)), `"version":1`, `"version":null`, 1)
		if a := handleAdmit(ctx, tNode, v, discardLog(), []byte(body)); a.Refusal != proto.RunnerWorkerUnsupportedVersion {
			t.Fatalf("ack %+v", a)
		}
	})
}

// TC-1217-06: any extra key, non-JSON or trailing data is malformed, and the
// service is not called.
func TestHandlerStrictDecode(t *testing.T) {
	for _, key := range []string{"privileged", "binds", "mounts", "command", "entrypoint", "devices", "pidMode", "network", "user", "env"} {
		t.Run(key, func(t *testing.T) {
			v := &recordingVerbs{}
			a := handleAdmit(ctx, tNode, v, discardLog(), admitBody(t, map[string]any{key: "x"}))
			p := handlePreload(ctx, tNode, v, discardLog(), preloadBody(t, map[string]any{key: "x"}))
			if a.Refusal != proto.RunnerWorkerMalformed || p.Refusal != proto.RunnerWorkerMalformed {
				t.Fatalf("acks %+v %+v", a, p)
			}
			if !sentence.MatchString(a.Message) || !sentence.MatchString(p.Message) {
				t.Errorf("messages %q %q", a.Message, p.Message)
			}
			if len(v.admits)+len(v.preloads) != 0 {
				t.Fatal("the service was called")
			}
		})
	}
	for name, body := range map[string]string{
		"not JSON":        "not json",
		"trailing object": string(admitBody(t, nil)) + `{"x":1}`,
		"trailing value":  string(admitBody(t, nil)) + ` 1`,
		"nested unknown":  strings.Replace(string(admitBody(t, nil)), `"scope":{`, `"scope":{"privileged":true,`, 1),
		"wrong type":      strings.Replace(string(admitBody(t, nil)), `"nodeId":"n1"`, `"nodeId":1`, 1),
	} {
		t.Run(name, func(t *testing.T) {
			v := &recordingVerbs{}
			if a := handleAdmit(ctx, tNode, v, discardLog(), []byte(body)); a.Refusal != proto.RunnerWorkerMalformed {
				t.Fatalf("ack %+v", a)
			}
			if p := handlePreload(ctx, tNode, v, discardLog(), []byte(body)); p.Refusal != proto.RunnerWorkerMalformed {
				t.Fatalf("preload ack %+v", p)
			}
			if len(v.admits)+len(v.preloads) != 0 {
				t.Fatal("the service was called")
			}
		})
	}
	// F-1217-18: the decode-failure WARN carries node_id and, when the body
	// is an object with one, its correlation_id.
	t.Run("the refusal log names the node and correlation", func(t *testing.T) {
		for name, c := range map[string]struct {
			body []byte
			corr string
		}{
			"extra key": {admitBody(t, map[string]any{"privileged": true}), "corr-1"},
			"not JSON":  {[]byte("not json"), ""},
		} {
			var mu sync.Mutex
			var recs []logRecord
			log := slog.New(captureHandler{mu: &mu, recs: &recs})
			handleAdmit(ctx, tNode, &recordingVerbs{}, log, c.body)
			if len(recs) != 1 || recs[0].level != slog.LevelWarn ||
				recs[0].attrs["node_id"] != tNode || recs[0].attrs["correlation_id"] != c.corr {
				t.Errorf("%s: records %v", name, recs)
			}
		}
	})
	v := &recordingVerbs{}
	if a := handleAdmit(ctx, tNode, v, discardLog(), admitBody(t, nil)); !a.OK || len(v.admits) != 1 || !reflect.DeepEqual(v.admits[0], testCmd(5)) {
		t.Fatalf("a valid body: %+v, %v", a, v.admits)
	}
	if p := handlePreload(ctx, tNode, v, discardLog(), preloadBody(t, nil)); !p.OK || len(v.preloads) != 1 {
		t.Fatalf("a valid preload: %+v", p)
	}
}

func TestRegisterHandlers(t *testing.T) {
	ns, err := natsserver.NewServer(&natsserver.Options{Host: "127.0.0.1", Port: -1, NoLog: true, NoSigs: true})
	if err != nil {
		t.Fatal(err)
	}
	go ns.Start()
	if !ns.ReadyForConnections(2 * time.Second) {
		t.Fatal("nats not ready")
	}
	t.Cleanup(func() { ns.Shutdown(); ns.WaitForShutdown() })
	nc, err := nats.Connect("", nats.InProcessServer(ns))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(nc.Close)
	v := &recordingVerbs{}
	subs, err := RegisterHandlers(nc, tNode, v, discardLog())
	if err != nil || len(subs) != 5 {
		t.Fatalf("RegisterHandlers = %v, %v", subs, err)
	}
	msg, err := nc.Request(proto.RunnerWorkerAdmitSubject(tNode), admitBody(t, nil), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	var ack proto.RunnerWorkerAdmitAck
	if err := json.Unmarshal(msg.Data, &ack); err != nil || !ack.OK {
		t.Fatalf("admit ack %s, %v", msg.Data, err)
	}
	msg, err = nc.Request(proto.RunnerWorkerPreloadSubject(tNode), preloadBody(t, nil), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	var pack proto.RunnerWorkerPreloadAck
	if err := json.Unmarshal(msg.Data, &pack); err != nil || !pack.OK {
		t.Fatalf("preload ack %s, %v", msg.Data, err)
	}
	for subject, body := range map[string][]byte{
		proto.RunnerWorkerRemoveSubject(tNode): removeBody(t, nil),
		proto.RunnerWorkerListSubject(tNode):   listBody(t, nil),
	} {
		msg, err := nc.Request(subject, body, 2*time.Second)
		if err != nil {
			t.Fatalf("%s: %v", subject, err)
		}
		var ok struct {
			OK bool `json:"ok"`
		}
		if err := json.Unmarshal(msg.Data, &ok); err != nil || !ok.OK {
			t.Fatalf("%s ack %s, %v", subject, msg.Data, err)
		}
	}
	if len(v.removes) != 1 || len(v.lists) != 1 {
		t.Fatalf("removes %d, lists %d", len(v.removes), len(v.lists))
	}
	nc.Close()
	if _, err := RegisterHandlers(nc, tNode, v, discardLog()); err == nil {
		t.Fatal("RegisterHandlers on a closed connection succeeded")
	}
}

func removeBody(t *testing.T, extra map[string]any) []byte {
	t.Helper()
	b, _ := json.Marshal(testRemove(5, false))
	return withExtra(t, b, extra)
}

func listBody(t *testing.T, extra map[string]any) []byte {
	t.Helper()
	b, _ := json.Marshal(testList())
	return withExtra(t, b, extra)
}

func testRemove(gen uint64, stop bool) proto.RunnerWorkerRemoveCmd {
	return proto.RunnerWorkerRemoveCmd{Version: 1, CorrelationID: "corr-r", NodeID: tNode,
		Scope: testCmd(gen).Scope, StopRunning: stop}
}

func testList() proto.RunnerWorkerListCmd {
	return proto.RunnerWorkerListCmd{Version: 1, CorrelationID: "corr-l", NodeID: tNode}
}
