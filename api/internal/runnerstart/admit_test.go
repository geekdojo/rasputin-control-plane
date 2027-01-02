package runnerstart

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"reflect"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/nats-io/nats.go"
)

// admitRecords is the runnerstart.admit_refused records.
func (r *rig) admitRecords() []slog.Record {
	var out []slog.Record
	for _, rec := range r.rec.Records() {
		if attrs(rec)["event"] == "runnerstart.admit_refused" {
			out = append(out, rec)
		}
	}
	return out
}

// TC-1230-22: Admit asks the node on its admit subject with the record's
// admission and maps the answer; Preload asks on the preload subject and
// returns the ack unchanged, or the transport error.
func TestAdmit_TC1230_22(t *testing.T) {
	ctx := context.Background()
	cmd := testAdmission()
	t.Run("an OK ack is returned", func(t *testing.T) {
		r := newRig(t, orgScope())
		r.bus.replies = []any{proto.RunnerWorkerAdmitAck{OK: true, ContainerID: "w1"}}
		ack, err := r.svc.Admit(ctx, tNode, cmd)
		if err != nil || !ack.OK || ack.ContainerID != "w1" {
			t.Fatalf("Admit = %+v, %v", ack, err)
		}
		if len(r.bus.subj) != 1 || r.bus.subj[0] != proto.RunnerWorkerAdmitSubject(tNode) {
			t.Fatalf("subjects %v", r.bus.subj)
		}
		var sent proto.RunnerWorkerAdmitCmd
		if err := json.Unmarshal(r.bus.copy[0], &sent); err != nil || !reflect.DeepEqual(sent, cmd) {
			t.Errorf("body %s, %v", r.bus.copy[0], err)
		}
		if n := len(r.admitRecords()); n != 0 {
			t.Errorf("%d admit_refused records for an OK", n)
		}
	})
	for _, c := range []struct {
		name   string
		set    func(b *spyBus)
		code   Code
		reason string
		msg    func(r *rig) string
	}{
		{"a refused ack", func(b *spyBus) {
			b.replies = []any{proto.RunnerWorkerAdmitAck{Refusal: proto.RunnerWorkerConflict, Message: "another job runs"}}
		}, CodeNodeRefused, string(proto.RunnerWorkerConflict), nil},
		{"an undecodable ack", func(b *spyBus) { b.raw = []byte("not json") }, CodeNodeRefused, string(CodeNodeRefused), nil},
		{"no responder", func(b *spyBus) { b.err = nats.ErrNoResponders }, CodeAgentUnavailable, string(CodeAgentUnavailable),
			func(r *rig) string {
				return fakeExplain{}.ExplainNoResponder(ctx, proto.RunnerWorkerAdmitSubject(tNode)).String() + spentSentence
			}},
		{"another bus failure", func(b *spyBus) { b.err = errors.New("connection closed") }, CodeAgentUnavailable, string(CodeAgentUnavailable), nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t, orgScope())
			c.set(r.bus)
			_, err := r.svc.Admit(ctx, tNode, cmd)
			ref := wantCode(t, err, c.code)
			if !ref.Spent {
				t.Error("the refusal is not spent")
			}
			if c.msg != nil && ref.Message != c.msg(r) {
				t.Errorf("message %q, want %q", ref.Message, c.msg(r))
			}
			recs := r.admitRecords()
			if len(recs) != 1 || recs[0].Level != slog.LevelWarn {
				t.Fatalf("%d admit_refused records", len(recs))
			}
			a := attrs(recs[0])
			if a["node_id"] != tNode || a["attempt_id"] != cmd.Scope.AttemptID || a["correlation_id"] != cmd.CorrelationID || a["reason"] != c.reason {
				t.Errorf("record %v", a)
			}
		})
	}
	t.Run("Preload", func(t *testing.T) {
		r := newRig(t, orgScope())
		want := proto.RunnerWorkerPreloadAck{Refusal: proto.RunnerWorkerInsufficientDisk, Message: "The node has too little free disk."}
		r.bus.replies = []any{want}
		pc := proto.RunnerWorkerPreloadCmd{Version: 1, NodeID: tNode, CorrelationID: "p-1", Image: cmd.Image, MinFreeDiskBytes: 4 << 30}
		ack, err := r.svc.Preload(ctx, tNode, pc)
		if err != nil || !reflect.DeepEqual(ack, want) {
			t.Fatalf("Preload = %+v, %v", ack, err)
		}
		var sent proto.RunnerWorkerPreloadCmd
		if r.bus.subj[0] != proto.RunnerWorkerPreloadSubject(tNode) || json.Unmarshal(r.bus.copy[0], &sent) != nil || sent != pc {
			t.Errorf("sent %s on %s", r.bus.copy[0], r.bus.subj[0])
		}
		r.bus.err = nats.ErrNoResponders
		if _, err := r.svc.Preload(ctx, tNode, pc); !errors.Is(err, nats.ErrNoResponders) {
			t.Errorf("Preload with no responder = %v", err)
		}
		r.bus.err = nil
		r.bus.raw = []byte("{")
		if _, err := r.svc.Preload(ctx, tNode, pc); err == nil {
			t.Error("an undecodable preload ack was accepted")
		}
	})
}
