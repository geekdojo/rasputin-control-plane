package radius

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
)

// TC-1045-16: every decision from the control plane's own node records
// Seen(device, Now()) once, on accept, refuse and busy; another node's
// request records nothing; a failing Seen is one WARN with device_id and
// err and leaves the Decision as it is.
func TestDecider_RecordsSeen_TC1045_16(t *testing.T) {
	ctx := context.Background()
	type run struct {
		name   string
		device string
		decide func(r *drig) Decision
	}
	runs := []run{
		{"password accept", "gear-1", func(r *drig) Decision { return r.pap("alice", rightPassword) }},
		{"password refuse", "gear-1", func(r *drig) Decision { return r.pap("alice", wrongPassword) }},
		{"certificate refuse", "ap-1", func(r *drig) Decision {
			return r.dec.DecideCertificate(ctx, self, CertificateRequest{Device: "ap-1"})
		}},
		{"accounting", "ap-1", func(r *drig) Decision {
			return r.dec.Account(ctx, self, AccountingRequest{Device: "ap-1"})
		}},
	}
	for _, c := range runs {
		t.Run(c.name, func(t *testing.T) {
			ok := newDrig(t)
			want := c.decide(ok)
			calls := ok.devices.seen.all()
			if len(calls) != 1 || calls[0].id != c.device || !calls[0].at.Equal(t0) {
				t.Errorf("Seen calls %+v, want one for %s at Now()", calls, c.device)
			}
			bad := newDrig(t)
			bad.devices.seen.err = errors.New("radius: record device seen: disk I/O error")
			bad.build()
			got := c.decide(bad)
			if !reflect.DeepEqual(got, want) {
				t.Errorf("with Seen failing: %+v, want %+v", got, want)
			}
			logs := bad.log.String()
			if strings.Count(logs, "radius: record that a device was heard from") != 1 || !strings.Contains(logs, "device_id="+c.device) ||
				!strings.Contains(logs, "disk I/O error") || !strings.Contains(logs, "level=WARN") {
				t.Errorf("no one WARN with device_id and err: %s", logs)
			}
		})
	}
	t.Run("busy", func(t *testing.T) {
		r := newDrig(t)
		r.cap = 1
		r.checker.entered, r.checker.block = make(chan struct{}), make(chan struct{})
		r.build()
		done := make(chan Decision)
		go func() { done <- r.pap("alice", rightPassword) }()
		<-r.checker.entered
		if d := r.pap("bob", rightPassword); d.Outcome != OutcomeBusy {
			t.Fatalf("second request = %+v, want busy", d.Answer)
		}
		close(r.checker.block)
		<-done
		if n := len(r.devices.seen.all()); n != 2 {
			t.Errorf("Seen calls %d, want one per request (2)", n)
		}
	})
	t.Run("another node", func(t *testing.T) {
		r := newDrig(t)
		other := Caller{NodeID: "c02"}
		r.dec.DecidePassword(ctx, other, pap("gear-1", "alice", rightPassword))
		r.dec.DecideCertificate(ctx, other, CertificateRequest{Device: "ap-1"})
		r.dec.Account(ctx, other, AccountingRequest{Device: "ap-1"})
		if n := len(r.devices.seen.all()); n != 0 {
			t.Errorf("Seen calls from another node: %d, want 0", n)
		}
	})
}
