package roster

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/nats-io/nats.go"

	"github.com/geekdojo/rasputin-control-plane/proto"
)

// Subscribe follows inventory's change events on nc. An added, updated,
// removed or online node can change the roster — a join, a leave, a new LAN
// or interface address, a mesh enrolment's re-registration — so each one
// runs Trigger. ctx bounds each evaluation it starts.
func (s *Service) Subscribe(ctx context.Context, nc *nats.Conn) (*nats.Subscription, error) {
	sub, err := nc.Subscribe(proto.AllInventoryFilter, func(m *nats.Msg) {
		var ev proto.InventoryChangeEvt
		if err := json.Unmarshal(m.Data, &ev); err != nil {
			s.log.WarnContext(ctx, "roster: an inventory event could not be read", "subject", m.Subject, "err", err.Error())
			return
		}
		switch ev.Change {
		case proto.InventoryAdded, proto.InventoryUpdated, proto.InventoryRemoved, proto.InventoryOnline:
			s.Trigger(ctx)
		}
	})
	if err != nil {
		return nil, fmt.Errorf("subscribe %s: %w", proto.AllInventoryFilter, err)
	}
	return sub, nil
}

// Trigger is one inventory fact. With an event pass in flight it only sets
// the rerun bit, so a burst becomes one more pass. Otherwise it builds the
// roster and submits an event pass when some eligible online compute reports
// another roster.
func (s *Service) Trigger(ctx context.Context) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.inFlight != "" {
		s.rerun = true
		return
	}
	s.evaluateLocked(ctx)
}

// evaluateLocked submits an event pass when one is owed. s.mu is held.
func (s *Service) evaluateLocked(ctx context.Context) {
	built, err := s.b.build(ctx)
	if err != nil {
		s.log.WarnContext(ctx, "roster: the cluster roster could not be built for an inventory event; the next refresh retries", "err", err.Error())
		return
	}
	send, _, _, _ := s.targets(ctx, built, false)
	if len(send) == 0 {
		return
	}
	j, err := s.jobs.Submit(ctx, ConvergeKind, Spec{Mode: ModeEvent}, "roster")
	if err != nil {
		s.log.WarnContext(ctx, "roster: an event pass could not be submitted; the next refresh delivers", "err", err.Error())
		return
	}
	s.inFlight = j.ID
}

// onTerminal ends the in-flight event pass and, when events arrived during
// it, evaluates once more.
func (s *Service) onTerminal(ctx context.Context, jobID string, _ bool, _ string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if jobID != s.inFlight {
		return // a refresh pass, or a pass from before a restart
	}
	s.inFlight = ""
	if s.rerun {
		s.rerun = false
		s.evaluateLocked(ctx)
	}
}
