package bmc

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"slices"
	"sync"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/setup"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/nats-io/nats.go"
)

// KeyFormerHosts is the setup setting holding the former BMC hosts that have
// not yet confirmed their BMC is off, as a JSON list of node IDs
// (geekdojo/geekdojo-brain#1233, F-1233-73). A node on it stays barred from
// runner pools, as a board and as the coordinator's node (Bryce, 2027-01-01:
// "keep the bmc host away from the github runners regardless of coordinator
// or job runner"), until it acknowledges the off.
const KeyFormerHosts = "bmc.former_hosts"

// switchOffTimeout bounds one off sent to a former host: an agent answers
// at once, and one that is not on the bus answers no-responders sooner.
const switchOffTimeout = 5 * time.Second

// formerHostsMu serialises the list's read-modify-write between the
// bmc.configure job and the registration reconcile, both in this process.
// setup.Store has no transaction to do it in.
var formerHostsMu sync.Mutex

// FormerHosts is the one parser of KeyFormerHosts: the former BMC hosts not
// yet confirmed off. An unset setting is an empty list. A setting that could
// not be read, or is not a JSON list of strings, is an error, never an empty
// list: the caller refuses on it (ERR-CLOSED).
func FormerHosts(ctx context.Context, st *setup.Store) ([]string, error) {
	raw, err := st.Get(ctx, KeyFormerHosts)
	if err != nil {
		return nil, fmt.Errorf("bmc: read %s: %w", KeyFormerHosts, err)
	}
	if raw == "" {
		return nil, nil
	}
	var out []string
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return nil, fmt.Errorf("bmc: parse %s: %w", KeyFormerHosts, err)
	}
	return out, nil
}

// updateFormerHosts rewrites the list as change returns it, under
// formerHostsMu. A list that cannot be read is an error, and nothing is
// written.
func updateFormerHosts(ctx context.Context, st *setup.Store, change func([]string) []string) error {
	formerHostsMu.Lock()
	defer formerHostsMu.Unlock()
	list, err := FormerHosts(ctx, st)
	if err != nil {
		return err
	}
	next := change(list)
	if slices.Equal(next, list) {
		return nil
	}
	if next == nil {
		next = []string{}
	}
	buf, err := json.Marshal(next)
	if err != nil {
		return err
	}
	if err := st.Set(ctx, KeyFormerHosts, string(buf)); err != nil {
		return fmt.Errorf("bmc: write %s: %w", KeyFormerHosts, err)
	}
	return nil
}

// recordHostMove puts old on the list (unless it is "" or the new host) and
// takes the new host off it: the record step's write, done before the new
// host is written so a failure never leaves the old host unbarred.
func recordHostMove(ctx context.Context, st *setup.Store, old, host string) error {
	return updateFormerHosts(ctx, st, func(list []string) []string {
		out := slices.DeleteFunc(slices.Clone(list), func(id string) bool { return id == host })
		if old != "" && old != host && !slices.Contains(out, old) {
			out = append(out, old)
		}
		return out
	})
}

// switchOffFormerHost sends node the off (BMCConfigureCmd kind none) and,
// only on an OK ack, takes it off the list. Anything else, no agent on the
// bus, a refusal or an unreadable ack, logs at WARN and leaves the node on
// the list, barred; the reconcile sends the off again when it registers. It
// reports whether the node came off the list. by names the caller in the log
// (the job's ID or the reconcile).
func switchOffFormerHost(ctx context.Context, nc *nats.Conn, st *setup.Store, node, by string, log *slog.Logger) bool {
	ctx, cancel := context.WithTimeout(ctx, switchOffTimeout)
	defer cancel()
	notOff := func(cause string) bool {
		log.LogAttrs(ctx, slog.LevelWarn, "bmc: a former BMC host has not confirmed its BMC is off; it stays barred from runner pools",
			slog.String("component", "bmc"), slog.String("event", "bmc.former_host_not_off"),
			slog.String("node_id", node), slog.String("by", by), slog.String("cause", cause))
		return false
	}
	cmd, _ := json.Marshal(proto.BMCConfigureCmd{Kind: "none"})
	msg, err := nc.RequestWithContext(ctx, proto.BMCConfigureSubject(node), cmd)
	if err != nil {
		return notOff(err.Error())
	}
	var ack proto.BMCConfigureAck
	if err := json.Unmarshal(msg.Data, &ack); err != nil {
		return notOff("unreadable ack: " + err.Error())
	}
	if !ack.OK {
		return notOff("refused: " + ack.Detail)
	}
	if err := updateFormerHosts(ctx, st, func(list []string) []string {
		return slices.DeleteFunc(slices.Clone(list), func(id string) bool { return id == node })
	}); err != nil {
		return notOff("switched off, but the list could not be updated: " + err.Error())
	}
	log.LogAttrs(ctx, slog.LevelInfo, "bmc: a former BMC host confirmed its BMC is off",
		slog.String("component", "bmc"), slog.String("event", "bmc.former_host_off"),
		slog.String("node_id", node), slog.String("by", by))
	return true
}
