package bmc

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"sync"

	"github.com/geekdojo/rasputin-control-plane/api/internal/setup"
)

// KeyFormerHosts is the setup setting holding the nodes barred from runner
// pools for having run a BMC, as a JSON list of node IDs
// (geekdojo/geekdojo-brain#1233, F-1233-73, F-1233-78): each host the
// recorded BMC host moved away from, and each node that registered
// advertising an active BMC backend while not the recorded host. A node on
// it is barred for good, as a board, as the coordinator's node and for jobs
// (Bryce, 2027-01-01: "keep the bmc host away from the github runners
// regardless of coordinator or job runner"; "go with the cheaper version"):
// nothing switches its BMC off or takes it off the list, except a move of
// the BMC host back to it, which bars it as the current host instead.
// Switching the BMC off (kind none) leaves the recorded host recorded, and
// so barred.
const KeyFormerHosts = "bmc.former_hosts"

// formerHostsMu serialises the list's read-modify-write between the
// bmc.configure job's record step and the registration reconcile, both in
// this process. The record step also writes the recorded host under it, and
// the reconcile reads the host under it, so a registration during a move
// sees the host and the list both before the move or both after it.
// setup.Store has no transaction to do it in.
var formerHostsMu sync.Mutex

// FormerHosts is the one parser of KeyFormerHosts: the nodes barred from
// runner pools for having run a BMC. An unset setting is an empty list. A setting that could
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

// changeFormerHosts rewrites the list as change returns it. The caller
// holds formerHostsMu. A list that cannot be read is an error, and nothing
// is written.
func changeFormerHosts(ctx context.Context, st *setup.Store, change func([]string) []string) error {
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
// takes the new host off it, then runs write, the record step's writes of
// the backend and the new host, all under formerHostsMu. The list is written
// first, so a failure never leaves the old host unbarred. A list that
// cannot be read or written is an error, and write does not run.
func recordHostMove(ctx context.Context, st *setup.Store, old, host string, write func() error) error {
	formerHostsMu.Lock()
	defer formerHostsMu.Unlock()
	if err := changeFormerHosts(ctx, st, func(list []string) []string {
		out := slices.DeleteFunc(slices.Clone(list), func(id string) bool { return id == host })
		if old != "" && old != host && !slices.Contains(out, old) {
			out = append(out, old)
		}
		return out
	}); err != nil {
		return err
	}
	return write()
}

// listUnlessHost puts node on the list unless it is the recorded host, both
// read under formerHostsMu. A host that cannot be read lists node (fail
// closed) and is answered as hostErr. added says whether node was put on the
// list now; err is a list that could not be read or written.
func listUnlessHost(ctx context.Context, st *setup.Store, node string) (host string, hostErr error, added bool, err error) {
	formerHostsMu.Lock()
	defer formerHostsMu.Unlock()
	host, hostErr = st.Get(ctx, setup.KeyBMCHostNode)
	if hostErr == nil && node == host {
		return host, nil, false, nil
	}
	err = changeFormerHosts(ctx, st, func(list []string) []string {
		if slices.Contains(list, node) {
			return list
		}
		added = true
		return append(slices.Clone(list), node)
	})
	return host, hostErr, added && err == nil, err
}
