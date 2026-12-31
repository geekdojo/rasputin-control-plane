package roster

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"strings"
)

// record is the part of the guard's outcome record the agent reads: one
// key=value field per line (outcome.sh's outcome_record).
type record struct {
	state, reason, roster string
}

// readRecord reads the guard's record. ok is false when there is none or it
// cannot be read; an unreadable one is logged.
func (h *Handler) readRecord(ctx context.Context) (record, bool) {
	b, err := os.ReadFile(h.recordPath)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			h.log.WarnContext(ctx, "roster: the SSH guard's record could not be read", "record", h.recordPath, "err", err.Error())
		}
		return record{}, false
	}
	return parseRecord(string(b)), true
}

// parseRecord reads the state, reason and roster fields. "-" is the record's
// word for none.
func parseRecord(s string) record {
	var r record
	for _, f := range strings.Fields(s) {
		k, v, ok := strings.Cut(f, "=")
		if !ok {
			continue
		}
		if v == "-" {
			v = ""
		}
		switch k {
		case "state":
			r.state = v
		case "reason":
			r.reason = v
		case "roster":
			r.roster = v
		}
	}
	return r
}
