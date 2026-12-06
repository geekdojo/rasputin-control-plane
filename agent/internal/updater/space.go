package updater

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
)

// bundleSpaceReserve is the free space a download must leave behind on the
// bundle store's partition (geekdojo/geekdojo-brain#1008). It is a chosen
// value, not a measured one: the same reason proto.BackupStagingReserveBytes
// records (the node's own state, logs and the next boot's writes need room
// that a full partition does not have), sized down to 256 MiB because a
// firewall's overlay is far smaller than a control plane's data partition and
// a 2 GiB reserve could refuse every firewall update.
const bundleSpaceReserve = 256 << 20

// FreeSpace reports the bytes free to this process on the filesystem holding
// dir. The agent's composition root passes its one disk-free adapter.
type FreeSpace func(dir string) (uint64, error)

// errNoFreeSpace is a backend built without a free-space reading. The
// constructors refuse it, so no download can start unchecked.
var errNoFreeSpace = errors.New("no free-space reading wired")

// spaceRefusal is a refusal sentence for the operator, as the api's
// sentenceError is: a whole sentence, so it starts with a capital and ends
// with a full stop.
type spaceRefusal string

func (e spaceRefusal) Error() string { return string(e) }

// checkBundleSpace refuses a download before any byte moves when dir's
// partition cannot hold the update's size plus bundleSpaceReserve. A size the
// control plane did not state, and a free-space figure that cannot be read,
// refuse too (ERR-CLOSED): a check that cannot finish never lets the
// download through to fail partway with ENOSPC. Every refusal is a sentence
// the api records as the download step's error.
func checkBundleSpace(ctx context.Context, logger *slog.Logger, bundleID, dir string, size int64, free FreeSpace) error {
	if size <= 0 {
		return spaceRefusal("The control plane did not say how large this update is, so this node could not check it has room for it. Nothing was downloaded or installed.")
	}
	have, err := free(dir)
	if err != nil {
		// The cause names a path, so it goes to the agent's log and the
		// sentence stays the reader's (ERR-MESSAGE).
		logger.LogAttrs(ctx, slog.LevelError, "update download refused: free space unreadable",
			slog.String("component", "updater"), slog.String("event", "updater.bundle_space_unreadable"),
			slog.String("bundle_id", bundleID), slog.String("dir", dir), slog.String("err", err.Error()))
		return spaceRefusal("This node could not read how much space is free for the update, so nothing was downloaded or installed. The node's agent log names the cause.")
	}
	need := uint64(size) + bundleSpaceReserve
	if have < need {
		return spaceRefusal(fmt.Sprintf("This node has %s free, and the update needs %s plus a reserve of %s, so nothing was downloaded or installed. Free some space on this node and run the update again.",
			mib(have), mib(uint64(size)), mib(bundleSpaceReserve)))
	}
	return nil
}

// mib renders a byte count for the refusal sentence.
func mib(n uint64) string { return fmt.Sprintf("%.1f MiB", float64(n)/(1<<20)) }
