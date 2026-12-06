//go:build unix

package storage

import (
	"io/fs"
	"syscall"
)

// fileOwner is info's numeric owner and group, which the identity copy keeps
// so PostgreSQL's data opens as its own user again after a restore.
func fileOwner(info fs.FileInfo) (uid, gid int, ok bool) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, false
	}
	return int(st.Uid), int(st.Gid), true
}
