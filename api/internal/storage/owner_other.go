//go:build !unix

package storage

import "io/fs"

// fileOwner has no owner to read off unix, and says so: the identity copy
// then refuses rather than record an owner it did not read.
func fileOwner(fs.FileInfo) (uid, gid int, ok bool) { return 0, 0, false }
