package radius

import (
	"slices"
	"sync"

	"github.com/geekdojo/rasputin-control-plane/api/internal/auth"
)

// Downloads holds each issued device file in memory until it is fetched,
// keyed by the issue job's id alone (F-1044-07: two devices issued at once
// each keep their own file), with its owner and the console session that
// asked for it. A file is fetched once, only by its owner from that session.
// A file never fetched stays until the api restarts (F-1044-08, ruled by
// Bryce on 2026-12-21: kept until fetched or restart): no timer drops it
// (ARCH-FACTS). It is safe for concurrent use.
type Downloads struct {
	mu sync.Mutex
	m  map[string]heldFile
}

type heldFile struct {
	owner   string
	session auth.SessionRef
	file    DeviceFile
}

// NewDownloads returns an empty Downloads.
func NewDownloads() *Downloads { return &Downloads{m: map[string]heldFile{}} }

// Put holds f for jobID, owned by owner from session.
func (d *Downloads) Put(jobID, owner string, session auth.SessionRef, f DeviceFile) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.m[jobID] = heldFile{owner: owner, session: session, file: f}
}

// Take returns jobID's file and removes it, when sub owns it and session is
// the one that asked for it. Anyone else, another session, or a second
// fetch gets ok false, and the file, if still held, stays for its owner.
func (d *Downloads) Take(jobID, sub string, session auth.SessionRef) (DeviceFile, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	h, ok := d.m[jobID]
	if !ok || sub == "" || h.owner != sub || !sameSession(h.session, session) {
		return DeviceFile{}, false
	}
	delete(d.m, jobID)
	return h.file, true
}

// Ready is the ids of the jobs whose files sub may take from session, in
// id order: what Profile offers to download (geekdojo/geekdojo-brain#1047).
func (d *Downloads) Ready(sub string, session auth.SessionRef) []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	var out []string
	for id, h := range d.m {
		if sub != "" && h.owner == sub && sameSession(h.session, session) {
			out = append(out, id)
		}
	}
	slices.Sort(out)
	return out
}

// sameSession reports whether a and b name one console session.
func sameSession(a, b auth.SessionRef) bool {
	return a.Kind == b.Kind && a.SID == b.SID && a.CreatedAt.Equal(b.CreatedAt) && a.SID != ""
}

// size is how many files are held.
func (d *Downloads) size() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.m)
}
