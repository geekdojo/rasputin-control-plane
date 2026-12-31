//go:build linux

package runnernet

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// watchMask is what can change the roster: an in-place write closed, a file
// renamed onto it (the agent writes atomically), and its deletion.
const watchMask = unix.IN_CLOSE_WRITE | unix.IN_MOVED_TO | unix.IN_DELETE

// WatchFile is a Signal for path: inotify on its directory, for that name
// only. The channel has a buffer of one and a signal is dropped while one is
// pending, so a burst is one signal; the receiver re-reads the file. It
// closes when ctx ends or the directory's watch ends.
func WatchFile(path string) Signal {
	return func(ctx context.Context) (<-chan struct{}, error) {
		dir, base := filepath.Dir(path), filepath.Base(path)
		fd, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
		if err != nil {
			return nil, fmt.Errorf("inotify init: %w", err)
		}
		if _, err := unix.InotifyAddWatch(fd, dir, watchMask); err != nil {
			_ = unix.Close(fd) // the watch failed; the error returned says why
			return nil, fmt.Errorf("inotify watch %s: %w", dir, err)
		}
		f := os.NewFile(uintptr(fd), "inotify")
		rc, err := f.SyscallConn()
		if err != nil {
			_ = f.Close() // the conn failed; the error returned says why
			return nil, fmt.Errorf("inotify conn: %w", err)
		}
		ch := make(chan struct{}, 1)
		notify := func() {
			select {
			case ch <- struct{}{}:
			default: // one is pending; the receiver re-reads the file
			}
		}
		stop := context.AfterFunc(ctx, func() { _ = f.Close() })
		go func() {
			defer close(ch)
			defer stop()
			buf := make([]byte, 64*1024)
			for {
				var n int
				var rerr error
				err := rc.Read(func(s uintptr) bool {
					n, rerr = unix.Read(int(s), buf)
					return !errors.Is(rerr, unix.EAGAIN)
				})
				if err != nil || rerr != nil || n <= 0 {
					return // closed (ctx ended) or the watch failed
				}
				hit, ended := scanEvents(buf[:n], base)
				if hit {
					notify()
				}
				if ended {
					_ = f.Close() // the directory's watch is gone; the channel closes
					return
				}
			}
		}()
		return ch, nil
	}
}

// scanEvents reports whether events name base, and whether the watch ended.
func scanEvents(b []byte, base string) (hit, ended bool) {
	for len(b) >= unix.SizeofInotifyEvent {
		mask := binary.NativeEndian.Uint32(b[4:8])
		nameLen := int(binary.NativeEndian.Uint32(b[12:16]))
		end := unix.SizeofInotifyEvent + nameLen
		if end > len(b) {
			return hit, ended
		}
		name := string(b[unix.SizeofInotifyEvent:end])
		for i := 0; i < len(name); i++ {
			if name[i] == 0 {
				name = name[:i]
				break
			}
		}
		if mask&unix.IN_IGNORED != 0 {
			ended = true
		}
		if mask&watchMask != 0 && name == base {
			hit = true
		}
		b = b[end:]
	}
	return hit, ended
}
