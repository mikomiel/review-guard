//go:build unix

package privfile

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"syscall"
)

const (
	openNoFollow   = syscall.O_NOFOLLOW
	seesOtherLocks = true
)

func checkPrivate(info fs.FileInfo, want fs.FileMode) error {
	stat, ok := info.Sys().(*syscall.Stat_t)
	uid := os.Getuid()
	if !ok || stat == nil || uid < 0 || stat.Uid != uint32(uid) {
		return unsafeErr("state path owner does not match current uid", nil)
	}
	if perm := info.Mode().Perm(); perm != want {
		return unsafeErr(fmt.Sprintf("state path has permissions %04o, want %04o", perm, want), nil)
	}
	return nil
}

// tryLock takes a non-blocking flock. The kernel drops it when the process
// dies, and descriptors are close-on-exec, so a child cannot keep it.
func tryLock(f *os.File, _ string, exclusive bool) (func(), error) {
	how := syscall.LOCK_SH
	if exclusive {
		how = syscall.LOCK_EX
	}
	for {
		err := syscall.Flock(int(f.Fd()), how|syscall.LOCK_NB)
		switch {
		case err == nil:
			return func() { _ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN) }, nil
		case errors.Is(err, syscall.EWOULDBLOCK):
			return nil, ErrBusy
		case !errors.Is(err, syscall.EINTR):
			return nil, err
		}
	}
}

func syncDir(dir *os.File) error { return dir.Sync() }
