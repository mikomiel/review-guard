//go:build !unix

package privfile

import (
	"io/fs"
	"os"
	"sync"
)

const (
	openNoFollow   = 0
	seesOtherLocks = false // see tryLock
)

// checkPrivate is a no-op on !unix platforms, where os.FileInfo has no POSIX
// owner or permission bits. The symlink and file-type checks still run.
func checkPrivate(fs.FileInfo, fs.FileMode) error { return nil }

var (
	heldMu sync.Mutex
	held   = make(map[string]int) // shared holders, or -1 for an exclusive one
)

// tryLock on !unix platforms (including Windows) coordinates only handles in
// this process. Cross-process OS file locking is not implemented on !unix, so
// a live attempt of another process looks interrupted, and concurrent writes of
// two processes can leave a document that is refused as invalid. Forge history
// remains the guard against a second publication.
func tryLock(_ *os.File, path string, exclusive bool) (func(), error) {
	heldMu.Lock()
	defer heldMu.Unlock()
	if held[path] < 0 || exclusive && held[path] > 0 {
		return nil, ErrBusy
	}
	step := 1
	if exclusive {
		step = -1
	}
	held[path] += step
	return func() {
		heldMu.Lock()
		defer heldMu.Unlock()
		if held[path] -= step; held[path] == 0 {
			delete(held, path)
		}
	}, nil
}

// syncDir is a no-op: directories cannot be synced portably on !unix.
func syncDir(*os.File) error { return nil }
