//go:build !unix

package engine

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"github.com/mikomiel/review-guard/internal/contract"
)

var (
	otherLocksMu sync.Mutex
	otherLocks   = make(map[string]*sync.Mutex)
)

// acquirePostLock on !unix platforms (including Windows) provides
// process-local mutex coordination backed by forge review/comment history.
// Cross-process OS file locking is not implemented on !unix.
func acquirePostLock(lockRoot, repo string, pr int, identity string) (func(), error) {
	if lockRoot == "" {
		lockRoot = os.TempDir()
	}
	dir := filepath.Join(lockRoot, "review-guard-locks")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, contract.WrapRefusal(contract.RefusalLockUnsafe, "create lock directory", err)
	}

	sum := sha256.Sum256([]byte(fmt.Sprintf("%s#%d#%s", repo, pr, identity)))
	key := hex.EncodeToString(sum[:16])
	lockPath := filepath.Join(dir, key+".lock")

	otherLocksMu.Lock()
	mu, ok := otherLocks[key]
	if !ok {
		mu = &sync.Mutex{}
		otherLocks[key] = mu
	}
	otherLocksMu.Unlock()

	mu.Lock()
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		mu.Unlock()
		return nil, contract.WrapRefusal(contract.RefusalLockUnsafe, "open lock file", err)
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		_ = f.Close()
		mu.Unlock()
		if err != nil {
			return nil, contract.WrapRefusal(contract.RefusalLockUnsafe, "stat lock file", err)
		}
		return nil, contract.NewRefusal(contract.RefusalLockUnsafe, "lock file must be a regular file")
	}

	var once sync.Once
	return func() {
		once.Do(func() {
			_ = f.Close()
			mu.Unlock()
		})
	}, nil
}
