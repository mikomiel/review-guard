//go:build unix

package engine

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"syscall"

	"github.com/mikomiel/review-guard/internal/contract"
)

const defaultLockRoot = "/tmp"

func acquirePostLock(lockRoot, repo string, pr int, identity string) (func(), error) {
	if lockRoot == "" {
		lockRoot = defaultLockRoot
	}
	uid := os.Getuid()
	if uid < 0 {
		return nil, contract.NewRefusal(contract.RefusalLockUnsafe, "invalid process uid for lock directory")
	}

	dir := filepath.Join(lockRoot, fmt.Sprintf("review-guard-locks-%d", uid))
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, contract.WrapRefusal(contract.RefusalLockUnsafe, "create lock directory", err)
	}

	dirInfo, err := os.Lstat(dir)
	if err != nil {
		return nil, contract.WrapRefusal(contract.RefusalLockUnsafe, "stat lock directory", err)
	}
	if dirInfo.Mode()&os.ModeSymlink != 0 || !dirInfo.IsDir() {
		return nil, contract.NewRefusal(contract.RefusalLockUnsafe, "lock directory must be a non-symlink directory")
	}
	dirStat, ok := dirInfo.Sys().(*syscall.Stat_t)
	if !ok || dirStat == nil || dirStat.Uid != uint32(uid) {
		return nil, contract.NewRefusal(contract.RefusalLockUnsafe, "lock directory owner does not match current uid")
	}
	if dirInfo.Mode().Perm()&0o077 != 0 {
		return nil, contract.NewRefusal(contract.RefusalLockUnsafe, fmt.Sprintf("lock directory has unsafe permissions %04o", dirInfo.Mode().Perm()))
	}

	sum := sha256.Sum256([]byte(fmt.Sprintf("%s#%d#%s", repo, pr, identity)))
	lockPath := filepath.Join(dir, hex.EncodeToString(sum[:16])+".lock")

	fd, err := syscall.Open(lockPath, syscall.O_CREAT|syscall.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, contract.WrapRefusal(contract.RefusalLockUnsafe, "open lock file", err)
	}
	f := os.NewFile(uintptr(fd), lockPath)

	fileInfo, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, contract.WrapRefusal(contract.RefusalLockUnsafe, "stat lock file", err)
	}
	if !fileInfo.Mode().IsRegular() {
		_ = f.Close()
		return nil, contract.NewRefusal(contract.RefusalLockUnsafe, "lock file must be a regular file")
	}
	fileStat, ok := fileInfo.Sys().(*syscall.Stat_t)
	if !ok || fileStat == nil || fileStat.Uid != uint32(uid) {
		_ = f.Close()
		return nil, contract.NewRefusal(contract.RefusalLockUnsafe, "lock file owner does not match current uid")
	}
	if fileInfo.Mode().Perm()&0o077 != 0 {
		_ = f.Close()
		return nil, contract.NewRefusal(contract.RefusalLockUnsafe, fmt.Sprintf("lock file has unsafe permissions %04o", fileInfo.Mode().Perm()))
	}

	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		_ = f.Close()
		return nil, contract.WrapRefusal(contract.RefusalLockUnsafe, "acquire flock on lock file", err)
	}

	var once sync.Once
	return func() {
		once.Do(func() {
			_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
			_ = f.Close()
		})
	}, nil
}
