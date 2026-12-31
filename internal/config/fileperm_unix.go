//go:build unix

package config

import (
	"fmt"
	"os"
	"syscall"

	"github.com/mikomiel/review-guard/internal/contract"
)

func validatePrivateFilePlatform(path string, info os.FileInfo) error {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat == nil {
		return contract.NewRefusal(contract.RefusalAppConfigUnsafe, fmt.Sprintf("cannot inspect ownership of %q", path))
	}
	uid := os.Getuid()
	if uid < 0 || stat.Uid != uint32(uid) {
		return contract.NewRefusal(contract.RefusalAppConfigUnsafe, fmt.Sprintf("private file %q must be owned by uid %d (got %d)", path, uid, stat.Uid))
	}
	if perm := info.Mode().Perm(); perm&0o077 != 0 {
		return contract.NewRefusal(contract.RefusalAppConfigUnsafe, fmt.Sprintf("private file %q has unsafe permissions %04o (group/other access forbidden)", path, perm))
	}
	return nil
}

func validateOperatorFilePlatform(path string, info os.FileInfo) error {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat == nil {
		return contract.NewRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("cannot inspect ownership of %q", path))
	}
	if stat.Uid != 0 && int64(stat.Uid) != int64(os.Getuid()) {
		return contract.NewRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("%q must be owned by the current user or root (got uid %d)", path, stat.Uid))
	}
	if perm := info.Mode().Perm(); perm&0o022 != 0 {
		return contract.NewRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("%q must not be group- or world-writable (%04o)", path, perm))
	}
	return nil
}
