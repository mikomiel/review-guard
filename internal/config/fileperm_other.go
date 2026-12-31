//go:build !unix

package config

import "os"

// validatePrivateFilePlatform is a no-op on non-Unix platforms where POSIX
// UID ownership and 0077 permission bits are unavailable on os.FileInfo.
// Cross-platform checks (absolute path, no "..", Lstat, non-symlink, regular
// file) still run in ValidatePrivateFile.
func validatePrivateFilePlatform(string, os.FileInfo) error {
	return nil
}

func validateOperatorFilePlatform(string, os.FileInfo) error {
	return nil
}
