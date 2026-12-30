//go:build unix

package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mikomiel/review-guard/internal/contract"
)

func TestValidatePrivateFileUnixPermissions(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()

	tests := []struct {
		mode os.FileMode
		ok   bool
	}{
		{mode: 0o600, ok: true},
		{mode: 0o644, ok: false},
		{mode: 0o640, ok: false},
		{mode: 0o604, ok: false},
	}

	for _, tc := range tests {
		t.Run(fmt.Sprintf("%04o", tc.mode), func(t *testing.T) {
			t.Parallel()

			keyPath := filepath.Join(dir, fmt.Sprintf("key-%04o.pem", tc.mode))
			if err := os.WriteFile(keyPath, []byte("synthetic"), 0o600); err != nil {
				t.Fatalf("write key: %v", err)
			}
			if err := os.Chmod(keyPath, tc.mode); err != nil {
				t.Fatalf("chmod key: %v", err)
			}

			cfgPath := filepath.Join(dir, fmt.Sprintf("cfg-%04o.toml", tc.mode))
			cfgContent := strings.Replace(minimalValidTOML, `private_key_env = "GITHUB_APP_PRIVATE_KEY"`, `private_key_file = '`+keyPath+`'`, 1)
			if err := os.WriteFile(cfgPath, []byte(cfgContent), 0o644); err != nil {
				t.Fatalf("write cfg: %v", err)
			}

			if tc.ok {
				if err := ValidatePrivateFile(keyPath); err != nil {
					t.Fatalf("ValidatePrivateFile(%04o) error = %v, want nil", tc.mode, err)
				}
				if _, err := LoadFile(cfgPath); err != nil {
					t.Fatalf("LoadFile(%04o) error = %v, want nil", tc.mode, err)
				}
				return
			}

			assertRefusal(t, ValidatePrivateFile(keyPath), contract.RefusalAppConfigUnsafe)
			_, err := LoadFile(cfgPath)
			assertRefusal(t, err, contract.RefusalAppConfigUnsafe)
		})
	}
}
