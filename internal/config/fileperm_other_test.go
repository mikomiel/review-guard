//go:build !unix

package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mikomiel/review-guard/internal/contract"
)

func TestValidatePrivateFileNonUnix(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()

	openKey := filepath.Join(dir, "open.pem")
	if err := os.WriteFile(openKey, []byte("synthetic"), 0o644); err != nil {
		t.Fatalf("write openKey: %v", err)
	}
	if err := ValidatePrivateFile(openKey); err != nil {
		t.Fatalf("ValidatePrivateFile(0644) error = %v, want nil on !unix", err)
	}

	openCfg := filepath.Join(dir, "open.toml")
	openContent := strings.Replace(minimalValidTOML, `private_key_env = "GITHUB_APP_PRIVATE_KEY"`, `private_key_file = '`+openKey+`'`, 1)
	if err := os.WriteFile(openCfg, []byte(openContent), 0o644); err != nil {
		t.Fatalf("write openCfg: %v", err)
	}
	if _, err := LoadFile(openCfg); err != nil {
		t.Fatalf("LoadFile(0644) error = %v, want nil on !unix", err)
	}

	missingKey := filepath.Join(dir, "missing.pem")
	assertRefusal(t, ValidatePrivateFile(missingKey), contract.RefusalAppConfigMissing)

	subDir := filepath.Join(dir, "keydir")
	if err := os.Mkdir(subDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	assertRefusal(t, ValidatePrivateFile(subDir), contract.RefusalAppConfigUnsafe)

	assertRefusal(t, ValidatePrivateFile(filepath.Join("relative", "key.pem")), contract.RefusalAppConfigUnsafe)
	traversalKey := dir + string(os.PathSeparator) + ".." + string(os.PathSeparator) + "escape.pem"
	assertRefusal(t, ValidatePrivateFile(traversalKey), contract.RefusalAppConfigUnsafe)
}
