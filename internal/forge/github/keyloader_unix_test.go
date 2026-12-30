//go:build unix

package github

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mikomiel/review-guard/internal/contract"
)

func TestPrivateKeyFilePermissionsUnix(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	_, _, pkcs8 := getTestRSAKey(t)

	for _, mode := range []os.FileMode{0o644, 0o640, 0o604} {
		path := filepath.Join(dir, mode.String()+".pem")
		if err := os.WriteFile(path, pkcs8, 0o600); err != nil {
			t.Fatalf("write key: %v", err)
		}
		if err := os.Chmod(path, mode); err != nil {
			t.Fatalf("chmod key: %v", err)
		}
		_, err := loadPrivateKeyFile(path)
		assertRefusal(t, err, contract.RefusalAppConfigUnsafe)
	}
}

func TestPrivateKeyCmdProcessGroupUnix(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, "child-survived")

	script := filepath.Join(dir, "slow-key.sh")
	content := "#!/bin/sh\n(sleep 5; echo leaked > " + marker + ") &\nwait\n"
	if err := os.WriteFile(script, []byte(content), 0o700); err != nil {
		t.Fatalf("write script: %v", err)
	}

	start := time.Now()
	_, err := loadPrivateKeyCmd(context.Background(), []string{script}, 200*time.Millisecond, newRedactor())
	assertRefusal(t, err, contract.RefusalAppKeyInvalid)
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("timed-out process group took %s, expected prompt kill", elapsed)
	}

	stderrScript := filepath.Join(dir, "stderr-key.sh")
	_, _, pkcs8 := getTestRSAKey(t)
	keyFile := filepath.Join(dir, "key.pem")
	if err := os.WriteFile(keyFile, pkcs8, 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	t.Setenv("PRIVATE_MARKER", "do-not-expose")
	stderrContent := "#!/bin/sh\nif [ -n \"$PRIVATE_MARKER\" ]; then exit 7; fi\necho secret-stderr-noise >&2\ncat " + keyFile + "\n"
	if err := os.WriteFile(stderrScript, []byte(stderrContent), 0o700); err != nil {
		t.Fatalf("write stderr script: %v", err)
	}
	data, err := loadPrivateKeyCmd(context.Background(), []string{stderrScript}, 5*time.Second, newRedactor())
	if err != nil {
		t.Fatalf("stderrScript failed: %v", err)
	}
	if strings.Contains(string(data), "secret-stderr-noise") {
		t.Fatalf("stderr leaked into stdout key buffer")
	}
	if _, err := parseRSAPrivateKey(data); err != nil {
		t.Fatalf("parse returned key: %v", err)
	}
}
