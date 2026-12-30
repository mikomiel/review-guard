package github

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/mikomiel/review-guard/internal/config"
	"github.com/mikomiel/review-guard/internal/contract"
)

const (
	maxPrivateKeyBytes  int64 = 64 << 10
	defaultCmdTimeout         = 10 * time.Second
	defaultCmdWaitDelay       = 2 * time.Second
)

var errOutputLimitExceeded = errors.New("command output exceeded limit")

func loadPrivateKey(ctx context.Context, cfg config.GitHubConfig, cmdTimeout time.Duration, red *redactor) ([]byte, error) {
	sources := 0
	if cfg.PrivateKeyFile != "" {
		sources++
	}
	if cfg.PrivateKeyEnv != "" {
		sources++
	}
	if len(cfg.PrivateKeyCmd) > 0 {
		sources++
	}
	if sources == 0 {
		return nil, contract.NewRefusal(contract.RefusalAppKeyMissing, "no GitHub App private key source configured")
	}
	if sources > 1 {
		return nil, contract.NewRefusal(contract.RefusalConfigInvalid, "multiple GitHub App private key sources configured")
	}

	switch {
	case cfg.PrivateKeyFile != "":
		return loadPrivateKeyFile(cfg.PrivateKeyFile)
	case cfg.PrivateKeyEnv != "":
		return loadPrivateKeyEnv(cfg.PrivateKeyEnv)
	default:
		return loadPrivateKeyCmd(ctx, cfg.PrivateKeyCmd, cmdTimeout, red)
	}
}

func loadPrivateKeyFile(path string) ([]byte, error) {
	if err := config.ValidatePrivateFile(path); err != nil {
		return nil, err
	}
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, contract.NewRefusal(contract.RefusalAppKeyMissing, fmt.Sprintf("private key file %q does not exist", path))
		}
		return nil, contract.WrapRefusal(contract.RefusalAppKeyInvalid, fmt.Sprintf("open private key file %q", path), err)
	}
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil {
		return nil, contract.WrapRefusal(contract.RefusalAppConfigUnsafe, fmt.Sprintf("stat private key file %q", path), err)
	}
	if !info.Mode().IsRegular() {
		return nil, contract.NewRefusal(contract.RefusalAppConfigUnsafe, fmt.Sprintf("private key file %q must be a regular file", path))
	}

	data, overflow, err := readBounded(f, maxPrivateKeyBytes)
	if err != nil {
		return nil, contract.WrapRefusal(contract.RefusalAppKeyInvalid, fmt.Sprintf("read private key file %q", path), err)
	}
	if overflow {
		return nil, contract.NewRefusal(contract.RefusalAppKeyInvalid, fmt.Sprintf("private key file exceeds %d bytes", maxPrivateKeyBytes))
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, contract.NewRefusal(contract.RefusalAppKeyMissing, "private key file is empty")
	}
	return data, nil
}

func loadPrivateKeyEnv(name string) ([]byte, error) {
	val, ok := os.LookupEnv(name)
	if !ok || strings.TrimSpace(val) == "" {
		return nil, contract.NewRefusal(contract.RefusalAppKeyMissing, fmt.Sprintf("environment variable %q is unset or empty", name))
	}
	if int64(len(val)) > maxPrivateKeyBytes {
		return nil, contract.NewRefusal(contract.RefusalAppKeyInvalid, fmt.Sprintf("private key from environment variable %q exceeds %d bytes", name, maxPrivateKeyBytes))
	}
	return []byte(val), nil
}

func loadPrivateKeyCmd(ctx context.Context, argv []string, timeout time.Duration, red *redactor) ([]byte, error) {
	if len(argv) == 0 || strings.TrimSpace(argv[0]) == "" {
		return nil, contract.NewRefusal(contract.RefusalConfigInvalid, "forge.github.private_key_cmd must be non-empty")
	}
	if timeout <= 0 {
		timeout = defaultCmdTimeout
	}

	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(runCtx, argv[0], argv[1:]...)
	cmd.Env = minimalCommandEnv()
	cmd.WaitDelay = defaultCmdWaitDelay
	cmd.Stderr = io.Discard
	configureProcessGroup(cmd)
	cmd.Cancel = func() error {
		return killProcessGroup(cmd)
	}

	out := &boundedWriter{
		limit:   maxPrivateKeyBytes,
		onLimit: cancel,
	}
	cmd.Stdout = out

	err := cmd.Run()
	data := out.buf.Bytes()
	if red != nil && len(data) > 0 {
		red.add(string(data))
	}

	if out.overflow || errors.Is(err, errOutputLimitExceeded) {
		return nil, contract.NewRefusal(contract.RefusalAppKeyInvalid, fmt.Sprintf("private_key_cmd output exceeds %d bytes", maxPrivateKeyBytes))
	}
	if ctx.Err() != nil {
		return nil, contract.WrapRefusal(contract.RefusalCancelled, "private_key_cmd canceled", ctx.Err())
	}
	if err != nil {
		if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
			return nil, contract.NewRefusal(contract.RefusalAppKeyInvalid, "private_key_cmd timed out")
		}
		detail := "private_key_cmd failed"
		if red != nil {
			detail = fmt.Sprintf("private_key_cmd failed: %s", red.sanitize(err.Error()))
		}
		return nil, contract.NewRefusal(contract.RefusalAppKeyInvalid, detail)
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, contract.NewRefusal(contract.RefusalAppKeyMissing, "private_key_cmd returned empty output")
	}
	return bytes.Clone(data), nil
}

func minimalCommandEnv() []string {
	allowed := []string{"PATH", "HOME", "TMPDIR", "SystemRoot", "TEMP", "TMP"}
	env := make([]string, 0, len(allowed))
	for _, key := range allowed {
		if val, ok := os.LookupEnv(key); ok {
			env = append(env, key+"="+val)
		}
	}
	return env
}

type boundedWriter struct {
	limit    int64
	buf      bytes.Buffer
	overflow bool
	onLimit  func()
}

func (w *boundedWriter) Write(p []byte) (int, error) {
	if w.overflow {
		return 0, errOutputLimitExceeded
	}
	remaining := w.limit - int64(w.buf.Len())
	if int64(len(p)) > remaining {
		if remaining > 0 {
			_, _ = w.buf.Write(p[:remaining])
		}
		w.overflow = true
		if w.onLimit != nil {
			w.onLimit()
		}
		return 0, errOutputLimitExceeded
	}
	return w.buf.Write(p)
}

func readBounded(r io.Reader, limit int64) ([]byte, bool, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, false, err
	}
	if int64(len(data)) > limit {
		return data[:limit], true, nil
	}
	return data, false, nil
}
