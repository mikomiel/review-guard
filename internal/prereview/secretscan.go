package prereview

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"time"

	"github.com/mikomiel/review-guard/internal/contract"
)

// SecretScanOptions configures RunSecretScan.
type SecretScanOptions struct {
	Dir     string
	Command []string
	Timeout time.Duration
}

// SecretScanResult summarizes a secret-scan command without retaining raw output.
type SecretScanResult struct {
	Ran      bool   `json:"ran"`
	Passed   bool   `json:"passed"`
	TimedOut bool   `json:"timed_out"`
	ExitCode int    `json:"exit_code"`
	Summary  string `json:"summary,omitempty"`
}

// RunSecretScan executes an optional secret-scan command directly (no shell)
// with a minimal allowlisted environment and discarded output so matched secret
// values never leak into reports or errors.
func RunSecretScan(ctx context.Context, opts SecretScanOptions) (*SecretScanResult, error) {
	if ctx == nil {
		return nil, contract.NewRefusal(contract.RefusalArgumentInvalid, "context is required")
	}
	if len(opts.Command) == 0 {
		return &SecretScanResult{Ran: false, Passed: true}, nil
	}
	if opts.Command[0] == "" || hasBadTokenChars(opts.Command[0]) {
		return nil, contract.NewRefusal(contract.RefusalArgumentInvalid, "invalid secret scan executable")
	}
	if info, err := os.Stat(opts.Dir); err != nil || !info.IsDir() {
		return nil, contract.NewRefusal(contract.RefusalArgumentInvalid, "secret scan directory does not exist or is not a directory")
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	scanCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(scanCtx, opts.Command[0], opts.Command[1:]...)
	cmd.Dir, cmd.Env, cmd.Stdin, cmd.Stdout, cmd.Stderr = opts.Dir, minimalEnv(), nil, io.Discard, io.Discard
	configureProc(cmd)
	err := cmd.Run()
	switch {
	case err == nil:
		return &SecretScanResult{Ran: true, Passed: true, Summary: "secret scan passed"}, nil
	case ctx.Err() != nil:
		return nil, contract.WrapRefusal(contract.RefusalCancelled, "secret scan cancelled", ctx.Err())
	case errors.Is(scanCtx.Err(), context.DeadlineExceeded):
		return &SecretScanResult{Ran: true, TimedOut: true, ExitCode: -1, Summary: "secret scan timed out"}, nil
	}
	if exitErr, ok := errors.AsType[*exec.ExitError](err); ok {
		return &SecretScanResult{Ran: true, ExitCode: exitErr.ExitCode(), Summary: fmt.Sprintf("secret scan failed with exit code %d", exitErr.ExitCode())}, nil
	}
	return &SecretScanResult{Ran: false, Passed: false, ExitCode: -1, Summary: "secret scan failed to start"}, contract.NewRefusal(contract.RefusalArgumentInvalid, "secret scan executable failed to start")
}
