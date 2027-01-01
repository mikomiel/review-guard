package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/mikomiel/review-guard/internal/contract"
)

const (
	maxStdoutBytes       int64 = 8 << 20
	maxErrorSnippetBytes       = 512
	defaultWaitDelay           = 3 * time.Second
	defaultBwrapBinary         = "bwrap"
	redactedText               = "[REDACTED]"
)

var (
	errStepTimeout = errors.New("cli reviewer step timeout")
	ansiCSIRegex   = regexp.MustCompile(`\x1b\[[0-?]*[ -/]*[@-~]`)
	ansiOSCRegex   = regexp.MustCompile(`\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)`)
	ansiOtherRegex = regexp.MustCompile(`\x1b[@-Z\\-_]`)
	pemBlockRegex  = regexp.MustCompile(`(?s)-----BEG` + `IN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)`)
	jwtRegex       = regexp.MustCompile(`eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`)
	authValueRegex = regexp.MustCompile(`(?i)((?:\b(?:authorization|x-api-key)["']?\s*[:=]\s*["']?(?:(?:bearer|basic)\s+)?)|\bbearer\s+)[^\s"',;}\[\]]+`)
	tokenLikeRegex = regexp.MustCompile(`\b(?:ghs|ghp|gho|ghu|ghr)_[A-Za-z0-9_]{8,}\b|\bgithub_pat_[A-Za-z0-9_]{8,}\b|\bsk-[A-Za-z0-9_-]{8,}\b`)
)

type processSpec struct {
	binary      string
	args        []string
	dir         string
	env         []string
	stdin       io.Reader
	secrets     []string
	onProgress  func()
	onTurnStart func()
	streamFn    func(ctx context.Context, r io.Reader, limit int64, onProgress, onTurnStart func()) (streamResult, error)
	// finishFn, when set, runs after the process exited. It completes the result,
	// also for a failed run. exitErr is the error of the process, if any.
	finishFn func(res *streamResult, exitErr error, secrets []string) error
	// streamFn fills proof, unless the kind cannot give one or proofErr is set.
	proof    *diffProof
	proofErr error
}

func buildAllowlistedEnv(apiKeyEnv string, extra map[string]string) ([]string, []string) {
	allow := []string{"PATH", "HOME", "TMPDIR", "LANG", "LC_ALL", "SSL_CERT_FILE", "SSL_CERT_DIR"}
	if runtime.GOOS == "windows" {
		allow = append(allow, "SystemRoot", "WINDIR", "COMSPEC", "PATHEXT", "TEMP", "TMP")
	}

	entries := make(map[string]string, len(allow)+len(extra)+1)
	for _, key := range allow {
		if val, ok := os.LookupEnv(key); ok {
			entries[key] = val
		}
	}
	var secrets []string
	if apiKeyEnv != "" {
		if val, ok := os.LookupEnv(apiKeyEnv); ok && val != "" {
			entries[apiKeyEnv] = val
			secrets = append(secrets, val)
		}
	}
	for k, v := range extra {
		entries[k] = v
	}

	env := make([]string, 0, len(entries))
	for k, v := range entries {
		env = append(env, k+"="+v)
	}
	return env, secrets
}

func buildBwrapArgs(bwrapBin, snapshotDir, rwDir, targetBin string, targetArgs []string, lookPath func(string) (string, error)) (string, []string, error) {
	if runtime.GOOS != "linux" {
		return "", nil, contract.NewRefusal(contract.RefusalReviewerUnavailable, "bwrap sandbox is only supported on Linux")
	}
	if bwrapBin == "" {
		bwrapBin = defaultBwrapBinary
	}
	resolved, err := lookPath(bwrapBin)
	if err != nil {
		return "", nil, contract.NewRefusal(contract.RefusalReviewerUnavailable, fmt.Sprintf("bwrap binary %q is unavailable", bwrapBin))
	}
	cleanSnap, err := cleanPathArg(snapshotDir, "snapshot directory")
	if err != nil {
		return "", nil, err
	}
	cleanRW, err := cleanPathArg(rwDir, "sandbox temp directory")
	if err != nil {
		return "", nil, err
	}
	cleanTarget, err := cleanPathArg(targetBin, "target binary")
	if err != nil {
		return "", nil, err
	}
	resolvedTarget, err := filepath.EvalSymlinks(cleanTarget)
	if err != nil {
		return "", nil, contract.NewRefusal(contract.RefusalReviewerUnavailable, "resolve target binary for bwrap")
	}
	targetInfo, err := os.Stat(resolvedTarget)
	if err != nil || !targetInfo.Mode().IsRegular() {
		return "", nil, contract.NewRefusal(contract.RefusalReviewerUnavailable, "target binary for bwrap must be a regular file")
	}

	args := []string{
		"--unshare-pid",
		"--die-with-parent",
		"--new-session",
		"--proc", "/proc",
		"--dev", "/dev",
		"--tmpfs", "/tmp",
		"--ro-bind-try", "/usr", "/usr",
		"--ro-bind-try", "/bin", "/bin",
		"--ro-bind-try", "/lib", "/lib",
		"--ro-bind-try", "/lib64", "/lib64",
		"--ro-bind-try", "/etc/ssl", "/etc/ssl",
		"--ro-bind-try", "/etc/ca-certificates", "/etc/ca-certificates",
		"--ro-bind-try", "/etc/resolv.conf", "/etc/resolv.conf",
		"--ro-bind-try", "/etc/nsswitch.conf", "/etc/nsswitch.conf",
		"--ro-bind-try", "/etc/hosts", "/etc/hosts",
	}

	if !isUnderPrefix(resolvedTarget, "/usr") && !isUnderPrefix(resolvedTarget, "/bin") && !isUnderPrefix(resolvedTarget, "/lib") && !isUnderPrefix(resolvedTarget, "/lib64") {
		args = append(args, "--ro-bind", resolvedTarget, resolvedTarget)
	}
	args = append(args,
		"--ro-bind", cleanSnap, cleanSnap,
		"--bind", cleanRW, cleanRW,
		"--chdir", cleanSnap,
		"--",
		resolvedTarget,
	)
	args = append(args, targetArgs...)
	return resolved, args, nil
}

func isUnderPrefix(p, prefix string) bool {
	return p == prefix || strings.HasPrefix(p, prefix+"/")
}

func cleanPathArg(p, label string) (string, error) {
	if strings.TrimSpace(p) == "" {
		return "", contract.NewRefusal(contract.RefusalArgumentInvalid, label+" is required")
	}
	if strings.ContainsRune(p, 0) {
		return "", contract.NewRefusal(contract.RefusalArgumentInvalid, label+" contains NUL byte")
	}
	return filepath.Clean(p), nil
}

// runProcess returns what the stream contained next to each error that follows
// the start of the process.
func runProcess(ctx context.Context, spec processSpec) (streamResult, error) {
	if err := ctx.Err(); err != nil {
		if errors.Is(context.Cause(ctx), errStepTimeout) {
			return streamResult{}, contract.NewRefusal(contract.RefusalReviewerTimeout, "CLI reviewer timed out")
		}
		return streamResult{}, contract.WrapRefusal(contract.RefusalCancelled, "CLI reviewer cancelled", err)
	}

	runCtx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)

	cmd := exec.CommandContext(runCtx, spec.binary, spec.args...)
	cmd.Dir = spec.dir
	cmd.Env = spec.env
	cmd.Stdin = spec.stdin
	cmd.WaitDelay = defaultWaitDelay
	configureProcessGroup(cmd)
	cmd.Cancel = func() error {
		return killProcessGroup(cmd)
	}

	// Discard subprocess stderr so untrusted diagnostics and secrets can never
	// enter RefusalError.Detail, logs, or review results.
	cmd.Stderr = io.Discard

	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		return streamResult{notStarted: true}, contract.WrapRefusal(contract.RefusalReviewerNotStarted, "open CLI reviewer stdout pipe", err)
	}
	if err := cmd.Start(); err != nil {
		if errors.Is(err, exec.ErrNotFound) {
			return streamResult{notStarted: true}, contract.NewRefusal(contract.RefusalReviewerUnavailable, "CLI reviewer binary not found")
		}
		return streamResult{notStarted: true}, contract.NewRefusal(contract.RefusalReviewerNotStarted, "start CLI reviewer: "+redactText(err.Error(), spec.secrets))
	}

	streamRes, streamErr := spec.streamFn(runCtx, stdoutPipe, maxStdoutBytes, spec.onProgress, spec.onTurnStart)
	cancelOnStreamErr := streamErr != nil
	if ref, ok := errors.AsType[*contract.RefusalError](streamErr); ok && ref.Code == contract.RefusalReviewerNotStarted {
		cancelOnStreamErr = false
	}
	if cancelOnStreamErr {
		cancel(streamErr)
		_, _ = io.Copy(io.Discard, io.LimitReader(stdoutPipe, 64<<10))
		_ = stdoutPipe.Close()
	}

	waitErr := cmd.Wait()
	var finishErr error
	if spec.finishFn != nil {
		finishErr = spec.finishFn(&streamRes, waitErr, spec.secrets)
	}

	if ctx.Err() != nil {
		if errors.Is(context.Cause(ctx), errStepTimeout) {
			return streamRes, contract.NewRefusal(contract.RefusalReviewerTimeout, "CLI reviewer timed out")
		}
		return streamRes, contract.WrapRefusal(contract.RefusalCancelled, "CLI reviewer cancelled", ctx.Err())
	}
	if cancelOnStreamErr {
		return streamRes, streamErr
	}
	if cause := context.Cause(runCtx); cause != nil {
		if ref, ok := errors.AsType[*contract.RefusalError](cause); ok {
			return streamRes, ref
		}
	}
	if finishErr != nil {
		return streamRes, finishErr
	}
	if waitErr != nil {
		if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
			return streamRes, contract.NewRefusal(contract.RefusalReviewerTimeout, "CLI reviewer timed out")
		}
		if exitErr, ok := errors.AsType[*exec.ExitError](waitErr); ok {
			return streamRes, contract.NewRefusal(contract.RefusalReviewerError, fmt.Sprintf("CLI reviewer exited with status %d", exitErr.ExitCode()))
		}
		return streamRes, contract.NewRefusal(contract.RefusalReviewerError, "CLI reviewer failed: "+redactText(waitErr.Error(), spec.secrets))
	}
	if streamErr != nil {
		return streamRes, streamErr
	}
	return streamRes, nil
}

func redactGenericPatterns(s string) string {
	if s == "" {
		return ""
	}
	out := pemBlockRegex.ReplaceAllString(s, redactedText)
	out = jwtRegex.ReplaceAllString(out, redactedText)
	out = tokenLikeRegex.ReplaceAllString(out, redactedText)
	return out
}

func redactText(s string, secrets []string) string {
	if s == "" {
		return ""
	}
	out := ansiOSCRegex.ReplaceAllString(s, "")
	out = ansiCSIRegex.ReplaceAllString(out, "")
	out = ansiOtherRegex.ReplaceAllString(out, "")
	var forms []string
	seen := make(map[string]struct{}, len(secrets)*3)
	addForm := func(v string) {
		if v == "" {
			return
		}
		if _, dup := seen[v]; dup {
			return
		}
		seen[v] = struct{}{}
		forms = append(forms, v)
	}
	for _, sec := range secrets {
		if sec == "" {
			continue
		}
		addForm(sec)
		addForm(url.QueryEscape(sec))
		addForm(url.PathEscape(sec))
	}
	slices.SortFunc(forms, func(a, b string) int {
		if len(a) != len(b) {
			return len(b) - len(a)
		}
		return strings.Compare(a, b)
	})
	for _, form := range forms {
		out = strings.ReplaceAll(out, form, redactedText)
	}
	out = pemBlockRegex.ReplaceAllString(out, redactedText)
	out = jwtRegex.ReplaceAllString(out, redactedText)
	out = tokenLikeRegex.ReplaceAllString(out, redactedText)
	out = authValueRegex.ReplaceAllString(out, "${1}"+redactedText)

	var b strings.Builder
	b.Grow(len(out))
	for _, r := range out {
		switch {
		case r == '\n' || r == '\r' || r == '\t':
			b.WriteByte(' ')
		case r < 0x20 || (r >= 0x7f && r <= 0x9f):
		default:
			b.WriteRune(r)
		}
	}
	cleaned := strings.TrimSpace(b.String())
	if len(cleaned) > maxErrorSnippetBytes {
		cleaned = cleaned[:maxErrorSnippetBytes] + "..."
	}
	return cleaned
}

func writePrivateFile(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}
