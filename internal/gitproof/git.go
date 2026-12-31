// Package gitproof provides hardened Git subprocess execution, blobless bare
// fetching, clean-refresh DAG/diff-tree verification, and review eligibility
// checks.
package gitproof

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	// DefaultGitTimeout is the default timeout applied to Git operations when
	// the caller does not specify one.
	DefaultGitTimeout = 60 * time.Second

	defaultWaitDelay = 5 * time.Second
	maxStdoutBytes   = 16 << 20 // 16 MiB
	maxStderrBytes   = 64 << 10 // 64 KiB
)

var (
	shaPattern  = regexp.MustCompile(`^[0-9a-f]{40}$`)
	ansiPattern = regexp.MustCompile(`\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])`)
	// allowedBaseEnv lists non-GIT_* variables preserved for Git subprocesses.
	// Keys are matched case-insensitively for Windows compatibility.
	allowedBaseEnv = map[string]bool{
		"PATH":          true,
		"SYSTEMROOT":    true,
		"WINDIR":        true,
		"COMSPEC":       true,
		"PATHEXT":       true,
		"TMP":           true,
		"TEMP":          true,
		"TMPDIR":        true,
		"LANG":          true,
		"LC_ALL":        true,
		"LC_CTYPE":      true,
		"SSL_CERT_FILE": true,
		"SSL_CERT_DIR":  true,
	}
	// allowedGitEnv lists the only caller GIT_* variables allowed through.
	allowedGitEnv = map[string]bool{
		"GIT_SSL_CAINFO": true,
		"GIT_SSL_CAPATH": true,
	}
)

// HTTPHeader is an HTTP request header injected via Git environment config
// during fetch. Values are never placed in URLs, argv, errors, or logs.
type HTTPHeader struct {
	Name  string
	Value string
}

// FetchOptions configures FetchBloblessBare.
type FetchOptions struct {
	// RemoteURL is the Git repository URL to fetch from. Only https and
	// loopback http URLs are allowed unless AllowFileScheme is true.
	RemoteURL string
	// BaseRef is the base commit SHA or ref name fetched to refs/refresh/base.
	BaseRef string
	// HeadRef is the head commit SHA or ref name fetched to refs/refresh/head.
	HeadRef string
	// ExtraHeaders supplies optional HTTP headers injected via
	// GIT_CONFIG_COUNT/GIT_CONFIG_KEY_i/GIT_CONFIG_VALUE_i. Only valid with
	// http/https remotes.
	ExtraHeaders []HTTPHeader
	// AllowFileScheme permits file:// URLs for local tests.
	AllowFileScheme bool
	// Timeout caps the total time spent initializing and fetching. When zero or
	// negative, DefaultGitTimeout is used.
	Timeout time.Duration
}

type gitConfigEntry struct {
	key   string
	value string
}

type gitCommandSpec struct {
	repoDir         string
	args            []string
	allowedProtocol string
	configEnv       []gitConfigEntry
	redact          []string
	timeout         time.Duration
	stdin           io.Reader
}

type gitResult struct {
	stdout   []byte
	stderr   string
	exitCode int
	err      error
}

type limitedBuffer struct {
	buf      bytes.Buffer
	limit    int
	overflow bool
	onLimit  func()
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if b.overflow {
		return len(p), nil
	}
	remaining := b.limit - b.buf.Len()
	if len(p) > remaining {
		if remaining > 0 {
			_, _ = b.buf.Write(p[:remaining])
		}
		b.overflow = true
		if b.onLimit != nil {
			b.onLimit()
		}
		return len(p), nil
	}
	_, _ = b.buf.Write(p)
	return len(p), nil
}

func isValidSHA(s string) bool {
	return shaPattern.MatchString(s)
}

func buildGitEnv(baseEnv []string, allowedProtocol string, configEnv []gitConfigEntry) []string {
	env := make([]string, 0, len(allowedBaseEnv)+len(allowedGitEnv)+8+1+2*len(configEnv))
	for _, entry := range baseEnv {
		key, _, ok := strings.Cut(entry, "=")
		if !ok || key == "" {
			continue
		}
		upper := strings.ToUpper(key)
		if strings.HasPrefix(upper, "GIT_") {
			if allowedGitEnv[upper] {
				env = append(env, entry)
			}
			continue
		}
		if allowedBaseEnv[upper] {
			env = append(env, entry)
		}
	}
	env = append(env,
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL="+os.DevNull,
		"GIT_NO_REPLACE_OBJECTS=1",
		"GIT_GRAFT_FILE="+os.DevNull,
		"GIT_NO_LAZY_FETCH=1",
		"GIT_TERMINAL_PROMPT=0",
		"GIT_ATTR_NOSYSTEM=1",
		"GIT_ALLOW_PROTOCOL="+allowedProtocol,
	)
	if len(configEnv) > 0 {
		env = append(env, "GIT_CONFIG_COUNT="+strconv.Itoa(len(configEnv)))
		for i, item := range configEnv {
			idx := strconv.Itoa(i)
			env = append(env,
				"GIT_CONFIG_KEY_"+idx+"="+item.key,
				"GIT_CONFIG_VALUE_"+idx+"="+item.value,
			)
		}
	}
	return env
}

func buildGitArgs(repoDir string, args []string) []string {
	out := make([]string, 0, len(args)+10)
	if repoDir != "" {
		out = append(out, "-C", repoDir)
	}
	out = append(out,
		"-c", "core.hooksPath="+os.DevNull,
		"-c", "fetch.fsckObjects=true",
		"-c", "http.followRedirects=false",
	)
	out = append(out, args...)
	return out
}

func runGit(ctx context.Context, spec gitCommandSpec) gitResult {
	if ctx == nil {
		return gitResult{exitCode: -1, err: errors.New("git runner requires a non-nil context")}
	}
	timeout := spec.timeout
	if timeout <= 0 {
		timeout = DefaultGitTimeout
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(runCtx, "git", buildGitArgs(spec.repoDir, spec.args)...)
	cmd.Env = buildGitEnv(os.Environ(), spec.allowedProtocol, spec.configEnv)
	cmd.Stdin = spec.stdin
	cmd.WaitDelay = defaultWaitDelay
	configureProcessGroup(cmd)

	stdout := &limitedBuffer{
		limit:   maxStdoutBytes,
		onLimit: cancel,
	}
	stderr := &limitedBuffer{limit: maxStderrBytes}
	cmd.Stdout = stdout
	cmd.Stderr = stderr

	err := cmd.Run()
	cleanStderr := sanitizeText(stderr.buf.String(), spec.redact)
	if stdout.overflow {
		return gitResult{
			stderr:   cleanStderr,
			exitCode: -1,
			err:      fmt.Errorf("git stdout exceeded %d bytes", maxStdoutBytes),
		}
	}
	if err == nil {
		return gitResult{
			stdout:   stdout.buf.Bytes(),
			stderr:   cleanStderr,
			exitCode: 0,
		}
	}
	exitCode := -1
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		exitCode = exitErr.ExitCode()
	}
	if ctxErr := runCtx.Err(); ctxErr != nil {
		return gitResult{
			stdout:   stdout.buf.Bytes(),
			stderr:   cleanStderr,
			exitCode: exitCode,
			err:      fmt.Errorf("git command stopped: %w", ctxErr),
		}
	}
	return gitResult{
		stdout:   stdout.buf.Bytes(),
		stderr:   cleanStderr,
		exitCode: exitCode,
		err:      errors.New(sanitizeText(err.Error(), spec.redact)),
	}
}

func headerRedactions(headers []HTTPHeader) []string {
	var redact []string
	for _, h := range headers {
		if h.Value == "" {
			continue
		}
		redact = append(redact, h.Value)
		if strings.EqualFold(h.Name, "Authorization") {
			if _, token, ok := strings.Cut(h.Value, " "); ok && token != "" {
				redact = append(redact, token)
			}
		}
	}
	return redact
}

func sanitizeText(s string, secrets []string) string {
	out := ansiPattern.ReplaceAllString(s, "")
	for _, secret := range secrets {
		if secret != "" {
			out = strings.ReplaceAll(out, secret, "[REDACTED]")
		}
	}
	out = strings.ReplaceAll(out, "\r", "")
	return strings.TrimSpace(out)
}

func hasControlOrWhitespace(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c <= 0x20 || c == 0x7f {
			return true
		}
	}
	return false
}

func isLoopbackHost(host string) bool {
	if host == "" {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	addr, err := netip.ParseAddr(host)
	if err != nil || addr.Zone() != "" {
		return false
	}
	return addr.IsLoopback()
}

// validateRemoteURL checks the remote URL scheme and structure and returns the
// exact allowed protocol name plus optional origin scope for HTTP headers.
func validateRemoteURL(raw string, allowFile bool) (protocol string, headerScope string, err error) {
	if raw == "" {
		return "", "", errors.New("remote URL is empty")
	}
	if strings.HasPrefix(raw, "-") {
		return "", "", errors.New("remote URL must not start with '-'")
	}
	if hasControlOrWhitespace(raw) {
		return "", "", errors.New("remote URL contains control characters or whitespace")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", "", errors.New("remote URL is invalid")
	}
	if u.User != nil {
		return "", "", errors.New("remote URL must not contain userinfo")
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "https":
		if u.Hostname() == "" || u.Path == "" {
			return "", "", errors.New("https remote URL must include host and path")
		}
		return "https", "https://" + u.Host + "/", nil
	case "http":
		if !isLoopbackHost(u.Hostname()) {
			return "", "", errors.New("http remote URL is only allowed for loopback hosts")
		}
		if u.Path == "" {
			return "", "", errors.New("http remote URL must include path")
		}
		return "http", "http://" + u.Host + "/", nil
	case "file":
		if !allowFile {
			return "", "", errors.New("file remote URL scheme is not allowed")
		}
		if u.Host != "" || u.Path == "" || u.RawQuery != "" || u.Fragment != "" {
			return "", "", errors.New("file remote URL must be a plain local path without host, query, or fragment")
		}
		return "file", "", nil
	default:
		return "", "", fmt.Errorf("remote URL scheme %q is not allowed", scheme)
	}
}

func validateFetchRef(ref, label string) error {
	if ref == "" {
		return fmt.Errorf("%s ref is empty", label)
	}
	if strings.HasPrefix(ref, "-") {
		return fmt.Errorf("%s ref must not start with '-'", label)
	}
	if hasControlOrWhitespace(ref) {
		return fmt.Errorf("%s ref contains control characters or whitespace", label)
	}
	if strings.ContainsAny(ref, ":^~?*[]\\") || strings.Contains(ref, "..") || strings.Contains(ref, "@{") {
		return fmt.Errorf("%s ref contains disallowed characters", label)
	}
	if strings.HasPrefix(ref, "/") || strings.HasSuffix(ref, "/") || strings.Contains(ref, "//") {
		return fmt.Errorf("%s ref has invalid slash placement", label)
	}
	for part := range strings.SplitSeq(ref, "/") {
		if part == "" || strings.HasPrefix(part, ".") || strings.HasSuffix(part, ".") || strings.HasSuffix(part, ".lock") {
			return fmt.Errorf("%s ref has invalid path segment", label)
		}
	}
	return nil
}

func buildHeaderConfig(headers []HTTPHeader, protocol, scope string) ([]gitConfigEntry, error) {
	if len(headers) == 0 {
		return nil, nil
	}
	if protocol != "https" && protocol != "http" {
		return nil, fmt.Errorf("extra HTTP headers are not allowed for %q remotes", protocol)
	}
	entries := make([]gitConfigEntry, 0, len(headers))
	key := "http." + scope + ".extraHeader"
	for _, h := range headers {
		if h.Name == "" {
			return nil, errors.New("extra HTTP header name is empty")
		}
		for i := 0; i < len(h.Name); i++ {
			c := h.Name[i]
			if c <= 0x20 || c >= 0x7f || c == ':' {
				return nil, fmt.Errorf("extra HTTP header name %q contains invalid character", sanitizeText(h.Name, nil))
			}
		}
		if strings.ContainsAny(h.Value, "\r\n\x00") {
			return nil, fmt.Errorf("extra HTTP header %q value contains forbidden control character", sanitizeText(h.Name, nil))
		}
		entries = append(entries, gitConfigEntry{
			key:   key,
			value: h.Name + ": " + h.Value,
		})
	}
	return entries, nil
}

// FetchBloblessBare initializes a 0700 bare SHA-1 repository in a temporary
// directory and performs a blobless fetch of BaseRef and HeadRef. On success,
// the caller owns the returned cleanup function. On failure, any temporary
// directory created by this function is removed before returning.
func FetchBloblessBare(ctx context.Context, opts FetchOptions) (cloneDir string, cleanup func(), err error) {
	if ctx == nil {
		return "", nil, errors.New("FetchBloblessBare requires a non-nil context")
	}
	protocol, headerScope, err := validateRemoteURL(opts.RemoteURL, opts.AllowFileScheme)
	if err != nil {
		return "", nil, err
	}
	if err := validateFetchRef(opts.BaseRef, "base"); err != nil {
		return "", nil, err
	}
	if err := validateFetchRef(opts.HeadRef, "head"); err != nil {
		return "", nil, err
	}
	configEnv, err := buildHeaderConfig(opts.ExtraHeaders, protocol, headerScope)
	if err != nil {
		return "", nil, err
	}
	redact := headerRedactions(opts.ExtraHeaders)

	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = DefaultGitTimeout
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	dir, err := os.MkdirTemp("", "review-guard-gitproof-*")
	if err != nil {
		return "", nil, fmt.Errorf("create temp bare repo directory: %w", err)
	}
	remove := func() {
		_ = os.RemoveAll(dir)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		remove()
		return "", nil, fmt.Errorf("chmod temp bare repo directory: %w", err)
	}

	initRes := runGit(runCtx, gitCommandSpec{
		repoDir:         dir,
		args:            []string{"init", "--quiet", "--bare", "--template=", "--object-format=sha1"},
		allowedProtocol: "",
		redact:          redact,
		timeout:         timeout,
	})
	if initRes.err != nil {
		remove()
		return "", nil, formatGitFailure("git init failed", initRes)
	}

	fetchRes := runGit(runCtx, gitCommandSpec{
		repoDir: dir,
		args: []string{
			"fetch",
			"--quiet",
			"--no-tags",
			"--no-write-fetch-head",
			"--no-auto-maintenance",
			"--filter=blob:none",
			"--",
			opts.RemoteURL,
			"+" + opts.BaseRef + ":refs/refresh/base",
			"+" + opts.HeadRef + ":refs/refresh/head",
		},
		allowedProtocol: protocol,
		configEnv:       configEnv,
		redact:          redact,
		timeout:         timeout,
	})
	if fetchRes.err != nil {
		remove()
		return "", nil, formatGitFailure("git fetch failed", fetchRes)
	}

	return dir, remove, nil
}

func formatGitFailure(prefix string, res gitResult) error {
	if res.stderr != "" {
		return fmt.Errorf("%s: %s: %w", prefix, res.stderr, res.err)
	}
	return fmt.Errorf("%s: %w", prefix, res.err)
}
