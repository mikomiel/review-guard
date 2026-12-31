package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json/v2"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mikomiel/review-guard/internal/buildinfo"
	"github.com/mikomiel/review-guard/internal/config"
	"github.com/mikomiel/review-guard/internal/contract"
	"github.com/mikomiel/review-guard/internal/forge/github"
	"github.com/mikomiel/review-guard/internal/mcpserver"
	"github.com/mikomiel/review-guard/internal/prompt"
	"github.com/mikomiel/review-guard/internal/verdict"
)

type failingWriter struct {
	err error
}

func (f failingWriter) Write([]byte) (int, error) {
	return 0, f.err
}

func TestRun(t *testing.T) {
	t.Parallel()

	wantVersionLine := `{"name":"review-guard","version":"` + buildinfo.Version() + "\"}\n"

	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()

	tests := []struct {
		name           string
		ctx            context.Context
		args           []string
		wantCode       int
		wantStdout     string
		wantStdoutHas  string
		wantStderr     string
		wantStderrHas  string
		failStdoutWith error
	}{
		{
			name:       "double-dash version",
			args:       []string{"--version"},
			wantCode:   0,
			wantStdout: wantVersionLine,
		},
		{
			name:       "single-dash version",
			args:       []string{"-version"},
			wantCode:   0,
			wantStdout: wantVersionLine,
		},
		{
			name:       "version subcommand",
			args:       []string{"version"},
			wantCode:   0,
			wantStdout: wantVersionLine,
		},
		{
			name:       "version double-dash short",
			args:       []string{"version", "--short"},
			wantCode:   0,
			wantStdout: buildinfo.Version() + "\n",
		},
		{
			name:       "version single-dash short",
			args:       []string{"version", "-short"},
			wantCode:   0,
			wantStdout: buildinfo.Version() + "\n",
		},
		{
			name:          "version short help",
			args:          []string{"version", "-h"},
			wantCode:      0,
			wantStdoutHas: "Usage: review-guard version",
		},
		{
			name:          "version extra arg",
			args:          []string{"version", "extra"},
			wantCode:      2,
			wantStderrHas: "unexpected arguments for version",
		},
		{
			name:          "version unknown flag",
			args:          []string{"version", "--unknown"},
			wantCode:      2,
			wantStderrHas: "flag provided but not defined",
		},
		{
			name:          "short help flag",
			args:          []string{"-h"},
			wantCode:      0,
			wantStdoutHas: "review",
		},
		{
			name:          "long help flag",
			args:          []string{"--help"},
			wantCode:      0,
			wantStdoutHas: "init-app",
		},
		{
			name:          "doctor help flag",
			args:          []string{"doctor", "--help"},
			wantCode:      0,
			wantStdoutHas: "Usage: review-guard doctor",
		},
		{
			name:          "doctor missing config",
			args:          []string{"doctor"},
			wantCode:      2,
			wantStderrHas: "--config is required",
		},
		{
			name:          "init-app help flag",
			args:          []string{"init-app", "--help"},
			wantCode:      0,
			wantStdoutHas: "Usage: review-guard init-app",
		},
		{
			name:          "init-app invalid format",
			args:          []string{"init-app", "--format", "yaml"},
			wantCode:      2,
			wantStderrHas: "invalid init-app --format",
		},
		{
			name:          "mcp help flag",
			args:          []string{"mcp", "--help"},
			wantCode:      0,
			wantStdoutHas: "Usage: review-guard mcp",
		},
		{
			name:          "mcp missing config",
			args:          []string{"mcp"},
			wantCode:      2,
			wantStderrHas: "--config is required",
		},
		{
			name:          "mcp unexpected positional arg",
			args:          []string{"mcp", "--config", "cfg.toml", "extra"},
			wantCode:      2,
			wantStderrHas: "unexpected arguments for mcp",
		},
		{
			name:          "mcp missing config file exits 2 with clean stdout",
			args:          []string{"mcp", "--config", filepath.Join(t.TempDir(), "missing.toml")},
			wantCode:      2,
			wantStderrHas: "CONFIG_INVALID",
		},
		{
			name:          "poll help flag",
			args:          []string{"poll", "--help"},
			wantCode:      0,
			wantStdoutHas: "Usage: review-guard poll",
		},
		{
			name:          "poll missing config",
			args:          []string{"poll"},
			wantCode:      2,
			wantStderrHas: "--config is required",
		},
		{
			name:          "poll unexpected positional arg",
			args:          []string{"poll", "--config", "cfg.toml", "extra"},
			wantCode:      2,
			wantStderrHas: "unexpected arguments for poll",
		},
		{
			name:          "review help flag",
			args:          []string{"review", "--help"},
			wantCode:      0,
			wantStdoutHas: "Usage: review-guard review",
		},
		{
			name:          "review missing config",
			args:          []string{"review", "--repository", "example-org/example-repo", "--pull-request", "1"},
			wantCode:      2,
			wantStderrHas: "--config is required",
		},
		{
			name:          "review invalid post mode",
			args:          []string{"review", "--config", "cfg.toml", "--repository", "example-org/example-repo", "--pull-request", "1", "--post", "merge"},
			wantCode:      2,
			wantStderrHas: "invalid review --post mode",
		},
		{
			name:          "serve help flag",
			args:          []string{"serve", "--help"},
			wantCode:      0,
			wantStdoutHas: "Usage: review-guard serve",
		},
		{
			name:          "serve missing config",
			args:          []string{"serve"},
			wantCode:      2,
			wantStderrHas: "--config is required",
		},
		{
			name:          "serve unexpected positional arg",
			args:          []string{"serve", "--config", "cfg.toml", "extra"},
			wantCode:      2,
			wantStderrHas: "unexpected arguments for serve",
		},
		{
			name:          "serve invalid listen override",
			args:          []string{"serve", "--config", "cfg.toml", "--listen", "badaddr"},
			wantCode:      2,
			wantStderrHas: "invalid serve --listen",
		},
		{
			name:          "no arguments prints usage to stderr",
			args:          nil,
			wantCode:      2,
			wantStderrHas: "Usage: review-guard [options] [command]",
		},
		{
			name:          "version=false with no command prints usage to stderr",
			args:          []string{"--version=false"},
			wantCode:      2,
			wantStderrHas: "Usage: review-guard [options] [command]",
		},
		{
			name:          "unknown flag",
			args:          []string{"--unknown"},
			wantCode:      2,
			wantStderrHas: "flag provided but not defined",
		},
		{
			name:          "unknown command",
			args:          []string{"bogus"},
			wantCode:      2,
			wantStderrHas: `unknown command "bogus"`,
		},
		{
			name:          "unexpected extra argument with --version",
			args:          []string{"--version", "extra"},
			wantCode:      2,
			wantStderrHas: "unexpected arguments with --version",
		},
		{
			name:          "unexpected extra argument with version subcommand",
			args:          []string{"version", "extra"},
			wantCode:      2,
			wantStderrHas: "unexpected arguments for version",
		},
		{
			name:          "config without subcommand",
			args:          []string{"config"},
			wantCode:      2,
			wantStderrHas: "Usage: review-guard config <subcommand>",
		},
		{
			name:          "config help",
			args:          []string{"config", "--help"},
			wantCode:      0,
			wantStdoutHas: "Usage: review-guard config <subcommand>",
		},
		{
			name:          "config unknown subcommand",
			args:          []string{"config", "bogus"},
			wantCode:      2,
			wantStderrHas: `unknown config subcommand "bogus"`,
		},
		{
			name:          "config init help",
			args:          []string{"config", "init", "--help"},
			wantCode:      0,
			wantStdoutHas: "Usage: review-guard config init",
		},
		{
			name:          "config init extra positional argument",
			args:          []string{"config", "init", "extra"},
			wantCode:      2,
			wantStderrHas: "unexpected arguments for config init",
		},
		{
			name:          "config init empty output flag",
			args:          []string{"config", "init", "--output", ""},
			wantCode:      2,
			wantStderrHas: "--output must not be empty",
		},
		{
			name:       "config init to stdout minimal",
			args:       []string{"config", "init", "--output", "-"},
			wantCode:   0,
			wantStdout: config.StarterTOML(false),
		},
		{
			name:       "config init to stdout tiered",
			args:       []string{"config", "init", "--output", "-", "--tiered"},
			wantCode:   0,
			wantStdout: config.StarterTOML(true),
		},
		{
			name:           "config init stdout write error",
			args:           []string{"config", "init", "--output", "-"},
			failStdoutWith: errors.New("broken pipe"),
			wantCode:       1,
			wantStderrHas:  "write starter config: broken pipe",
		},
		{
			name:          "canceled context",
			ctx:           canceledCtx,
			args:          []string{"--version"},
			wantCode:      1,
			wantStderrHas: "context canceled",
		},
		{
			name:           "stdout write error on version",
			args:           []string{"--version"},
			failStdoutWith: errors.New("broken pipe"),
			wantCode:       1,
			wantStderrHas:  "write json output: broken pipe",
		},
		{
			name:           "stdout write error on help",
			args:           []string{"--help"},
			failStdoutWith: errors.New("broken pipe"),
			wantCode:       1,
			wantStderrHas:  "write usage: broken pipe",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx := tc.ctx
			if ctx == nil {
				ctx = context.Background()
			}
			var stdoutBuf, stderrBuf bytes.Buffer
			var stdout = &stdoutBuf
			code := 0
			if tc.failStdoutWith != nil {
				code = run(ctx, tc.args, failingWriter{err: tc.failStdoutWith}, &stderrBuf)
			} else {
				code = run(ctx, tc.args, stdout, &stderrBuf)
			}

			if code != tc.wantCode {
				t.Fatalf("exit code = %d, want %d (stdout=%q stderr=%q)", code, tc.wantCode, stdoutBuf.String(), stderrBuf.String())
			}
			if tc.failStdoutWith == nil {
				gotOut := stdoutBuf.String()
				if tc.wantStdout != "" && gotOut != tc.wantStdout {
					t.Fatalf("stdout = %q, want %q", gotOut, tc.wantStdout)
				}
				if tc.wantStdout == "" && tc.wantStdoutHas == "" && gotOut != "" {
					t.Fatalf("unexpected stdout = %q", gotOut)
				}
				if tc.wantStdoutHas != "" && !strings.Contains(gotOut, tc.wantStdoutHas) {
					t.Fatalf("stdout = %q, want substring %q", gotOut, tc.wantStdoutHas)
				}
			}
			gotErr := stderrBuf.String()
			if tc.wantStderr != "" && gotErr != tc.wantStderr {
				t.Fatalf("stderr = %q, want %q", gotErr, tc.wantStderr)
			}
			if tc.wantStderr == "" && tc.wantStderrHas == "" && gotErr != "" {
				t.Fatalf("unexpected stderr = %q", gotErr)
			}
			if tc.wantStderrHas != "" && !strings.Contains(gotErr, tc.wantStderrHas) {
				t.Fatalf("stderr = %q, want substring %q", gotErr, tc.wantStderrHas)
			}
		})
	}
}

func TestConfigInitFiles(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	minPath := filepath.Join(dir, "review-guard.toml")
	tieredPath := filepath.Join(dir, "tiered.toml")

	// Initial minimal write succeeds and emits deterministic JSON confirmation.
	var stdout, stderr bytes.Buffer
	code := run(context.Background(), []string{"config", "init", "--output", minPath}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("minimal init exit = %d, stderr = %q", code, stderr.String())
	}
	wantJSONBytes, err := json.Marshal(configInitOutput{OK: true, Path: minPath, Tiered: false}, json.Deterministic(true))
	if err != nil {
		t.Fatalf("marshal expected JSON: %v", err)
	}
	if got := stdout.String(); got != string(wantJSONBytes)+"\n" {
		t.Fatalf("stdout = %q, want %q", got, string(wantJSONBytes)+"\n")
	}
	gotContent, err := os.ReadFile(minPath)
	if err != nil {
		t.Fatalf("read minPath: %v", err)
	}
	if string(gotContent) != config.StarterTOML(false) {
		t.Fatalf("minPath content mismatch")
	}
	assertNoInitTempFiles(t, dir)

	// Refuses overwriting existing file when --force is omitted.
	stdout.Reset()
	stderr.Reset()
	sentinel := "# keep me\n"
	if err := os.WriteFile(minPath, []byte(sentinel), 0o644); err != nil {
		t.Fatalf("seed sentinel: %v", err)
	}
	code = run(context.Background(), []string{"config", "init", "--output", minPath}, &stdout, &stderr)
	if code != 2 {
		t.Fatalf("existing file init exit = %d, want 2 (stderr=%q)", code, stderr.String())
	}
	if stdout.Len() != 0 {
		t.Fatalf("unexpected stdout on refusal: %q", stdout.String())
	}
	if !strings.Contains(stderr.String(), "refuse to overwrite") {
		t.Fatalf("stderr = %q, want overwrite refusal", stderr.String())
	}
	afterRefusal, err := os.ReadFile(minPath)
	if err != nil {
		t.Fatalf("read after refusal: %v", err)
	}
	if string(afterRefusal) != sentinel {
		t.Fatalf("file was modified on refusal: %q", string(afterRefusal))
	}
	assertNoInitTempFiles(t, dir)

	// Overwrites with --force and writes tiered content.
	stdout.Reset()
	stderr.Reset()
	code = run(context.Background(), []string{"config", "init", "--output", minPath, "--tiered", "--force"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("force tiered init exit = %d, stderr = %q", code, stderr.String())
	}
	afterForce, err := os.ReadFile(minPath)
	if err != nil {
		t.Fatalf("read after force: %v", err)
	}
	if string(afterForce) != config.StarterTOML(true) {
		t.Fatalf("minPath after --force --tiered mismatch")
	}
	assertNoInitTempFiles(t, dir)

	// Failing atomic rename (target is a directory) returns exit 1 and cleans up temp file.
	subDir := filepath.Join(dir, "existing-dir")
	if err := os.Mkdir(subDir, 0o700); err != nil {
		t.Fatalf("mkdir subDir: %v", err)
	}
	stdout.Reset()
	stderr.Reset()
	code = run(context.Background(), []string{"config", "init", "--output", subDir, "--force"}, &stdout, &stderr)
	if code != 1 {
		t.Fatalf("force overwrite dir exit = %d, want 1 (stderr=%q)", code, stderr.String())
	}
	assertNoInitTempFiles(t, dir)

	// Dedicated tiered path succeeds.
	stdout.Reset()
	stderr.Reset()
	code = run(context.Background(), []string{"config", "init", "--output", tieredPath, "--tiered"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("tiered init exit = %d, stderr = %q", code, stderr.String())
	}
	var parsed configInitOutput
	if err := json.Unmarshal(stdout.Bytes(), &parsed); err != nil {
		t.Fatalf("unmarshal stdout JSON: %v", err)
	}
	if !parsed.OK || parsed.Path != tieredPath || !parsed.Tiered {
		t.Fatalf("parsed JSON = %+v", parsed)
	}
	assertNoInitTempFiles(t, dir)
}

func assertNoInitTempFiles(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("readdir %q: %v", dir, err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".review-guard-init-") {
			t.Fatalf("leftover temp file found: %q", entry.Name())
		}
	}
}

func TestVerifyCLI(t *testing.T) {
	const (
		baseSHA = "1111111111111111111111111111111111111111"
		headSHA = "2222222222222222222222222222222222222222"
		other   = "3333333333333333333333333333333333333333"
		repo    = "example-org/example-repo"
		envKey  = "REVIEW_GUARD_VERIFY_TEST_KEY"
	)

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(rsaKey)
	if err != nil {
		t.Fatalf("marshal pkcs8: %v", err)
	}
	t.Setenv(envKey, string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})))

	sampleDiff := "diff --git a/README.md b/README.md\n--- a/README.md\n+++ b/README.md\n@@ -1 +1 @@\n-a\n+b\n"
	diffDigest := sha256.Sum256([]byte(sampleDiff))
	wantDiffSHA := hex.EncodeToString(diffDigest[:])

	var appSlug atomic.Pointer[string]
	defaultSlug := "my-reviewer"
	appSlug.Store(&defaultSlug)
	var prAuthor atomic.Pointer[string]
	defaultAuthor := "contributor"
	prAuthor.Store(&defaultAuthor)
	var rateLimitPR atomic.Bool
	var prStateVal atomic.Pointer[string]
	defaultState := "open"
	prStateVal.Store(&defaultState)
	var prMergeable atomic.Pointer[bool]
	var prMergeableState atomic.Pointer[string]
	emptyMS := ""
	prMergeableState.Store(&emptyMS)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSON := func(status int, v any) {
			data, _ := json.Marshal(v, json.Deterministic(true))
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_, _ = w.Write(data)
		}
		switch r.URL.Path {
		case "/app":
			writeJSON(http.StatusOK, map[string]any{
				"id":   123,
				"slug": *appSlug.Load(),
				"permissions": map[string]string{
					"contents":      "read",
					"metadata":      "read",
					"pull_requests": "write",
				},
			})
		case "/app/installations/456/access_tokens":
			var body struct {
				Permissions map[string]string `json:"permissions"`
			}
			_ = json.UnmarshalRead(r.Body, &body)
			writeJSON(http.StatusCreated, map[string]any{
				"token":       "test-verify-tok-1",
				"expires_at":  time.Now().Add(time.Hour).Format(time.RFC3339),
				"permissions": body.Permissions,
			})
		case "/repos/" + repo + "/pulls/42":
			if rateLimitPR.Load() {
				writeJSON(http.StatusTooManyRequests, map[string]string{"message": "rate limit"})
				return
			}
			writeJSON(http.StatusOK, map[string]any{
				"number":          42,
				"state":           *prStateVal.Load(),
				"mergeable":       prMergeable.Load(),
				"mergeable_state": *prMergeableState.Load(),
				"user":            map[string]string{"login": *prAuthor.Load()},
				"base":            map[string]any{"ref": "main", "sha": baseSHA, "repo": map[string]string{"full_name": repo}},
				"head":            map[string]any{"ref": "topic", "sha": headSHA, "repo": map[string]string{"full_name": repo}},
			})
		case "/repos/" + repo + "/compare/" + baseSHA + "..." + headSHA:
			if r.Header.Get("Accept") == "application/vnd.github.diff" {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(sampleDiff))
				return
			}
			writeJSON(http.StatusOK, map[string]any{
				"status":            "ahead",
				"total_commits":     1,
				"base_commit":       map[string]string{"sha": baseSHA},
				"merge_base_commit": map[string]string{"sha": baseSHA},
				"commits":           []map[string]string{{"sha": headSHA}},
				"files":             []map[string]string{{"filename": "README.md"}},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "review-guard.toml")
	cfgTOML := fmt.Sprintf(`
[forge.github]
enabled = true
app_id = 123
installation_id = 456
identity = "my-reviewer[bot]"
private_key_env = %q
api_base_url = %q

[reviewers.primary]
kind = "direct"
api_family = "openai"
base_url = "https://api.openai.com/v1"
model = "gpt-5"
api_key_env = "OPENAI_API_KEY"

[routing]
default_reviewer = "primary"
`, envKey, srv.URL)
	if err := os.WriteFile(cfgPath, []byte(cfgTOML), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	disabledCfgPath := filepath.Join(dir, "disabled.toml")
	disabledTOML := `
[forge.github]
enabled = false

[reviewers.primary]
kind = "direct"
api_family = "openai"
base_url = "https://api.openai.com/v1"
model = "gpt-5"
api_key_env = "OPENAI_API_KEY"

[routing]
default_reviewer = "primary"
`
	if err := os.WriteFile(disabledCfgPath, []byte(disabledTOML), 0o600); err != nil {
		t.Fatalf("write disabled config: %v", err)
	}

	tests := []struct {
		name           string
		args           []string
		setup          func()
		wantCode       int
		wantStdoutHas  string
		wantStderrHas  string
		wantRefusal    contract.RefusalCode
		failStdoutWith error
		checkResult    func(t *testing.T, res contract.ReviewResult)
	}{
		{
			name:          "help prints usage",
			args:          []string{"verify", "--help"},
			wantCode:      0,
			wantStdoutHas: "Usage: review-guard verify",
		},
		{
			name:          "missing config flag",
			args:          []string{"verify", "--repository", repo, "--pull-request", "42"},
			wantCode:      2,
			wantStderrHas: "--config is required",
		},
		{
			name:          "missing repository flag",
			args:          []string{"verify", "--config", cfgPath, "--pull-request", "42"},
			wantCode:      2,
			wantStderrHas: "--repository is required",
		},
		{
			name:          "invalid pull-request flag",
			args:          []string{"verify", "--config", cfgPath, "--repository", repo, "--pull-request", "0"},
			wantCode:      2,
			wantStderrHas: "--pull-request must be positive",
		},
		{
			name:          "unexpected positional argument",
			args:          []string{"verify", "--config", cfgPath, "--repository", repo, "--pull-request", "42", "extra"},
			wantCode:      2,
			wantStderrHas: "unexpected arguments for verify",
		},
		{
			name:        "invalid expected-base ref",
			args:        []string{"verify", "--config", cfgPath, "--repository", repo, "--pull-request", "42", "--expected-base", "main"},
			wantCode:    2,
			wantRefusal: contract.RefusalRefInvalid,
		},
		{
			name:        "disabled github config",
			args:        []string{"verify", "--config", disabledCfgPath, "--repository", repo, "--pull-request", "42"},
			wantCode:    2,
			wantRefusal: contract.RefusalAppConfigMissing,
		},
		{
			name:     "happy path verifies identity PR and diff",
			args:     []string{"verify", "--config", cfgPath, "--repository", repo, "--pull-request", "42", "--expected-base", baseSHA, "--expected-head", headSHA},
			wantCode: 0,
			checkResult: func(t *testing.T, res contract.ReviewResult) {
				t.Helper()
				if !res.OK || res.Schema != contract.SchemaVersion {
					t.Fatalf("unexpected result header: %+v", res)
				}
				if res.ReviewerIdentity != "my-reviewer[bot]" || res.Author != "contributor" {
					t.Fatalf("unexpected identities: %+v", res)
				}
				if res.Base != baseSHA || res.Head != headSHA || res.DiffSHA256 != wantDiffSHA || res.DiffBytes != int64(len(sampleDiff)) {
					t.Fatalf("unexpected diff/SHA fields: %+v", res)
				}
			},
		},
		{
			name:        "expected base mismatch",
			args:        []string{"verify", "--config", cfgPath, "--repository", repo, "--pull-request", "42", "--expected-base", other},
			wantCode:    2,
			wantRefusal: contract.RefusalBaseMismatch,
		},
		{
			name:        "expected head mismatch",
			args:        []string{"verify", "--config", cfgPath, "--repository", repo, "--pull-request", "42", "--expected-head", other},
			wantCode:    2,
			wantRefusal: contract.RefusalHeadMismatch,
		},
		{
			name: "self-authored pull request refused",
			args: []string{"verify", "--config", cfgPath, "--repository", repo, "--pull-request", "42"},
			setup: func() {
				self := "MY-REVIEWER[BOT]"
				prAuthor.Store(&self)
			},
			wantCode:    2,
			wantRefusal: contract.RefusalIdentityIsAuthor,
		},
		{
			name: "app identity mismatch",
			args: []string{"verify", "--config", cfgPath, "--repository", repo, "--pull-request", "42"},
			setup: func() {
				wrong := "wrong-app"
				appSlug.Store(&wrong)
				rateLimitPR.Store(false)
			},
			wantCode:    2,
			wantRefusal: contract.RefusalAppIdentityMismatch,
		},
		{
			name: "rate limited",
			args: []string{"verify", "--config", cfgPath, "--repository", repo, "--pull-request", "42"},
			setup: func() {
				okSlug := "my-reviewer"
				appSlug.Store(&okSlug)
				rateLimitPR.Store(true)
			},
			wantCode:    2,
			wantRefusal: contract.RefusalForgeRateLimited,
		},
		{
			name: "stdout write failure",
			args: []string{"verify", "--config", cfgPath, "--repository", repo, "--pull-request", "42"},
			setup: func() {
				okSlug := "my-reviewer"
				appSlug.Store(&okSlug)
				rateLimitPR.Store(false)
			},
			failStdoutWith: errors.New("broken pipe"),
			wantCode:       1,
			wantStderrHas:  "write json output: broken pipe",
		},
		{
			name:        "open mergeable false refused",
			args:        []string{"verify", "--config", cfgPath, "--repository", repo, "--pull-request", "42"},
			setup:       func() { f := false; prMergeable.Store(&f) },
			wantCode:    2,
			wantRefusal: contract.RefusalMergeConflict,
		},
		{
			name:        "open mergeable_state dirty refused",
			args:        []string{"verify", "--config", cfgPath, "--repository", repo, "--pull-request", "42"},
			setup:       func() { d := "dirty"; prMergeableState.Store(&d) },
			wantCode:    2,
			wantRefusal: contract.RefusalMergeConflict,
		},
		{
			name:     "open blocked allowed",
			args:     []string{"verify", "--config", cfgPath, "--repository", repo, "--pull-request", "42"},
			setup:    func() { tr := true; b := "blocked"; prMergeable.Store(&tr); prMergeableState.Store(&b) },
			wantCode: 0,
			checkResult: func(t *testing.T, res contract.ReviewResult) {
				if !res.OK {
					t.Fatalf("expected OK for blocked PR: %+v", res)
				}
			},
		},
		{
			name:     "closed mergeable false allowed",
			args:     []string{"verify", "--config", cfgPath, "--repository", repo, "--pull-request", "42"},
			setup:    func() { st := "closed"; f := false; prStateVal.Store(&st); prMergeable.Store(&f) },
			wantCode: 0,
			checkResult: func(t *testing.T, res contract.ReviewResult) {
				if !res.OK {
					t.Fatalf("expected OK for closed PR: %+v", res)
				}
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			okSlug := "my-reviewer"
			appSlug.Store(&okSlug)
			okAuthor := "contributor"
			prAuthor.Store(&okAuthor)
			rateLimitPR.Store(false)
			openState := "open"
			prStateVal.Store(&openState)
			prMergeable.Store(nil)
			emptyState := ""
			prMergeableState.Store(&emptyState)
			if tc.setup != nil {
				tc.setup()
			}
			var stdout, stderr bytes.Buffer
			var code int
			if tc.failStdoutWith != nil {
				code = run(context.Background(), tc.args, failingWriter{err: tc.failStdoutWith}, &stderr)
			} else {
				code = run(context.Background(), tc.args, &stdout, &stderr)
			}
			if code != tc.wantCode {
				t.Fatalf("exit code = %d, want %d (stdout=%q stderr=%q)", code, tc.wantCode, stdout.String(), stderr.String())
			}
			if tc.wantStdoutHas != "" && !strings.Contains(stdout.String(), tc.wantStdoutHas) {
				t.Fatalf("stdout = %q, want substring %q", stdout.String(), tc.wantStdoutHas)
			}
			if tc.wantStderrHas != "" && !strings.Contains(stderr.String(), tc.wantStderrHas) {
				t.Fatalf("stderr = %q, want substring %q", stderr.String(), tc.wantStderrHas)
			}
			if tc.wantRefusal != "" || tc.checkResult != nil {
				var res contract.ReviewResult
				if err := json.Unmarshal(stdout.Bytes(), &res); err != nil {
					t.Fatalf("unmarshal stdout JSON %q: %v", stdout.String(), err)
				}
				reEncoded, err := contract.MarshalDeterministicJSON(res)
				if err != nil {
					t.Fatalf("re-encode JSON: %v", err)
				}
				if got := strings.TrimSpace(stdout.String()); got != string(reEncoded) {
					t.Fatalf("stdout JSON not deterministic:\ngot:  %s\nwant: %s", got, reEncoded)
				}
				if tc.wantRefusal != "" {
					if res.OK || res.RefusalCode != tc.wantRefusal {
						t.Fatalf("got OK=%v RefusalCode=%q, want false/%q", res.OK, res.RefusalCode, tc.wantRefusal)
					}
				}
				if tc.checkResult != nil {
					tc.checkResult(t, res)
				}
			}
		})
	}
}

func TestDoctorSingleProviderWarnings(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "single-provider.toml")
	cfgTOML := `
[forge.github]
enabled = false

[reviewers.primary]
kind = "direct"
api_family = "openai"
base_url = "https://api.example.test/v1"
model = "model-a"
api_key_env = "REVIEW_GUARD_DOC_KEY_A"

[reviewers.secondary]
kind = "direct"
api_family = "openai"
base_url = "https://api.example.test/v1"
model = "model-b"
api_key_env = "REVIEW_GUARD_DOC_KEY_B"

[routing]
default_reviewer = "primary"
tier_ordinary_chain = ["primary", "secondary"]
`
	if err := os.WriteFile(cfgPath, []byte(cfgTOML), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	var stdout, stderr bytes.Buffer
	code := run(context.Background(), []string{"doctor", "--config", cfgPath}, &stdout, &stderr)
	if code != contract.ExitOK {
		t.Fatalf("doctor exit = %d, want 0 (stdout=%q stderr=%q)", code, stdout.String(), stderr.String())
	}
	var report doctorReport
	if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
		t.Fatalf("unmarshal doctor JSON: %v", err)
	}
	if !report.OK || !report.ConfigValid {
		t.Fatalf("expected ok/config_valid true, got %+v", report)
	}
	if len(report.Warnings) == 0 {
		t.Fatalf("expected single-provider warning, got none: %+v", report)
	}
	foundOrdinary := false
	for _, w := range report.Warnings {
		if strings.Contains(w, "tier_ordinary") && strings.Contains(w, "direct:api.example.test") {
			foundOrdinary = true
			break
		}
	}
	if !foundOrdinary {
		t.Fatalf("expected tier_ordinary direct:api.example.test warning, got %v", report.Warnings)
	}
}

func newTestGitHubKeyEnv(t *testing.T, envName string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}
	block := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(key),
	})
	t.Setenv(envName, string(block))
}

func TestMCPSharedClientCachesIdentityAndToken(t *testing.T) {
	const keyEnv = "REVIEW_GUARD_MCP_TEST_KEY"
	newTestGitHubKeyEnv(t, keyEnv)

	baseSHA := strings.Repeat("a", 40)
	headSHA := strings.Repeat("b", 40)
	var appCalls atomic.Int32
	var reviewTokenCalls atomic.Int32
	var commentTokenCalls atomic.Int32
	reviewTok := "test-review-tok-shared"
	commentTok := "test-comment-tok-shared"
	expiresAt := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/app":
			appCalls.Add(1)
			_, _ = w.Write([]byte(`{"id":123,"slug":"my-reviewer","permissions":{"contents":"read","metadata":"read","pull_requests":"write","issues":"read"}}`))
		case r.Method == http.MethodPost && r.URL.Path == "/app/installations/789/access_tokens":
			var body struct {
				Permissions map[string]string `json:"permissions"`
			}
			if err := json.UnmarshalRead(r.Body, &body); err != nil {
				t.Errorf("decode token request: %v", err)
				http.Error(w, "bad json", http.StatusBadRequest)
				return
			}
			if _, isIssue := body.Permissions["issues"]; isIssue {
				commentTokenCalls.Add(1)
				_, _ = fmt.Fprintf(w, `{"token":%q,"expires_at":%q,"permissions":{"contents":"read","issues":"read","metadata":"read"}}`, commentTok, expiresAt)
				return
			}
			reviewTokenCalls.Add(1)
			_, _ = fmt.Fprintf(w, `{"token":%q,"expires_at":%q,"permissions":{"contents":"read","metadata":"read","pull_requests":"write"}}`, reviewTok, expiresAt)
		case r.Method == http.MethodGet && r.URL.Path == "/repos/example-org/example-repo/pulls/7":
			_, _ = fmt.Fprintf(w, `{"number":7,"state":"open","draft":false,"user":{"login":"contributor"},"base":{"ref":"main","sha":%q,"repo":{"full_name":"example-org/example-repo"}},"head":{"ref":"feat","sha":%q,"repo":{"full_name":"example-org/example-repo"}}}`, baseSHA, headSHA)
		case r.Method == http.MethodGet && r.URL.Path == "/repos/example-org/example-repo/compare/"+baseSHA+"..."+headSHA:
			if r.Header.Get("Accept") == "application/vnd.github.diff" {
				w.Header().Set("Content-Type", "text/plain")
				_, _ = w.Write([]byte("diff --git a/a.go b/a.go\n--- a/a.go\n+++ b/a.go\n@@ -1 +1 @@\n-a\n+b\n"))
				return
			}
			_, _ = fmt.Fprintf(w, `{"status":"ahead","merge_base_commit":{"sha":%q},"ahead_by":1,"behind_by":0,"total_commits":1,"files":[{"filename":"a.go"}]}`, baseSHA)
		case r.Method == http.MethodGet && r.URL.Path == "/repos/example-org/example-repo/pulls/7/reviews":
			_, _ = w.Write([]byte(`[{"id":11,"user":{"login":"my-reviewer[bot]"},"state":"APPROVED","body":"<!-- review-guard:` + headSHA + ` -->\n<!-- review-guard-base:` + baseSHA + ` -->\n\nReviewed-Head: ` + headSHA + `","submitted_at":"2026-12-30T12:00:00Z"}]`))
		case r.Method == http.MethodGet && r.URL.Path == "/repos/example-org/example-repo/issues/7/comments":
			_, _ = w.Write([]byte(`[]`))
		default:
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
			http.Error(w, "not found", http.StatusNotFound)
		}
	}))
	defer srv.Close()

	client, err := github.NewClient(config.GitHubConfig{
		AppID:          123,
		InstallationID: 789,
		Identity:       "my-reviewer[bot]",
		PrivateKeyEnv:  keyEnv,
		APIBaseURL:     srv.URL,
	}, github.WithMaxDiffBytes(1<<20))
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	var vRes contract.ReviewResult
	if err := executeVerifyWithClient(context.Background(), client, 1<<20, "example-org/example-repo", 7, "", "", &vRes); err != nil {
		t.Fatalf("executeVerifyWithClient: %v", err)
	}
	s1, err := executeStatusWithClient(context.Background(), client, mcpserver.StatusInput{Repository: "example-org/example-repo", PullRequest: 7})
	if err != nil {
		t.Fatalf("first executeStatusWithClient: %v", err)
	}
	s2, err := executeStatusWithClient(context.Background(), client, mcpserver.StatusInput{Repository: "example-org/example-repo", PullRequest: 7})
	if err != nil {
		t.Fatalf("second executeStatusWithClient: %v", err)
	}
	if len(s1.OwnReviews) != 1 || !s1.OwnReviews[0].MatchesHead || len(s2.MatchingMarkers) != 1 {
		t.Fatalf("unexpected status outputs: s1=%+v s2=%+v", s1, s2)
	}
	if appCalls.Load() != 1 {
		t.Fatalf("GET /app calls = %d, want 1", appCalls.Load())
	}
	if reviewTokenCalls.Load() != 1 {
		t.Fatalf("review token mint calls = %d, want 1", reviewTokenCalls.Load())
	}
	if commentTokenCalls.Load() != 1 {
		t.Fatalf("comment token mint calls = %d, want 1", commentTokenCalls.Load())
	}
}

func TestExecuteStatusRejectsMalformedSubmittedAt(t *testing.T) {
	const keyEnv = "REVIEW_GUARD_MCP_BAD_TS_KEY"
	newTestGitHubKeyEnv(t, keyEnv)

	baseSHA := strings.Repeat("a", 40)
	headSHA := strings.Repeat("b", 40)
	reviewTok := "test-review-tok-badts"
	commentTok := "test-comment-tok-badts"
	expiresAt := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)

	cases := []struct {
		name        string
		state       string
		submittedAt string
	}{
		{"empty-approved", "APPROVED", ""},
		{"malformed-changes-requested", "CHANGES_REQUESTED", "not-a-timestamp"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch {
				case r.Method == http.MethodGet && r.URL.Path == "/app":
					_, _ = w.Write([]byte(`{"id":123,"slug":"my-reviewer","permissions":{"contents":"read","metadata":"read","pull_requests":"write","issues":"read"}}`))
				case r.Method == http.MethodPost && r.URL.Path == "/app/installations/789/access_tokens":
					var body struct {
						Permissions map[string]string `json:"permissions"`
					}
					_ = json.UnmarshalRead(r.Body, &body)
					if _, isIssue := body.Permissions["issues"]; isIssue {
						_, _ = fmt.Fprintf(w, `{"token":%q,"expires_at":%q,"permissions":{"contents":"read","issues":"read","metadata":"read"}}`, commentTok, expiresAt)
						return
					}
					_, _ = fmt.Fprintf(w, `{"token":%q,"expires_at":%q,"permissions":{"contents":"read","metadata":"read","pull_requests":"write"}}`, reviewTok, expiresAt)
				case r.Method == http.MethodGet && r.URL.Path == "/repos/example-org/example-repo/pulls/7":
					_, _ = fmt.Fprintf(w, `{"number":7,"state":"open","draft":false,"user":{"login":"contributor"},"base":{"ref":"main","sha":%q,"repo":{"full_name":"example-org/example-repo"}},"head":{"ref":"feat","sha":%q,"repo":{"full_name":"example-org/example-repo"}}}`, baseSHA, headSHA)
				case r.Method == http.MethodGet && r.URL.Path == "/repos/example-org/example-repo/pulls/7/reviews":
					_, _ = fmt.Fprintf(w, `[{"id":11,"user":{"login":"my-reviewer[bot]"},"state":%q,"body":"note","submitted_at":%q}]`, tc.state, tc.submittedAt)
				case r.Method == http.MethodGet && r.URL.Path == "/repos/example-org/example-repo/issues/7/comments":
					_, _ = w.Write([]byte(`[]`))
				default:
					t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
					http.Error(w, "not found", http.StatusNotFound)
				}
			}))
			defer srv.Close()

			client, err := github.NewClient(config.GitHubConfig{
				AppID:          123,
				InstallationID: 789,
				Identity:       "my-reviewer[bot]",
				PrivateKeyEnv:  keyEnv,
				APIBaseURL:     srv.URL,
			})
			if err != nil {
				t.Fatalf("NewClient: %v", err)
			}

			_, err = executeStatusWithClient(context.Background(), client, mcpserver.StatusInput{
				Repository:  "example-org/example-repo",
				PullRequest: 7,
			})
			if err == nil {
				t.Fatalf("expected HISTORY_UNREADABLE, got nil")
			}
			refErr, ok := errors.AsType[*contract.RefusalError](err)
			if !ok || refErr.Code != contract.RefusalHistoryUnreadable {
				t.Fatalf("err = %v, want %s", err, contract.RefusalHistoryUnreadable)
			}
		})
	}
}

func TestPollCLIOnceDryRun(t *testing.T) {
	const (
		repo    = "example-org/example-repo"
		envKey  = "REVIEW_GUARD_POLL_TEST_KEY"
		baseSHA = "1111111111111111111111111111111111111111"
		headSHA = "2222222222222222222222222222222222222222"
		oldHead = "3333333333333333333333333333333333333333"
	)

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(rsaKey)
	if err != nil {
		t.Fatalf("marshal pkcs8: %v", err)
	}
	t.Setenv(envKey, string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})))

	var mutations atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeResp := func(status int, v any) {
			data, _ := json.Marshal(v, json.Deterministic(true))
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_, _ = w.Write(data)
		}
		switch {
		case r.URL.Path == "/app":
			writeResp(http.StatusOK, map[string]any{
				"id":          123,
				"slug":        "my-reviewer",
				"permissions": map[string]string{"contents": "read", "issues": "write", "metadata": "read", "pull_requests": "write"},
			})
		case r.URL.Path == "/app/installations/456/access_tokens":
			var req struct {
				Permissions map[string]string `json:"permissions"`
			}
			_ = json.UnmarshalRead(r.Body, &req)
			writeResp(http.StatusCreated, map[string]any{
				"token":       "test-poll-cli-" + "tok-01",
				"expires_at":  time.Now().Add(time.Hour).Format(time.RFC3339),
				"permissions": req.Permissions,
			})
		case r.URL.Path == "/graphql":
			writeResp(http.StatusOK, map[string]any{
				"data": map[string]any{
					"repo0": map[string]any{
						"nameWithOwner": repo,
						"pullRequests": map[string]any{
							"pageInfo": map[string]bool{"hasNextPage": false},
							"nodes": []map[string]any{
								{
									"number":      1,
									"state":       "OPEN",
									"baseRefName": "main",
									"baseRefOid":  baseSHA,
									"headRefName": "feat-1",
									"headRefOid":  headSHA,
									"labels": map[string]any{
										"pageInfo": map[string]bool{"hasNextPage": false},
										"nodes":    []map[string]string{{"name": "review-guard"}},
									},
									"timelineItems": map[string]any{
										"pageInfo": map[string]bool{"hasNextPage": false, "hasPreviousPage": false},
										"nodes": []map[string]any{{
											"__typename": "LabeledEvent",
											"createdAt":  "2026-01-01T10:00:00Z",
											"actor":      map[string]string{"login": "maintainer"},
											"label":      map[string]string{"name": "review-guard"},
										}},
									},
									"reviews": map[string]any{
										"pageInfo": map[string]bool{"hasNextPage": false, "hasPreviousPage": false},
										"nodes":    []any{},
									},
								},
								{
									"number":      2,
									"state":       "OPEN",
									"baseRefName": "main",
									"baseRefOid":  baseSHA,
									"headRefName": "feat-2",
									"headRefOid":  headSHA,
									"labels": map[string]any{
										"pageInfo": map[string]bool{"hasNextPage": false},
										"nodes":    []any{},
									},
									"timelineItems": map[string]any{
										"pageInfo": map[string]bool{"hasNextPage": false, "hasPreviousPage": false},
										"nodes":    []any{},
									},
									"reviews": map[string]any{
										"pageInfo": map[string]bool{"hasNextPage": false, "hasPreviousPage": false},
										"nodes": []map[string]any{{
											"databaseId":  9,
											"id":          "PRR_9",
											"state":       "APPROVED",
											"body":        "<!-- review-guard:" + oldHead + " -->",
											"submittedAt": "2026-01-01T09:00:00Z",
											"author":      map[string]string{"login": "my-reviewer[bot]"},
										}},
									},
								},
							},
						},
					},
				},
			})
		default:
			mutations.Add(1)
			t.Errorf("unexpected request during dry-run: %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	cfgPath := filepath.Join(t.TempDir(), "poll.toml")
	cfgTOML := fmt.Sprintf(`
[forge.github]
enabled = true
app_id = 123
installation_id = 456
identity = "my-reviewer[bot]"
private_key_env = %q
api_base_url = %q

[reviewers.primary]
kind = "direct"
api_family = "openai"
base_url = "https://api.example.test/v1"
model = "model-a"
api_key_env = "REVIEW_GUARD_POLL_LLM_KEY"

[routing]
default_reviewer = "primary"

[triggers]
repositories = [%q]
label = "review-guard"
allowed_requesters = ["maintainer"]
auto_refresh_approved = true
remove_label_on_post = true
`, envKey, srv.URL, repo)
	if err := os.WriteFile(cfgPath, []byte(cfgTOML), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	var stdout, stderr bytes.Buffer
	code := run(context.Background(), []string{"poll", "--config", cfgPath, "--once", "--dry-run"}, &stdout, &stderr)
	if code != contract.ExitOK {
		t.Fatalf("poll --dry-run exit = %d, stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
	if mutations.Load() != 0 {
		t.Fatalf("expected 0 mutations during dry-run, got %d", mutations.Load())
	}
	var report struct {
		DryRun    bool `json:"dry_run"`
		Decisions []struct {
			PullRequest int    `json:"pull_request"`
			Action      string `json:"action"`
		} `json:"decisions"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
		t.Fatalf("unmarshal poll JSON %q: %v", stdout.String(), err)
	}
	if !report.DryRun || len(report.Decisions) != 2 {
		t.Fatalf("unexpected report: %+v", report)
	}
	if report.Decisions[0].Action != "would_review" || report.Decisions[1].Action != "would_refresh" {
		t.Fatalf("unexpected actions: %+v", report.Decisions)
	}
}

// The router and the engine treat a reviewer that is not built as a free
// failure, so a missing API key must stop here and not in the backend.
func TestNewReviewerNeedsNamedAPIKey(t *testing.T) {
	const envName = "REVIEW_GUARD_EMPTY_REVIEWER_KEY"
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	build := func(kind, keyEnv string) error {
		rc := config.ReviewerConfig{Kind: kind, Binary: exe, APIKeyEnv: keyEnv}
		if kind == "direct" {
			rc = config.ReviewerConfig{Kind: kind, APIFamily: "openai", BaseURL: "https://api.example.test", Model: "m", APIKeyEnv: keyEnv}
		}
		_, err := newReviewer(&config.Config{Reviewers: map[string]config.ReviewerConfig{"a": rc}}, "a")
		return err
	}
	for _, kind := range []string{"direct", "pi", "vibe", "claude", "codex", "command"} {
		t.Run(kind, func(t *testing.T) {
			t.Setenv(envName, "")
			err := build(kind, envName)
			ref, ok := errors.AsType[*contract.RefusalError](err)
			if !ok || ref.Code != contract.RefusalReviewerUnavailable || !strings.Contains(ref.Detail, envName) {
				t.Fatalf("missing key: %v", err)
			}
			if err := build(kind, ""); err != nil {
				t.Fatalf("no api_key_env: %v", err)
			}
			t.Setenv(envName, "synthetic-key")
			if err := build(kind, envName); err != nil {
				t.Fatalf("key set: %v", err)
			}
		})
	}
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestServeCLIMissingSecretAndLoopback(t *testing.T) {
	const (
		secretEnv = "REVIEW_GUARD_SERVE_TEST_SECRET"
		keyEnv    = "REVIEW_GUARD_SERVE_TEST_KEY"
	)

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(rsaKey)
	if err != nil {
		t.Fatalf("marshal pkcs8: %v", err)
	}
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "app.pem")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatalf("write key file: %v", err)
	}

	t.Run("missing webhook secret returns APP_CONFIG_MISSING", func(t *testing.T) {
		cfgPath := filepath.Join(dir, "no-secret.toml")
		cfgTOML := fmt.Sprintf(`
[forge.github]
enabled = true
app_id = 123
installation_id = 456
identity = "my-reviewer[bot]"
private_key_file = %q

[reviewers.primary]
kind = "direct"
api_family = "openai"
base_url = "https://api.example.test/v1"
model = "model-a"
api_key_env = "REVIEW_GUARD_SERVE_LLM_KEY"

[routing]
default_reviewer = "primary"

[triggers]
repositories = ["example-org/example-repo"]
label = "review-guard"
allowed_requesters = ["maintainer"]
`, keyPath)
		if err := os.WriteFile(cfgPath, []byte(cfgTOML), 0o600); err != nil {
			t.Fatalf("write config: %v", err)
		}
		var stdout, stderr bytes.Buffer
		code := run(context.Background(), []string{"serve", "--config", cfgPath}, &stdout, &stderr)
		if code != contract.ExitCodeFor(contract.NewRefusal(contract.RefusalAppConfigMissing, "")) {
			t.Fatalf("exit code = %d, want %d (stderr=%q)", code, contract.ExitRefusal, stderr.String())
		}
		if !strings.Contains(stderr.String(), string(contract.RefusalAppConfigMissing)) {
			t.Fatalf("stderr = %q, want %s", stderr.String(), contract.RefusalAppConfigMissing)
		}
	})

	t.Run("live loopback healthz unsigned webhook 401 and clean cancel", func(t *testing.T) {
		webhookSecret := "test-serve-hook-" + "secret-01"
		t.Setenv(secretEnv, webhookSecret)
		t.Setenv(keyEnv, string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})))
		baseSHA := strings.Repeat("a", 40)
		headSHA := strings.Repeat("b", 40)
		ghSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case "/app":
				_, _ = w.Write([]byte(`{"id":123,"slug":"my-reviewer","permissions":{"contents":"read","metadata":"read","pull_requests":"write"}}`))
			case "/app/installations/456/access_tokens":
				var b struct {
					Permissions map[string]string `json:"permissions"`
				}
				_ = json.UnmarshalRead(r.Body, &b)
				data, _ := json.Marshal(map[string]any{"token": "test-serve-tok-1", "expires_at": time.Now().Add(time.Hour).Format(time.RFC3339), "permissions": b.Permissions})
				w.WriteHeader(http.StatusCreated)
				_, _ = w.Write(data)
			case "/repos/example-org/example-repo/pulls/42":
				_, _ = fmt.Fprintf(w, `{"number":42,"state":"open","draft":false,"mergeable":false,"mergeable_state":"dirty","user":{"login":"contrib"},"base":{"ref":"main","sha":%q,"repo":{"full_name":"example-org/example-repo"}},"head":{"ref":"topic","sha":%q,"repo":{"full_name":"example-org/example-repo"}}}`, baseSHA, headSHA)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer ghSrv.Close()

		cfgPath := filepath.Join(dir, "serve.toml")
		cfgTOML := fmt.Sprintf(`
[forge.github]
enabled = true
app_id = 123
installation_id = 456
identity = "my-reviewer[bot]"
private_key_env = %q
api_base_url = %q

[reviewers.primary]
kind = "direct"
api_family = "openai"
base_url = "https://api.example.test/v1"
model = "model-a"
api_key_env = "REVIEW_GUARD_SERVE_LLM_KEY"

[routing]
default_reviewer = "primary"

[triggers]
repositories = ["example-org/example-repo"]
label = "review-guard"
allowed_requesters = ["maintainer"]
webhook_secret_env = %q
`, keyEnv, ghSrv.URL, secretEnv)
		if err := os.WriteFile(cfgPath, []byte(cfgTOML), 0o600); err != nil {
			t.Fatalf("write config: %v", err)
		}

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		var stdout syncBuffer
		var stderr syncBuffer
		done := make(chan int, 1)
		go func() {
			done <- run(ctx, []string{"serve", "--config", cfgPath, "--listen", "127.0.0.1:0"}, &stdout, &stderr)
		}()

		var listenAddr string
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			lines := strings.Split(strings.TrimSpace(stderr.String()), "\n")
			for _, line := range lines {
				if line == "" {
					continue
				}
				var entry map[string]any
				if err := json.Unmarshal([]byte(line), &entry); err == nil {
					if addr, ok := entry["listen_addr"].(string); ok && addr != "" {
						listenAddr = addr
						break
					}
				}
			}
			if listenAddr != "" {
				break
			}
			select {
			case code := <-done:
				t.Fatalf("serve exited early with code %d (stderr=%q)", code, stderr.String())
			case <-time.After(10 * time.Millisecond):
			}
		}
		if listenAddr == "" {
			cancel()
			<-done
			t.Fatalf("timed out waiting for listen_addr in stderr: %q", stderr.String())
		}

		tr := &http.Transport{DisableKeepAlives: true}
		defer tr.CloseIdleConnections()
		client := &http.Client{Timeout: 2 * time.Second, Transport: tr}
		healthResp, err := client.Get("http://" + listenAddr + "/healthz")
		if err != nil {
			cancel()
			<-done
			t.Fatalf("GET /healthz: %v", err)
		}
		var healthBody map[string]any
		healthStatus := healthResp.StatusCode
		var healthDecodeErr error
		if healthStatus == http.StatusOK {
			healthDecodeErr = json.UnmarshalRead(healthResp.Body, &healthBody)
		}
		_, _ = io.Copy(io.Discard, healthResp.Body)
		_ = healthResp.Body.Close()
		if healthStatus != http.StatusOK {
			t.Fatalf("/healthz status = %d, want 200", healthStatus)
		}
		if healthDecodeErr != nil {
			t.Fatalf("decode /healthz JSON: %v", healthDecodeErr)
		}
		if healthBody["status"] != "ok" {
			t.Fatalf("/healthz body = %+v, want status=ok", healthBody)
		}

		req, err := http.NewRequest(http.MethodPost, "http://"+listenAddr+"/webhook", strings.NewReader(`{}`))
		if err != nil {
			t.Fatalf("build webhook request: %v", err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-GitHub-Event", "ping")
		req.Header.Set("X-GitHub-Delivery", "deliv-unsigned-1")
		hookResp, err := client.Do(req)
		if err != nil {
			cancel()
			<-done
			t.Fatalf("POST /webhook: %v", err)
		}
		_, _ = io.Copy(io.Discard, hookResp.Body)
		_ = hookResp.Body.Close()
		if hookResp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("unsigned POST /webhook status = %d, want 401", hookResp.StatusCode)
		}

		// Signed webhook hits FetchPRState -> mergeable:false is ignored cleanly.
		prPayload := fmt.Sprintf(`{"action":"labeled","repository":{"full_name":"example-org/example-repo"},"sender":{"login":"maintainer"},"label":{"name":"review-guard"},"pull_request":{"number":42,"state":"open","draft":false,"base":{"sha":%q},"head":{"sha":%q},"labels":[{"name":"review-guard"}]}}`, baseSHA, headSHA)
		mac := hmac.New(sha256.New, []byte(webhookSecret))
		mac.Write([]byte(prPayload))
		req2, err := http.NewRequest(http.MethodPost, "http://"+listenAddr+"/webhook", strings.NewReader(prPayload))
		if err != nil {
			t.Fatalf("build signed webhook request: %v", err)
		}
		req2.Header.Set("Content-Type", "application/json")
		req2.Header.Set("X-GitHub-Event", "pull_request")
		req2.Header.Set("X-GitHub-Delivery", "deliv-conflict-1")
		req2.Header.Set("X-Hub-Signature-256", "sha256="+hex.EncodeToString(mac.Sum(nil)))
		conflictResp, err := client.Do(req2)
		if err != nil {
			cancel()
			<-done
			t.Fatalf("signed POST /webhook: %v", err)
		}
		conflictBody, _ := io.ReadAll(conflictResp.Body)
		_, _ = io.Copy(io.Discard, conflictResp.Body)
		_ = conflictResp.Body.Close()
		if conflictResp.StatusCode != http.StatusOK || !strings.Contains(string(conflictBody), "merge conflicts") {
			t.Fatalf("conflict POST /webhook = %d %s, want 200 merge conflicts", conflictResp.StatusCode, conflictBody)
		}

		tr.CloseIdleConnections()
		cancel()
		select {
		case code := <-done:
			if code != contract.ExitOK {
				t.Fatalf("serve exit = %d, want 0 (stderr=%q)", code, stderr.String())
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for serve shutdown (stderr=%q)", stderr.String())
		}

		if strings.Contains(stderr.String(), webhookSecret) || strings.Contains(stdout.String(), webhookSecret) {
			t.Fatal("serve output leaked webhook secret")
		}
	})
}

func TestExecuteStatusBaseHeadMatching(t *testing.T) {
	const (
		repo    = "example-org/example-repo"
		envKey  = "REVIEW_GUARD_STATUS_MATCH_KEY"
		base1   = "1111111111111111111111111111111111111111"
		base2   = "2222222222222222222222222222222222222222"
		headSHA = "3333333333333333333333333333333333333333"
	)

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(rsaKey)
	if err != nil {
		t.Fatalf("marshal pkcs8: %v", err)
	}
	t.Setenv(envKey, string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})))

	bodyMatch := verdict.FrameReviewBody(verdict.FrameOptions{Base: base2, Head: headSHA, Verdict: &contract.Verdict{Verdict: contract.VerdictApprove}})
	bodyOldBase := verdict.FrameReviewBody(verdict.FrameOptions{Base: base1, Head: headSHA, Verdict: &contract.Verdict{Verdict: contract.VerdictApprove}})
	bodyLegacy := "<!-- github-review:" + headSHA + " -->\n\nLegacy review\n\nReviewed-Head: " + headSHA

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeResp := func(status int, v any) {
			data, _ := json.Marshal(v, json.Deterministic(true))
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_, _ = w.Write(data)
		}
		switch r.URL.Path {
		case "/app":
			writeResp(http.StatusOK, map[string]any{
				"id":          123,
				"slug":        "my-reviewer",
				"permissions": map[string]string{"contents": "read", "issues": "read", "metadata": "read", "pull_requests": "write"},
			})
		case "/app/installations/789/access_tokens":
			var b struct {
				Permissions map[string]string `json:"permissions"`
			}
			_ = json.UnmarshalRead(r.Body, &b)
			writeResp(http.StatusCreated, map[string]any{
				"token":       "test-status-tok-" + "01",
				"expires_at":  time.Now().Add(time.Hour).Format(time.RFC3339),
				"permissions": b.Permissions,
			})
		case "/repos/" + repo + "/pulls/7":
			writeResp(http.StatusOK, map[string]any{
				"number": 7,
				"state":  "open",
				"user":   map[string]string{"login": "contributor"},
				"base":   map[string]any{"ref": "main", "sha": base2, "repo": map[string]string{"full_name": repo}},
				"head":   map[string]any{"ref": "topic", "sha": headSHA, "repo": map[string]string{"full_name": repo}},
			})
		case "/repos/" + repo + "/pulls/7/reviews":
			writeResp(http.StatusOK, []map[string]any{
				{"id": 10, "user": map[string]string{"login": "my-reviewer[bot]"}, "state": "APPROVED", "submitted_at": "2026-05-01T10:00:00Z", "body": bodyMatch},
				{"id": 11, "user": map[string]string{"login": "my-reviewer[bot]"}, "state": "APPROVED", "submitted_at": "2026-05-01T09:00:00Z", "body": bodyOldBase},
				{"id": 12, "user": map[string]string{"login": "my-reviewer[bot]"}, "state": "COMMENTED", "submitted_at": "2026-05-01T08:00:00Z", "body": bodyLegacy},
			})
		case "/repos/" + repo + "/issues/7/comments":
			writeResp(http.StatusOK, []map[string]any{
				{"id": 20, "user": map[string]string{"login": "my-reviewer[bot]"}, "body": bodyMatch},
				{"id": 21, "user": map[string]string{"login": "my-reviewer[bot]"}, "body": bodyOldBase},
				{"id": 22, "user": map[string]string{"login": "my-reviewer[bot]"}, "body": bodyLegacy},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	client, err := github.NewClient(config.GitHubConfig{
		AppID:          123,
		InstallationID: 789,
		Identity:       "my-reviewer[bot]",
		PrivateKeyEnv:  envKey,
		APIBaseURL:     srv.URL,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	out, err := executeStatusWithClient(context.Background(), client, mcpserver.StatusInput{
		Repository:  repo,
		PullRequest: 7,
	})
	if err != nil {
		t.Fatalf("executeStatusWithClient: %v", err)
	}
	wantMarkers := []string{"review:10", "review:12", "comment:20", "comment:22"}
	if !slices.Equal(out.MatchingMarkers, wantMarkers) {
		t.Fatalf("MatchingMarkers = %v, want %v", out.MatchingMarkers, wantMarkers)
	}
	wantMatch := map[int64]bool{10: true, 11: false, 12: true}
	if len(out.OwnReviews) != 3 {
		t.Fatalf("len(OwnReviews) = %d, want 3", len(out.OwnReviews))
	}
	for _, r := range out.OwnReviews {
		if r.MatchesHead != wantMatch[r.ID] {
			t.Errorf("review %d MatchesHead = %v, want %v", r.ID, r.MatchesHead, wantMatch[r.ID])
		}
	}
}

func TestExecutePollEnforcesRequireOpenAndDisallowDraft(t *testing.T) {
	const (
		repo    = "example-org/example-repo"
		envKey  = "REVIEW_GUARD_POLL_GUARD_KEY"
		baseSHA = "1111111111111111111111111111111111111111"
		headSHA = "2222222222222222222222222222222222222222"
		oldHead = "3333333333333333333333333333333333333333"
	)

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(rsaKey)
	if err != nil {
		t.Fatalf("marshal pkcs8: %v", err)
	}
	t.Setenv(envKey, string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})))

	var llmCalls atomic.Int32
	llmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		llmCalls.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer llmSrv.Close()

	cases := []struct {
		name         string
		hasLabel     bool
		restState    string
		restDraft    bool
		wantAction   string
		wantRefusal  contract.RefusalCode
		wantReasonIn string
	}{
		{
			name:         "labeled PR closed before verifyPR refused HEAD_MOVED",
			hasLabel:     true,
			restState:    "closed",
			restDraft:    false,
			wantAction:   "refused",
			wantRefusal:  contract.RefusalHeadMoved,
			wantReasonIn: "not open",
		},
		{
			name:         "labeled PR converted to draft before verifyPR refused HEAD_MOVED",
			hasLabel:     true,
			restState:    "open",
			restDraft:    true,
			wantAction:   "refused",
			wantRefusal:  contract.RefusalHeadMoved,
			wantReasonIn: "draft",
		},
		{
			name:         "auto-refresh PR converted to draft before verifyPR skipped HEAD_MOVED",
			hasLabel:     false,
			restState:    "open",
			restDraft:    true,
			wantAction:   "skipped",
			wantRefusal:  contract.RefusalHeadMoved,
			wantReasonIn: "draft",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			llmCalls.Store(0)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				writeResp := func(status int, v any) {
					data, _ := json.Marshal(v, json.Deterministic(true))
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(status)
					_, _ = w.Write(data)
				}
				switch r.URL.Path {
				case "/app":
					writeResp(http.StatusOK, map[string]any{
						"id":          123,
						"slug":        "my-reviewer",
						"permissions": map[string]string{"contents": "read", "issues": "write", "metadata": "read", "pull_requests": "write"},
					})
				case "/app/installations/456/access_tokens":
					var req struct {
						Permissions map[string]string `json:"permissions"`
					}
					_ = json.UnmarshalRead(r.Body, &req)
					writeResp(http.StatusCreated, map[string]any{
						"token":       "test-poll-guard-" + "01",
						"expires_at":  time.Now().Add(time.Hour).Format(time.RFC3339),
						"permissions": req.Permissions,
					})
				case "/graphql":
					labels := []map[string]string{}
					events := []map[string]any{}
					reviews := []map[string]any{}
					if tc.hasLabel {
						labels = append(labels, map[string]string{"name": "review-guard"})
						events = append(events, map[string]any{
							"__typename": "LabeledEvent",
							"createdAt":  "2026-01-01T10:00:00Z",
							"actor":      map[string]string{"login": "maintainer"},
							"label":      map[string]string{"name": "review-guard"},
						})
					} else {
						reviews = append(reviews, map[string]any{
							"databaseId":  9,
							"id":          "PRR_9",
							"state":       "APPROVED",
							"body":        "<!-- review-guard:" + oldHead + " -->",
							"submittedAt": "2026-01-01T09:00:00Z",
							"author":      map[string]string{"login": "my-reviewer[bot]"},
						})
					}
					writeResp(http.StatusOK, map[string]any{
						"data": map[string]any{
							"repo0": map[string]any{
								"nameWithOwner": repo,
								"pullRequests": map[string]any{
									"pageInfo": map[string]bool{"hasNextPage": false},
									"nodes": []map[string]any{{
										"number":      1,
										"state":       "OPEN",
										"isDraft":     false,
										"baseRefName": "main",
										"baseRefOid":  baseSHA,
										"headRefName": "feat",
										"headRefOid":  headSHA,
										"labels":      map[string]any{"pageInfo": map[string]bool{"hasNextPage": false}, "nodes": labels},
										"timelineItems": map[string]any{
											"pageInfo": map[string]bool{"hasNextPage": false, "hasPreviousPage": false},
											"nodes":    events,
										},
										"reviews": map[string]any{
											"pageInfo": map[string]bool{"hasNextPage": false, "hasPreviousPage": false},
											"nodes":    reviews,
										},
									}},
								},
							},
						},
					})
				case "/repos/" + repo + "/pulls/1":
					writeResp(http.StatusOK, map[string]any{
						"number": 1,
						"state":  tc.restState,
						"draft":  tc.restDraft,
						"user":   map[string]string{"login": "contributor"},
						"base":   map[string]any{"ref": "main", "sha": baseSHA, "repo": map[string]string{"full_name": repo}},
						"head":   map[string]any{"ref": "feat", "sha": headSHA, "repo": map[string]string{"full_name": repo}},
					})
				default:
					t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			defer srv.Close()

			cfgTOML := fmt.Sprintf(`
[forge.github]
enabled = true
app_id = 123
installation_id = 456
identity = "my-reviewer[bot]"
private_key_env = %q
api_base_url = %q

[reviewers.primary]
kind = "direct"
api_family = "openai"
base_url = %q
model = "model-a"
api_key_env = "REVIEW_GUARD_POLL_LLM_KEY"

[routing]
default_reviewer = "primary"

[triggers]
repositories = [%q]
label = "review-guard"
allowed_requesters = ["maintainer"]
allow_drafts = false
auto_refresh_approved = true
`, envKey, srv.URL, llmSrv.URL, repo)
			cfg, err := config.Parse([]byte(cfgTOML))
			if err != nil {
				t.Fatalf("config.Parse: %v", err)
			}
			client, err := github.NewClient(cfg.Forge.GitHub)
			if err != nil {
				t.Fatalf("NewClient: %v", err)
			}
			var stdout, stderr bytes.Buffer
			code := executePollWithClient(context.Background(), cfg, client, prompt.Profile{}, true, false, &stdout, &stderr)
			if code != contract.ExitOK {
				t.Fatalf("executePollWithClient exit = %d, stdout=%q stderr=%q", code, stdout.String(), stderr.String())
			}
			if llmCalls.Load() != 0 {
				t.Fatalf("expected 0 LLM calls, got %d", llmCalls.Load())
			}
			var report struct {
				Decisions []struct {
					Action      string               `json:"action"`
					RefusalCode contract.RefusalCode `json:"refusal_code"`
					Reason      string               `json:"reason"`
				} `json:"decisions"`
			}
			if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
				t.Fatalf("unmarshal report %q: %v", stdout.String(), err)
			}
			if len(report.Decisions) != 1 {
				t.Fatalf("len(decisions) = %d, want 1", len(report.Decisions))
			}
			got := report.Decisions[0]
			if got.Action != tc.wantAction || got.RefusalCode != tc.wantRefusal || !strings.Contains(got.Reason, tc.wantReasonIn) {
				t.Fatalf("got decision %+v, want action=%q code=%q reason containing %q", got, tc.wantAction, tc.wantRefusal, tc.wantReasonIn)
			}
		})
	}
}
