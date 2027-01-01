package main

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/mikomiel/review-guard/internal/config"
	"github.com/mikomiel/review-guard/internal/contract"
	"github.com/mikomiel/review-guard/internal/mcpserver"
	"github.com/mikomiel/review-guard/internal/prompt"
)

func TestRunPreReviewCLIAndMCP(t *testing.T) {
	// Help, missing --config, and unknown flag.
	var out, errBuf bytes.Buffer
	if code := run(context.Background(), []string{"pre-review", "--help"}, &out, &errBuf); code != contract.ExitOK || !strings.Contains(out.String(), "Usage: review-guard pre-review") {
		t.Fatalf("--help: code=%d stdout=%q stderr=%q", code, out.String(), errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := run(context.Background(), []string{"pre-review"}, &out, &errBuf); code != contract.ExitRefusal || !strings.Contains(errBuf.String(), "--config is required") {
		t.Fatalf("missing --config: code=%d stderr=%q", code, errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := run(context.Background(), []string{"pre-review", "--unknown"}, &out, &errBuf); code != contract.ExitRefusal {
		t.Fatalf("unknown flag: code=%d stderr=%q", code, errBuf.String())
	}

	// Build real local Git repo with a tracked edit.
	repo := t.TempDir()
	gitCmd := func(args ...string) {
		t.Helper()
		c := exec.Command("git", append([]string{"-c", "user.name=test", "-c", "user.email=test@example.test", "-c", "core.hooksPath=" + os.DevNull, "-c", "commit.gpgsign=false"}, args...)...)
		c.Dir = repo
		if b, err := c.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v: %s", args, err, b)
		}
	}
	gitCmd("init", "--quiet", "--initial-branch=main")
	if err := os.WriteFile(filepath.Join(repo, "app.go"), []byte("package app\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	gitCmd("add", "app.go")
	gitCmd("commit", "--quiet", "-m", "init")
	if err := os.WriteFile(filepath.Join(repo, "app.go"), []byte("package app // modified\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Loopback OpenAI direct reviewer: turn 1 reads candidate.diff, turn 2 approves.
	var turn atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if turn.Add(1)%2 == 1 {
			_, _ = w.Write([]byte(`{"choices":[{"finish_reason":"tool_calls","message":{"role":"assistant","tool_calls":[{"id":"t1","type":"function","function":{"name":"read","arguments":"{\"path\":\"candidate.diff\"}"}}]}}]}`))
			return
		}
		_, _ = w.Write([]byte(`{"choices":[{"finish_reason":"stop","message":{"role":"assistant","content":"{\"verdict\":\"APPROVE\",\"verdict_basis\":\"read diff\"}"}}]}`))
	}))
	defer srv.Close()

	t.Setenv("RG_PREREVIEW_TEST_KEY", "synthetic-prereview-key")
	writeCfg := func(allowedRoot, scanLine string) string {
		p := filepath.Join(t.TempDir(), "config.toml")
		body := fmt.Sprintf(`[forge.github]
enabled = false

[forge.forgejo]
enabled = false

[reviewers.fast]
kind = "direct"
api_family = "openai"
base_url = %q
model = "gpt-test"
api_key_env = "RG_PREREVIEW_TEST_KEY"

[routing]
tier_ordinary_chain = ["fast"]

[pre_review]
allowed_roots = [%q]
%s`, srv.URL, allowedRoot, scanLine)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}

	// Forge-free happy path.
	cfgPath := writeCfg(repo, "")
	out.Reset()
	errBuf.Reset()
	code := run(context.Background(), []string{"pre-review", "--config", cfgPath, "--dir", repo}, &out, &errBuf)
	if code != contract.ExitOK {
		t.Fatalf("pre-review happy path failed: code=%d stdout=%s stderr=%s", code, out.String(), errBuf.String())
	}
	var got mcpserver.PreReviewOutput
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatalf("unmarshal PreReviewOutput: %v: %s", err, out.String())
	}
	if !got.OK || got.Outcome != contract.OutcomeOK || len(got.ChangedPaths) != 1 || got.ChangedPaths[0] != "app.go" {
		t.Fatalf("unexpected PreReviewOutput: %+v", got)
	}
	foundDiff := false
	for _, fr := range got.FilesRead {
		if fr.Path == "candidate.diff" {
			foundDiff = true
		}
	}
	if !foundDiff {
		t.Fatalf("expected candidate.diff in files_read, got %+v", got.FilesRead)
	}

	// Directory outside allowed_roots exits 2 with ARGUMENT_INVALID.
	otherRoot := t.TempDir()
	outCfg := writeCfg(otherRoot, "")
	out.Reset()
	errBuf.Reset()
	code = run(context.Background(), []string{"pre-review", "--config", outCfg, "--dir", repo}, &out, &errBuf)
	if code != contract.ExitRefusal {
		t.Fatalf("outside root: code=%d stdout=%s", code, out.String())
	}
	var refused mcpserver.PreReviewOutput
	if err := json.Unmarshal(out.Bytes(), &refused); err != nil || refused.OK || refused.RefusalCode != contract.RefusalArgumentInvalid {
		t.Fatalf("outside root output: %+v err=%v", refused, err)
	}

	// Secret scan failure exits 2 with SECRET_SCAN_FAILED and omits stdout sentinel.
	if runtime.GOOS != "windows" {
		scanCfg := writeCfg(repo, `secret_scan_cmd = ["/bin/sh", "-c", "echo SCAN_SENTINEL; exit 9"]`+"\n")
		out.Reset()
		errBuf.Reset()
		code = run(context.Background(), []string{"pre-review", "--config", scanCfg, "--dir", repo}, &out, &errBuf)
		if code != contract.ExitRefusal {
			t.Fatalf("secret scan fail: code=%d stdout=%s", code, out.String())
		}
		var sref mcpserver.PreReviewOutput
		if err := json.Unmarshal(out.Bytes(), &sref); err != nil || sref.RefusalCode != contract.RefusalSecretScanFailed || strings.Contains(out.String(), "SCAN_SENTINEL") || strings.Contains(errBuf.String(), "SCAN_SENTINEL") {
			t.Fatalf("secret scan output: %+v err=%v stdout=%s stderr=%s", sref, err, out.String(), errBuf.String())
		}
	}

	// End-to-end MCP call via executePreReview.
	cfg, err := config.LoadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	prof, err := prompt.DefaultProfile()
	if err != nil {
		t.Fatal(err)
	}
	srvMCP, err := mcpserver.New(mcpserver.Options{AllowedReviewers: []string{"fast"}}, mcpserver.Deps{
		Verify: func(context.Context, mcpserver.VerifyInput) (*contract.ReviewResult, error) {
			return &contract.ReviewResult{OK: true}, nil
		},
		Review: func(context.Context, mcpserver.ReviewInput) (*contract.ReviewResult, error) {
			return &contract.ReviewResult{OK: true}, nil
		},
		Status: func(context.Context, mcpserver.StatusInput) (*mcpserver.StatusOutput, error) {
			return &mcpserver.StatusOutput{}, nil
		},
		PreReview: func(callCtx context.Context, req mcpserver.PreReviewInput) (*mcpserver.PreReviewOutput, error) {
			return executePreReview(callCtx, cfg, prof, req)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	st, ct := mcp.NewInMemoryTransports()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srvMCP.Run(ctx, st) }()
	client := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "1.0.0"}, nil)
	session, err := client.Connect(ctx, ct, nil)
	if err != nil {
		cancel()
		<-done
		t.Fatalf("client.Connect: %v", err)
	}
	defer func() {
		_ = session.Close()
		cancel()
		<-done
	}()
	mcpRes, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name:      "pre_review",
		Arguments: map[string]any{"workdir": repo},
	})
	if err != nil || mcpRes.IsError || mcpRes.Meta[mcpserver.OutcomeMetaKey] != string(contract.OutcomeOK) {
		t.Fatalf("MCP pre_review failed: err=%v res=%+v", err, mcpRes)
	}
	rawSC, err := json.Marshal(mcpRes.StructuredContent)
	if err != nil || !strings.Contains(string(rawSC), `"ok":true`) || !strings.Contains(string(rawSC), `"candidate.diff"`) {
		t.Fatalf("unexpected MCP structured content: %s err=%v", rawSC, err)
	}
}

func TestCollectConfiguredSecrets(t *testing.T) {
	t.Setenv("TEST_CS_SINGLE", "a")
	t.Setenv("TEST_CS_LOOP_REAL", "loopback-only-secret-99")
	t.Setenv("TEST_CS_SHARED", "shared-secret")
	t.Setenv("TEST_CS_DUMMY", "dummy")
	t.Setenv("TEST_CS_REP", "aaaaaaaa")
	t.Setenv("TEST_CS_HTTPS_LOOP", "https-loop-secret")
	t.Setenv("TEST_CS_EMPTY_URL", "cli-secret")
	t.Setenv("TEST_CS_GH", "gh-key-secret")
	t.Setenv("TEST_CS_FJ", "fj-tok-secret")
	t.Setenv("TEST_CS_WH", "wh-hmac-secret")

	cfg := &config.Config{
		Forge: config.ForgeConfig{
			GitHub:  config.GitHubConfig{PrivateKeyEnv: "TEST_CS_GH"},
			Forgejo: config.ForgejoConfig{TokenEnv: "TEST_CS_FJ"},
		},
		Triggers: config.TriggersConfig{WebhookSecretEnv: "TEST_CS_WH"},
		Classifier: config.ClassifierConfig{
			Primary:  config.ClassifierBackendConfig{URL: "http://127.0.0.1:8080", APIKeyEnv: "TEST_CS_LOOP_REAL"},
			Failover: config.ClassifierBackendConfig{URL: "http://localhost:8081", APIKeyEnv: "TEST_CS_REP"},
		},
		Reviewers: map[string]config.ReviewerConfig{
			"loop-single": {BaseURL: "http://localhost:11434", APIKeyEnv: "TEST_CS_SINGLE"},
			"loop-share":  {BaseURL: "http://[::1]:11434", APIKeyEnv: "TEST_CS_SHARED"},
			"remote":      {BaseURL: "https://api.example.test", APIKeyEnv: "TEST_CS_DUMMY"},
			"remote-sh":   {BaseURL: "https://api2.example.test", APIKeyEnv: "TEST_CS_SHARED"},
			"https-loop":  {BaseURL: "https://127.0.0.1:8443", APIKeyEnv: "TEST_CS_HTTPS_LOOP"},
			"cli-empty":   {BaseURL: "", APIKeyEnv: "TEST_CS_EMPTY_URL"},
		},
	}

	got := collectConfiguredSecrets(cfg)
	set := make(map[string]int, len(got))
	for _, s := range got {
		set[s]++
	}
	wantAll := []string{"a", "loopback-only-secret-99", "shared-secret", "dummy", "aaaaaaaa", "https-loop-secret", "cli-secret", "gh-key-secret", "fj-tok-secret", "wh-hmac-secret"}
	for _, want := range wantAll {
		if set[want] != 1 {
			t.Fatalf("expected secret %q exactly once, got count=%d in %v", want, set[want], got)
		}
	}
	if len(got) != len(wantAll) {
		t.Fatalf("got %d secrets (%v), want %d", len(got), got, len(wantAll))
	}
}

func TestCLISecretRedactionPreReviewAndReview(t *testing.T) {
	const loopSecret = "loopback-only-secret-99"
	const shortSecret = "tok99"
	t.Setenv("TEST_CLI_LOOP_SECRET", loopSecret)
	t.Setenv("TEST_CLI_SHORT_SECRET", shortSecret)

	// (a) CLI pre-review success path redacts loopback-only and short secrets in model, verdict_basis, and filename.
	repo := t.TempDir()
	gitCmd := func(args ...string) {
		t.Helper()
		c := exec.Command("git", append([]string{"-c", "user.name=test", "-c", "user.email=test@example.test", "-c", "core.hooksPath=" + os.DevNull, "-c", "commit.gpgsign=false"}, args...)...)
		c.Dir = repo
		if b, err := c.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v: %s", args, err, b)
		}
	}
	gitCmd("init", "--quiet", "--initial-branch=main")
	leakedName := "file-" + loopSecret + "-" + shortSecret + ".go"
	if err := os.WriteFile(filepath.Join(repo, leakedName), []byte("package app\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	gitCmd("add", leakedName)
	gitCmd("commit", "--quiet", "-m", "init")
	if err := os.WriteFile(filepath.Join(repo, leakedName), []byte("package app // changed\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	var turn atomic.Int32
	var forceError atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if forceError.Load() {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"error":{"message":"boom ` + loopSecret + ` ` + shortSecret + `"}}`))
			return
		}
		if turn.Add(1)%2 == 1 {
			_, _ = w.Write([]byte(`{"model":"m-` + loopSecret + `","choices":[{"finish_reason":"tool_calls","message":{"role":"assistant","tool_calls":[{"id":"t1","type":"function","function":{"name":"read","arguments":"{\"path\":\"candidate.diff\"}"}}]}}]}`))
			return
		}
		_, _ = w.Write([]byte(`{"model":"m-` + loopSecret + `","choices":[{"finish_reason":"stop","message":{"role":"assistant","content":"{\"verdict\":\"APPROVE\",\"verdict_basis\":\"saw ` + loopSecret + ` and ` + shortSecret + `\"}"}}]}`))
	}))
	defer srv.Close()

	cfgPath := filepath.Join(t.TempDir(), "config.toml")
	cfgBody := fmt.Sprintf(`[forge.github]
enabled = false

[forge.forgejo]
enabled = false

[reviewers.fast]
kind = "direct"
api_family = "openai"
base_url = %q
model = "gpt-test"
api_key_env = "TEST_CLI_LOOP_SECRET"

[reviewers.backup]
kind = "direct"
api_family = "openai"
base_url = %q
model = "gpt-test"
api_key_env = "TEST_CLI_SHORT_SECRET"

[routing]
tier_ordinary_chain = ["fast"]

[pre_review]
allowed_roots = [%q]
`, srv.URL, srv.URL, repo)
	if err := os.WriteFile(cfgPath, []byte(cfgBody), 0o600); err != nil {
		t.Fatal(err)
	}

	assertClean := func(label, raw string) {
		t.Helper()
		for _, secret := range []string{loopSecret, shortSecret} {
			if strings.Contains(raw, secret) {
				t.Fatalf("%s leaked %q: %s", label, secret, raw)
			}
		}
		if !strings.Contains(raw, "[redacted]") {
			t.Fatalf("%s missing [redacted]: %s", label, raw)
		}
	}

	var out, errBuf bytes.Buffer
	if code := run(context.Background(), []string{"pre-review", "--config", cfgPath, "--dir", repo}, &out, &errBuf); code != contract.ExitOK {
		t.Fatalf("pre-review success code=%d stdout=%s stderr=%s", code, out.String(), errBuf.String())
	}
	assertClean("pre-review success stdout", out.String())

	// (b) CLI pre-review error path redacts secrets from RefusalDetail.
	forceError.Store(true)
	out.Reset()
	errBuf.Reset()
	if code := run(context.Background(), []string{"pre-review", "--config", cfgPath, "--dir", repo}, &out, &errBuf); code != contract.ExitRefusal {
		t.Fatalf("pre-review error code=%d stdout=%s stderr=%s", code, out.String(), errBuf.String())
	}
	assertClean("pre-review error stdout", out.String())

	// (c) CLI review error path redacts secrets from stdout and stderr.
	fjSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"message":"forge fail ` + loopSecret + ` ` + shortSecret + `"}`))
	}))
	defer fjSrv.Close()
	t.Setenv("TEST_CLI_FJ_TOKEN", loopSecret)
	revCfgPath := filepath.Join(t.TempDir(), "rev.toml")
	revCfgBody := fmt.Sprintf(`[forge.github]
enabled = false

[forge.forgejo]
enabled = true
base_url = %q
identity = "my-reviewer"
token_env = "TEST_CLI_FJ_TOKEN"

[reviewers.fast]
kind = "direct"
api_family = "openai"
base_url = %q
model = "gpt-test"
api_key_env = "TEST_CLI_SHORT_SECRET"

[routing]
tier_ordinary_chain = ["fast"]
`, fjSrv.URL, srv.URL)
	if err := os.WriteFile(revCfgPath, []byte(revCfgBody), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if code := run(context.Background(), []string{"review", "--config", revCfgPath, "--forge", "forgejo", "--repository", "example-org/example-repo", "--pull-request", "1"}, &out, &errBuf); code != contract.ExitRefusal {
		t.Fatalf("review error code=%d stdout=%s stderr=%s", code, out.String(), errBuf.String())
	}
	for _, secret := range []string{loopSecret, shortSecret} {
		if strings.Contains(out.String(), secret) || strings.Contains(errBuf.String(), secret) {
			t.Fatalf("review error leaked %q: stdout=%s stderr=%s", secret, out.String(), errBuf.String())
		}
	}
}
