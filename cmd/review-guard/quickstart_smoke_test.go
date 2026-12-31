package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json/v2"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mikomiel/review-guard/internal/contract"
	"github.com/mikomiel/review-guard/internal/initapp"
	"github.com/mikomiel/review-guard/internal/verdict"
)

const smokeBinaryTimeout = 30 * time.Second

func resolveSmokeBinary(t *testing.T) string {
	t.Helper()
	bin := os.Getenv("REVIEW_GUARD_SMOKE_BIN")
	if bin == "" {
		return ""
	}
	info, err := os.Lstat(bin)
	if err != nil {
		t.Fatalf("lstat REVIEW_GUARD_SMOKE_BIN %q: %v", bin, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		t.Fatalf("REVIEW_GUARD_SMOKE_BIN %q must not be a symlink", bin)
	}
	if !info.Mode().IsRegular() {
		t.Fatalf("REVIEW_GUARD_SMOKE_BIN %q must be a regular file", bin)
	}
	abs, err := filepath.Abs(bin)
	if err != nil {
		t.Fatalf("resolve REVIEW_GUARD_SMOKE_BIN %q: %v", bin, err)
	}
	return abs
}

func runSmokeCLI(t *testing.T, smokeBin string, args []string, stdout, stderr *bytes.Buffer) int {
	t.Helper()
	if smokeBin == "" {
		return run(context.Background(), args, stdout, stderr)
	}
	ctx, cancel := context.WithTimeout(context.Background(), smokeBinaryTimeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, smokeBin, args...)
	cmd.Env = os.Environ()
	cmd.Stdin = nil
	cmd.WaitDelay = 5 * time.Second
	cmd.Stdout = stdout
	cmd.Stderr = stderr

	err := cmd.Run()
	if err == nil {
		return 0
	}
	if exitErr, ok := errors.AsType[*exec.ExitError](err); ok {
		return exitErr.ExitCode()
	}
	t.Fatalf("exec REVIEW_GUARD_SMOKE_BIN %q %v failed: %v (stderr=%q)", smokeBin, args, err, stderr.String())
	return -1
}

func TestQuickstartLoopbackSmoke(t *testing.T) {
	smokeBin := resolveSmokeBinary(t)
	const (
		repo           = "example-org/example-repo"
		prNumber       = 7
		baseSHA        = "1111111111111111111111111111111111111111"
		headSHA        = "2222222222222222222222222222222222222222"
		botIdentity    = "my-reviewer[bot]"
		apiKeyEnv      = "REVIEW_GUARD_SMOKE_OPENAI_KEY"
		secretTitle    = "SECRET-TITLE-SENTINEL"
		secretBody     = "SECRET-BODY-SENTINEL"
		secretDiffText = "SECRET-DIFF-SENTINEL"
		secretVerdict  = "SECRET-VERDICT-SENTINEL"
	)

	installToken := "test-smoke-install-" + "tok-01"
	openAIKey := "test-smoke-openai-" + "key-01"
	t.Setenv(apiKeyEnv, openAIKey)

	// 1. init-app (json and manifest formats).
	var stdout, stderr bytes.Buffer
	if code := runSmokeCLI(t, smokeBin, []string{"init-app", "--name", "smoke-reviewer", "--url", "https://example.test/smoke"}, &stdout, &stderr); code != 0 {
		t.Fatalf("init-app json exit = %d, stderr = %q", code, stderr.String())
	}
	var initOut initAppOutput
	if err := json.Unmarshal(stdout.Bytes(), &initOut); err != nil {
		t.Fatalf("unmarshal init-app json: %v", err)
	}
	if !initOut.OK || initOut.Schema != contract.SchemaVersion || initOut.Manifest.Name != "smoke-reviewer" || initOut.Instructions == "" {
		t.Fatalf("unexpected init-app output: %+v", initOut)
	}
	if initOut.Manifest.HookAttributes.Active || len(initOut.Manifest.DefaultEvents) != 0 {
		t.Fatalf("expected webhooks off by default: %+v", initOut.Manifest)
	}

	stdout.Reset()
	stderr.Reset()
	if code := runSmokeCLI(t, smokeBin, []string{"init-app", "--name", "smoke-reviewer", "--format", "manifest"}, &stdout, &stderr); code != 0 {
		t.Fatalf("init-app manifest exit = %d, stderr = %q", code, stderr.String())
	}
	var manifestOut initapp.Manifest
	if err := json.Unmarshal(stdout.Bytes(), &manifestOut); err != nil {
		t.Fatalf("unmarshal init-app manifest: %v", err)
	}
	if manifestOut.DefaultPermissions["contents"] != "read" || manifestOut.DefaultPermissions["pull_requests"] != "write" {
		t.Fatalf("unexpected manifest permissions: %+v", manifestOut.DefaultPermissions)
	}

	// 2. config init --output <temp>.
	dir := t.TempDir()
	starterPath := filepath.Join(dir, "starter.toml")
	stdout.Reset()
	stderr.Reset()
	if code := runSmokeCLI(t, smokeBin, []string{"config", "init", "--output", starterPath}, &stdout, &stderr); code != 0 {
		t.Fatalf("config init exit = %d, stderr = %q", code, stderr.String())
	}
	if _, err := os.Stat(starterPath); err != nil {
		t.Fatalf("starter config missing: %v", err)
	}

	// Generate runtime RSA key and write it with 0600 permissions.
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(rsaKey)
	if err != nil {
		t.Fatalf("marshal pkcs8: %v", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})
	keyPath := filepath.Join(dir, "app-key.pem")
	if err := os.WriteFile(keyPath, pemBytes, 0o600); err != nil {
		t.Fatalf("write key file: %v", err)
	}

	tarballBytes := buildSmokeTarball(t, map[string]string{
		"repo/app.go": "package app\n\nfunc Hello() string { return \"" + secretDiffText + "\" }\n",
	})
	sampleDiff := fmt.Sprintf("diff --git a/app.go b/app.go\n--- /dev/null\n+++ b/app.go\n@@ -0,0 +1,3 @@\n+package app\n+\n+func Hello() string { return %q }\n", secretDiffText)

	type postedReviewPayload struct {
		CommitID string `json:"commit_id"`
		Event    string `json:"event"`
		Body     string `json:"body"`
	}
	var prAuthor atomic.Pointer[string]
	defaultAuthor := "contributor"
	prAuthor.Store(&defaultAuthor)
	var postedReview atomic.Pointer[postedReviewPayload]

	ghSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeResp := func(status int, v any) {
			data, _ := json.Marshal(v, json.Deterministic(true))
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_, _ = w.Write(data)
		}
		switch r.URL.Path {
		case "/app":
			writeResp(http.StatusOK, map[string]any{
				"id":   123,
				"slug": "my-reviewer",
				"permissions": map[string]string{
					"checks":        "read",
					"contents":      "read",
					"issues":        "write",
					"metadata":      "read",
					"pull_requests": "write",
				},
			})
		case "/app/installations/456/access_tokens":
			var req struct {
				Permissions map[string]string `json:"permissions"`
			}
			_ = json.UnmarshalRead(r.Body, &req)
			writeResp(http.StatusCreated, map[string]any{
				"token":       installToken,
				"expires_at":  time.Now().Add(time.Hour).Format(time.RFC3339),
				"permissions": req.Permissions,
			})
		case "/rate_limit":
			writeResp(http.StatusOK, map[string]any{
				"resources": map[string]any{
					"core":    map[string]any{"limit": 5000, "remaining": 4990, "reset": time.Now().Add(time.Hour).Unix()},
					"graphql": map[string]any{"limit": 5000, "remaining": 4995, "reset": time.Now().Add(time.Hour).Unix()},
				},
			})
		case fmt.Sprintf("/repos/%s/pulls/%d", repo, prNumber):
			writeResp(http.StatusOK, map[string]any{
				"number": prNumber,
				"state":  "open",
				"title":  secretTitle,
				"body":   secretBody,
				"user":   map[string]string{"login": *prAuthor.Load()},
				"base":   map[string]any{"ref": "main", "sha": baseSHA, "repo": map[string]string{"full_name": repo}},
				"head":   map[string]any{"ref": "topic", "sha": headSHA, "repo": map[string]string{"full_name": repo}},
			})
		case fmt.Sprintf("/repos/%s/issues/%d/comments", repo, prNumber):
			writeResp(http.StatusOK, []any{})
		case fmt.Sprintf("/repos/%s/pulls/%d/reviews", repo, prNumber):
			if r.Method == http.MethodGet {
				writeResp(http.StatusOK, []any{})
				return
			}
			if r.Method == http.MethodPost {
				var payload postedReviewPayload
				if err := json.UnmarshalRead(r.Body, &payload); err != nil {
					t.Errorf("decode posted review: %v", err)
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				postedReview.Store(&payload)
				writeResp(http.StatusOK, map[string]any{
					"id":       901,
					"html_url": "https://github.com/" + repo + "/pull/7#pullrequestreview-901",
					"state":    "APPROVED",
				})
				return
			}
			w.WriteHeader(http.StatusMethodNotAllowed)
		case fmt.Sprintf("/repos/%s/compare/%s...%s", repo, baseSHA, headSHA):
			if r.Header.Get("Accept") == "application/vnd.github.diff" {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(sampleDiff))
				return
			}
			writeResp(http.StatusOK, map[string]any{
				"status":            "ahead",
				"total_commits":     1,
				"base_commit":       map[string]string{"sha": baseSHA},
				"merge_base_commit": map[string]string{"sha": baseSHA},
				"commits":           []map[string]string{{"sha": headSHA}},
				"files":             []map[string]string{{"filename": "app.go"}},
			})
		case fmt.Sprintf("/repos/%s/tarball/%s", repo, headSHA):
			w.Header().Set("Content-Type", "application/gzip")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(tarballBytes)
		default:
			t.Errorf("unexpected github request: %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer ghSrv.Close()

	var llmTurn atomic.Int32
	openAISrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" {
			t.Errorf("unexpected openai path: %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if got := r.Header.Get("Authorization"); got != "Bearer "+openAIKey {
			t.Errorf("unexpected Authorization header")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var reqBody struct {
			Messages []struct {
				Role       string `json:"role"`
				ToolCallID string `json:"tool_call_id"`
				Content    string `json:"content"`
			} `json:"messages"`
		}
		if err := json.UnmarshalRead(r.Body, &reqBody); err != nil {
			t.Errorf("decode openai request: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch llmTurn.Add(1) {
		case 1:
			_, _ = w.Write([]byte(`{
				"model": "gpt-smoke-2026",
				"choices": [{
					"message": {
						"role": "assistant",
						"tool_calls": [{
							"id": "call_read_1",
							"type": "function",
							"function": {"name": "read", "arguments": "{\"path\":\"repository/app.go\"}"}
						}, {
							"id": "call_read_diff",
							"type": "function",
							"function": {"name": "read", "arguments": "{\"path\":\"candidate.diff\"}"}
						}]
					}
				}],
				"usage": {"prompt_tokens": 80, "completion_tokens": 20}
			}`))
		case 2:
			foundRead := false
			for _, m := range reqBody.Messages {
				if m.Role == "tool" && m.ToolCallID == "call_read_1" && strings.Contains(m.Content, "package app") {
					foundRead = true
				}
			}
			if !foundRead {
				t.Errorf("turn 2 missing read tool result for app.go")
			}
			respText := fmt.Sprintf(`{"verdict":"APPROVE","verdict_basis":%q}`, secretVerdict)
			payload, _ := json.Marshal(map[string]any{
				"model": "gpt-smoke-2026",
				"choices": []map[string]any{{
					"message": map[string]any{
						"role":    "assistant",
						"content": respText,
					},
				}},
				"usage": map[string]int{"prompt_tokens": 110, "completion_tokens": 25},
			})
			_, _ = w.Write(payload)
		default:
			t.Errorf("unexpected extra llm turn")
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer openAISrv.Close()

	// 3. Write loopback TOML config referencing the 0600 RSA key file.
	cfgPath := filepath.Join(dir, "review-guard.toml")
	cfgTOML := fmt.Sprintf(`
[forge.github]
enabled = true
app_id = 123
installation_id = 456
identity = %q
private_key_file = %q
api_base_url = %q
git_remote_base = %q

[reviewers.primary]
kind = "direct"
api_family = "openai"
base_url = %q
model = "gpt-smoke-2026"
api_key_env = %q

[routing]
default_reviewer = "primary"
`, botIdentity, keyPath, ghSrv.URL, ghSrv.URL, openAISrv.URL, apiKeyEnv)
	if err := os.WriteFile(cfgPath, []byte(cfgTOML), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	secrets := []string{installToken, openAIKey, string(pkcs8)}

	// 4. doctor --config ... --probe.
	stdout.Reset()
	stderr.Reset()
	if code := runSmokeCLI(t, smokeBin, []string{"doctor", "--config", cfgPath, "--probe"}, &stdout, &stderr); code != 0 {
		t.Fatalf("doctor --probe exit = %d, stdout = %q, stderr = %q", code, stdout.String(), stderr.String())
	}
	var doc doctorReport
	if err := json.Unmarshal(stdout.Bytes(), &doc); err != nil {
		t.Fatalf("unmarshal doctor JSON: %v", err)
	}
	if !doc.OK || !doc.ConfigValid || !doc.GitHubEnabled || doc.KeySource != "file" || doc.KeyEnvSet != nil {
		t.Fatalf("unexpected doctor report: %+v", doc)
	}
	if !doc.GitAvailable || doc.GitVersion == "" {
		t.Fatalf("expected git available in doctor report: %+v", doc)
	}
	if doc.Probe == nil || doc.Probe.Identity != botIdentity {
		t.Fatalf("unexpected probe result: %+v", doc.Probe)
	}
	if !doc.Reviewers["primary"].APIKeyEnvSet || doc.Reviewers["primary"].Kind != "direct" {
		t.Fatalf("unexpected reviewer status: %+v", doc.Reviewers)
	}
	for _, s := range secrets {
		if strings.Contains(stdout.String(), s) || strings.Contains(stderr.String(), s) {
			t.Fatalf("doctor output leaked secret material")
		}
	}

	// 5. verify happy path and IDENTITY_IS_AUTHOR refusal.
	stdout.Reset()
	stderr.Reset()
	if code := runSmokeCLI(t, smokeBin, []string{"verify", "--config", cfgPath, "--repository", repo, "--pull-request", "7"}, &stdout, &stderr); code != 0 {
		t.Fatalf("verify happy exit = %d, stdout = %q, stderr = %q", code, stdout.String(), stderr.String())
	}

	selfAuthor := botIdentity
	prAuthor.Store(&selfAuthor)
	stdout.Reset()
	stderr.Reset()
	if code := runSmokeCLI(t, smokeBin, []string{"verify", "--config", cfgPath, "--repository", repo, "--pull-request", "7"}, &stdout, &stderr); code != contract.ExitRefusal {
		t.Fatalf("verify self-author exit = %d, want 2 (stdout=%q stderr=%q)", code, stdout.String(), stderr.String())
	}
	var selfRes contract.ReviewResult
	if err := json.Unmarshal(stdout.Bytes(), &selfRes); err != nil {
		t.Fatalf("unmarshal self verify JSON: %v", err)
	}
	if selfRes.OK || selfRes.RefusalCode != contract.RefusalIdentityIsAuthor {
		t.Fatalf("expected IDENTITY_IS_AUTHOR refusal, got %+v", selfRes)
	}
	prAuthor.Store(&defaultAuthor)

	// 6. review --post review end-to-end.
	stdout.Reset()
	stderr.Reset()
	if code := runSmokeCLI(t, smokeBin, []string{"review", "--config", cfgPath, "--repository", repo, "--pull-request", "7", "--post", "review"}, &stdout, &stderr); code != 0 {
		t.Fatalf("review exit = %d, stdout = %q, stderr = %q", code, stdout.String(), stderr.String())
	}
	var revRes contract.ReviewResult
	if err := json.Unmarshal(stdout.Bytes(), &revRes); err != nil {
		t.Fatalf("unmarshal review JSON: %v", err)
	}
	reEncoded, err := contract.MarshalDeterministicJSON(revRes)
	if err != nil {
		t.Fatalf("re-encode review JSON: %v", err)
	}
	if strings.TrimSpace(stdout.String()) != string(reEncoded) {
		t.Fatalf("review stdout JSON not deterministic:\ngot:  %s\nwant: %s", stdout.String(), reEncoded)
	}
	if !revRes.OK || revRes.Posted == nil || revRes.Posted.Event != "APPROVED" {
		t.Fatalf("unexpected review result: %+v", revRes)
	}
	if revRes.Verdict == nil || len(revRes.Verdict.FilesRead) != 2 || revRes.Verdict.FilesRead[0].Path != "candidate.diff" || revRes.Verdict.FilesRead[1].Path != "repository/app.go" {
		t.Fatalf("expected files_read candidate.diff and repository/app.go, got %+v", revRes.Verdict)
	}

	posted := postedReview.Load()
	if posted == nil {
		t.Fatal("expected posted review on fake GitHub")
	}
	if posted.CommitID != headSHA || posted.Event != "APPROVE" {
		t.Fatalf("unexpected posted review metadata: %+v", *posted)
	}
	lines := strings.Split(posted.Body, "\n")
	wantLine1 := verdict.DefaultMarkerPrefix + headSHA + " -->"
	wantLine2 := verdict.DefaultBaseMarkerPrefix + baseSHA + " -->"
	if len(lines) < 3 || lines[0] != wantLine1 || lines[1] != wantLine2 || lines[len(lines)-1] != "Reviewed-Head: "+headSHA {
		t.Fatalf("posted review body framing mismatch:\n%s", posted.Body)
	}

	// Verify stderr contains only content-free review_step JSON lines.
	stderrText := strings.TrimSpace(stderr.String())
	if stderrText == "" {
		t.Fatal("expected review_step telemetry lines on stderr")
	}
	for _, line := range strings.Split(stderrText, "\n") {
		var entry map[string]any
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatalf("non-JSON stderr line %q: %v", line, err)
		}
		if entry["event"] != "review_step" {
			t.Fatalf("unexpected stderr event in %q", line)
		}
	}
	for _, forbidden := range append([]string{secretTitle, secretBody, secretDiffText, secretVerdict}, secrets...) {
		if strings.Contains(stderr.String(), forbidden) {
			t.Fatalf("stderr leaked forbidden content")
		}
	}
}

func TestReviewForkReviewerRefused(t *testing.T) {
	smokeBin := resolveSmokeBinary(t)
	const (
		repo        = "example-org/example-repo"
		forkRepo    = "fork-user/example-repo"
		prNumber    = 9
		baseSHA     = "1111111111111111111111111111111111111111"
		headSHA     = "2222222222222222222222222222222222222222"
		botIdentity = "my-reviewer[bot]"
		apiKeyEnv   = "REVIEW_GUARD_FORK_TEST_OPENAI_KEY"
	)

	installToken := "test-fork-install-" + "tok-01"
	openAIKey := "test-fork-openai-" + "key-01"
	t.Setenv(apiKeyEnv, openAIKey)

	dir := t.TempDir()
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(rsaKey)
	if err != nil {
		t.Fatalf("marshal pkcs8: %v", err)
	}
	keyPath := filepath.Join(dir, "fork-app-key.pem")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}), 0o600); err != nil {
		t.Fatalf("write key file: %v", err)
	}

	tarballBytes := buildSmokeTarball(t, map[string]string{
		"repo/app.go": "package app\n\nfunc Fork() int { return 1 }\n",
	})
	sampleDiff := "diff --git a/app.go b/app.go\n--- /dev/null\n+++ b/app.go\n@@ -0,0 +1,3 @@\n+package app\n+\n+func Fork() int { return 1 }\n"

	ghSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeResp := func(status int, v any) {
			data, _ := json.Marshal(v, json.Deterministic(true))
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_, _ = w.Write(data)
		}
		switch r.URL.Path {
		case "/app":
			writeResp(http.StatusOK, map[string]any{
				"id":   123,
				"slug": "my-reviewer",
				"permissions": map[string]string{
					"checks":        "read",
					"contents":      "read",
					"issues":        "write",
					"metadata":      "read",
					"pull_requests": "write",
				},
			})
		case "/app/installations/456/access_tokens":
			var req struct {
				Permissions map[string]string `json:"permissions"`
			}
			_ = json.UnmarshalRead(r.Body, &req)
			writeResp(http.StatusCreated, map[string]any{
				"token":       installToken,
				"expires_at":  time.Now().Add(time.Hour).Format(time.RFC3339),
				"permissions": req.Permissions,
			})
		case fmt.Sprintf("/repos/%s/pulls/%d", repo, prNumber):
			writeResp(http.StatusOK, map[string]any{
				"number": prNumber,
				"state":  "open",
				"title":  "Fork PR",
				"body":   "Fork PR body",
				"user":   map[string]string{"login": "contributor"},
				"base":   map[string]any{"ref": "main", "sha": baseSHA, "repo": map[string]any{"full_name": repo, "fork": false}},
				"head":   map[string]any{"ref": "topic", "sha": headSHA, "repo": map[string]any{"full_name": forkRepo, "fork": true}},
			})
		case fmt.Sprintf("/repos/%s/pulls/%d/reviews", repo, prNumber):
			writeResp(http.StatusOK, []any{})
		case fmt.Sprintf("/repos/%s/compare/%s...%s", repo, baseSHA, headSHA):
			if r.Header.Get("Accept") == "application/vnd.github.diff" {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(sampleDiff))
				return
			}
			writeResp(http.StatusOK, map[string]any{
				"status":            "ahead",
				"total_commits":     1,
				"base_commit":       map[string]string{"sha": baseSHA},
				"merge_base_commit": map[string]string{"sha": baseSHA},
				"commits":           []map[string]string{{"sha": headSHA}},
				"files":             []map[string]string{{"filename": "app.go"}},
			})
		case fmt.Sprintf("/repos/%s/tarball/%s", repo, headSHA):
			w.Header().Set("Content-Type", "application/gzip")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(tarballBytes)
		default:
			t.Errorf("unexpected github request: %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer ghSrv.Close()

	var llmCalls atomic.Int32
	openAISrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		llmCalls.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer openAISrv.Close()

	cfgPath := filepath.Join(dir, "fork.toml")
	cfgTOML := fmt.Sprintf(`
[forge.github]
enabled = true
app_id = 123
installation_id = 456
identity = %q
private_key_file = %q
api_base_url = %q
git_remote_base = %q

[policy]
allow_fork_reviews = true
fork_allowed_reviewers = ["primary"]

[reviewers.primary]
kind = "direct"
api_family = "openai"
base_url = %q
model = "gpt-primary"
api_key_env = %q

[reviewers.secondary]
kind = "direct"
api_family = "openai"
base_url = %q
model = "gpt-secondary"
api_key_env = %q

[routing]
default_reviewer = "primary"
`, botIdentity, keyPath, ghSrv.URL, ghSrv.URL, openAISrv.URL, apiKeyEnv, openAISrv.URL, apiKeyEnv)
	if err := os.WriteFile(cfgPath, []byte(cfgTOML), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	var stdout, stderr bytes.Buffer
	code := runSmokeCLI(t, smokeBin, []string{
		"review",
		"--config", cfgPath,
		"--repository", repo,
		"--pull-request", fmt.Sprintf("%d", prNumber),
		"--reviewer", "secondary",
	}, &stdout, &stderr)
	if code != contract.ExitRefusal {
		t.Fatalf("exit code = %d, want %d (stdout=%q stderr=%q)", code, contract.ExitRefusal, stdout.String(), stderr.String())
	}
	var res contract.ReviewResult
	if err := json.Unmarshal(stdout.Bytes(), &res); err != nil {
		t.Fatalf("unmarshal stdout JSON: %v", err)
	}
	if res.OK || res.RefusalCode != contract.RefusalForkReviewerRefused {
		t.Fatalf("got OK=%v RefusalCode=%q, want false/%q", res.OK, res.RefusalCode, contract.RefusalForkReviewerRefused)
	}
	if got := llmCalls.Load(); got != 0 {
		t.Fatalf("expected OpenAI backend not called, got %d calls", got)
	}
}

func TestReviewTieredFallback(t *testing.T) {
	smokeBin := resolveSmokeBinary(t)
	const (
		repo        = "example-org/example-repo"
		prNumber    = 11
		baseSHA     = "1111111111111111111111111111111111111111"
		headSHA     = "2222222222222222222222222222222222222222"
		botIdentity = "my-reviewer[bot]"
		primaryEnv  = "REVIEW_GUARD_TIER_PRIMARY_KEY"
		secondEnv   = "REVIEW_GUARD_TIER_SECOND_KEY"
	)

	installToken := "test-tier-install-" + "tok-01"
	primaryKey := "test-tier-primary-" + "key-01"
	secondKey := "test-tier-second-" + "key-02"
	t.Setenv(primaryEnv, primaryKey)
	t.Setenv(secondEnv, secondKey)

	dir := t.TempDir()
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(rsaKey)
	if err != nil {
		t.Fatalf("marshal pkcs8: %v", err)
	}
	keyPath := filepath.Join(dir, "tier-app-key.pem")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}), 0o600); err != nil {
		t.Fatalf("write key file: %v", err)
	}

	tarballBytes := buildSmokeTarball(t, map[string]string{
		"repo/app.go": "package app\n\nfunc Value() int { return 42 }\n",
	})
	sampleDiff := "diff --git a/app.go b/app.go\n--- /dev/null\n+++ b/app.go\n@@ -0,0 +1,3 @@\n+package app\n+\n+func Value() int { return 42 }\n"

	ghSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeResp := func(status int, v any) {
			data, _ := json.Marshal(v, json.Deterministic(true))
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_, _ = w.Write(data)
		}
		switch r.URL.Path {
		case "/app":
			writeResp(http.StatusOK, map[string]any{
				"id":   123,
				"slug": "my-reviewer",
				"permissions": map[string]string{
					"checks":        "read",
					"contents":      "read",
					"issues":        "write",
					"metadata":      "read",
					"pull_requests": "write",
				},
			})
		case "/app/installations/456/access_tokens":
			var req struct {
				Permissions map[string]string `json:"permissions"`
			}
			_ = json.UnmarshalRead(r.Body, &req)
			writeResp(http.StatusCreated, map[string]any{
				"token":       installToken,
				"expires_at":  time.Now().Add(time.Hour).Format(time.RFC3339),
				"permissions": req.Permissions,
			})
		case fmt.Sprintf("/repos/%s/pulls/%d", repo, prNumber):
			writeResp(http.StatusOK, map[string]any{
				"number": prNumber,
				"state":  "open",
				"title":  "Fallback test PR",
				"body":   "Exercises primary to secondary fallback",
				"user":   map[string]string{"login": "contributor"},
				"base":   map[string]any{"ref": "main", "sha": baseSHA, "repo": map[string]string{"full_name": repo}},
				"head":   map[string]any{"ref": "topic", "sha": headSHA, "repo": map[string]string{"full_name": repo}},
			})
		case fmt.Sprintf("/repos/%s/issues/%d/comments", repo, prNumber):
			writeResp(http.StatusOK, []any{})
		case fmt.Sprintf("/repos/%s/pulls/%d/reviews", repo, prNumber):
			if r.Method == http.MethodGet {
				writeResp(http.StatusOK, []any{})
				return
			}
			if r.Method == http.MethodPost {
				writeResp(http.StatusOK, map[string]any{
					"id":       902,
					"html_url": "https://github.com/" + repo + "/pull/11#pullrequestreview-902",
					"state":    "APPROVED",
				})
				return
			}
			w.WriteHeader(http.StatusMethodNotAllowed)
		case fmt.Sprintf("/repos/%s/compare/%s...%s", repo, baseSHA, headSHA):
			if r.Header.Get("Accept") == "application/vnd.github.diff" {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(sampleDiff))
				return
			}
			writeResp(http.StatusOK, map[string]any{
				"status":            "ahead",
				"total_commits":     1,
				"base_commit":       map[string]string{"sha": baseSHA},
				"merge_base_commit": map[string]string{"sha": baseSHA},
				"commits":           []map[string]string{{"sha": headSHA}},
				"files":             []map[string]string{{"filename": "app.go"}},
			})
		case fmt.Sprintf("/repos/%s/tarball/%s", repo, headSHA):
			w.Header().Set("Content-Type", "application/gzip")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(tarballBytes)
		default:
			t.Errorf("unexpected github request: %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer ghSrv.Close()

	var primaryCalls atomic.Int32
	primarySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		primaryCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusPaymentRequired)
		_, _ = w.Write([]byte(`{"error":{"message":"quota exhausted"}}`))
	}))
	defer primarySrv.Close()

	var secondaryTurn atomic.Int32
	secondarySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" {
			t.Errorf("unexpected secondary path: %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+secondKey {
			t.Errorf("unexpected secondary Authorization header")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch secondaryTurn.Add(1) {
		case 1:
			_, _ = w.Write([]byte(`{
				"model": "gpt-secondary-2026",
				"choices": [{
					"message": {
						"role": "assistant",
						"tool_calls": [{
							"id": "call_read_1",
							"type": "function",
							"function": {"name": "read", "arguments": "{\"path\":\"repository/app.go\"}"}
						}, {
							"id": "call_read_diff",
							"type": "function",
							"function": {"name": "read", "arguments": "{\"path\":\"candidate.diff\"}"}
						}]
					}
				}],
				"usage": {"prompt_tokens": 50, "completion_tokens": 15}
			}`))
		case 2:
			_, _ = w.Write([]byte(`{
				"model": "gpt-secondary-2026",
				"choices": [{
					"message": {
						"role": "assistant",
						"content": "{\"verdict\":\"APPROVE\",\"verdict_basis\":\"looks good\"}"
					}
				}],
				"usage": {"prompt_tokens": 70, "completion_tokens": 20}
			}`))
		default:
			t.Errorf("unexpected extra secondary turn")
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer secondarySrv.Close()

	stateDir := filepath.Join(dir, "state")
	cfgPath := filepath.Join(dir, "tiered.toml")
	cfgTOML := fmt.Sprintf(`
[forge.github]
enabled = true
app_id = 123
installation_id = 456
identity = %q
private_key_file = %q
api_base_url = %q
git_remote_base = %q

[policy]
budget_seconds = 120
step_timeout_seconds = 60
fallback_margin_seconds = 5
first_progress_timeout_seconds = 30
idle_timeout_seconds = 30

[reviewers.primary]
kind = "direct"
api_family = "openai"
base_url = %q
model = "gpt-primary-2026"
api_key_env = %q

[reviewers.secondary]
kind = "direct"
api_family = "openai"
base_url = %q
model = "gpt-secondary-2026"
api_key_env = %q

[routing]
default_reviewer = "primary"
tier_ordinary_chain = ["primary", "secondary"]

[state]
dir = %q

[stop_rule]
enabled = true
max_rejections = 3
`, botIdentity, keyPath, ghSrv.URL, ghSrv.URL, primarySrv.URL, primaryEnv, secondarySrv.URL, secondEnv, stateDir)
	if err := os.WriteFile(cfgPath, []byte(cfgTOML), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	var stdout, stderr bytes.Buffer
	code := runSmokeCLI(t, smokeBin, []string{
		"review",
		"--config", cfgPath,
		"--repository", repo,
		"--pull-request", fmt.Sprintf("%d", prNumber),
		"--post", "review",
	}, &stdout, &stderr)
	if code != contract.ExitOK {
		t.Fatalf("exit code = %d, want 0 (stdout=%q stderr=%q)", code, stdout.String(), stderr.String())
	}
	var res contract.ReviewResult
	if err := json.Unmarshal(stdout.Bytes(), &res); err != nil {
		t.Fatalf("unmarshal review JSON: %v", err)
	}
	if !res.OK || res.Posted == nil || res.Posted.Event != "APPROVED" {
		t.Fatalf("unexpected review result: %+v", res)
	}
	if res.PrimaryReviewer != "primary" || res.PrimaryRefusal != contract.RefusalReviewerUnavailable {
		t.Fatalf("unexpected primary fallback fields: primary=%q refusal=%q", res.PrimaryReviewer, res.PrimaryRefusal)
	}
	if res.ReviewerUsed != "secondary" || res.ReviewerModel != "gpt-secondary-2026" {
		t.Fatalf("unexpected reviewer used/model: %q / %q", res.ReviewerUsed, res.ReviewerModel)
	}
	if len(res.FallbackAttempts) != 1 || res.FallbackAttempts[0].Reviewer != "primary" || res.FallbackAttempts[0].Code != contract.RefusalReviewerUnavailable {
		t.Fatalf("unexpected fallback_attempts: %+v", res.FallbackAttempts)
	}
	if primaryCalls.Load() != 1 || secondaryTurn.Load() != 2 {
		t.Fatalf("unexpected call counts: primary=%d secondary=%d", primaryCalls.Load(), secondaryTurn.Load())
	}
	if res.Verdict == nil || len(res.Verdict.FilesRead) != 2 || res.Verdict.FilesRead[0].Path != "candidate.diff" || res.Verdict.FilesRead[1].Path != "repository/app.go" {
		t.Fatalf("expected files_read candidate.diff and repository/app.go, got %+v", res.Verdict)
	}

	// The configured state directory holds one receipt and one streak.
	stored, err := filepath.Glob(filepath.Join(stateDir, "*.json"))
	if err != nil || len(stored) != 2 {
		t.Fatalf("state files = %v, %v, want a receipt and a streak", stored, err)
	}

	// This forge never shows the posted review, so only the receipt can stop a
	// second paid review of the same head.
	stdout.Reset()
	stderr.Reset()
	code = runSmokeCLI(t, smokeBin, []string{
		"review", "--config", cfgPath, "--repository", repo, "--pull-request", fmt.Sprintf("%d", prNumber), "--post", "review",
	}, &stdout, &stderr)
	res = contract.ReviewResult{}
	if err := json.Unmarshal(stdout.Bytes(), &res); err != nil {
		t.Fatalf("unmarshal second review JSON: %v", err)
	}
	if code != contract.ExitRefusal || res.RefusalCode != contract.RefusalReceiptBlocked {
		t.Fatalf("second run: exit = %d, refusal = %q", code, res.RefusalCode)
	}
	if primaryCalls.Load() != 1 || secondaryTurn.Load() != 2 {
		t.Fatalf("second run called a model: primary=%d secondary=%d", primaryCalls.Load(), secondaryTurn.Load())
	}
}

func buildSmokeTarball(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	for name, content := range files {
		data := []byte(content)
		if err := tw.WriteHeader(&tar.Header{
			Name: name,
			Mode: 0o644,
			Size: int64(len(data)),
		}); err != nil {
			t.Fatalf("write tar header %s: %v", name, err)
		}
		if _, err := tw.Write(data); err != nil {
			t.Fatalf("write tar body %s: %v", name, err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("close tar writer: %v", err)
	}
	if err := gw.Close(); err != nil {
		t.Fatalf("close gzip writer: %v", err)
	}
	return buf.Bytes()
}
