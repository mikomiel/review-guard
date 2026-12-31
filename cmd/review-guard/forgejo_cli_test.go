package main

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/mikomiel/review-guard/internal/config"
	"github.com/mikomiel/review-guard/internal/contract"
)

func runFJTestGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	full := append([]string{
		"-C", dir,
		"-c", "user.name=Test Author",
		"-c", "user.email=author@example.test",
		"-c", "commit.gpgsign=false",
	}, args...)
	out, err := exec.Command("git", full...).CombinedOutput()
	if err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func setupForgejoCLIRepo(t *testing.T) (bareRoot, baseSHA, headSHA string) {
	t.Helper()
	tmp := t.TempDir()
	bareRoot = filepath.Join(tmp, "bare-root")
	bareDir := filepath.Join(bareRoot, "example-org", "example-repo.git")
	workDir := filepath.Join(tmp, "work")
	if err := os.MkdirAll(filepath.Dir(bareDir), 0o755); err != nil {
		t.Fatalf("MkdirAll bare parent: %v", err)
	}
	if err := os.MkdirAll(workDir, 0o755); err != nil {
		t.Fatalf("MkdirAll workDir: %v", err)
	}
	runFJTestGit(t, bareRoot, "init", "--quiet", "--bare", "--initial-branch=main", bareDir)
	runFJTestGit(t, workDir, "init", "--quiet", "--initial-branch=main")
	runFJTestGit(t, workDir, "remote", "add", "origin", bareDir)

	if err := os.WriteFile(filepath.Join(workDir, "hello.go"), []byte("package main\nfunc v() int { return 1 }\n"), 0o644); err != nil {
		t.Fatalf("WriteFile base: %v", err)
	}
	runFJTestGit(t, workDir, "add", "-A")
	runFJTestGit(t, workDir, "commit", "-q", "-m", "base")
	baseSHA = runFJTestGit(t, workDir, "rev-parse", "HEAD")

	runFJTestGit(t, workDir, "checkout", "-q", "-b", "feature")
	if err := os.WriteFile(filepath.Join(workDir, "hello.go"), []byte("package main\nfunc v() int { return 2 }\n"), 0o644); err != nil {
		t.Fatalf("WriteFile head: %v", err)
	}
	runFJTestGit(t, workDir, "add", "-A")
	runFJTestGit(t, workDir, "commit", "-q", "-m", "head")
	headSHA = runFJTestGit(t, workDir, "rev-parse", "HEAD")
	runFJTestGit(t, workDir, "push", "-q", "origin", "main", "feature")
	return bareRoot, baseSHA, headSHA
}

func TestForgejoCLIDoctorVerifyAndReview(t *testing.T) {
	bareRoot, baseSHA, headSHA := setupForgejoCLIRepo(t)
	tok := "fj-" + strings.Repeat("a", 12)
	llmKey := "llm-" + strings.Repeat("b", 12)
	t.Setenv("TEST_FJ_CLI_TOK", tok)
	t.Setenv("TEST_LLM_CLI_KEY", llmKey)

	type fjReview struct {
		ID   int64 `json:"id"`
		User struct {
			Login string `json:"login"`
		} `json:"user"`
		State       string `json:"state"`
		Body        string `json:"body"`
		CommitID    string `json:"commit_id"`
		SubmittedAt string `json:"submitted_at"`
		HTMLURL     string `json:"html_url"`
	}

	var (
		mu      sync.Mutex
		reviews []fjReview
		postCnt int
	)
	fjSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "token "+tok {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/user":
			_, _ = w.Write([]byte(`{"login":"my-reviewer"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/repos/example-org/example-repo/pulls/7":
			_, _ = w.Write([]byte(`{"number":7,"user":{"login":"alice"},"base":{"ref":"main","sha":"` + baseSHA + `","repo":{"full_name":"example-org/example-repo"}},"head":{"ref":"feature","sha":"` + headSHA + `","repo":{"full_name":"example-org/example-repo"}},"state":"open","draft":false,"title":"Update","body":"Body"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/repos/example-org/example-repo/issues/7/comments":
			w.Header().Set("X-Total-Count", "0")
			_, _ = w.Write([]byte(`[]`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/repos/example-org/example-repo/pulls/7/reviews":
			mu.Lock()
			out := append([]fjReview(nil), reviews...)
			mu.Unlock()
			w.Header().Set("X-Total-Count", strconv.Itoa(len(out)))
			_ = json.MarshalWrite(w, out)
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/repos/example-org/example-repo/pulls/7/reviews":
			var req struct {
				CommitID string `json:"commit_id"`
				Event    string `json:"event"`
				Body     string `json:"body"`
			}
			if err := json.UnmarshalRead(r.Body, &req); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			var created fjReview
			created.ID = 42
			created.User.Login = "my-reviewer"
			created.State = req.Event
			created.Body = req.Body
			created.CommitID = req.CommitID
			created.SubmittedAt = "2026-12-31T10:00:00Z"
			created.HTMLURL = "https://forge.example.test/pr/7#review-42"
			mu.Lock()
			postCnt++
			reviews = append(reviews, created)
			mu.Unlock()
			_ = json.MarshalWrite(w, created)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(fjSrv.Close)

	llmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		var req struct {
			Messages []struct {
				Role string `json:"role"`
			} `json:"messages"`
		}
		if err := json.UnmarshalRead(r.Body, &req); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		sawTool := false
		for _, m := range req.Messages {
			if m.Role == "tool" {
				sawTool = true
				break
			}
		}
		if !sawTool {
			_, _ = w.Write([]byte(`{"id":"c0","model":"gpt-test","choices":[{"finish_reason":"tool_calls","message":{"role":"assistant","tool_calls":[{"id":"t1","type":"function","function":{"name":"read","arguments":"{\"path\":\"candidate.diff\"}"}}]}}],"usage":{"prompt_tokens":10,"completion_tokens":5}}`))
			return
		}
		_, _ = w.Write([]byte(`{"id":"c1","model":"gpt-test","choices":[{"finish_reason":"stop","message":{"role":"assistant","content":"{\"verdict\":\"APPROVE\",\"verdict_basis\":\"looks good\"}"}}],"usage":{"prompt_tokens":10,"completion_tokens":5}}`))
	}))
	t.Cleanup(llmSrv.Close)

	cfgPath := filepath.Join(t.TempDir(), "review-guard.toml")
	cfgTOML := `
[forge.forgejo]
enabled = true
base_url = "` + fjSrv.URL + `"
identity = "my-reviewer"
token_env = "TEST_FJ_CLI_TOK"
local_bare_repo_root = '` + bareRoot + `'

[reviewers.primary]
kind = "direct"
api_family = "openai"
base_url = "` + llmSrv.URL + `/v1"
model = "gpt-test"
api_key_env = "TEST_LLM_CLI_KEY"

[routing]
default_reviewer = "primary"
`
	if err := os.WriteFile(cfgPath, []byte(cfgTOML), 0o600); err != nil {
		t.Fatalf("WriteFile cfg: %v", err)
	}

	// doctor --probe auto-selects Forgejo.
	var docOut, docErr bytes.Buffer
	if rc := runDoctor(context.Background(), []string{"--config", cfgPath, "--probe"}, &docOut, &docErr); rc != contract.ExitOK {
		t.Fatalf("runDoctor rc=%d stderr=%s stdout=%s", rc, docErr.String(), docOut.String())
	}
	var report doctorReport
	if err := json.Unmarshal(docOut.Bytes(), &report); err != nil {
		t.Fatalf("unmarshal doctorReport: %v", err)
	}
	if !report.OK || !report.ForgejoEnabled || report.ForgejoIdentity != "my-reviewer" || report.ForgejoTokenSource != "env" || report.ForgejoTokenEnvSet == nil || !*report.ForgejoTokenEnvSet {
		t.Fatalf("unexpected doctorReport: %+v", report)
	}

	// verify (auto-selected and explicit --forge forgejo).
	for _, extra := range [][]string{{}, {"--forge", "forgejo"}} {
		args := append([]string{"--config", cfgPath, "--repository", "example-org/example-repo", "--pull-request", "7"}, extra...)
		var out, errBuf bytes.Buffer
		if rc := runVerify(context.Background(), args, &out, &errBuf); rc != contract.ExitOK {
			t.Fatalf("runVerify(%v) rc=%d stderr=%s stdout=%s", extra, rc, errBuf.String(), out.String())
		}
		var res contract.ReviewResult
		if err := json.Unmarshal(out.Bytes(), &res); err != nil {
			t.Fatalf("unmarshal verify result: %v", err)
		}
		if !res.OK || res.ReviewerIdentity != "my-reviewer" || res.Base != baseSHA || res.Head != headSHA {
			t.Fatalf("unexpected verify result: %+v", res)
		}
	}

	// review --forge forgejo --post none (no mutation).
	var dryOut, dryErr bytes.Buffer
	if rc := runReview(context.Background(), []string{"--config", cfgPath, "--forge", "forgejo", "--repository", "example-org/example-repo", "--pull-request", "7", "--post", "none"}, &dryOut, &dryErr); rc != contract.ExitOK {
		t.Fatalf("runReview(none) rc=%d stderr=%s stdout=%s", rc, dryErr.String(), dryOut.String())
	}
	mu.Lock()
	if postCnt != 0 {
		t.Fatalf("dry-run posted %d reviews, want 0", postCnt)
	}
	mu.Unlock()

	// review --forge forgejo --post review posts anchored approval.
	var postOut, postErr bytes.Buffer
	if rc := runReview(context.Background(), []string{"--config", cfgPath, "--forge", "forgejo", "--repository", "example-org/example-repo", "--pull-request", "7", "--post", "review"}, &postOut, &postErr); rc != contract.ExitOK {
		t.Fatalf("runReview(review) rc=%d stderr=%s stdout=%s", rc, postErr.String(), postOut.String())
	}
	var revRes contract.ReviewResult
	if err := json.Unmarshal(postOut.Bytes(), &revRes); err != nil {
		t.Fatalf("unmarshal review result: %v", err)
	}
	if !revRes.OK || revRes.Verdict == nil || revRes.Verdict.Verdict != contract.VerdictApprove {
		t.Fatalf("unexpected review result: %+v", revRes)
	}
	mu.Lock()
	defer mu.Unlock()
	if postCnt != 1 || reviews[0].CommitID != headSHA || reviews[0].State != "APPROVED" {
		t.Fatalf("unexpected posted reviews: cnt=%d reviews=%+v", postCnt, reviews)
	}
}

func TestSelectForgeRefusals(t *testing.T) {
	t.Parallel()
	yes := true
	no := false

	cases := []struct {
		name      string
		cfg       config.ForgeConfig
		requested string
		want      contract.RefusalCode
	}{
		{
			name: "both_enabled_without_flag",
			cfg: config.ForgeConfig{
				GitHub:  config.GitHubConfig{Enabled: &yes, AppID: 1},
				Forgejo: config.ForgejoConfig{Enabled: &yes, BaseURL: "https://forge.example.test"},
			},
			requested: "",
			want:      contract.RefusalConfigInvalid,
		},
		{
			name: "invalid_forge_name",
			cfg: config.ForgeConfig{
				Forgejo: config.ForgejoConfig{Enabled: &yes, BaseURL: "https://forge.example.test"},
			},
			requested: "gitlab",
			want:      contract.RefusalArgumentInvalid,
		},
		{
			name: "requested_disabled_forge",
			cfg: config.ForgeConfig{
				GitHub:  config.GitHubConfig{Enabled: &no},
				Forgejo: config.ForgejoConfig{Enabled: &yes, BaseURL: "https://forge.example.test"},
			},
			requested: "github",
			want:      contract.RefusalAppConfigMissing,
		},
		{
			name: "neither_enabled",
			cfg: config.ForgeConfig{
				GitHub:  config.GitHubConfig{Enabled: &no},
				Forgejo: config.ForgejoConfig{Enabled: &no},
			},
			requested: "",
			want:      contract.RefusalAppConfigMissing,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := selectForge(&config.Config{Forge: tc.cfg}, tc.requested, 1<<20)
			ref, ok := errors.AsType[*contract.RefusalError](err)
			if !ok || ref.Code != tc.want {
				t.Fatalf("selectForge(%q) err = %v, want %s", tc.requested, err, tc.want)
			}
		})
	}
}
