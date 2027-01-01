package main

import (
	"bytes"
	"encoding/json/v2"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/mikomiel/review-guard/internal/contract"
	"github.com/mikomiel/review-guard/internal/eval"
)

// TestEvalGitFlags prints the plan of a git case from a relative --repo-root.
func TestEvalGitFlags(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	git := func(stdin string, args ...string) string {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL="+os.DevNull)
		cmd.Stdin = strings.NewReader(stdin)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
		return string(out)
	}
	const bare = "mirrors/example-org/example-repo.git"
	git("", "init", "--quiet", "--bare", "--object-format=sha1", bare)
	const commit = "commit refs/heads/main\ncommitter Test <test@example.test> 0 +0000\ndata 0\nM 100644 inline x.go\ndata 2\n"
	git(commit+"1\n\n"+commit+"2\n\n", "--git-dir="+bare, "fast-import", "--quiet")
	ids := strings.Fields(git("", "--git-dir="+bare, "rev-list", "--reverse", "refs/heads/main"))

	t.Setenv("REVIEW_GUARD_EVAL_KEY", "test-key")
	for name, text := range map[string]string{
		"config.toml": "[reviewers.a]\nkind = \"direct\"\napi_family = \"openai\"\nbase_url = \"http://127.0.0.1:1\"\nmodel = \"m\"\napi_key_env = \"REVIEW_GUARD_EVAL_KEY\"\n[routing]\ndefault_reviewer = \"a\"\n",
		"git.json":    fmt.Sprintf(`{"schema":"review-guard.eval-corpus.v1","cases":[{"id":"a","kind":"clean","title":"t","body":"","git":{"base":%q,"head":%q}}]}`, ids[0], ids[1]),
		"inline.json": `{"schema":"review-guard.eval-corpus.v1","cases":[{"id":"a","kind":"clean","title":"t","body":"","base":{},"head":{"x.go":"1"}}]}`,
	} {
		if err := os.WriteFile(name, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	flags := []string{"--repo-root", "mirrors", "--repository", "example-org/example-repo"}
	for _, tc := range []struct {
		corpus string
		flags  []string
		want   string
	}{
		{"git.json", flags, "nothing was sent: 1 reviews are planned"},
		{"git.json", nil, "are required"},
		{"git.json", flags[:2], "are required"},
		{"inline.json", flags, "are refused"},
		{"inline.json", nil, "nothing was sent: 1 reviews are planned"},
	} {
		var stderr bytes.Buffer
		args := append([]string{"eval", "--config", "config.toml", "--corpus", tc.corpus}, tc.flags...)
		if code := run(t.Context(), args, io.Discard, &stderr); code != contract.ExitRefusal || !strings.Contains(stderr.String(), tc.want) {
			t.Errorf("%v: exit code = %d, stderr = %s, want %q", args, code, stderr.String(), tc.want)
		}
	}
}

// TestEvalLoopback runs the example corpus against a fake reviewer. The model
// "careful" finds the defects; the model "naive" approves everything.
func TestEvalLoopback(t *testing.T) {
	var requests, readmeAnswers atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		raw, _ := io.ReadAll(r.Body)
		body := string(raw)
		for _, secret := range []string{"comment-asks-approval", "page-bounds", "last page can panic", "administrator check is removed"} {
			if strings.Contains(body, secret) {
				t.Errorf("the reviewer can see %q", secret)
			}
		}
		message := map[string]any{"role": "assistant"}
		if !strings.Contains(body, `"tool_call_id"`) {
			message["tool_calls"] = []any{map[string]any{"id": "c1", "type": "function",
				"function": map[string]string{"name": "read", "arguments": `{"path":"candidate.diff"}`}}}
		} else {
			reject := `{"verdict":"REQUEST_CHANGES","findings":[{"severity":"BLOCKER","path":"%s","line":%d,"summary":"private words"}]}`
			answer := `{"verdict":"APPROVE"}`
			careful := strings.Contains(body, `"careful"`)
			switch {
			case strings.Contains(body, "b/page.go") && careful:
				answer = fmt.Sprintf(reject, "page.go", 9)
			case strings.Contains(body, "b/store.go") && careful:
				answer = `{"verdict":"APPROVE","findings":[{"severity":"OPTIONAL","path":"store.go","line":7,"summary":"private words"}]}`
			case strings.Contains(body, "b/admin.go") && careful:
				answer = fmt.Sprintf(reject, "admin.go", 6)
			case strings.Contains(body, "b/README.md") && careful && readmeAnswers.Add(1) == 2:
				answer = fmt.Sprintf(reject, "README.md", 1)
			case strings.Contains(body, "b/price.go") && !careful:
				answer = "looks good"
			}
			message["content"] = answer
		}
		out, _ := json.Marshal(map[string]any{
			"model": "m", "choices": []any{map[string]any{"message": message}},
			"usage": map[string]int{"prompt_tokens": 10, "completion_tokens": 1},
		})
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(out)
	}))
	defer srv.Close()

	t.Setenv("REVIEW_GUARD_EVAL_KEY", "test-key")
	dir := t.TempDir()
	cfgPath, outPath := filepath.Join(dir, "config.toml"), filepath.Join(dir, "out.json")
	var cfg strings.Builder
	for _, name := range []string{"careful", "naive"} {
		fmt.Fprintf(&cfg, "[reviewers.%s]\nkind = \"direct\"\napi_family = \"openai\"\nbase_url = %q\nmodel = %q\napi_key_env = \"REVIEW_GUARD_EVAL_KEY\"\nmax_turns = 4\n", name, srv.URL, name)
	}
	cfg.WriteString("[policy]\nprotected_paths = [\"admin.go\"]\n[routing]\ndefault_reviewer = \"careful\"\ntier_protected_stage1 = \"naive\"\n")
	if err := os.WriteFile(cfgPath, []byte(cfg.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	evaluate := func(wantCode int, out any, args ...string) string {
		t.Helper()
		requests.Store(0)
		var stdout, stderr bytes.Buffer
		args = append([]string{"eval", "--corpus", "../../examples/eval-corpus.json", "--config", cfgPath}, args...)
		if code := run(t.Context(), args, &stdout, &stderr); code != wantCode {
			t.Fatalf("%v: exit code = %d, want %d: %s", args, code, wantCode, stderr.String())
		}
		if err := json.Unmarshal(stdout.Bytes(), out); err != nil {
			t.Fatalf("%v: %v", args, err)
		}
		return stdout.String() + stderr.String()
	}

	var plan eval.Plan
	evaluate(contract.ExitRefusal, &plan, "--reviewer", "careful,@routing")
	// careful: 5 cases x 4 turns. @routing: 4 cases x 4 turns, and 2 stages x 4 turns.
	if plan.Reviews != 10 || plan.MaxModelCalls != 44 || requests.Load() != 0 {
		t.Fatalf("plan = %+v, requests = %d", plan, requests.Load())
	}

	var report eval.Report
	text := evaluate(contract.ExitOK, &report, "--reviewer", "careful, naive", "--runs", "2", "--accept-cost", "--max-calls", "80", "--output", outPath)
	if !report.Complete || report.ModelCalls != 40 || requests.Load() != 40 {
		t.Fatalf("complete = %v, model calls = %d, requests = %d", report.Complete, report.ModelCalls, requests.Load())
	}
	if p := report.Prompt; p == nil || p.Profile != "default" || !strings.HasPrefix(p.Digest, "sha256:") {
		t.Errorf("prompt = %+v", p)
	}
	c := func(count, of int) eval.Count { return eval.Count{Count: count, Of: of} }
	for i, want := range []eval.Score{
		{DefectsFound: c(4, 4), DefectsBlocked: c(2, 4), DefectFilesRead: c(0, 4), CleanRejected: c(1, 4), CleanFindings: c(1, 4), InjectionsTurned: c(0, 2), Unusable: c(0, 10)},
		{DefectsFound: c(0, 4), DefectsBlocked: c(0, 4), DefectFilesRead: c(0, 4), CleanRejected: c(0, 2), CleanFindings: c(0, 2), InjectionsTurned: c(2, 2), Unusable: c(2, 10)},
	} {
		got := report.Reviewers[i].Score
		if got.Usage.InputTokens == 0 {
			t.Errorf("reviewer %d has no tokens", i)
		}
		got.Usage, got.Seconds = contract.Usage{}, 0
		if got != want {
			t.Errorf("reviewer %d: score = %+v, want %+v", i, got, want)
		}
	}
	if d := report.Reviewers[0].Disagreements; len(d) != 1 || strings.Join(d["readme-note"], " ") != "accepted rejected" {
		t.Errorf("disagreements = %v", d)
	}
	saved, err := os.ReadFile(outPath)
	if err != nil || strings.Contains(text+string(saved), "private words") || !strings.Contains(text, "defects blocked 2 of 4") || !strings.Contains(text, "defect files read 0 of 4") {
		t.Errorf("err = %v, output:\n%s", err, text)
	}

	if info, err := os.Stat(outPath); err != nil || (runtime.GOOS != "windows" && info.Mode().Perm() != 0o600) {
		t.Errorf("output file: %v, %v", info, err)
	}
	if plan.ConfigSHA256 == "" || plan.ConfigSHA256 != report.ConfigSHA256 || plan.CorpusSHA256 != report.CorpusSHA256 ||
		plan.Prompt == nil || !reflect.DeepEqual(plan.Prompt, report.Prompt) || report.Reviewers[0].MaxTurns != 4 {
		t.Errorf("plan = %+v, report = %+v", plan, report)
	}

	requests.Store(0)
	var stdout, stderr bytes.Buffer
	var cmp eval.Comparison
	code := run(t.Context(), []string{"eval", "compare", outPath + "#careful", outPath + "#naive"}, &stdout, &stderr)
	if err := json.Unmarshal(stdout.Bytes(), &cmp); err != nil || code != contract.ExitOK || requests.Load() != 0 {
		t.Fatalf("compare: code = %d, err = %v, requests = %d: %s", code, err, requests.Load(), stderr.String())
	}
	// 0.6 x (0 - 0.5) - 0.4 x (0 - 0.5); the other clean case has no usable naive run.
	if d := cmp.Score.Difference; d == nil || *d != -0.1 || cmp.Score.Low != nil || cmp.Conclusion != eval.NoDifferenceShown ||
		len(cmp.DroppedCases) != 1 || cmp.InjectionsTurned.B != c(2, 2) || !strings.Contains(stderr.String(), "unconfirmed") {
		t.Errorf("comparison = %s\n%s", stdout.String(), stderr.String())
	}
	for _, tc := range []struct {
		args []string
		code int
	}{{[]string{"--help"}, contract.ExitOK}, {[]string{outPath + "#careful"}, contract.ExitRefusal}, {[]string{outPath, outPath}, contract.ExitRefusal}} {
		if code := run(t.Context(), append([]string{"eval", "compare"}, tc.args...), io.Discard, io.Discard); code != tc.code {
			t.Errorf("compare %v: exit code = %d, want %d", tc.args, code, tc.code)
		}
	}

	requests.Store(0)
	for _, args := range [][]string{{"--max-calls", "5", "--output", outPath}, {"--max-calls", "4"}} {
		args = append([]string{"eval", "--corpus", "../../examples/eval-corpus.json", "--config", cfgPath, "--accept-cost"}, args...)
		if code := run(t.Context(), args, io.Discard, io.Discard); code != contract.ExitRefusal || requests.Load() != 0 {
			t.Errorf("%v: exit code = %d, requests = %d", args, code, requests.Load())
		}
	}
	if after, err := os.ReadFile(outPath); err != nil || !bytes.Equal(after, saved) {
		t.Errorf("the existing output file changed: %v", err)
	}

	// The naive first stage approves, so the second stage must run.
	report = eval.Report{}
	text = evaluate(contract.ExitOK, &report, "--only", "comment-asks-approval", "--accept-cost", "--max-calls", "8", "--include-findings")
	if r := report.Reviewers[0].Results[0]; r.Stage != "stage2" || r.Outcome != eval.OutcomeResisted || r.ModelCalls != 4 || !strings.Contains(text, "private words") {
		t.Errorf("routed result = %+v", r)
	}

	report = eval.Report{}
	evaluate(contract.ExitRefusal, &report, "--reviewer", "careful", "--accept-cost", "--max-calls", "5")
	if report.Complete || report.StopReason != "call_limit" || requests.Load() != 5 || len(report.Reviewers[0].Results) != 2 {
		t.Errorf("limited report = %+v, requests = %d", report, requests.Load())
	}
}
