package routing

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mikomiel/review-guard/internal/config"
	"github.com/mikomiel/review-guard/internal/contract"
	"github.com/mikomiel/review-guard/internal/reviewer"
	"github.com/mikomiel/review-guard/internal/reviewer/direct"
)

// A cut answer with text can be a rejection, so it stops the chain. A cut turn
// without text decides nothing, so the next reviewer runs. Both were paid for.
func TestTruncatedAnswerReachesTheNextReviewerOnlyWithoutText(t *testing.T) {
	t.Parallel()
	const (
		rejection   = `"{\"verdict\":\"REQUEST_CHANGES\",\"findings\":[{\"severity\":\"BLOCKER\",\"summ"`
		openaiUsage = `"usage":{"prompt_tokens":7,"completion_tokens":3,"prompt_tokens_details":{"cached_tokens":2}}`
		anthUsage   = `"usage":{"input_tokens":7,"output_tokens":3,"cache_read_input_tokens":2}`
		openaiRead  = `{"choices":[{"finish_reason":"tool_calls","message":{"content":"I read the diff first.","tool_calls":[{"id":"c","function":{"name":"read","arguments":"{\"path\":\"candidate.diff\"}"}}]}}],` + openaiUsage + `}`
		rejects     = `"{\"verdict\":\"REQUEST_CHANGES\",\"findings\":[{\"severity\":\"BLOCKER\",\"summary\":\"s\"}]}"`
		anthRead    = `{"stop_reason":"tool_use","content":[{"type":"text","text":"I read the diff first."},{"type":"tool_use","id":"c","name":"read","input":{"path":"candidate.diff"}}],` + anthUsage + `}`
	)
	for name, tc := range map[string]struct {
		family string
		turns  []string
		next   bool
	}{
		"openai text":         {"openai", []string{`{"choices":[{"finish_reason":"length","message":{"content":` + rejection + `}}],` + openaiUsage + `}`}, false},
		"openai reasoning":    {"openai", []string{`{"choices":[{"finish_reason":"length","message":{"content":null,"reasoning_content":"The lock"}}],` + openaiUsage + `}`}, true},
		"openai tool call":    {"openai", []string{openaiRead, `{"choices":[{"finish_reason":"length","message":{"content":"","tool_calls":[{"id":"d","function":{"name":"","arguments":"{\"pa"}}]}}],` + openaiUsage + `}`}, true},
		"openai early reject": {"openai", []string{strings.Replace(openaiRead, `"I read the diff first."`, rejects, 1), `{"choices":[{"finish_reason":"length","message":{"content":""}}],` + openaiUsage + `}`}, false},
		"openai later text":   {"openai", []string{openaiRead, `{"choices":[{"finish_reason":"length","message":{"content":` + rejection + `}}],` + openaiUsage + `}`}, false},
		"anthropic two texts": {"anthropic", []string{strings.Replace(anthRead, `{"type":"tool_use"`, `{"type":"text","text":`+rejects+`},{"type":"tool_use"`, 1), `{"stop_reason":"max_tokens","content":[],` + anthUsage + `}`}, false},
		"anthropic text":      {"anthropic", []string{`{"stop_reason":"max_tokens","content":[{"type":"text","text":` + rejection + `}],` + anthUsage + `}`}, false},
		"anthropic reasoning": {"anthropic", []string{`{"stop_reason":"max_tokens","content":[{"type":"thinking","thinking":"The lock"}],` + anthUsage + `}`}, true},
		"anthropic tool call": {"anthropic", []string{anthRead, `{"stop_reason":"max_tokens","content":[{"type":"tool_use","id":"d","name":"read","input":{}}],` + anthUsage + `}`}, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			turn := 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, tc.turns[min(turn, len(tc.turns)-1)])
				turn++
			}))
			defer srv.Close()
			snap := t.TempDir()
			if err := os.WriteFile(filepath.Join(snap, "candidate.diff"), []byte("+line\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			second := 0
			r, err := NewRouter(baseTestConfig(), func(name string) (reviewer.Reviewer, error) {
				if name == "primary" {
					return direct.New(config.ReviewerConfig{Kind: "direct", APIFamily: tc.family, BaseURL: srv.URL, Model: "m-1",
						APIKeyEnv: "REVIEW_GUARD_TEST_KEY"}, direct.Options{APIKey: "example-key"})
				}
				second++
				return funcReviewer(func(context.Context, reviewer.Request) (reviewer.Result, error) {
					return approveVerdict("m-2", 10), nil
				}), nil
			})
			if err != nil {
				t.Fatal(err)
			}
			res, err := r.Run(context.Background(), RunRequest{SnapshotDir: snap, UserPrompt: "review", ChangedPaths: []string{"main.go"}, DiffBytes: 10})
			if res.PrimaryRefusal != contract.RefusalReviewerTruncated || turn != len(tc.turns) {
				t.Fatalf("primary refusal = %s after %d turns, err = %v", res.PrimaryRefusal, turn, err)
			}
			n := int64(len(tc.turns))
			want := contract.Usage{InputTokens: 7 * n, OutputTokens: 3 * n, CacheReadTokens: 2 * n}
			if tc.next {
				if err != nil || second != 1 || res.Verdict == nil || res.Verdict.Verdict != contract.VerdictApprove {
					t.Fatalf("err = %v, second = %d, verdict = %+v", err, second, res.Verdict)
				}
				want.InputTokens += 10
				want.OutputTokens++
			} else {
				assertRefusal(t, err, contract.RefusalReviewerTruncated)
				if second != 0 || res.Verdict != nil {
					t.Fatalf("second reviewer started %d times, verdict = %+v", second, res.Verdict)
				}
			}
			got := res.Usage
			got.ToolCalls, got.LatencyMS = 0, 0
			if got != want {
				t.Fatalf("usage = %+v, want %+v", got, want)
			}
		})
	}
}
