package routing

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/mikomiel/review-guard/internal/config"
	"github.com/mikomiel/review-guard/internal/contract"
	"github.com/mikomiel/review-guard/internal/reviewer"
	"github.com/mikomiel/review-guard/internal/reviewer/direct"
)

// Only an answer that decides nothing and names nothing blocking may reach the
// next reviewer, and only if the model did not reject the change before. The first reviewer is the real direct backend, because it
// refuses a bad answer itself and returns only the refusal.
func TestOnlyIncompleteAnswersReachTheNextReviewer(t *testing.T) {
	t.Parallel()
	const (
		blocker = `"findings":[{"severity":"BLOCKER","path":"a.go","line":1,"summary":"s"}]`
		open    = `"earlier_findings":[{"status":"still_present","reference":"r"}]`
	)
	for name, tc := range map[string]struct {
		answer string
		want   contract.RefusalCode
		next   bool
		before string // text next to a tool call in the first turn
	}{
		"incomplete":                          {`{"verdict":"REVIEW_INCOMPLETE","verdict_basis":"b"}`, contract.RefusalVerdictIncomplete, true, ""},
		"approval of a part":                  {`{"verdict":"APPROVE","files_not_reviewed":["a.go"]}`, contract.RefusalVerdictIncomplete, true, ""},
		"approval with an unread diff":        {`{"verdict":"APPROVE","verdict_basis":"b"}`, contract.RefusalVerdictIncomplete, true, ""},
		"incomplete with a blocker":           {`{"verdict":"REVIEW_INCOMPLETE",` + blocker + `}`, contract.RefusalVerdictInconsistent, false, ""},
		"incomplete with an open finding":     {`{"verdict":"REVIEW_INCOMPLETE",` + open + `}`, contract.RefusalVerdictInconsistent, false, ""},
		"approval of a part with a blocker":   {`{"verdict":"APPROVE","files_not_reviewed":["a.go"],` + blocker + `}`, contract.RefusalVerdictInconsistent, false, ""},
		"approval with an open finding":       {`{"verdict":"APPROVE",` + open + `}`, contract.RefusalVerdictInconsistent, false, ""},
		"rejection without a finding":         {`{"verdict":"REQUEST_CHANGES"}`, contract.RefusalVerdictInconsistent, false, ""},
		"rejection written with JSON escapes": {`{"verdict":"REQUEST\u005fCHANGES"}`, contract.RefusalVerdictInconsistent, false, ""},
		"fenced rejection":                    {"```json\n{\"verdict\":\"REQUEST_CHANGES\"}\n```", contract.RefusalVerdictFenced, false, ""},
		"cut off JSON":                        {`{"verdict":"REQUEST_CHANGES","findings":[{"sev`, contract.RefusalVerdictInvalid, false, ""},
		"prose":                               {"The lock is lost.", contract.RefusalVerdictInvalid, false, ""},
		"incomplete after a remark":           {`{"verdict":"REVIEW_INCOMPLETE"}`, contract.RefusalVerdictIncomplete, true, "I read on."},
		"incomplete after a rejection":        {`{"verdict":"REVIEW_INCOMPLETE"}`, contract.RefusalVerdictIncomplete, false, `{"verdict":"REQUEST_CHANGES",` + blocker + `}`},
		"unread approval after a rejection":   {`{"verdict":"APPROVE"}`, contract.RefusalVerdictIncomplete, false, `{"verdict":"REQUEST_CHANGES",` + blocker + `}`},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			body := func(message map[string]any) []byte {
				message["role"] = "assistant"
				data, err := contract.MarshalDeterministicJSON(map[string]any{
					"choices": []any{map[string]any{"message": message}},
					"usage":   map[string]any{"prompt_tokens": 7, "completion_tokens": 3},
				})
				if err != nil {
					t.Error(err)
				}
				return data
			}
			turns := 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				turns++
				w.Header().Set("Content-Type", "application/json")
				message := map[string]any{"content": tc.answer}
				if tc.before != "" && turns == 1 {
					call := map[string]any{"name": "ls", "arguments": `{}`}
					message = map[string]any{"content": tc.before, "tool_calls": []any{map[string]any{"id": "call_1", "type": "function", "function": call}}}
				}
				_, _ = w.Write(body(message))
			}))
			defer srv.Close()
			snap := t.TempDir()
			if err := os.WriteFile(filepath.Join(snap, "candidate.diff"), []byte("+line\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			second := 0
			r, err := NewRouter(baseTestConfig(), func(name string) (reviewer.Reviewer, error) {
				if name == "primary" {
					return direct.New(config.ReviewerConfig{Kind: "direct", APIFamily: "openai", BaseURL: srv.URL, Model: "m-1",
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
			if res.PrimaryRefusal != tc.want && tc.next {
				t.Fatalf("primary refusal = %s, want %s", res.PrimaryRefusal, tc.want)
			}
			if !tc.next {
				assertRefusal(t, err, tc.want)
				if second != 0 || res.Usage.InputTokens != int64(7*turns) {
					t.Fatalf("second reviewer started %d times, usage = %+v", second, res.Usage)
				}
				return
			}
			if err != nil || second != 1 || res.Verdict == nil || res.Verdict.Verdict != contract.VerdictApprove {
				t.Fatalf("err = %v, second = %d, verdict = %+v", err, second, res.Verdict)
			}
			// The incomplete answer was paid for, so its tokens stay visible.
			if want := int64(7*turns + 10); res.Usage.InputTokens != want {
				t.Fatalf("input tokens = %d, want %d", res.Usage.InputTokens, want)
			}
		})
	}
}

// With no reviewer left an incomplete answer is a refusal, never a success.
func TestIncompleteAnswerOfTheLastReviewerIsARefusal(t *testing.T) {
	t.Parallel()
	for _, path := range []string{"main.go", "internal/auth/a.go"} {
		calls := map[string]int{}
		r, err := NewRouter(baseTestConfig(), func(name string) (reviewer.Reviewer, error) {
			calls[name]++
			return funcReviewer(func(context.Context, reviewer.Request) (reviewer.Result, error) {
				return reviewer.Result{RawOutput: `{"verdict":"REVIEW_INCOMPLETE"}`, Model: "m"}, nil
			}), nil
		})
		if err != nil {
			t.Fatal(err)
		}
		res, err := r.Run(context.Background(), RunRequest{ChangedPaths: []string{path}, DiffBytes: 10})
		assertRefusal(t, err, contract.RefusalVerdictIncomplete)
		if calls["primary"] != 1 || calls["secondary"] != 1 || calls["stage2"] != 0 || len(res.FallbackAttempts) != 2 || res.Verdict != nil {
			t.Fatalf("%s: calls = %v, result = %+v", path, calls, res)
		}
	}
}
