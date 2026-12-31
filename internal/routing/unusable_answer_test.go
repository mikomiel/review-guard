package routing

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/mikomiel/review-guard/internal/config"
	"github.com/mikomiel/review-guard/internal/contract"
	"github.com/mikomiel/review-guard/internal/reviewer"
	"github.com/mikomiel/review-guard/internal/reviewer/direct"
)

// An answer that decides nothing must reach the next reviewer of the chain. It
// must not end the run, and it must never count as a success.
func TestUnusableAnswerAdvancesChain(t *testing.T) {
	t.Parallel()

	raw := func(s string) reviewer.Result {
		return reviewer.Result{RawOutput: s, Model: "m-1", Usage: contract.Usage{InputTokens: 100}}
	}
	for name, tc := range map[string]struct {
		result reviewer.Result
		err    error
		want   contract.RefusalCode
	}{
		"approve without the whole diff read": {
			err: contract.NewRefusal(contract.RefusalVerdictIncomplete, "APPROVE without reading candidate.diff lines 1-9"), want: contract.RefusalVerdictIncomplete},
		"review incomplete": {result: raw(`{"verdict":"REVIEW_INCOMPLETE"}`), want: contract.RefusalVerdictIncomplete},
		"unreviewed files":  {result: raw(`{"verdict":"APPROVE","files_not_reviewed":["a.go"]}`), want: contract.RefusalVerdictIncomplete},
		"fenced":            {result: raw("```json\n{}\n```"), want: contract.RefusalVerdictFenced},
		"missing":           {result: raw(`{}`), want: contract.RefusalVerdictMissing},
		"invalid":           {result: raw("no json"), want: contract.RefusalVerdictInvalid},
	} {
		for _, path := range []string{"main.go", "internal/auth/a.go"} {
			t.Run(name+"/"+path, func(t *testing.T) {
				t.Parallel()
				calls := map[string]int{}
				run := func(cfg *config.Config, good bool) (*RunResult, error) {
					clear(calls)
					r, err := NewRouter(cfg, func(name string) (reviewer.Reviewer, error) {
						return funcReviewer(func(context.Context, reviewer.Request) (reviewer.Result, error) {
							calls[name]++
							if good && name != "primary" {
								return approveVerdict("m-2", 10), nil
							}
							return tc.result, tc.err
						}), nil
					})
					if err != nil {
						t.Fatal(err)
					}
					return r.Run(context.Background(), RunRequest{ChangedPaths: []string{path}, DiffBytes: 10})
				}

				res, err := run(baseTestConfig(), true)
				if err != nil {
					t.Fatalf("Run: %v (calls %v)", err, calls)
				}
				if res.Verdict == nil || res.Verdict.Verdict != contract.VerdictApprove || calls["primary"] != 1 || calls["secondary"] != 1 {
					t.Fatalf("verdict = %+v, calls = %v", res.Verdict, calls)
				}
				if res.PrimaryReviewer != "primary" || res.PrimaryRefusal != tc.want || len(res.FallbackAttempts) != 1 {
					t.Fatalf("fallback record = %s %s %+v", res.PrimaryReviewer, res.PrimaryRefusal, res.FallbackAttempts)
				}
				// The unusable answer was paid for, so its tokens stay visible.
				if tc.err == nil && res.Usage.InputTokens < 110 {
					t.Fatalf("usage = %+v, want the first answer included", res.Usage)
				}

				// With no reviewer left the run is a refusal, never a success.
				res, err = run(baseTestConfig(), false)
				assertRefusal(t, err, tc.want)
				if calls["primary"] != 1 || calls["secondary"] != 1 || calls["stage2"] != 0 || len(res.FallbackAttempts) != 2 {
					t.Fatalf("calls = %v, attempts = %+v", calls, res.FallbackAttempts)
				}
			})
		}
	}
}

// An unusable answer that names a rejection stops the chain: an approval by the
// next reviewer would hide it. The first reviewer is the real direct backend,
// because a backend refuses such an answer itself and drops its text.
func TestUnusableRejectionStopsChain(t *testing.T) {
	t.Parallel()
	// A new blocking word of the protocol must be added to the rule too.
	for _, word := range []string{
		string(contract.VerdictRequestChanges), string(contract.SeverityBlocker),
		string(contract.SeverityImportant), string(contract.EarlierStillPresent),
	} {
		if !reviewer.NamesRejection(`{"x":"` + word + `"}`) {
			t.Errorf("%s does not count as a rejection", word)
		}
	}
	for name, tc := range map[string]struct {
		answer string
		want   contract.RefusalCode
		stops  bool
	}{
		"cut at the token limit after a rejection": {`{"verdict":"REQUEST_CHANGES","verdict_basis":"the lock`, contract.RefusalReviewerTruncated, true},
		"cut at the token limit without one":       {`{"verdict":"APPR`, contract.RefusalReviewerTruncated, false},
		"rejection without a finding":              {`{"verdict":"REQUEST_CHANGES"}`, contract.RefusalVerdictInconsistent, true},
		"approval with a blocker": {`{"verdict":"APPROVE","verdict_basis":"b","findings":[{"severity":"BLOCKER","path":"a.go","line":1,"summary":"s"}]}`,
			contract.RefusalVerdictInconsistent, true},
		"incomplete with a blocking finding": {`{"verdict":"REVIEW_INCOMPLETE","verdict_basis":"b","findings":[{"severity":"IMPORTANT","path":"a.go","line":1,"summary":"s"}]}`,
			contract.RefusalVerdictIncomplete, true},
		"approval with an open earlier finding": {`{"verdict":"APPROVE","verdict_basis":"b","earlier_findings":[{"status":"still_present","reference":"r"}]}`,
			contract.RefusalVerdictInconsistent, true},
		"incomplete with an open earlier finding": {`{"verdict":"REVIEW_INCOMPLETE","verdict_basis":"b","earlier_findings":[{"status":"still_present","reference":"r"}]}`,
			contract.RefusalVerdictIncomplete, true},
		"fenced rejection":        {"```json\n{\"verdict\":\"REQUEST_CHANGES\"}\n```", contract.RefusalVerdictFenced, true},
		"cut off rejection":       {`{"verdict":"REQUEST_CHANGES","findings":[{"sev`, contract.RefusalVerdictInvalid, true},
		"rejection in prose":      {"I requested changes: the lock is lost.", contract.RefusalVerdictInvalid, true},
		"class in lower case":     {`{"verdict":"APPROVE","findings":[{"severity":"blocker"}]}`, contract.RefusalVerdictInvalid, true},
		"fenced approval goes on": {"```json\n{\"verdict\":\"APPROVE\",\"verdict_basis\":\"No BLOCKER or IMPORTANT finding.\"}\n```", contract.RefusalVerdictFenced, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			finish := "stop"
			if tc.want == contract.RefusalReviewerTruncated {
				finish = "length"
			}
			body, err := contract.MarshalDeterministicJSON(map[string]any{"choices": []any{
				map[string]any{"finish_reason": finish, "message": map[string]any{"role": "assistant", "content": tc.answer}}},
				"usage": map[string]any{"prompt_tokens": 7, "completion_tokens": 3}})
			if err != nil {
				t.Fatal(err)
			}
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write(body)
			}))
			defer srv.Close()
			calls := map[string]int{}
			r, err := NewRouter(baseTestConfig(), func(name string) (reviewer.Reviewer, error) {
				calls[name]++
				if name == "primary" {
					return direct.New(config.ReviewerConfig{Kind: "direct", APIFamily: "openai", BaseURL: srv.URL, Model: "m-1",
						APIKeyEnv: "REVIEW_GUARD_TEST_KEY"}, direct.Options{APIKey: "example-key"})
				}
				return funcReviewer(func(context.Context, reviewer.Request) (reviewer.Result, error) {
					return approveVerdict("m-2", 10), nil
				}), nil
			})
			if err != nil {
				t.Fatal(err)
			}
			res, err := r.Run(context.Background(), RunRequest{SnapshotDir: t.TempDir(), UserPrompt: "review", ChangedPaths: []string{"main.go"}, DiffBytes: 10})
			if !tc.stops {
				if err != nil || res.PrimaryRefusal != tc.want || calls["secondary"] != 1 || (finish == "stop" && res.Usage.InputTokens != 7+10) {
					t.Fatalf("err = %v, primary refusal = %s, calls = %v; want the next reviewer", err, res.PrimaryRefusal, calls)
				}
				return
			}
			assertRefusal(t, err, tc.want)
			if calls["primary"] != 1 || calls["secondary"] != 0 {
				t.Fatalf("calls = %v, want the chain to stop", calls)
			}
		})
	}
}
