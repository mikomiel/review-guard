package routing

import (
	"context"
	"testing"

	"github.com/mikomiel/review-guard/internal/config"
	"github.com/mikomiel/review-guard/internal/contract"
	"github.com/mikomiel/review-guard/internal/reviewer"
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
// next reviewer would hide it.
func TestUnusableRejectionStopsChain(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		raw  string
		want contract.RefusalCode
	}{
		"rejection without a finding": {`{"verdict":"REQUEST_CHANGES"}`, contract.RefusalVerdictInconsistent},
		"approval with a blocker": {`{"verdict":"APPROVE","verdict_basis":"b","findings":[{"severity":"BLOCKER","path":"a.go","line":1,"summary":"s"}]}`,
			contract.RefusalVerdictInconsistent},
		"incomplete with a blocker": {`{"verdict":"REVIEW_INCOMPLETE","verdict_basis":"b","findings":[{"severity":"IMPORTANT","path":"a.go","line":1,"summary":"s"}]}`,
			contract.RefusalVerdictIncomplete},
		"rejection in prose": {"I REQUEST_CHANGES because the lock is lost.", contract.RefusalVerdictInvalid},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			calls := map[string]int{}
			r, err := NewRouter(baseTestConfig(), func(name string) (reviewer.Reviewer, error) {
				return funcReviewer(func(context.Context, reviewer.Request) (reviewer.Result, error) {
					calls[name]++
					if name != "primary" {
						return approveVerdict("m-2", 10), nil
					}
					return reviewer.Result{RawOutput: tc.raw, Model: "m-1"}, nil
				}), nil
			})
			if err != nil {
				t.Fatal(err)
			}
			_, err = r.Run(context.Background(), RunRequest{ChangedPaths: []string{"main.go"}, DiffBytes: 10})
			assertRefusal(t, err, tc.want)
			if calls["primary"] != 1 || calls["secondary"] != 0 {
				t.Fatalf("calls = %v, want the chain to stop", calls)
			}
		})
	}
}
