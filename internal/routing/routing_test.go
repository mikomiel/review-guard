package routing

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/mikomiel/review-guard/internal/config"
	"github.com/mikomiel/review-guard/internal/contract"
	"github.com/mikomiel/review-guard/internal/forge"
	"github.com/mikomiel/review-guard/internal/reviewer"
)

type funcReviewer func(ctx context.Context, req reviewer.Request) (reviewer.Result, error)

func (f funcReviewer) Review(ctx context.Context, req reviewer.Request) (reviewer.Result, error) {
	return f(ctx, req)
}

func intPtr(v int) *int       { return &v }
func int64Ptr(v int64) *int64 { return &v }

func makeVerdictResult(v contract.Verdict, model string, usage contract.Usage, filesRead []contract.FileRead) reviewer.Result {
	raw, _ := contract.MarshalDeterministicJSON(v)
	return reviewer.Result{
		Verdict:   v,
		RawOutput: string(raw),
		Model:     model,
		Usage:     usage,
		FilesRead: filesRead,
	}
}

func approveVerdict(model string, tokens int64) reviewer.Result {
	return makeVerdictResult(contract.Verdict{
		Verdict:      contract.VerdictApprove,
		VerdictBasis: "looks clean",
	}, model, contract.Usage{InputTokens: tokens, OutputTokens: 1}, []contract.FileRead{{Path: "a.go", StartLine: 1, EndLine: 2}})
}

func reqChangesVerdict(findings []contract.Finding, earlier []contract.EarlierFinding, model string, tokens int64) reviewer.Result {
	return makeVerdictResult(contract.Verdict{
		Verdict:         contract.VerdictRequestChanges,
		VerdictBasis:    "blocking issue",
		Findings:        findings,
		EarlierFindings: earlier,
	}, model, contract.Usage{InputTokens: tokens, OutputTokens: 2}, []contract.FileRead{{Path: "a.go", StartLine: 1, EndLine: 2}})
}

func assertRefusal(t *testing.T, err error, want contract.RefusalCode) {
	t.Helper()
	if err == nil {
		t.Fatalf("err = nil, want refusal %s", want)
	}
	ref, ok := errors.AsType[*contract.RefusalError](err)
	if !ok {
		t.Fatalf("err = %T (%v), want *contract.RefusalError(%s)", err, err, want)
	}
	if ref.Code != want {
		t.Fatalf("refusal code = %s, want %s (detail: %s)", ref.Code, want, ref.Error())
	}
}

func baseTestConfig() *config.Config {
	return &config.Config{
		Policy: config.PolicyConfig{
			OrdinaryMaxDiffBytes:        int64Ptr(1000),
			OrdinaryMaxFiles:            intPtr(5),
			BudgetSeconds:               intPtr(600),
			StepTimeoutSeconds:          intPtr(300),
			FallbackMarginSeconds:       intPtr(60),
			FirstProgressTimeoutSeconds: intPtr(180),
			IdleTimeoutSeconds:          intPtr(120),
			DocsPaths:                   []string{"docs/**/*.md", "*.md"},
			ProtectedPaths:              []string{"internal/auth/**", "**/security.go"},
			DocsForbidden:               []string{"forbidden-docs"},
			Stage1Rejection:             "final",
		},
		Reviewers: map[string]config.ReviewerConfig{
			"docs":           {Kind: "direct", BaseURL: "https://a.example.test/v1", Model: "m-docs"},
			"primary":        {Kind: "direct", BaseURL: "https://a.example.test/v1", Model: "m-1"},
			"secondary":      {Kind: "direct", BaseURL: "https://b.example.test/v1", Model: "m-2"},
			"stage2":         {Kind: "direct", BaseURL: "https://c.example.test/v1", Model: "m-s2"},
			"forbidden-docs": {Kind: "direct", BaseURL: "https://d.example.test/v1", Model: "m-f"},
		},
		Routing: config.RoutingConfig{
			DefaultReviewer:          "primary",
			TierDocsChain:            []string{"docs"},
			TierOrdinaryChain:        []string{"primary", "secondary"},
			TierProtectedStage1Chain: []string{"primary", "secondary"},
			TierProtectedStage2Chain: []string{"stage2"},
		},
	}
}

func TestGlobAndClassify(t *testing.T) {
	t.Parallel()

	globTests := []struct {
		pattern string
		target  string
		want    bool
	}{
		{"**/*.md", "README.md", true},
		{"**/*.md", "docs/guide/intro.md", true},
		{"**/*.md", "./docs/a.md", true},
		{"docs/**", "docs/a/b/c.txt", true},
		{"docs/*.md", "docs/a.md", true},
		{"docs/*.md", "docs/sub/a.md", false},
		{"auth?.go", "auth1.go", true},
		{"auth?.go", "auth12.go", false},
		{"**/security.go", "security.go", true},
		{"**/security.go", "internal/auth/security.go", true},
		{"literal[1].txt", "literal[1].txt", true},
		{".github/", ".github/workflows/ci.yml", true},
	}
	for _, tc := range globTests {
		if got := MatchGlob(tc.pattern, tc.target); got != tc.want {
			t.Fatalf("MatchGlob(%q, %q) = %v, want %v", tc.pattern, tc.target, got, tc.want)
		}
	}

	policy := baseTestConfig().Policy
	classifyTests := []struct {
		name       string
		paths      []string
		diffBytes  int64
		wantTier   Tier
		wantReason string
	}{
		{"protected glob", []string{"docs/a.md", "internal/auth/login.go"}, 100, TierProtected, "protected_path"},
		{"oversized diff", []string{"docs/a.md"}, 1001, TierProtected, "oversized_diff"},
		{"too many files", []string{"1.md", "2.md", "3.md", "4.md", "5.md", "6.md"}, 100, TierProtected, "too_many_files"},
		{"docs only", []string{"./README.md", "docs/nested/page.md"}, 200, TierDocs, "docs_only"},
		{"mixed docs and code", []string{"README.md", "main.go"}, 200, TierOrdinary, "ordinary"},
		{"empty paths", nil, 0, TierOrdinary, "ordinary"},
	}
	for _, tc := range classifyTests {
		got := Classify(tc.paths, tc.diffBytes, policy)
		if got.Tier != tc.wantTier || got.Reason != tc.wantReason {
			t.Fatalf("%s: got %+v, want %s/%s", tc.name, got, tc.wantTier, tc.wantReason)
		}
	}
}

func TestWatchdogAndFallbackSynctest(t *testing.T) {
	t.Parallel()

	t.Run("first_progress_stall_180s_fallback", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			cfg := baseTestConfig()
			start := time.Now()
			r, err := NewRouter(cfg, func(name string) (reviewer.Reviewer, error) {
				if name == "primary" {
					return funcReviewer(func(ctx context.Context, _ reviewer.Request) (reviewer.Result, error) {
						<-ctx.Done()
						return reviewer.Result{}, ctx.Err()
					}), nil
				}
				return funcReviewer(func(context.Context, reviewer.Request) (reviewer.Result, error) {
					return approveVerdict("m-2", 5), nil
				}), nil
			})
			if err != nil {
				t.Fatalf("NewRouter: %v", err)
			}
			res, err := r.Run(context.Background(), RunRequest{ChangedPaths: []string{"main.go"}, DiffBytes: 10})
			if err != nil {
				t.Fatalf("Run: %v", err)
			}
			if elapsed := time.Since(start); elapsed != 180*time.Second {
				t.Fatalf("elapsed = %v, want 180s", elapsed)
			}
			if res.ReviewerUsed != "secondary" || res.PrimaryReviewer != "primary" || res.PrimaryRefusal != contract.RefusalReviewerStalled {
				t.Fatalf("unexpected fallback metadata: %+v", res)
			}
			if len(res.FallbackAttempts) != 1 || res.FallbackAttempts[0].Code != contract.RefusalReviewerStalled {
				t.Fatalf("unexpected FallbackAttempts: %+v", res.FallbackAttempts)
			}
		})
	})

	t.Run("mid_stream_idle_stall_120s_fallback", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			cfg := baseTestConfig()
			start := time.Now()
			r, _ := NewRouter(cfg, func(name string) (reviewer.Reviewer, error) {
				if name == "primary" {
					return funcReviewer(func(ctx context.Context, req reviewer.Request) (reviewer.Result, error) {
						timer := time.NewTimer(50 * time.Second)
						defer timer.Stop()
						<-timer.C
						req.OnProgress()
						<-ctx.Done()
						return reviewer.Result{}, ctx.Err()
					}), nil
				}
				return funcReviewer(func(context.Context, reviewer.Request) (reviewer.Result, error) {
					return approveVerdict("m-2", 5), nil
				}), nil
			})
			res, err := r.Run(context.Background(), RunRequest{ChangedPaths: []string{"main.go"}, DiffBytes: 10})
			if err != nil {
				t.Fatalf("Run: %v", err)
			}
			if elapsed := time.Since(start); elapsed != 170*time.Second {
				t.Fatalf("elapsed = %v, want 170s (50s + 120s idle)", elapsed)
			}
			if res.PrimaryRefusal != contract.RefusalReviewerStalled || res.ReviewerUsed != "secondary" {
				t.Fatalf("unexpected fallback metadata: %+v", res)
			}
		})
	})

	for _, code := range []contract.RefusalCode{
		contract.RefusalReviewerTimeout,
		contract.RefusalReviewerMalformed,
		contract.RefusalReviewerOutputOverflow,
	} {
		t.Run("non_retryable_"+string(code), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				cfg := baseTestConfig()
				secondaryCalls := 0
				r, _ := NewRouter(cfg, func(name string) (reviewer.Reviewer, error) {
					if name == "primary" {
						return funcReviewer(func(context.Context, reviewer.Request) (reviewer.Result, error) {
							return reviewer.Result{}, contract.NewRefusal(code, "stop")
						}), nil
					}
					secondaryCalls++
					return funcReviewer(func(context.Context, reviewer.Request) (reviewer.Result, error) {
						return approveVerdict("m-2", 1), nil
					}), nil
				})
				res, err := r.Run(context.Background(), RunRequest{ChangedPaths: []string{"main.go"}, DiffBytes: 10})
				assertRefusal(t, err, code)
				if secondaryCalls != 0 || res.PrimaryRefusal != code {
					t.Fatalf("non-retryable code %s fell back (calls=%d res=%+v)", code, secondaryCalls, res)
				}
			})
		})
	}

	for _, code := range []contract.RefusalCode{
		contract.RefusalReviewerTruncated,
		contract.RefusalReviewerUnavailable,
	} {
		t.Run("retryable_"+string(code), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				cfg := baseTestConfig()
				r, _ := NewRouter(cfg, func(name string) (reviewer.Reviewer, error) {
					if name == "primary" {
						if code == contract.RefusalReviewerUnavailable {
							return nil, errors.New("factory down")
						}
						return funcReviewer(func(context.Context, reviewer.Request) (reviewer.Result, error) {
							return reviewer.Result{}, contract.NewRefusal(code, "truncated")
						}), nil
					}
					return funcReviewer(func(context.Context, reviewer.Request) (reviewer.Result, error) {
						return approveVerdict("m-2", 3), nil
					}), nil
				})
				res, err := r.Run(context.Background(), RunRequest{ChangedPaths: []string{"main.go"}, DiffBytes: 10})
				if err != nil {
					t.Fatalf("Run: %v", err)
				}
				if res.ReviewerUsed != "secondary" || res.PrimaryRefusal != code {
					t.Fatalf("unexpected fallback result: %+v", res)
				}
			})
		})
	}

	t.Run("budget_exhausted_refuses_fallback", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			cfg := baseTestConfig()
			cfg.Policy.BudgetSeconds = intPtr(200)
			cfg.Policy.FirstProgressTimeoutSeconds = intPtr(150)
			cfg.Policy.FallbackMarginSeconds = intPtr(60)
			secondaryCalls := 0
			r, _ := NewRouter(cfg, func(name string) (reviewer.Reviewer, error) {
				if name == "primary" {
					return funcReviewer(func(ctx context.Context, _ reviewer.Request) (reviewer.Result, error) {
						<-ctx.Done()
						return reviewer.Result{}, ctx.Err()
					}), nil
				}
				secondaryCalls++
				return funcReviewer(func(context.Context, reviewer.Request) (reviewer.Result, error) {
					return approveVerdict("m-2", 1), nil
				}), nil
			})
			_, err := r.Run(context.Background(), RunRequest{ChangedPaths: []string{"main.go"}, DiffBytes: 10})
			assertRefusal(t, err, contract.RefusalReviewerTimeout)
			if secondaryCalls != 0 {
				t.Fatalf("secondary should not run when remaining < fallbackMargin")
			}
		})
	})

	t.Run("non_cooperative_reviewer_falls_back_after_cancel_grace", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			cfg := baseTestConfig()
			release := make(chan struct{})
			defer close(release)
			start := time.Now()
			r, _ := NewRouter(cfg, func(name string) (reviewer.Reviewer, error) {
				if name == "primary" {
					return funcReviewer(func(context.Context, reviewer.Request) (reviewer.Result, error) {
						<-release
						return reviewer.Result{}, errors.New("late exit")
					}), nil
				}
				return funcReviewer(func(context.Context, reviewer.Request) (reviewer.Result, error) {
					return approveVerdict("m-2", 5), nil
				}), nil
			})
			res, err := r.Run(context.Background(), RunRequest{ChangedPaths: []string{"main.go"}, DiffBytes: 10})
			if err != nil {
				t.Fatalf("Run: %v", err)
			}
			wantElapsed := 180*time.Second + defaultCancelGrace
			if elapsed := time.Since(start); elapsed != wantElapsed {
				t.Fatalf("elapsed = %v, want %v", elapsed, wantElapsed)
			}
			if res.ReviewerUsed != "secondary" || res.PrimaryRefusal != contract.RefusalReviewerStalled {
				t.Fatalf("unexpected fallback metadata: %+v", res)
			}
		})
	})

	t.Run("watchdog_explicit_cancel_grace", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			release := make(chan struct{})
			defer close(release)
			start := time.Now()
			rev := funcReviewer(func(context.Context, reviewer.Request) (reviewer.Result, error) {
				<-release
				return reviewer.Result{}, errors.New("late")
			})
			_, err := RunWithWatchdog(context.Background(), rev, reviewer.Request{}, WatchdogConfig{
				FirstProgressTimeout: 10 * time.Second,
				CancelGrace:          5 * time.Second,
			})
			assertRefusal(t, err, contract.RefusalReviewerStalled)
			if elapsed := time.Since(start); elapsed != 15*time.Second {
				t.Fatalf("elapsed = %v, want 15s", elapsed)
			}
		})
	})

	t.Run("multi_turn_on_turn_start_allows_first_progress_per_turn", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			cfg := baseTestConfig()
			start := time.Now()
			r, _ := NewRouter(cfg, func(string) (reviewer.Reviewer, error) {
				return funcReviewer(func(_ context.Context, req reviewer.Request) (reviewer.Result, error) {
					req.OnTurnStart()
					t1 := time.NewTimer(10 * time.Second)
					defer t1.Stop()
					<-t1.C
					req.OnProgress()

					req.OnTurnStart()
					t2 := time.NewTimer(150 * time.Second)
					defer t2.Stop()
					<-t2.C
					req.OnProgress()
					return approveVerdict("m-1", 10), nil
				}), nil
			})
			res, err := r.Run(context.Background(), RunRequest{ChangedPaths: []string{"main.go"}, DiffBytes: 10})
			if err != nil {
				t.Fatalf("Run: %v", err)
			}
			if elapsed := time.Since(start); elapsed != 160*time.Second {
				t.Fatalf("elapsed = %v, want 160s", elapsed)
			}
			if res.Verdict == nil || res.Verdict.Verdict != contract.VerdictApprove {
				t.Fatalf("unexpected result: %+v", res)
			}
		})
	})

	t.Run("multi_turn_on_turn_start_hung_turn2_stalls_at_180s", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			cfg := baseTestConfig()
			start := time.Now()
			r, _ := NewRouter(cfg, func(name string) (reviewer.Reviewer, error) {
				if name == "primary" {
					return funcReviewer(func(ctx context.Context, req reviewer.Request) (reviewer.Result, error) {
						req.OnTurnStart()
						t1 := time.NewTimer(10 * time.Second)
						defer t1.Stop()
						<-t1.C
						req.OnProgress()

						req.OnTurnStart()
						<-ctx.Done()
						return reviewer.Result{}, ctx.Err()
					}), nil
				}
				return funcReviewer(func(context.Context, reviewer.Request) (reviewer.Result, error) {
					return approveVerdict("m-2", 5), nil
				}), nil
			})
			res, err := r.Run(context.Background(), RunRequest{ChangedPaths: []string{"main.go"}, DiffBytes: 10})
			if err != nil {
				t.Fatalf("Run: %v", err)
			}
			if elapsed := time.Since(start); elapsed != 190*time.Second {
				t.Fatalf("elapsed = %v, want 190s (10s turn 1 + 180s stalled turn 2)", elapsed)
			}
			if res.ReviewerUsed != "secondary" || res.PrimaryRefusal != contract.RefusalReviewerStalled {
				t.Fatalf("unexpected fallback metadata: %+v", res)
			}
		})
	})
}

func TestDocsForbiddenAndTwoStageProtected(t *testing.T) {
	t.Parallel()

	t.Run("docs_forbidden_enforced_at_runtime", func(t *testing.T) {
		cfg := baseTestConfig()
		cfg.Routing.TierDocsChain = []string{"forbidden-docs"}
		r, _ := NewRouter(cfg, func(string) (reviewer.Reviewer, error) {
			t.Fatal("forbidden docs reviewer must never be invoked")
			return nil, nil
		})
		_, err := r.Run(context.Background(), RunRequest{ChangedPaths: []string{"README.md"}, DiffBytes: 10})
		assertRefusal(t, err, contract.RefusalConfigInvalid)
	})

	t.Run("stage1_approve_escalates_to_stage2_and_accumulates_usage", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			cfg := baseTestConfig()
			r, _ := NewRouter(cfg, func(name string) (reviewer.Reviewer, error) {
				if name == "primary" {
					return funcReviewer(func(context.Context, reviewer.Request) (reviewer.Result, error) {
						return approveVerdict("m-1", 100), nil
					}), nil
				}
				if name == "stage2" {
					return funcReviewer(func(context.Context, reviewer.Request) (reviewer.Result, error) {
						return approveVerdict("m-s2", 250), nil
					}), nil
				}
				return nil, errors.New("unexpected")
			})
			res, err := r.Run(context.Background(), RunRequest{ChangedPaths: []string{"internal/auth/a.go"}, DiffBytes: 10})
			if err != nil {
				t.Fatalf("Run: %v", err)
			}
			if res.Stage != "stage2" || res.Stage1Reviewer != "primary" || res.Stage1Model != "m-1" || res.Stage1Verdict != "APPROVE" {
				t.Fatalf("unexpected stage metadata: %+v", res)
			}
			if res.Usage.InputTokens != 350 || res.Usage.OutputTokens != 2 {
				t.Fatalf("usage not accumulated: %+v", res.Usage)
			}
		})
	})

	t.Run("stage1_approve_budget_exhausted_before_stage2", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			cfg := baseTestConfig()
			cfg.Policy.BudgetSeconds = intPtr(120)
			cfg.Policy.StepTimeoutSeconds = intPtr(50)
			cfg.Policy.FallbackMarginSeconds = intPtr(80)
			s2Calls := 0
			r, _ := NewRouter(cfg, func(name string) (reviewer.Reviewer, error) {
				if name == "primary" {
					return funcReviewer(func(_ context.Context, req reviewer.Request) (reviewer.Result, error) {
						timer := time.NewTimer(45 * time.Second)
						defer timer.Stop()
						<-timer.C
						req.OnProgress()
						return approveVerdict("m-1", 10), nil
					}), nil
				}
				s2Calls++
				return funcReviewer(func(context.Context, reviewer.Request) (reviewer.Result, error) {
					return approveVerdict("m-s2", 10), nil
				}), nil
			})
			res, err := r.Run(context.Background(), RunRequest{ChangedPaths: []string{"internal/auth/a.go"}, DiffBytes: 10})
			assertRefusal(t, err, contract.RefusalReviewerTimeout)
			if res.Verdict != nil || res.Stage1Verdict != "APPROVE" {
				t.Fatalf("pre-stage2 budget refusal must clear Verdict while keeping Stage1Verdict: %+v", res)
			}
			if s2Calls != 0 {
				t.Fatalf("stage 2 must not start when remaining budget < fallbackMargin")
			}
		})
	})

	t.Run("stage2_fork_refused_clears_stage1_verdict", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			cfg := baseTestConfig()
			cfg.Policy.ForkAllowedReviewers = []string{"primary"}
			r, _ := NewRouter(cfg, func(name string) (reviewer.Reviewer, error) {
				if name == "primary" {
					return funcReviewer(func(context.Context, reviewer.Request) (reviewer.Result, error) {
						return approveVerdict("m-1", 10), nil
					}), nil
				}
				t.Fatal("disallowed stage 2 reviewer must not run")
				return nil, nil
			})
			res, err := r.Run(context.Background(), RunRequest{ChangedPaths: []string{"internal/auth/a.go"}, DiffBytes: 10, IsFork: true})
			assertRefusal(t, err, contract.RefusalForkReviewerRefused)
			if res.Verdict != nil || res.Stage1Verdict != "APPROVE" {
				t.Fatalf("stage2 fork refusal must clear Verdict while keeping Stage1Verdict: %+v", res)
			}
		})
	})

	t.Run("stage2_budget_reserved_caps_stage1_fallback", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			cfg := baseTestConfig()
			start := time.Now()
			r, _ := NewRouter(cfg, func(name string) (reviewer.Reviewer, error) {
				if name == "primary" {
					return funcReviewer(func(ctx context.Context, _ reviewer.Request) (reviewer.Result, error) {
						<-ctx.Done()
						return reviewer.Result{}, ctx.Err()
					}), nil
				}
				return funcReviewer(func(ctx context.Context, _ reviewer.Request) (reviewer.Result, error) {
					<-ctx.Done()
					return reviewer.Result{}, ctx.Err()
				}), nil
			})
			_, err := r.Run(context.Background(), RunRequest{ChangedPaths: []string{"internal/auth/a.go"}, DiffBytes: 10})
			assertRefusal(t, err, contract.RefusalReviewerTimeout)
			if elapsed := time.Since(start); elapsed != 300*time.Second {
				t.Fatalf("elapsed = %v, want 300s (stage1 capped to preserve stage2 reserve)", elapsed)
			}
		})
	})

	t.Run("stage2_gets_full_300s_when_stage1_finishes_in_250s", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			cfg := baseTestConfig()
			var s2Timeout time.Duration
			r, _ := NewRouter(cfg, func(name string) (reviewer.Reviewer, error) {
				if name == "primary" {
					return funcReviewer(func(_ context.Context, req reviewer.Request) (reviewer.Result, error) {
						req.OnTurnStart()
						t1 := time.NewTimer(125 * time.Second)
						defer t1.Stop()
						<-t1.C
						req.OnProgress()

						req.OnTurnStart()
						t2 := time.NewTimer(125 * time.Second)
						defer t2.Stop()
						<-t2.C
						req.OnProgress()
						return approveVerdict("m-1", 10), nil
					}), nil
				}
				return funcReviewer(func(_ context.Context, req reviewer.Request) (reviewer.Result, error) {
					s2Timeout = req.Timeout
					return approveVerdict("m-s2", 20), nil
				}), nil
			})
			res, err := r.Run(context.Background(), RunRequest{ChangedPaths: []string{"internal/auth/a.go"}, DiffBytes: 10})
			if err != nil {
				t.Fatalf("Run: %v", err)
			}
			if s2Timeout != 300*time.Second {
				t.Fatalf("stage 2 Timeout = %v, want 300s", s2Timeout)
			}
			if res.Stage != "stage2" || res.Verdict == nil || res.Verdict.Verdict != contract.VerdictApprove {
				t.Fatalf("unexpected result: %+v", res)
			}
		})
	})

	rejCases := []struct {
		name         string
		mode         string
		findings     []contract.Finding
		earlier      []contract.EarlierFinding
		wantStage    string
		wantS2Prompt bool
	}{
		{
			name:      "final short circuits",
			mode:      "final",
			findings:  []contract.Finding{{Severity: contract.SeverityImportant, Summary: "issue"}},
			wantStage: "stage1",
		},
		{
			name:         "confirm escalates with fenced findings",
			mode:         "confirm",
			findings:     []contract.Finding{{Severity: contract.SeverityBlocker, Path: "a.go", Line: 3, Summary: "bug"}},
			wantStage:    "stage2",
			wantS2Prompt: true,
		},
		{
			name:         "confirm_single_important escalates on single important",
			mode:         "confirm_single_important",
			findings:     []contract.Finding{{Severity: contract.SeverityImportant, Path: "a.go", Line: 4, Summary: "single"}},
			wantStage:    "stage2",
			wantS2Prompt: true,
		},
		{
			name:      "confirm_single_important short circuits on blocker",
			mode:      "confirm_single_important",
			findings:  []contract.Finding{{Severity: contract.SeverityBlocker, Summary: "crit"}},
			wantStage: "stage1",
		},
		{
			name: "confirm_single_important short circuits on two important",
			mode: "confirm_single_important",
			findings: []contract.Finding{
				{Severity: contract.SeverityImportant, Summary: "one"},
				{Severity: contract.SeverityImportant, Summary: "two"},
			},
			wantStage: "stage1",
		},
		{
			name:      "confirm_single_important short circuits on still_present",
			mode:      "confirm_single_important",
			findings:  []contract.Finding{{Severity: contract.SeverityImportant, Summary: "one"}},
			earlier:   []contract.EarlierFinding{{Status: contract.EarlierStillPresent, Reference: "R1"}},
			wantStage: "stage1",
		},
	}

	for _, tc := range rejCases {
		t.Run("stage1_rejection_"+tc.name, func(t *testing.T) {
			cfg := baseTestConfig()
			cfg.Policy.Stage1Rejection = tc.mode
			var s2Prompt string
			r, _ := NewRouter(cfg, func(name string) (reviewer.Reviewer, error) {
				if name == "primary" {
					return funcReviewer(func(context.Context, reviewer.Request) (reviewer.Result, error) {
						return reqChangesVerdict(tc.findings, tc.earlier, "m-1", 10), nil
					}), nil
				}
				return funcReviewer(func(_ context.Context, req reviewer.Request) (reviewer.Result, error) {
					s2Prompt = req.UserPrompt
					return approveVerdict("m-s2", 20), nil
				}), nil
			})
			res, err := r.Run(context.Background(), RunRequest{ChangedPaths: []string{"internal/auth/a.go"}, DiffBytes: 10})
			if err != nil {
				t.Fatalf("Run: %v", err)
			}
			if res.Stage != tc.wantStage {
				t.Fatalf("Stage = %q, want %q", res.Stage, tc.wantStage)
			}
			if tc.wantS2Prompt {
				if !strings.Contains(s2Prompt, "<<<BEGIN_UNTRUSTED_stage1-findings_") || !strings.Contains(s2Prompt, "<<<END_UNTRUSTED_stage1-findings_") {
					t.Fatalf("stage 2 prompt missing fenced stage1-findings: %q", s2Prompt)
				}
			}
		})
	}
}

func TestForkPolicyFilterAndChainWarnings(t *testing.T) {
	t.Parallel()

	pr := &forge.PullRequest{IsFork: true, HeadRepoFullName: "fork-user/example-repo"}
	deletedFork := &forge.PullRequest{IsFork: true, HeadRepoFullName: ""}

	assertRefusal(t, CheckForkPolicy("org/repo", pr, config.PolicyConfig{AllowForkReviews: false}), contract.RefusalForkHead)
	assertRefusal(t, CheckForkPolicy("org/repo", deletedFork, config.PolicyConfig{AllowForkReviews: true}), contract.RefusalForkHead)
	assertRefusal(t, CheckForkPolicy("org/other", pr, config.PolicyConfig{AllowForkReviews: true, ForkReviewRepositories: []string{"org/repo"}}), contract.RefusalForkHead)
	if err := CheckForkPolicy("ORG/REPO", pr, config.PolicyConfig{AllowForkReviews: true, ForkReviewRepositories: []string{"org/repo"}}); err != nil {
		t.Fatalf("case-insensitive allowed repo failed: %v", err)
	}

	_, err := FilterForkChain([]string{"primary"}, true, config.PolicyConfig{ForkAllowedReviewers: nil})
	assertRefusal(t, err, contract.RefusalForkReviewerRefused)
	_, err = FilterForkChain([]string{"primary"}, true, config.PolicyConfig{ForkAllowedReviewers: []string{"secondary"}})
	assertRefusal(t, err, contract.RefusalForkReviewerRefused)
	filtered, err := FilterForkChain([]string{"primary", "secondary"}, true, config.PolicyConfig{ForkAllowedReviewers: []string{"secondary"}})
	if err != nil || !slices.Equal(filtered, []string{"secondary"}) {
		t.Fatalf("FilterForkChain = %v err=%v, want [secondary]", filtered, err)
	}

	cfg := baseTestConfig()
	warnings := ChainWarnings(cfg)
	want := []string{
		"routing chain tier_docs uses a single provider (direct:a.example.test)",
		"routing chain tier_protected_stage2 uses a single provider (direct:c.example.test)",
	}
	if !slices.Equal(warnings, want) {
		t.Fatalf("ChainWarnings = %v, want %v", warnings, want)
	}

	// Each chain needs a reviewer that can approve: stage 2 cannot help stage 1.
	kinds := baseTestConfig()
	kinds.Reviewers["first"] = config.ReviewerConfig{Kind: "codex"}
	kinds.Reviewers["second"] = config.ReviewerConfig{Kind: "command", Binary: "my-reviewer"}
	kinds.Reviewers["third"] = config.ReviewerConfig{Kind: "pi"}
	kinds.Routing = config.RoutingConfig{
		TierOrdinaryChain:        []string{"third", "first"},
		TierProtectedStage1Chain: []string{"first", "second"},
		TierProtectedStage2Chain: []string{"second", "third"},
	}
	want = []string{"routing chain tier_protected_stage1 can never approve a change, so add a direct, claude, pi or vibe reviewer to it"}
	if got := ChainWarnings(kinds); !slices.Equal(got, want) {
		t.Fatalf("ChainWarnings = %v, want %v", got, want)
	}

	// ValidateForkRoute covers override, ordinary, and protected stage 1 / stage 2.
	noopFactory := func(string) (reviewer.Reviewer, error) { return nil, errors.New("unused") }

	cfg.Policy.ForkAllowedReviewers = []string{"primary"}
	rFork, _ := NewRouter(cfg, noopFactory)
	if err := rFork.ValidateForkRoute([]string{"internal/auth/a.go"}, 10, false, "secondary", false); err != nil {
		t.Fatalf("non-fork should bypass fork route validation: %v", err)
	}
	if err := rFork.ValidateForkRoute([]string{"main.go"}, 10, true, "primary", false); err != nil {
		t.Fatalf("allowed override failed: %v", err)
	}
	assertRefusal(t, rFork.ValidateForkRoute([]string{"main.go"}, 10, true, "secondary", false), contract.RefusalForkReviewerRefused)
	if err := rFork.ValidateForkRoute([]string{"main.go"}, 10, true, "", false); err != nil {
		t.Fatalf("allowed ordinary chain failed: %v", err)
	}
	// Stage 1 ("primary") is allowed, Stage 2 ("stage2") is not.
	assertRefusal(t, rFork.ValidateForkRoute([]string{"internal/auth/a.go"}, 10, true, "", false), contract.RefusalForkReviewerRefused)

	cfg.Policy.ForkAllowedReviewers = []string{"stage2"}
	rStage1Blocked, _ := NewRouter(cfg, noopFactory)
	assertRefusal(t, rStage1Blocked.ValidateForkRoute([]string{"internal/auth/a.go"}, 10, true, "", false), contract.RefusalForkReviewerRefused)

	cfg.Policy.ForkAllowedReviewers = []string{"primary", "stage2"}
	rBothOK, _ := NewRouter(cfg, noopFactory)
	if err := rBothOK.ValidateForkRoute([]string{"internal/auth/a.go"}, 10, true, "", false); err != nil {
		t.Fatalf("allowed protected stage1+stage2 failed: %v", err)
	}

	// Unconfined CLI reviewers in fork_allowed_reviewers are refused fail-closed,
	// while bwrap-confined CLI reviewers are permitted.
	cliCfg := baseTestConfig()
	cliCfg.Reviewers["cli_unconfined"] = config.ReviewerConfig{Kind: "pi", Sandbox: "none"}
	cliCfg.Reviewers["cli_bwrap"] = config.ReviewerConfig{Kind: "pi", Sandbox: "bwrap"}
	cliCfg.Routing.TierOrdinaryChain = []string{"cli_unconfined", "cli_bwrap"}
	cliCfg.Policy.ForkAllowedReviewers = []string{"cli_unconfined"}
	rUnconfined, _ := NewRouter(cliCfg, func(string) (reviewer.Reviewer, error) {
		t.Fatal("unconfined CLI reviewer must never run for fork PRs")
		return nil, nil
	})
	assertRefusal(t, rUnconfined.ValidateForkRoute([]string{"main.go"}, 10, true, "", false), contract.RefusalForkReviewerRefused)
	_, err = rUnconfined.Run(context.Background(), RunRequest{ChangedPaths: []string{"main.go"}, DiffBytes: 10, IsFork: true})
	assertRefusal(t, err, contract.RefusalForkReviewerRefused)
	// Non-fork PRs still accept unconfined CLI reviewers.
	if err := rUnconfined.ValidateForkRoute([]string{"main.go"}, 10, false, "cli_unconfined", false); err != nil {
		t.Fatalf("non-fork should allow unconfined CLI: %v", err)
	}

	cliCfg.Policy.ForkAllowedReviewers = []string{"cli_unconfined", "cli_bwrap"}
	var called []string
	rMixed, _ := NewRouter(cliCfg, func(name string) (reviewer.Reviewer, error) {
		called = append(called, name)
		return funcReviewer(func(context.Context, reviewer.Request) (reviewer.Result, error) {
			return approveVerdict("m-bwrap", 5), nil
		}), nil
	})
	if err := rMixed.ValidateForkRoute([]string{"main.go"}, 10, true, "", false); err != nil {
		t.Fatalf("mixed chain with bwrap should pass ValidateForkRoute: %v", err)
	}
	res, err := rMixed.Run(context.Background(), RunRequest{ChangedPaths: []string{"main.go"}, DiffBytes: 10, IsFork: true})
	if err != nil {
		t.Fatalf("mixed chain fork Run: %v", err)
	}
	if res.ReviewerUsed != "cli_bwrap" || !slices.Equal(called, []string{"cli_bwrap"}) {
		t.Fatalf("fork Run used %q (called=%v), want [cli_bwrap]", res.ReviewerUsed, called)
	}
	assertRefusal(t, rMixed.ValidateForkRoute([]string{"main.go"}, 10, true, "cli_unconfined", false), contract.RefusalForkReviewerRefused)
	_, err = rMixed.Run(context.Background(), RunRequest{ChangedPaths: []string{"main.go"}, DiffBytes: 10, IsFork: true, OverrideReviewer: "cli_unconfined"})
	assertRefusal(t, err, contract.RefusalForkReviewerRefused)

	// forceProtected checks protected stage 1 + stage 2 even when ordinary is disallowed.
	escCfg := baseTestConfig()
	escCfg.Reviewers["ord_only"] = config.ReviewerConfig{Kind: "direct", BaseURL: "https://ord.example.test/v1", Model: "m-ord"}
	escCfg.Routing.TierOrdinaryChain = []string{"ord_only"}
	escCfg.Policy.ForkAllowedReviewers = []string{"primary", "stage2"}
	rEsc, _ := NewRouter(escCfg, noopFactory)
	assertRefusal(t, rEsc.ValidateForkRoute([]string{"main.go"}, 10, true, "", false), contract.RefusalForkReviewerRefused)
	if err := rEsc.ValidateForkRoute([]string{"main.go"}, 10, true, "", true); err != nil {
		t.Fatalf("forceProtected with allowed stage1+stage2 failed: %v", err)
	}
	escCfg.Policy.ForkAllowedReviewers = []string{"primary"}
	rEscS2Blocked, _ := NewRouter(escCfg, noopFactory)
	assertRefusal(t, rEscS2Blocked.ValidateForkRoute([]string{"main.go"}, 10, true, "", true), contract.RefusalForkReviewerRefused)
}

func TestForceProtectedEscalation(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name       string
		paths      []string
		reason     string
		wantReason string
	}{
		{"ordinary_default_reason", []string{"main.go"}, "", "classifier_escalated"},
		{"docs_custom_reason", []string{"README.md"}, "  custom_escalation  ", "custom_escalation"},
		{"protected_keeps_deterministic_reason", []string{"internal/auth/login.go"}, "classifier_escalated", "protected_path"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg := baseTestConfig()
			cfg.Routing.TierDocsChain = []string{"forbidden-docs"}
			var called []string
			r, err := NewRouter(cfg, func(name string) (reviewer.Reviewer, error) {
				called = append(called, name)
				return funcReviewer(func(context.Context, reviewer.Request) (reviewer.Result, error) {
					return approveVerdict("m-"+name, 10), nil
				}), nil
			})
			if err != nil {
				t.Fatalf("NewRouter: %v", err)
			}
			res, err := r.Run(context.Background(), RunRequest{
				ChangedPaths:         tc.paths,
				DiffBytes:            10,
				ForceProtected:       true,
				ForceProtectedReason: tc.reason,
			})
			if err != nil {
				t.Fatalf("Run: %v", err)
			}
			if res.Tier != TierProtected || res.TierReason != tc.wantReason || res.Stage != "stage2" {
				t.Fatalf("got tier=%s reason=%q stage=%q, want %s/%q/stage2", res.Tier, res.TierReason, res.Stage, TierProtected, tc.wantReason)
			}
			if !slices.Equal(called, []string{"primary", "stage2"}) {
				t.Fatalf("called = %v, want [primary stage2]", called)
			}
		})
	}
}
