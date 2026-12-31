package daemon

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mikomiel/review-guard/internal/config"
	"github.com/mikomiel/review-guard/internal/contract"
	"github.com/mikomiel/review-guard/internal/forge/github"
	"github.com/mikomiel/review-guard/internal/verdict"
)

type fakeSource struct {
	mu      sync.Mutex
	prs     []github.PolledPullRequest
	listErr error
	states  map[int]string
	removed []string
	rmErr   error
}

func (f *fakeSource) ListPolledPullRequests(context.Context, []string, string) ([]github.PolledPullRequest, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.listErr != nil {
		return nil, f.listErr
	}
	out := make([]github.PolledPullRequest, len(f.prs))
	copy(out, f.prs)
	return out, nil
}

func (f *fakeSource) GetPullRequestState(_ context.Context, _ string, number int) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if state, ok := f.states[number]; ok {
		return state, nil
	}
	return "OPEN", nil
}

func (f *fakeSource) RemoveLabel(_ context.Context, repo string, number int, label string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.rmErr != nil {
		return f.rmErr
	}
	f.removed = append(f.removed, repo+"#"+label)
	return nil
}

func intPtr(v int) *int { return &v }

func baseTriggers() config.TriggersConfig {
	return config.TriggersConfig{
		Repositories:        []string{"example-org/example-repo"},
		Label:               "review-guard",
		AllowedRequesters:   []string{"maintainer"},
		MaxReviewsPerPass:   intPtr(2),
		MaxRetriesPerHead:   intPtr(2),
		AutoRefreshApproved: true,
		RemoveLabelOnPost:   true,
		PollIntervalSeconds: intPtr(60),
	}
}

func TestPollerAuthorizationDraftCapAndLabelRemoval(t *testing.T) {
	t.Parallel()

	src := &fakeSource{
		prs: []github.PolledPullRequest{
			{
				Repository:     "example-org/example-repo",
				Number:         1,
				State:          "OPEN",
				HeadSHA:        strings.Repeat("1", 40),
				HasTargetLabel: true,
				LabelActor:     "untrusted",
			},
			{
				Repository:     "example-org/example-repo",
				Number:         2,
				State:          "OPEN",
				Draft:          true,
				HeadSHA:        strings.Repeat("2", 40),
				HasTargetLabel: true,
				LabelActor:     "maintainer",
			},
			{
				Repository:     "example-org/example-repo",
				Number:         3,
				State:          "OPEN",
				HeadSHA:        strings.Repeat("3", 40),
				HasTargetLabel: true,
				LabelActor:     "maintainer",
			},
			{
				Repository:     "example-org/example-repo",
				Number:         4,
				State:          "OPEN",
				HeadSHA:        strings.Repeat("4", 40),
				HasTargetLabel: true,
				LabelActor:     "maintainer",
			},
			{
				Repository:     "example-org/example-repo",
				Number:         5,
				State:          "OPEN",
				HeadSHA:        strings.Repeat("5", 40),
				HasTargetLabel: true,
				LabelActor:     "maintainer",
			},
		},
	}

	var reviewed []int
	p, err := NewPoller(Options{
		Triggers: baseTriggers(),
		Source:   src,
		Now:      func() time.Time { return time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC) },
		ReviewPR: func(_ context.Context, pr github.PolledPullRequest) (*contract.ReviewResult, error) {
			reviewed = append(reviewed, pr.Number)
			return &contract.ReviewResult{
				OK:     true,
				Posted: &contract.PostedReview{Kind: "review", Event: "APPROVED"},
			}, nil
		},
	})
	if err != nil {
		t.Fatalf("NewPoller: %v", err)
	}

	report, err := p.PollOnce(context.Background())
	if err != nil {
		t.Fatalf("PollOnce: %v", err)
	}
	if len(report.Decisions) != 5 {
		t.Fatalf("len(decisions) = %d, want 5", len(report.Decisions))
	}
	wantActions := []Action{ActionRefused, ActionSkipped, ActionReviewed, ActionReviewed, ActionDeferred}
	for i, want := range wantActions {
		if report.Decisions[i].Action != want {
			t.Errorf("decision[%d] (PR#%d) action = %q, want %q (reason=%q)", i, report.Decisions[i].PullRequest, report.Decisions[i].Action, want, report.Decisions[i].Reason)
		}
	}
	if len(reviewed) != 2 || reviewed[0] != 3 || reviewed[1] != 4 {
		t.Fatalf("reviewed = %v, want [3 4]", reviewed)
	}
	if !report.Decisions[2].LabelRemoved || !report.Decisions[3].LabelRemoved {
		t.Fatalf("expected labels removed on posted PRs: %+v", report.Decisions[2:4])
	}
	if len(src.removed) != 2 {
		t.Fatalf("src.removed = %v, want 2 removals", src.removed)
	}
}

func TestPollerRetryCap(t *testing.T) {
	t.Parallel()

	src := &fakeSource{
		prs: []github.PolledPullRequest{{
			Repository:     "example-org/example-repo",
			Number:         10,
			State:          "OPEN",
			HeadSHA:        strings.Repeat("a", 40),
			HasTargetLabel: true,
			LabelActor:     "maintainer",
		}},
	}
	var calls int
	p, err := NewPoller(Options{
		Triggers: baseTriggers(),
		Source:   src,
		ReviewPR: func(context.Context, github.PolledPullRequest) (*contract.ReviewResult, error) {
			calls++
			return nil, contract.NewRefusal(contract.RefusalForgeError, "temporary outage")
		},
	})
	if err != nil {
		t.Fatalf("NewPoller: %v", err)
	}

	for pass := 1; pass <= 3; pass++ {
		rep, err := p.PollOnce(context.Background())
		if err != nil {
			t.Fatalf("pass %d: %v", pass, err)
		}
		if rep.Decisions[0].Action != ActionRefused {
			t.Fatalf("pass %d: action = %q, want refused", pass, rep.Decisions[0].Action)
		}
		if pass == 3 && !strings.Contains(rep.Decisions[0].Reason, "retry cap") {
			t.Fatalf("pass 3: reason = %q, want retry cap", rep.Decisions[0].Reason)
		}
	}
	if calls != 2 {
		t.Fatalf("calls = %d, want 2 (max_retries_per_head)", calls)
	}
}

func TestPollerAutoRefreshZeroLLMAndNewAuthorCommitSkip(t *testing.T) {
	t.Parallel()

	oldHead := strings.Repeat("b", 40)
	cleanHead := strings.Repeat("c", 40)
	newCommitHead := strings.Repeat("d", 40)

	src := &fakeSource{
		prs: []github.PolledPullRequest{
			{
				Repository:     "example-org/example-repo",
				Number:         20,
				State:          "OPEN",
				HeadSHA:        cleanHead,
				OwnReviewState: "APPROVED",
				OwnReviewBody:  "<!-- review-guard:" + oldHead + " -->",
			},
			{
				Repository:     "example-org/example-repo",
				Number:         21,
				State:          "OPEN",
				HeadSHA:        newCommitHead,
				OwnReviewState: "APPROVED",
				OwnReviewBody:  "<!-- review-guard:" + oldHead + " -->",
			},
		},
	}

	var llmCalls atomic.Int32
	p, err := NewPoller(Options{
		Triggers: baseTriggers(),
		Source:   src,
		ReviewPR: func(context.Context, github.PolledPullRequest) (*contract.ReviewResult, error) {
			llmCalls.Add(1)
			return nil, errors.New("paid LLM review must never run for auto-refresh")
		},
		RefreshPR: func(_ context.Context, pr github.PolledPullRequest) (*contract.ReviewResult, error) {
			if pr.Number == 20 {
				return &contract.ReviewResult{
					OK:           true,
					CleanRefresh: &contract.CleanRefreshResult{Approved: true},
					Posted:       &contract.PostedReview{Kind: "review", Event: "APPROVED"},
				}, nil
			}
			// Simulate declined clean refresh because PR#21 has new author commits.
			return &contract.ReviewResult{
				OK:           false,
				CleanRefresh: &contract.CleanRefreshResult{Approved: false, Reason: "non-merge commit found"},
			}, contract.NewRefusal(contract.RefusalReviewerUnavailable, "no reviewer backend configured")
		},
	})
	if err != nil {
		t.Fatalf("NewPoller: %v", err)
	}

	rep, err := p.PollOnce(context.Background())
	if err != nil {
		t.Fatalf("PollOnce: %v", err)
	}
	if llmCalls.Load() != 0 {
		t.Fatalf("expected 0 LLM review calls, got %d", llmCalls.Load())
	}
	if rep.Decisions[0].Action != ActionRefreshed {
		t.Fatalf("PR#20 action = %q, want refreshed (%+v)", rep.Decisions[0].Action, rep.Decisions[0])
	}
	if rep.Decisions[1].Action != ActionSkipped {
		t.Fatalf("PR#21 action = %q, want skipped (%+v)", rep.Decisions[1].Action, rep.Decisions[1])
	}
}

func TestPollerDryRunZeroMutations(t *testing.T) {
	t.Parallel()

	src := &fakeSource{
		prs: []github.PolledPullRequest{
			{
				Repository:     "example-org/example-repo",
				Number:         30,
				State:          "OPEN",
				HeadSHA:        strings.Repeat("1", 40),
				HasTargetLabel: true,
				LabelActor:     "maintainer",
			},
			{
				Repository:     "example-org/example-repo",
				Number:         31,
				State:          "OPEN",
				HeadSHA:        strings.Repeat("2", 40),
				OwnReviewState: "APPROVED",
				OwnReviewBody:  "<!-- review-guard:" + strings.Repeat("3", 40) + " -->",
			},
		},
	}

	var reviewCalls, refreshCalls atomic.Int32
	p, err := NewPoller(Options{
		Triggers: baseTriggers(),
		Source:   src,
		DryRun:   true,
		ReviewPR: func(context.Context, github.PolledPullRequest) (*contract.ReviewResult, error) {
			reviewCalls.Add(1)
			return nil, errors.New("should not run")
		},
		RefreshPR: func(context.Context, github.PolledPullRequest) (*contract.ReviewResult, error) {
			refreshCalls.Add(1)
			return nil, errors.New("should not run")
		},
	})
	if err != nil {
		t.Fatalf("NewPoller: %v", err)
	}

	rep, err := p.PollOnce(context.Background())
	if err != nil {
		t.Fatalf("PollOnce: %v", err)
	}
	if !rep.DryRun {
		t.Fatal("expected DryRun=true")
	}
	if rep.Decisions[0].Action != ActionWouldReview || rep.Decisions[1].Action != ActionWouldRefresh {
		t.Fatalf("unexpected dry-run decisions: %+v", rep.Decisions)
	}
	if reviewCalls.Load() != 0 || refreshCalls.Load() != 0 || len(src.removed) != 0 {
		t.Fatalf("dry-run caused mutations: reviews=%d refreshes=%d removed=%v", reviewCalls.Load(), refreshCalls.Load(), src.removed)
	}
}

func TestPollerMidRunCloseCancelsReview(t *testing.T) {
	t.Parallel()

	src := &fakeSource{
		prs: []github.PolledPullRequest{{
			Repository:     "example-org/example-repo",
			Number:         40,
			State:          "OPEN",
			HeadSHA:        strings.Repeat("f", 40),
			HasTargetLabel: true,
			LabelActor:     "maintainer",
		}},
		states: map[int]string{40: "CLOSED"},
	}

	p, err := NewPoller(Options{
		Triggers:      baseTriggers(),
		Source:        src,
		WatchInterval: 10 * time.Millisecond,
		ReviewPR: func(ctx context.Context, _ github.PolledPullRequest) (*contract.ReviewResult, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		},
	})
	if err != nil {
		t.Fatalf("NewPoller: %v", err)
	}

	rep, err := p.PollOnce(context.Background())
	if err != nil {
		t.Fatalf("PollOnce: %v", err)
	}
	if rep.Decisions[0].Action != ActionSkipped || !strings.Contains(rep.Decisions[0].Reason, "closed or merged") {
		t.Fatalf("unexpected decision on mid-run close: %+v", rep.Decisions[0])
	}
}

func TestPollerMergeConflictsAndBaseChange(t *testing.T) {
	t.Parallel()
	base1, base2, head := strings.Repeat("a", 40), strings.Repeat("b", 40), strings.Repeat("c", 40)
	framed := verdict.FrameReviewBody(verdict.FrameOptions{Base: base1, Head: head, Verdict: &contract.Verdict{Verdict: contract.VerdictApprove}})
	mk := func(num int, m, ms, baseSHA, body string) github.PolledPullRequest {
		return github.PolledPullRequest{
			Repository: "example-org/example-repo", Number: num, State: "OPEN",
			Mergeable: m, MergeStateStatus: ms, BaseSHA: baseSHA, HeadSHA: head,
			HasTargetLabel: true, LabelActor: "maintainer", OwnReviewState: "APPROVED", OwnReviewBody: body,
		}
	}
	cfg := baseTriggers()
	cfg.MaxReviewsPerPass = intPtr(2)
	src := &fakeSource{prs: []github.PolledPullRequest{
		mk(1, "CONFLICTING", "CLEAN", base1, ""),
		mk(2, "MERGEABLE", "DIRTY", base1, ""),
		mk(3, "UNKNOWN", "UNKNOWN", base1, ""),
		mk(4, "MERGEABLE", "CLEAN", base1, framed),
		mk(5, "MERGEABLE", "CLEAN", base2, framed),
		mk(6, "MERGEABLE", "CLEAN", base1, ""),
	}}
	var reviewed []int
	p, err := NewPoller(Options{Triggers: cfg, Source: src, ReviewPR: func(_ context.Context, pr github.PolledPullRequest) (*contract.ReviewResult, error) {
		reviewed = append(reviewed, pr.Number)
		if pr.Number == 6 {
			return nil, contract.NewRefusal(contract.RefusalMergeConflict, "mergeable=false")
		}
		return &contract.ReviewResult{OK: true, Posted: &contract.PostedReview{Kind: "review", Event: "APPROVED"}}, nil
	}})
	if err != nil {
		t.Fatalf("NewPoller: %v", err)
	}
	rep, err := p.PollOnce(context.Background())
	if err != nil {
		t.Fatalf("PollOnce: %v", err)
	}
	wantActions := []Action{ActionSkipped, ActionSkipped, ActionSkipped, ActionSkipped, ActionReviewed, ActionSkipped}
	for i, w := range wantActions {
		if rep.Decisions[i].Action != w || rep.Decisions[i].RetryAttempts != 0 {
			t.Fatalf("decision[%d] = %+v, want action=%s retries=0", i, rep.Decisions[i], w)
		}
	}
	if rep.Decisions[5].RefusalCode != contract.RefusalMergeConflict || len(reviewed) != 2 || reviewed[0] != 5 || reviewed[1] != 6 {
		t.Fatalf("unexpected reviewed=%v d5=%+v", reviewed, rep.Decisions[5])
	}
	if len(src.removed) != 1 || src.removed[0] != "example-org/example-repo#review-guard" {
		t.Fatalf("removed = %v, want only PR#5 label removed", src.removed)
	}
	if len(p.retries) != 0 {
		t.Fatalf("retries = %+v, want empty", p.retries)
	}
}

func TestPollerSkipLabels(t *testing.T) {
	t.Parallel()
	cfg := baseTriggers()
	cfg.SkipLabels = []string{"pr-guard:hold"}
	base, head := strings.Repeat("a", 40), strings.Repeat("b", 40)
	src := &fakeSource{prs: []github.PolledPullRequest{
		{Repository: "example-org/example-repo", Number: 1, State: "OPEN", BaseSHA: base, HeadSHA: head, Labels: []string{"review-guard", "pr-guard:hold"}, HasTargetLabel: true, LabelActor: "maintainer"},
		{Repository: "example-org/example-repo", Number: 2, State: "OPEN", BaseSHA: base, HeadSHA: head, Labels: []string{"pr-guard:hold"}, OwnReviewState: "APPROVED"},
	}}
	var reviewCalls, refreshCalls int
	p, err := NewPoller(Options{
		Triggers: cfg, Source: src,
		ReviewPR: func(context.Context, github.PolledPullRequest) (*contract.ReviewResult, error) {
			reviewCalls++
			return nil, nil
		},
		RefreshPR: func(context.Context, github.PolledPullRequest) (*contract.ReviewResult, error) {
			refreshCalls++
			return nil, nil
		},
	})
	if err != nil {
		t.Fatalf("NewPoller: %v", err)
	}
	rep, err := p.PollOnce(context.Background())
	if err != nil || len(rep.Decisions) != 2 || reviewCalls != 0 || refreshCalls != 0 {
		t.Fatalf("rep=%+v err=%v rev=%d ref=%d", rep, err, reviewCalls, refreshCalls)
	}
	for i, d := range rep.Decisions {
		if d.Action != ActionSkipped || !strings.Contains(d.Reason, "pr-guard:hold") {
			t.Fatalf("decision[%d] = %+v, want skipped for pr-guard:hold", i, d)
		}
	}
}
