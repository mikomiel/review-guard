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

type fakeWatchSource struct {
	*fakeSource
	mu       sync.Mutex
	watch    *github.PullRequestWatchState
	watchErr error
}

func (f *fakeWatchSource) GetPullRequestWatchState(context.Context, string, int) (*github.PullRequestWatchState, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.watchErr != nil {
		return nil, f.watchErr
	}
	if f.watch == nil {
		return &github.PullRequestWatchState{State: "OPEN"}, nil
	}
	return f.watch, nil
}

func TestPollerSkipLabels(t *testing.T) {
	t.Parallel()
	base, head := strings.Repeat("a", 40), strings.Repeat("b", 40)
	mkCfg := func() config.TriggersConfig {
		c := baseTriggers()
		c.SkipLabels = []string{"pr-guard:hold"}
		c.MaxReviewsPerPass = intPtr(10)
		return c
	}

	// (a) authorized non-author skips both review & auto-refresh;
	// (b) author-applied, unauthorized, missing-actor, and empty-author skip labels do NOT suppress.
	src := &fakeSource{prs: []github.PolledPullRequest{
		{Repository: "example-org/example-repo", Number: 1, State: "OPEN", Author: "contrib", BaseSHA: base, HeadSHA: head, Labels: []string{"review-guard", "pr-guard:hold"}, LabelActors: map[string]string{"pr-guard:hold": "maintainer"}, HasTargetLabel: true, LabelActor: "maintainer"},
		{Repository: "example-org/example-repo", Number: 2, State: "OPEN", Author: "contrib", BaseSHA: base, HeadSHA: head, Labels: []string{"pr-guard:hold"}, LabelActors: map[string]string{"pr-guard:hold": "maintainer"}, OwnReviewState: "APPROVED"},
		{Repository: "example-org/example-repo", Number: 3, State: "OPEN", Author: "maintainer", BaseSHA: base, HeadSHA: head, Labels: []string{"review-guard", "pr-guard:hold"}, LabelActors: map[string]string{"pr-guard:hold": "maintainer"}, HasTargetLabel: true, LabelActor: "maintainer"},
		{Repository: "example-org/example-repo", Number: 4, State: "OPEN", Author: "contrib", BaseSHA: base, HeadSHA: head, Labels: []string{"review-guard", "pr-guard:hold"}, LabelActors: map[string]string{"pr-guard:hold": "outsider"}, HasTargetLabel: true, LabelActor: "maintainer"},
		{Repository: "example-org/example-repo", Number: 5, State: "OPEN", Author: "contrib", BaseSHA: base, HeadSHA: head, Labels: []string{"review-guard", "pr-guard:hold"}, HasTargetLabel: true, LabelActor: "maintainer"},
		{Repository: "example-org/example-repo", Number: 6, State: "OPEN", Author: "", BaseSHA: base, HeadSHA: head, Labels: []string{"review-guard", "pr-guard:hold"}, LabelActors: map[string]string{"pr-guard:hold": "maintainer"}, HasTargetLabel: true, LabelActor: "maintainer"},
	}}
	var reviewed []int
	var refreshCalls int
	p, err := NewPoller(Options{
		Triggers: mkCfg(), Source: src,
		ReviewPR: func(_ context.Context, pr github.PolledPullRequest) (*contract.ReviewResult, error) {
			reviewed = append(reviewed, pr.Number)
			return &contract.ReviewResult{OK: true}, nil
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
	if err != nil || refreshCalls != 0 {
		t.Fatalf("err=%v refreshCalls=%d", err, refreshCalls)
	}
	for _, i := range []int{0, 1} {
		if rep.Decisions[i].Action != ActionSkipped || !strings.Contains(rep.Decisions[i].Reason, "pr-guard:hold") {
			t.Fatalf("decision[%d] = %+v, want skipped for pr-guard:hold", i, rep.Decisions[i])
		}
	}
	if len(reviewed) != 4 || reviewed[0] != 3 || reviewed[1] != 4 || reviewed[2] != 5 || reviewed[3] != 6 {
		t.Fatalf("reviewed = %v, want [3 4 5 6]", reviewed)
	}

	// (c) mid-run authorized non-author skip label cancels active review (no label removal, no retry bump).
	wSrc := &fakeWatchSource{
		fakeSource: &fakeSource{prs: []github.PolledPullRequest{{Repository: "example-org/example-repo", Number: 7, State: "OPEN", Author: "contrib", BaseSHA: base, HeadSHA: head, Labels: []string{"review-guard"}, HasTargetLabel: true, LabelActor: "maintainer"}}},
		watch:      &github.PullRequestWatchState{State: "OPEN", Author: "contrib", Labels: []string{"review-guard", "pr-guard:hold"}, LabelActors: map[string]string{"pr-guard:hold": "maintainer"}},
	}
	pw, err := NewPoller(Options{
		Triggers: mkCfg(), Source: wSrc, WatchInterval: 10 * time.Millisecond,
		ReviewPR: func(ctx context.Context, _ github.PolledPullRequest) (*contract.ReviewResult, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		},
	})
	if err != nil {
		t.Fatalf("NewPoller watch cancel: %v", err)
	}
	wRep, err := pw.PollOnce(context.Background())
	if err != nil || wRep.Decisions[0].Action != ActionSkipped || wRep.Decisions[0].Reason != "cancelled: skip label applied mid-run" || len(wSrc.removed) != 0 || len(pw.retries) != 0 {
		t.Fatalf("mid-run skip cancel = %+v err=%v removed=%v retries=%v", wRep, err, wSrc.removed, pw.retries)
	}

	// (d) mid-run author-applied or unauthorized skip label does NOT cancel active review.
	for _, actor := range []string{"contrib", "outsider"} {
		noCancelSrc := &fakeWatchSource{
			fakeSource: &fakeSource{prs: []github.PolledPullRequest{{Repository: "example-org/example-repo", Number: 8, State: "OPEN", Author: "contrib", BaseSHA: base, HeadSHA: head, Labels: []string{"review-guard"}, HasTargetLabel: true, LabelActor: "maintainer"}}},
			watch:      &github.PullRequestWatchState{State: "OPEN", Author: "contrib", Labels: []string{"review-guard", "pr-guard:hold"}, LabelActors: map[string]string{"pr-guard:hold": actor}},
		}
		pn, err := NewPoller(Options{
			Triggers: mkCfg(), Source: noCancelSrc, WatchInterval: 5 * time.Millisecond,
			ReviewPR: func(ctx context.Context, _ github.PolledPullRequest) (*contract.ReviewResult, error) {
				select {
				case <-ctx.Done():
					return nil, ctx.Err()
				case <-time.After(25 * time.Millisecond):
					return &contract.ReviewResult{OK: true, Posted: &contract.PostedReview{Kind: "review", Event: "APPROVED"}}, nil
				}
			},
		})
		if err != nil {
			t.Fatalf("NewPoller no-cancel: %v", err)
		}
		nRep, err := pn.PollOnce(context.Background())
		if err != nil || nRep.Decisions[0].Action != ActionReviewed {
			t.Fatalf("actor=%s unexpectedly cancelled: %+v err=%v", actor, nRep, err)
		}
	}
}

type raceWatchSource struct {
	*fakeSource
	entered chan struct{}
	once    sync.Once
	watch   *github.PullRequestWatchState
}

func (r *raceWatchSource) GetPullRequestWatchState(ctx context.Context, _ string, _ int) (*github.PullRequestWatchState, error) {
	r.once.Do(func() { close(r.entered) })
	<-ctx.Done()
	return r.watch, nil
}

func TestPollerWatchSkipLabelRaceOnCompletion(t *testing.T) {
	t.Parallel()
	cfg := baseTriggers()
	cfg.SkipLabels = []string{"pr-guard:hold"}
	src := &raceWatchSource{
		fakeSource: &fakeSource{prs: []github.PolledPullRequest{{
			Repository: "example-org/example-repo", Number: 11, State: "OPEN",
			Author: "contrib", BaseSHA: strings.Repeat("a", 40), HeadSHA: strings.Repeat("b", 40),
			Labels: []string{"review-guard"}, HasTargetLabel: true, LabelActor: "maintainer",
		}}},
		entered: make(chan struct{}),
		watch: &github.PullRequestWatchState{
			State: "OPEN", Author: "contrib",
			Labels: []string{"review-guard", "pr-guard:hold"}, LabelActors: map[string]string{"pr-guard:hold": "maintainer"},
		},
	}
	p, err := NewPoller(Options{
		Triggers: cfg, Source: src, WatchInterval: 5 * time.Millisecond,
		ReviewPR: func(ctx context.Context, _ github.PolledPullRequest) (*contract.ReviewResult, error) {
			select {
			case <-src.entered:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
			return &contract.ReviewResult{OK: true, Posted: &contract.PostedReview{Kind: "review", Event: "APPROVED"}}, nil
		},
	})
	if err != nil {
		t.Fatalf("NewPoller: %v", err)
	}
	rep, err := p.PollOnce(context.Background())
	if err != nil {
		t.Fatalf("PollOnce: %v", err)
	}
	got := rep.Decisions[0]
	if got.Action != ActionSkipped || got.Reason != "cancelled: skip label applied mid-run" || got.LabelRemoved || len(src.removed) != 0 {
		t.Fatalf("race decision = %+v removed=%v, want skipped without label removal", got, src.removed)
	}
}

func TestPollerWatchStateUnavailableCancelsRun(t *testing.T) {
	t.Parallel()
	oldHead := strings.Repeat("a", 40)
	head := strings.Repeat("b", 40)
	cfg := baseTriggers()
	cfg.SkipLabels = []string{"pr-guard:hold"}
	cfg.MaxRetriesPerHead = intPtr(2)

	cases := []struct {
		name          string
		pr            github.PolledPullRequest
		watchErr      error
		refresh       bool
		wantCapAction Action
		wantCapReason string
	}{
		{
			name: "review_history_unreadable",
			pr: github.PolledPullRequest{
				Repository: "example-org/example-repo", Number: 9, State: "OPEN",
				Author: "contrib", BaseSHA: oldHead, HeadSHA: head,
				Labels: []string{"review-guard"}, HasTargetLabel: true, LabelActor: "maintainer",
			},
			watchErr:      contract.NewRefusal(contract.RefusalHistoryUnreadable, "truncated timeline"),
			wantCapAction: ActionRefused,
			wantCapReason: "retry cap reached (2/2)",
		},
		{
			name: "refresh_transport_error",
			pr: github.PolledPullRequest{
				Repository: "example-org/example-repo", Number: 10, State: "OPEN",
				Author: "contrib", BaseSHA: oldHead, HeadSHA: head,
				OwnReviewState: "APPROVED", OwnReviewBody: "<!-- review-guard:" + oldHead + " -->",
			},
			watchErr:      errors.New("watch transport error"),
			refresh:       true,
			wantCapAction: ActionSkipped,
			wantCapReason: "auto-refresh retry cap reached (2/2)",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			src := &fakeWatchSource{
				fakeSource: &fakeSource{prs: []github.PolledPullRequest{tc.pr}},
				watchErr:   tc.watchErr,
			}
			var reviewCalls, refreshCalls atomic.Int32
			opts := Options{
				Triggers:      cfg,
				Source:        src,
				WatchInterval: 10 * time.Millisecond,
				ReviewPR: func(ctx context.Context, _ github.PolledPullRequest) (*contract.ReviewResult, error) {
					reviewCalls.Add(1)
					<-ctx.Done()
					return nil, ctx.Err()
				},
				RefreshPR: func(ctx context.Context, _ github.PolledPullRequest) (*contract.ReviewResult, error) {
					refreshCalls.Add(1)
					<-ctx.Done()
					return nil, ctx.Err()
				},
			}
			p, err := NewPoller(opts)
			if err != nil {
				t.Fatalf("NewPoller: %v", err)
			}
			for pass := 1; pass <= 2; pass++ {
				rep, err := p.PollOnce(context.Background())
				if err != nil {
					t.Fatalf("pass %d PollOnce: %v", pass, err)
				}
				got := rep.Decisions[0]
				if got.Action != ActionRefused || got.Reason != "cancelled: watch state unavailable mid-run" {
					t.Fatalf("pass %d decision = %+v, want action=%s reason=%q", pass, got, ActionRefused, "cancelled: watch state unavailable mid-run")
				}
				if got.LabelRemoved || len(src.removed) != 0 || got.RetryAttempts != pass || len(p.retries) != 1 {
					t.Fatalf("pass %d unexpected side effects: decision=%+v removed=%v retries=%v", pass, got, src.removed, p.retries)
				}
			}
			capRep, err := p.PollOnce(context.Background())
			if err != nil {
				t.Fatalf("pass 3 PollOnce: %v", err)
			}
			capGot := capRep.Decisions[0]
			if capGot.Action != tc.wantCapAction || capGot.Reason != tc.wantCapReason || capGot.RetryAttempts != 2 {
				t.Fatalf("pass 3 decision = %+v, want action=%s reason=%q retries=2", capGot, tc.wantCapAction, tc.wantCapReason)
			}
			if tc.refresh {
				if reviewCalls.Load() != 0 || refreshCalls.Load() != 2 {
					t.Fatalf("calls review=%d refresh=%d, want 0/2", reviewCalls.Load(), refreshCalls.Load())
				}
			} else {
				if reviewCalls.Load() != 2 || refreshCalls.Load() != 0 {
					t.Fatalf("calls review=%d refresh=%d, want 2/0", reviewCalls.Load(), refreshCalls.Load())
				}
			}
		})
	}
}
