// Package daemon implements label-triggered and clean-refresh polling loops
// over GitHub pull requests with requester allowlisting, caps, mid-run
// cancellation, and dry-run reporting.
package daemon

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/mikomiel/review-guard/internal/config"
	"github.com/mikomiel/review-guard/internal/contract"
	"github.com/mikomiel/review-guard/internal/forge/github"
	"github.com/mikomiel/review-guard/internal/verdict"
)

const (
	defaultMaxReviewsPerPass = 5
	defaultMaxRetriesPerHead = 2
	defaultPollInterval      = 60 * time.Second
	defaultWatchInterval     = 15 * time.Second
)

var (
	errPRClosedOrMerged   = errors.New("pull request closed or merged mid-run")
	errPRSkipLabel        = errors.New("skip label applied mid-run")
	errPRWatchUnavailable = errors.New("watch state unavailable mid-run")
)

// Action classifies what PollOnce decided or executed for a pull request.
type Action string

const (
	ActionWouldReview  Action = "would_review"
	ActionWouldRefresh Action = "would_refresh"
	ActionReviewed     Action = "reviewed"
	ActionRefreshed    Action = "refreshed"
	ActionSkipped      Action = "skipped"
	ActionRefused      Action = "refused"
	ActionDeferred     Action = "deferred"
)

// PollDecision records the per-PR outcome of a single poll pass.
type PollDecision struct {
	Repository    string               `json:"repository"`
	PullRequest   int                  `json:"pull_request"`
	HeadSHA       string               `json:"head_sha"`
	Action        Action               `json:"action"`
	Reason        string               `json:"reason,omitzero"`
	LabelActor    string               `json:"label_actor,omitzero"`
	LabelRemoved  bool                 `json:"label_removed,omitzero"`
	PostedEvent   string               `json:"posted_event,omitzero"`
	RefusalCode   contract.RefusalCode `json:"refusal_code,omitzero"`
	RetryAttempts int                  `json:"retry_attempts,omitzero"`
}

// PollReport summarizes one poll pass for structured stdout output.
type PollReport struct {
	At        string         `json:"at"`
	DryRun    bool           `json:"dry_run"`
	Decisions []PollDecision `json:"decisions"`
}

// Source abstracts the GitHub polling and state-watch calls required by Poller.
type Source interface {
	ListPolledPullRequests(ctx context.Context, repos []string, targetLabel string) ([]github.PolledPullRequest, error)
	GetPullRequestState(ctx context.Context, repo string, number int) (string, error)
	RemoveLabel(ctx context.Context, repo string, number int, label string) error
}

// WatchStateSource is an optional extension of Source providing live PR state,
// author, labels, and per-label actor provenance during active reviews.
type WatchStateSource interface {
	GetPullRequestWatchState(ctx context.Context, repo string, number int) (*github.PullRequestWatchState, error)
}

// Options configures a Poller instance.
type Options struct {
	Triggers       config.TriggersConfig
	Source         Source
	ReviewPR       func(ctx context.Context, pr github.PolledPullRequest) (*contract.ReviewResult, error)
	RefreshPR      func(ctx context.Context, pr github.PolledPullRequest) (*contract.ReviewResult, error)
	LegacyPrefixes []string
	Now            func() time.Time
	WatchInterval  time.Duration
	DryRun         bool
}

type retryKey struct {
	repo    string
	number  int
	baseSHA string
	headSHA string
}

// Poller executes label-triggered reviews and zero-LLM clean-refresh checks.
type Poller struct {
	cfg            config.TriggersConfig
	source         Source
	reviewPR       func(ctx context.Context, pr github.PolledPullRequest) (*contract.ReviewResult, error)
	refreshPR      func(ctx context.Context, pr github.PolledPullRequest) (*contract.ReviewResult, error)
	legacyPrefixes []string
	now            func() time.Time
	interval       time.Duration
	watchInterval  time.Duration
	maxPerPass     int
	maxRetries     int
	dryRun         bool

	mu      sync.Mutex
	retries map[retryKey]int
}

// NewPoller validates opts and constructs a Poller.
func NewPoller(opts Options) (*Poller, error) {
	if opts.Source == nil {
		return nil, contract.NewRefusal(contract.RefusalConfigInvalid, "poller source must not be nil")
	}
	if len(opts.Triggers.Repositories) == 0 {
		return nil, contract.NewRefusal(contract.RefusalConfigInvalid, "triggers.repositories must not be empty")
	}
	if strings.TrimSpace(opts.Triggers.Label) == "" {
		return nil, contract.NewRefusal(contract.RefusalConfigInvalid, "triggers.label must not be empty")
	}
	if !opts.DryRun && opts.ReviewPR == nil {
		return nil, contract.NewRefusal(contract.RefusalConfigInvalid, "poller ReviewPR callback is required when dry_run is false")
	}

	maxPerPass := defaultMaxReviewsPerPass
	if opts.Triggers.MaxReviewsPerPass != nil && *opts.Triggers.MaxReviewsPerPass > 0 {
		maxPerPass = *opts.Triggers.MaxReviewsPerPass
	}
	maxRetries := defaultMaxRetriesPerHead
	if opts.Triggers.MaxRetriesPerHead != nil && *opts.Triggers.MaxRetriesPerHead > 0 {
		maxRetries = *opts.Triggers.MaxRetriesPerHead
	}
	interval := defaultPollInterval
	if opts.Triggers.PollIntervalSeconds != nil && *opts.Triggers.PollIntervalSeconds > 0 {
		interval = time.Duration(*opts.Triggers.PollIntervalSeconds) * time.Second
	}
	watchInterval := opts.WatchInterval
	if watchInterval <= 0 {
		watchInterval = defaultWatchInterval
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	legacy := slices.Clone(opts.LegacyPrefixes)
	if len(legacy) == 0 {
		legacy = []string{verdict.DefaultLegacyMarkerPrefix}
	}

	return &Poller{
		cfg:            opts.Triggers,
		source:         opts.Source,
		reviewPR:       opts.ReviewPR,
		refreshPR:      opts.RefreshPR,
		legacyPrefixes: legacy,
		now:            nowFn,
		interval:       interval,
		watchInterval:  watchInterval,
		maxPerPass:     maxPerPass,
		maxRetries:     maxRetries,
		dryRun:         opts.DryRun,
		retries:        make(map[retryKey]int),
	}, nil
}

// Run executes PollOnce repeatedly at the configured interval until ctx is
// canceled or a fatal polling error occurs. OnReport, when non-nil, receives
// each completed pass report.
func (p *Poller) Run(ctx context.Context, onReport func(*PollReport) error) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		report, err := p.PollOnce(ctx)
		if report != nil && onReport != nil {
			if cbErr := onReport(report); cbErr != nil {
				return cbErr
			}
		}
		if err != nil {
			return err
		}
		timer := time.NewTimer(p.interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

// PollOnce runs one discovery and execution pass across configured repositories.
func (p *Poller) PollOnce(ctx context.Context) (*PollReport, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	prs, err := p.source.ListPolledPullRequests(ctx, p.cfg.Repositories, p.cfg.Label)
	if err != nil {
		return nil, err
	}

	report := &PollReport{
		At:        p.now().UTC().Format(time.RFC3339),
		DryRun:    p.dryRun,
		Decisions: make([]PollDecision, 0, len(prs)),
	}

	started := 0
	for _, pr := range prs {
		if err := ctx.Err(); err != nil {
			return report, err
		}
		dec := p.handlePR(ctx, pr, &started)
		report.Decisions = append(report.Decisions, dec)
	}
	return report, nil
}

func (p *Poller) handlePR(ctx context.Context, pr github.PolledPullRequest, started *int) PollDecision {
	base := PollDecision{
		Repository:  pr.Repository,
		PullRequest: pr.Number,
		HeadSHA:     pr.HeadSHA,
		LabelActor:  pr.LabelActor,
	}

	if pr.State != "" && !strings.EqualFold(pr.State, "OPEN") {
		base.Action = ActionSkipped
		base.Reason = "pull request is not open"
		return base
	}
	if pr.Draft && !p.cfg.AllowDrafts {
		base.Action = ActionSkipped
		base.Reason = "draft pull request skipped"
		return base
	}
	if strings.EqualFold(pr.Mergeable, "CONFLICTING") || strings.EqualFold(pr.MergeStateStatus, "DIRTY") {
		base.Action = ActionSkipped
		base.Reason = "pull request has merge conflicts"
		return base
	}
	if strings.EqualFold(pr.Mergeable, "UNKNOWN") {
		base.Action = ActionSkipped
		base.Reason = "pull request mergeability unknown"
		return base
	}
	if skip := p.authorizedSkipLabel(pr.Author, pr.Labels, pr.LabelActors); skip != "" {
		base.Action = ActionSkipped
		base.Reason = fmt.Sprintf("skip label %q present", skip)
		return base
	}

	alreadyReviewedHead := pr.OwnReviewState != "" && matchesOwnReviewChange(pr.OwnReviewBody, pr.BaseSHA, pr.HeadSHA, p.legacyPrefixes)

	if pr.HasTargetLabel {
		if !p.isAuthorizedRequester(pr.LabelActor) {
			base.Action = ActionRefused
			base.Reason = fmt.Sprintf("unauthorized label actor %q", pr.LabelActor)
			return base
		}
		if alreadyReviewedHead {
			base.Action = ActionSkipped
			base.Reason = "head already reviewed"
			return base
		}
		key := retryKey{repo: strings.ToLower(pr.Repository), number: pr.Number, baseSHA: strings.ToLower(pr.BaseSHA), headSHA: strings.ToLower(pr.HeadSHA)}
		if attempts := p.retryCount(key); attempts >= p.maxRetries {
			base.Action = ActionRefused
			base.Reason = fmt.Sprintf("retry cap reached (%d/%d)", attempts, p.maxRetries)
			base.RetryAttempts = attempts
			return base
		}
		if *started >= p.maxPerPass {
			base.Action = ActionDeferred
			base.Reason = fmt.Sprintf("max_reviews_per_pass cap reached (%d)", p.maxPerPass)
			return base
		}
		*started++
		if p.dryRun {
			base.Action = ActionWouldReview
			base.Reason = "authorized target label present"
			return base
		}
		return p.executeWithWatch(ctx, pr, key, false, base)
	}

	// No target label: only consider zero-LLM clean refresh of previously approved PRs.
	if !p.cfg.AutoRefreshApproved {
		base.Action = ActionSkipped
		base.Reason = "target label absent"
		return base
	}
	if !strings.EqualFold(pr.OwnReviewState, "APPROVED") {
		base.Action = ActionSkipped
		base.Reason = "no standing approval for auto-refresh"
		return base
	}
	if alreadyReviewedHead {
		base.Action = ActionSkipped
		base.Reason = "standing approval already covers head"
		return base
	}
	key := retryKey{repo: strings.ToLower(pr.Repository), number: pr.Number, baseSHA: strings.ToLower(pr.BaseSHA), headSHA: strings.ToLower(pr.HeadSHA)}
	if attempts := p.retryCount(key); attempts >= p.maxRetries {
		base.Action = ActionSkipped
		base.Reason = fmt.Sprintf("auto-refresh retry cap reached (%d/%d)", attempts, p.maxRetries)
		base.RetryAttempts = attempts
		return base
	}
	if p.refreshPR == nil {
		base.Action = ActionSkipped
		base.Reason = "no clean-refresh handler configured"
		return base
	}
	if *started >= p.maxPerPass {
		base.Action = ActionDeferred
		base.Reason = fmt.Sprintf("max_reviews_per_pass cap reached (%d)", p.maxPerPass)
		return base
	}
	*started++
	if p.dryRun {
		base.Action = ActionWouldRefresh
		base.Reason = "standing approval may qualify for zero-LLM clean refresh"
		return base
	}
	return p.executeWithWatch(ctx, pr, key, true, base)
}

func (p *Poller) executeWithWatch(ctx context.Context, pr github.PolledPullRequest, key retryKey, refreshOnly bool, base PollDecision) PollDecision {
	runCtx, cancel := context.WithCancelCause(ctx)
	watchCtx, cancelWatch := context.WithCancel(ctx)
	var (
		watchMu    sync.Mutex
		watchCause error
	)
	recordWatch := func(c error) {
		watchMu.Lock()
		if watchCause == nil {
			watchCause = c
		}
		watchMu.Unlock()
		cancel(c)
	}
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		ticker := time.NewTicker(p.watchInterval)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-watchCtx.Done():
				return
			case <-ticker.C:
				if len(p.cfg.SkipLabels) > 0 {
					if ws, ok := p.source.(WatchStateSource); ok {
						st, err := ws.GetPullRequestWatchState(watchCtx, pr.Repository, pr.Number)
						if err != nil || st == nil {
							if watchCtx.Err() != nil {
								return
							}
							recordWatch(errPRWatchUnavailable)
							return
						}
						if st.State != "" && !strings.EqualFold(st.State, "OPEN") {
							recordWatch(errPRClosedOrMerged)
							return
						}
						if p.authorizedSkipLabel(st.Author, st.Labels, st.LabelActors) != "" {
							recordWatch(errPRSkipLabel)
							return
						}
						continue
					}
				}
				state, err := p.source.GetPullRequestState(watchCtx, pr.Repository, pr.Number)
				if err == nil && state != "" && !strings.EqualFold(state, "OPEN") {
					recordWatch(errPRClosedOrMerged)
					return
				}
			}
		}
	}()

	var (
		res *contract.ReviewResult
		err error
	)
	if refreshOnly {
		res, err = p.refreshPR(runCtx, pr)
	} else {
		res, err = p.reviewPR(runCtx, pr)
	}

	close(done)
	cancelWatch()
	wg.Wait()
	cancel(nil)

	cause := watchCause
	if cause == nil {
		cause = context.Cause(runCtx)
	}

	if errors.Is(cause, errPRClosedOrMerged) {
		base.Action = ActionSkipped
		base.Reason = errPRClosedOrMerged.Error()
		return base
	}
	if errors.Is(cause, errPRSkipLabel) {
		base.Action = ActionSkipped
		base.Reason = "cancelled: skip label applied mid-run"
		return base
	}
	if errors.Is(cause, errPRWatchUnavailable) {
		base.RetryAttempts = p.bumpRetry(key)
		base.Action = ActionRefused
		base.Reason = "cancelled: watch state unavailable mid-run"
		return base
	}

	if err != nil {
		if ref, ok := errors.AsType[*contract.RefusalError](err); ok && ref.Code == contract.RefusalMergeConflict {
			base.Action = ActionSkipped
			base.RefusalCode = ref.Code
			base.Reason = ref.Detail
			return base
		}
		attempts := p.bumpRetry(key)
		base.RetryAttempts = attempts
		if ref, ok := errors.AsType[*contract.RefusalError](err); ok {
			base.RefusalCode = ref.Code
			base.Reason = ref.Detail
		} else {
			base.Reason = err.Error()
		}
		if refreshOnly {
			// A declined auto-refresh (for example, new author commits) never triggers an LLM review.
			base.Action = ActionSkipped
			if base.Reason == "" {
				base.Reason = "not eligible for zero-LLM clean refresh"
			}
			return base
		}
		base.Action = ActionRefused
		return base
	}

	if res != nil && res.Posted != nil {
		base.PostedEvent = res.Posted.Event
	}
	if refreshOnly {
		if res != nil && res.CleanRefresh != nil && res.CleanRefresh.Approved && res.Posted != nil {
			base.Action = ActionRefreshed
			base.Reason = "zero-LLM clean refresh approved"
			return base
		}
		attempts := p.bumpRetry(key)
		base.RetryAttempts = attempts
		base.Action = ActionSkipped
		base.Reason = "not eligible for zero-LLM clean refresh"
		if res != nil && res.CleanRefresh != nil && res.CleanRefresh.Reason != "" {
			base.Reason = res.CleanRefresh.Reason
		}
		return base
	}

	base.Action = ActionReviewed
	if res != nil && res.CleanRefresh != nil && res.CleanRefresh.Approved {
		base.Action = ActionRefreshed
		base.Reason = "zero-LLM clean refresh approved"
	}
	if p.cfg.RemoveLabelOnPost && res != nil && res.Posted != nil {
		if rmErr := p.source.RemoveLabel(ctx, pr.Repository, pr.Number, p.cfg.Label); rmErr != nil {
			base.Reason = fmt.Sprintf("posted, but failed to remove label: %v", rmErr)
		} else {
			base.LabelRemoved = true
		}
	}
	return base
}

func matchesOwnReviewChange(body, baseSHA, headSHA string, legacyPrefixes []string) bool {
	if baseSHA != "" {
		if recBase, recHead, ok := verdict.ExtractRecordedChange(body, legacyPrefixes...); ok {
			return strings.EqualFold(recBase, baseSHA) && strings.EqualFold(recHead, headSHA)
		}
	}
	return verdict.NamesHead(body, headSHA, legacyPrefixes...)
}

func (p *Poller) authorizedSkipLabel(author string, labels []string, labelActors map[string]string) string {
	return authorizedSkipLabel(p.cfg.SkipLabels, p.cfg.AllowedRequesters, author, labels, labelActors)
}

func (p *Poller) isAuthorizedRequester(actor string) bool {
	return isAuthorizedRequester(p.cfg.AllowedRequesters, actor)
}

func authorizedSkipLabel(skipLabels, allowedRequesters []string, author string, labels []string, labelActors map[string]string) string {
	for _, lbl := range labels {
		if !slices.Contains(skipLabels, lbl) {
			continue
		}
		actor := strings.TrimSpace(labelActors[lbl])
		if actor == "" || strings.TrimSpace(author) == "" || strings.EqualFold(actor, author) {
			continue
		}
		if isAuthorizedRequester(allowedRequesters, actor) {
			return lbl
		}
	}
	return ""
}

func isAuthorizedRequester(allowedRequesters []string, actor string) bool {
	if strings.TrimSpace(actor) == "" || len(allowedRequesters) == 0 {
		return false
	}
	for _, allowed := range allowedRequesters {
		if strings.EqualFold(allowed, actor) {
			return true
		}
	}
	return false
}

func (p *Poller) retryCount(key retryKey) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.retries[key]
}

func (p *Poller) bumpRetry(key retryKey) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.retries[key]++
	return p.retries[key]
}
