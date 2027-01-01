// Package engine orchestrates exact-head review verification, clean-refresh
// short-circuiting, snapshot creation, reviewer invocation, verdict validation,
// and lock-protected review publication with bounded failed-POST recovery.
package engine

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/mikomiel/review-guard/internal/classifier"
	"github.com/mikomiel/review-guard/internal/config"
	"github.com/mikomiel/review-guard/internal/contract"
	"github.com/mikomiel/review-guard/internal/forge"
	"github.com/mikomiel/review-guard/internal/gitproof"
	"github.com/mikomiel/review-guard/internal/prompt"
	"github.com/mikomiel/review-guard/internal/receipt"
	"github.com/mikomiel/review-guard/internal/reviewer"
	"github.com/mikomiel/review-guard/internal/routing"
	"github.com/mikomiel/review-guard/internal/snapshot"
	"github.com/mikomiel/review-guard/internal/stoprule"
	"github.com/mikomiel/review-guard/internal/verdict"
)

// PostMode selects how a completed review result is published.
type PostMode string

const (
	PostReview  PostMode = "review"
	PostComment PostMode = "comment"
	PostNone    PostMode = "none"

	maxFocusBytes           = 2000
	maxSeverityFindings     = 10
	maxSeveritySnippetBytes = 2 << 10
	maxSeverityFileBytes    = 1 << 20
)

var (
	repoSegmentRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$`)
	hex40Re       = regexp.MustCompile(`^[0-9a-fA-F]{40}$`)
)

// GitFetchOptionsProvider supplies authenticated Git fetch options for
// clean-refresh DAG/diff-tree proofs.
type GitFetchOptionsProvider interface {
	GitFetchOptions(ctx context.Context, repo, baseRef, headRef string) (gitproof.FetchOptions, error)
}

// Options configures an Engine instance.
type Options struct {
	Forge                forge.Forge
	Reviewer             reviewer.Reviewer
	ReviewerName         string
	Router               *routing.Router
	Classifier           *classifier.Client
	Policy               *config.PolicyConfig
	GitFetch             GitFetchOptionsProvider
	ProveCleanRefresh    func(ctx context.Context, repo, reviewedBase, reviewedHead, base, head string) contract.CleanRefreshResult
	MaxDiffBytes         int64
	TarballLimit         int64
	AllowFork            bool
	ForkAllowedReviewers []string
	LockRoot             string
	TempBaseDir          string
	LegacyPrefixes       []string
	Stderr               io.Writer
	MaxTurns             int
	Timeout              time.Duration
	Effort               string

	// StateDir is the private directory of receipts and streaks. When it is
	// empty, no receipt is written and StopRule must be disabled.
	StateDir string
	// ForgeURL separates the state of equal repository names on two forges. It
	// is required with StateDir.
	ForgeURL string
	StopRule stoprule.Config
	Profile  prompt.Profile // zero value: built-in profile
}

// RunRequest identifies one pull-request review run.
type RunRequest struct {
	Repository     string
	PullRequest    int
	Post           PostMode
	Reviewer       string
	ExpectedBase   string
	ExpectedHead   string
	SinceHead      string
	Focus          string
	NoCleanRefresh bool
	RefreshOnly    bool
	RequireOpen    bool
	DisallowDraft  bool
}

// Engine executes exact-head reviews with fail-closed invariants.
type Engine struct {
	forge                forge.Forge
	reviewer             reviewer.Reviewer
	reviewerName         string
	router               *routing.Router
	classifier           *classifier.Client
	policy               *config.PolicyConfig
	gitFetch             GitFetchOptionsProvider
	proveCleanRefresh    func(ctx context.Context, repo, reviewedBase, reviewedHead, base, head string) contract.CleanRefreshResult
	maxDiffBytes         int64
	tarballLimit         int64
	allowFork            bool
	forkAllowedReviewers []string
	lockRoot             string
	tempBaseDir          string
	legacyPrefixes       []string
	stderr               io.Writer
	maxTurns             int
	timeout              time.Duration
	effort               string
	stateDir             string
	forgeURL             string
	stopRule             stoprule.Config
	profile              prompt.Profile
}

// New validates opts and returns a configured Engine.
func New(opts Options) (*Engine, error) {
	if opts.Forge == nil {
		return nil, contract.NewRefusal(contract.RefusalConfigInvalid, "engine forge must not be nil")
	}
	if opts.StopRule.Enabled && opts.StateDir == "" {
		return nil, contract.NewRefusal(contract.RefusalConfigInvalid, "the stop rule needs a state directory")
	}
	if opts.StateDir != "" && opts.ForgeURL == "" {
		return nil, contract.NewRefusal(contract.RefusalConfigInvalid, "a state directory needs a forge URL")
	}
	maxDiff := opts.MaxDiffBytes
	if maxDiff <= 0 {
		maxDiff = snapshot.DefaultMaxDiffBytes
	}
	tarLimit := opts.TarballLimit
	if tarLimit <= 0 {
		tarLimit = forge.TarballLimit
	}
	legacy := slices.Clone(opts.LegacyPrefixes)
	if len(legacy) == 0 {
		legacy = []string{verdict.DefaultLegacyMarkerPrefix}
	}
	profile, err := opts.Profile.Resolve()
	if err != nil {
		return nil, err
	}
	return &Engine{
		profile:              profile,
		forge:                opts.Forge,
		reviewer:             opts.Reviewer,
		reviewerName:         opts.ReviewerName,
		router:               opts.Router,
		classifier:           opts.Classifier,
		policy:               opts.Policy,
		gitFetch:             opts.GitFetch,
		proveCleanRefresh:    opts.ProveCleanRefresh,
		maxDiffBytes:         maxDiff,
		tarballLimit:         tarLimit,
		allowFork:            opts.AllowFork,
		forkAllowedReviewers: slices.Clone(opts.ForkAllowedReviewers),
		lockRoot:             opts.LockRoot,
		tempBaseDir:          opts.TempBaseDir,
		legacyPrefixes:       legacy,
		stderr:               opts.Stderr,
		maxTurns:             opts.MaxTurns,
		timeout:              opts.Timeout,
		effort:               opts.Effort,
		stateDir:             opts.StateDir,
		forgeURL:             opts.ForgeURL,
		stopRule:             opts.StopRule,
	}, nil
}

// Review runs the full exact-head review lifecycle and returns a structured
// ReviewResult populated with known metadata even when refusing.
func (e *Engine) Review(ctx context.Context, req RunRequest) (*contract.ReviewResult, error) {
	start := time.Now()
	result := &contract.ReviewResult{
		Schema:       contract.SchemaVersion,
		Repository:   req.Repository,
		PullRequest:  req.PullRequest,
		ReviewerUsed: e.reviewerName,
	}
	defer func() {
		result.Seconds = time.Since(start).Seconds()
	}()

	tel := newTelemetry(e.stderr, req.Repository, req.PullRequest)
	fail := func(err error) (*contract.ReviewResult, error) {
		result.OK = false
		if ref, ok := errors.AsType[*contract.RefusalError](err); ok {
			result.RefusalCode = ref.Code
			result.RefusalDetail = ref.Detail
		}
		return result, err
	}

	if err := validateRunRequest(&req); err != nil {
		return fail(err)
	}

	// Step 2: verify_identity.
	t := time.Now()
	identity, err := e.forge.GetIdentity(ctx)
	status, code := stepStatus(err)
	tel.step("verify_identity", status, time.Since(t), code)
	if err != nil {
		return fail(err)
	}
	result.ReviewerIdentity = identity

	// Step 3: verify_pr.
	t = time.Now()
	pr, err := e.verifyPR(ctx, req, identity, result)
	status, code = stepStatus(err)
	tel.step("verify_pr", status, time.Since(t), code)
	if err != nil {
		return fail(err)
	}

	// Step 4: check_existing_reviews.
	t = time.Now()
	wantCleanRefresh := req.RefreshOnly || (req.Post == PostReview && strings.TrimSpace(req.Focus) == "" && !req.NoCleanRefresh)
	reviews, issueComments, err := e.fetchHistory(ctx, req.Repository, req.PullRequest, req.Post == PostComment || wantCleanRefresh)
	duplicate := err == nil && req.Post != PostNone &&
		hasOwnDuplicateForChange(reviews, issueComments, identity, pr.BaseSHA, pr.HeadSHA, req.Post, e.legacyPrefixes)
	if duplicate && !e.writesReceipt(req, pr) {
		err = reviewExists(pr.HeadSHA, identity)
	}
	status, code = stepStatus(err)
	tel.step("check_existing_reviews", status, time.Since(t), code)
	if err != nil {
		return fail(err)
	}

	// Recover an earlier run of this exact review, and keep its receipt locked
	// until this run ends.
	var diffRes *forge.CompareResult
	var forceProtected, tierClassified bool
	var forceProtectedReason string
	var attempt *receipt.Attempt
	var receiptID receipt.Identity
	escActive := e.classifier != nil && e.router != nil && strings.TrimSpace(req.Reviewer) == "" && e.classifier.TierReceiptFingerprint() != ""
	defer func() {
		if attempt != nil {
			attempt.Close()
		}
	}()
	if e.writesReceipt(req, pr) {
		// First, so that no decision of this run uses a state that is too old.
		t = time.Now()
		status, code = stepStatus(receipt.Prune(e.stateDir))
		tel.step("prune_receipts", status, time.Since(t), code)

		t = time.Now()
		resume := false
		if escActive {
			var escID receipt.Identity
			var escStatus receipt.Status
			escID, err = e.receiptIdentity(req, identity, pr, reviews, true)
			if err == nil {
				escStatus, err = receipt.ReadStatus(e.stateDir, escID)
			}
			if err == nil && (escStatus.State != receipt.StateNone || escStatus.LockHeld) {
				receiptID, forceProtected, forceProtectedReason, tierClassified = escID, true, "classifier_escalated", true
				attempt, resume, err = e.openAndRecover(ctx, req, escID, duplicate, result)
			}
		}
		if err == nil && !tierClassified {
			if receiptID, err = e.receiptIdentity(req, identity, pr, reviews, false); err == nil {
				attempt, resume, err = e.openAndRecover(ctx, req, receiptID, duplicate, result)
			}
		}
		status, code = stepStatus(err)
		tel.step("receipt", status, time.Since(t), code)
		if err != nil {
			return fail(err)
		}
		if resume && !tierClassified && result.Posted == nil && result.Tier != string(routing.TierProtected) && escActive {
			t = time.Now()
			diffRes, err = e.forge.CompareDiff(ctx, req.Repository, pr.BaseSHA, pr.HeadSHA, e.maxDiffBytes)
			status, code = stepStatus(err)
			tel.step("compare_diff", status, time.Since(t), code)
			if err != nil {
				return fail(err)
			}
			decision := routing.Classify(diffRes.ChangedPaths, diffRes.DiffBytes, e.effectivePolicy())
			escalated := e.classifyTier(ctx, req, pr, diffRes.ChangedPaths, diffRes.DiffBytes, diffRes.TotalCommits, diffRes.Diff, decision.Tier, tel)
			tierClassified = true
			if escalated {
				forceProtected = true
				forceProtectedReason = "classifier_escalated"
				attempt.Close()
				attempt = nil
				*result = resetReviewResult(req, pr, identity, diffRes.DiffSHA256, diffRes.DiffBytes, diffRes.ChangedPaths, "")
				t = time.Now()
				resume = false
				if receiptID, err = e.receiptIdentity(req, identity, pr, reviews, true); err == nil {
					attempt, resume, err = e.openAndRecover(ctx, req, receiptID, duplicate, result)
				}
				status, code = stepStatus(err)
				tel.step("receipt", status, time.Since(t), code)
				if err != nil {
					return fail(err)
				}
			}
		}
		if resume {
			tel.step("run_reviewer", "skipped", 0, "")
			if result.Posted != nil {
				tel.step("post_review", "skipped", 0, "")
				result.OK = true
				return result, nil
			}
			return e.postResult(ctx, req, identity, pr, attempt, result, tel, fail, forceProtected)
		}
	}

	// Step 5: compare_diff.
	if diffRes == nil {
		t = time.Now()
		diffRes, err = e.forge.CompareDiff(ctx, req.Repository, pr.BaseSHA, pr.HeadSHA, e.maxDiffBytes)
		status, code = stepStatus(err)
		tel.step("compare_diff", status, time.Since(t), code)
		if err != nil {
			return fail(err)
		}
	}
	result.DiffSHA256 = diffRes.DiffSHA256
	result.DiffBytes = diffRes.DiffBytes
	result.ChangedPaths = diffRes.ChangedPaths

	if pr.IsFork && e.router != nil {
		err := e.router.ValidateForkRoute(diffRes.ChangedPaths, diffRes.DiffBytes, true, req.Reviewer, forceProtected)
		if err != nil && !req.RefreshOnly && !tierClassified && strings.TrimSpace(req.Reviewer) == "" &&
			e.classifier != nil && e.classifier.TierReceiptFingerprint() != "" {
			decision := routing.Classify(diffRes.ChangedPaths, diffRes.DiffBytes, e.effectivePolicy())
			escalated := e.classifyTier(ctx, req, pr, diffRes.ChangedPaths, diffRes.DiffBytes, diffRes.TotalCommits, diffRes.Diff, decision.Tier, tel)
			tierClassified = true
			if escalated {
				forceProtected = true
				forceProtectedReason = "classifier_escalated"
				err = e.router.ValidateForkRoute(diffRes.ChangedPaths, diffRes.DiffBytes, true, req.Reviewer, true)
			}
		}
		if err != nil {
			return fail(err)
		}
	}

	// Step 6: clean_refresh (only on PostReview without Focus/NoCleanRefresh).
	if wantCleanRefresh {
		t = time.Now()
		posted, refreshErr := e.tryCleanRefresh(ctx, req, identity, pr, reviews, issueComments, result, forceProtected)
		if refreshErr != nil {
			status, code = stepStatus(refreshErr)
			tel.step("clean_refresh", status, time.Since(t), code)
			return fail(refreshErr)
		}
		if posted != nil {
			tel.step("clean_refresh", "ok", time.Since(t), "")
			result.Posted = posted
			result.Verdict = &contract.Verdict{
				Verdict:      contract.VerdictApprove,
				VerdictBasis: "clean refresh verified",
			}
			result.OK = true
			return result, nil
		}
		if req.RefreshOnly {
			reason := "not a clean refresh"
			if result.CleanRefresh != nil && result.CleanRefresh.Reason != "" {
				reason = result.CleanRefresh.Reason
			}
			tel.step("clean_refresh", "refusal", time.Since(t), contract.RefusalNotACleanRefresh)
			return fail(contract.NewRefusal(contract.RefusalNotACleanRefresh, reason))
		}
		tel.step("clean_refresh", "skipped", time.Since(t), "")
	} else if req.Post == PostReview {
		reason := "clean refresh disabled"
		if strings.TrimSpace(req.Focus) != "" {
			reason = "focus requested"
		}
		result.CleanRefresh = &contract.CleanRefreshResult{Approved: false, Reason: reason}
		tel.step("clean_refresh", "skipped", 0, "")
	}

	// Step 7: since_head_interdiff.
	t = time.Now()
	sinceHead, earlierReview := e.resolveSinceHead(req.SinceHead, reviews, identity)
	sinceDiff, interdiffStatus, err := e.fetchInterdiff(ctx, req.Repository, sinceHead, pr.HeadSHA)
	status, code = stepStatus(err)
	tel.step("since_head_interdiff", status, time.Since(t), code)
	if err != nil {
		return fail(err)
	}
	result.InterdiffStatus = string(interdiffStatus)

	// Step 8: download_tarball & build_snapshot.
	t = time.Now()
	tarFile, tarPath, err := e.downloadTarballTemp(ctx, req.Repository, pr.HeadSHA)
	status, code = stepStatus(err)
	tel.step("download_tarball", status, time.Since(t), code)
	if err != nil {
		return fail(err)
	}
	defer func() {
		_ = tarFile.Close()
		_ = os.Remove(tarPath)
	}()

	t = time.Now()
	snap, err := snapshot.Build(ctx, snapshot.BuildOptions{
		Repository:            req.Repository,
		PullRequest:           req.PullRequest,
		Base:                  pr.BaseSHA,
		Head:                  pr.HeadSHA,
		PRAuthor:              pr.Author,
		ReviewerIdentity:      identity,
		Title:                 pr.Title,
		Body:                  pr.Body,
		CandidateDiff:         diffRes.Diff,
		MaxDiffBytes:          e.maxDiffBytes,
		SinceHeadDiff:         sinceDiff,
		InterdiffStatus:       interdiffStatus,
		EarlierReview:         earlierReview,
		TarballReader:         tarFile,
		MaxTarCompressedBytes: e.tarballLimit,
		ChangedPaths:          diffRes.ChangedPaths,
		TempBaseDir:           e.tempBaseDir,
	})
	status, code = stepStatus(err)
	tel.step("build_snapshot", status, time.Since(t), code)
	if err != nil {
		return fail(err)
	}
	defer func() {
		_ = snap.Cleanup()
	}()
	result.ChangedPaths = snap.ChangedPaths

	// Step 9: build_prompt, run_reviewer, validate_verdict.
	var promptTier string
	if e.router != nil && strings.TrimSpace(req.Reviewer) == "" {
		decision := routing.Classify(snap.ChangedPaths, diffRes.DiffBytes, e.effectivePolicy())
		promptTier = string(decision.Tier)
		if tierClassified {
			if forceProtected {
				promptTier = string(routing.TierProtected)
			}
		} else if e.classifier != nil {
			if e.classifyTier(ctx, req, pr, snap.ChangedPaths, diffRes.DiffBytes, diffRes.TotalCommits, diffRes.Diff, decision.Tier, tel) {
				forceProtected = true
				forceProtectedReason = "classifier_escalated"
				promptTier = string(routing.TierProtected)
				if attempt != nil && escActive {
					attempt.Close()
					attempt = nil
					prevCleanRefresh := result.CleanRefresh
					*result = resetReviewResult(req, pr, identity, diffRes.DiffSHA256, diffRes.DiffBytes, snap.ChangedPaths, string(interdiffStatus))
					t = time.Now()
					var escResume bool
					if receiptID, err = e.receiptIdentity(req, identity, pr, reviews, true); err == nil {
						attempt, escResume, err = e.openAndRecover(ctx, req, receiptID, duplicate, result)
					}
					status, code = stepStatus(err)
					tel.step("receipt", status, time.Since(t), code)
					if err != nil {
						return fail(err)
					}
					if escResume {
						tel.step("run_reviewer", "skipped", 0, "")
						if result.Posted != nil {
							tel.step("post_review", "skipped", 0, "")
							result.OK = true
							return result, nil
						}
						return e.postResult(ctx, req, identity, pr, attempt, result, tel, fail, forceProtected)
					}
					result.CleanRefresh = prevCleanRefresh
				}
			}
		}
	}

	t = time.Now()
	addons := routing.SelectAddons(e.profile, req.Repository, snap.ChangedPaths)
	userPrompt, err := prompt.BuildReviewPrompt(prompt.ReviewPromptOptions{
		Profile:          e.profile,
		Addons:           addons,
		Repository:       req.Repository,
		PullRequest:      req.PullRequest,
		Base:             pr.BaseSHA,
		Head:             pr.HeadSHA,
		PRAuthor:         pr.Author,
		ReviewerIdentity: identity,
		Title:            pr.Title,
		Body:             pr.Body,
		Focus:            req.Focus,
		Tier:             promptTier,
		InterdiffStatus:  string(interdiffStatus),
		ChangedPaths:     snap.ChangedPaths,
		HasEarlierReview: strings.TrimSpace(earlierReview) != "",
		HasEarlierHeads:  sinceHead != "",
		EarlierReview:    earlierReview,
		HasSinceHeadDiff: len(sinceDiff) > 0,
		HasRepositoryDir: snap.RepositoryDir != "",
	})
	status, code = stepStatus(err)
	tel.step("build_prompt", status, time.Since(t), code)
	if err != nil {
		return fail(err)
	}
	result.Prompt = e.profile.Info(addons...)

	failRun := fail
	uncalled := false // proven that no model was called
	if attempt != nil {
		if err := attempt.Start(); err != nil {
			return fail(err)
		}
		// Until the receipt is completed, every failure is recorded in it.
		fail = func(err error) (*contract.ReviewResult, error) { return failRun(failReceipt(attempt, err, uncalled)) }
	}

	var parsed *contract.Verdict
	diffRead := false // proven for the reviewer that gave the verdict
	if e.router != nil {
		t = time.Now()
		runRes, rerr := e.router.Run(ctx, routing.RunRequest{
			SnapshotDir:          snap.Dir,
			UserPrompt:           userPrompt,
			ChangedPaths:         snap.ChangedPaths,
			DiffBytes:            diffRes.DiffBytes,
			IsFork:               pr.IsFork,
			OverrideReviewer:     req.Reviewer,
			ForceProtected:       forceProtected,
			ForceProtectedReason: forceProtectedReason,
			MaxTurns:             e.maxTurns,
			Effort:               e.effort,
		})
		status, code = stepStatus(rerr)
		tel.step("run_reviewer", status, time.Since(t), code)
		if runRes != nil {
			result.Tier = string(runRes.Tier)
			result.TierReason = runRes.TierReason
			result.Stage = runRes.Stage
			if runRes.ReviewerUsed != "" {
				result.ReviewerUsed = runRes.ReviewerUsed
			}
			result.ReviewerModel = runRes.ReviewerModel
			result.PrimaryReviewer = runRes.PrimaryReviewer
			result.PrimaryRefusal = runRes.PrimaryRefusal
			result.FallbackAttempts = runRes.FallbackAttempts
			result.Stage1Reviewer = runRes.Stage1Reviewer
			result.Stage1Model = runRes.Stage1Model
			result.Stage1Verdict = runRes.Stage1Verdict
			usage := runRes.Usage
			result.Usage = &usage
			parsed = runRes.Verdict
			diffRead = runRes.DiffRead
		}
		if rerr != nil {
			uncalled = runRes != nil && runRes.NoModelCall
			if parsed != nil {
				result.Verdict = parsed
			}
			return fail(rerr)
		}

		t = time.Now()
		var verr error
		if parsed == nil {
			verr = contract.NewRefusal(contract.RefusalVerdictMissing, "router returned nil verdict")
		} else if parsed.Verdict == contract.VerdictIncomplete {
			verr = contract.NewRefusal(contract.RefusalVerdictIncomplete, "reviewer returned REVIEW_INCOMPLETE")
		}
		status, code = stepStatus(verr)
		tel.step("validate_verdict", status, time.Since(t), code)
		if parsed != nil {
			result.Verdict = parsed
		}
		if verr != nil {
			return fail(verr)
		}
	} else {
		if e.reviewer == nil {
			err := contract.NewRefusal(contract.RefusalReviewerUnavailable, "no reviewer backend configured")
			tel.step("run_reviewer", "refusal", 0, contract.RefusalReviewerUnavailable)
			uncalled = true
			return fail(err)
		}

		t = time.Now()
		revRes, err := e.reviewer.Review(ctx, reviewer.Request{
			SnapshotDir: snap.Dir,
			UserPrompt:  userPrompt,
			MaxTurns:    e.maxTurns,
			Timeout:     e.timeout,
			Effort:      e.effort,
		})
		status, code = stepStatus(err)
		tel.step("run_reviewer", status, time.Since(t), code)
		if err != nil {
			uncalled = revRes.NoModelCall
			return fail(err)
		}
		usage := revRes.Usage
		result.Usage = &usage
		result.ReviewerModel = revRes.Model
		diffRead = revRes.DiffRead

		t = time.Now()
		parsed, err = validateReviewerVerdict(revRes)
		if err == nil && parsed.Verdict == contract.VerdictIncomplete {
			err = contract.NewRefusal(contract.RefusalVerdictIncomplete, "reviewer returned REVIEW_INCOMPLETE")
		}
		status, code = stepStatus(err)
		tel.step("validate_verdict", status, time.Since(t), code)
		if parsed != nil {
			result.Verdict = parsed
		}
		if err != nil {
			return fail(err)
		}
	}

	if parsed != nil && e.classifier != nil {
		e.classifyAdvisorySeverities(ctx, req.Repository, snap.RepositoryDir, parsed, tel)
	}

	if attempt != nil {
		t = time.Now()
		err := e.completeReceipt(req, receiptID, attempt, result, diffRead)
		status, code = stepStatus(err)
		tel.step("complete_receipt", status, time.Since(t), code)
		if err != nil {
			return fail(err)
		}
		fail = failRun
	}

	// Step 10: post_review (when Post != PostNone).
	if req.Post == PostNone {
		tel.step("post_review", "skipped", 0, "")
		result.OK = true
		return result, nil
	}
	return e.postResult(ctx, req, identity, pr, attempt, result, tel, fail, forceProtected)
}

// postResult posts the verdict in result. On an error result.Posted is set only
// when the forge confirmed the review and a later local step failed.
func (e *Engine) postResult(ctx context.Context, req RunRequest, identity string, pr *forge.PullRequest, attempt *receipt.Attempt, result *contract.ReviewResult, tel *telemetry, fail func(error) (*contract.ReviewResult, error), forceProtected bool) (*contract.ReviewResult, error) {
	t := time.Now()
	posted, err := e.postVerdict(ctx, req, identity, pr, attempt, result, forceProtected)
	status, code := stepStatus(err)
	tel.step("post_review", status, time.Since(t), code)
	result.Posted = posted
	if err != nil {
		return fail(err)
	}
	result.OK = true
	return result, nil
}

func (e *Engine) openAndRecover(ctx context.Context, req RunRequest, id receipt.Identity, duplicate bool, result *contract.ReviewResult) (*receipt.Attempt, bool, error) {
	att, err := e.openReceipt(id)
	if err != nil {
		return nil, false, err
	}
	resume, err := e.recoverReceipt(ctx, req, id, att, duplicate, result)
	if err == nil && result.Posted == nil {
		err = e.probeStreak(req, id)
	}
	if err != nil {
		att.Close()
		return nil, false, err
	}
	return att, resume, nil
}

func resetReviewResult(req RunRequest, pr *forge.PullRequest, identity, diffSHA string, diffBytes int64, paths []string, interdiffStatus string) contract.ReviewResult {
	return contract.ReviewResult{
		Schema:           contract.SchemaVersion,
		Repository:       req.Repository,
		PullRequest:      req.PullRequest,
		Base:             pr.BaseSHA,
		Head:             pr.HeadSHA,
		Author:           pr.Author,
		ReviewerIdentity: identity,
		DiffSHA256:       diffSHA,
		DiffBytes:        diffBytes,
		ChangedPaths:     paths,
		InterdiffStatus:  interdiffStatus,
	}
}

func (e *Engine) classifyTier(ctx context.Context, req RunRequest, pr *forge.PullRequest, paths []string, diffBytes int64, totalCommits int, diff []byte, baseTier routing.Tier, tel *telemetry) bool {
	t := time.Now()
	tierRes := e.classifier.ClassifyTier(ctx, classifier.TierInput{
		Repository:   req.Repository,
		PullRequest:  req.PullRequest,
		IsFork:       pr.IsFork,
		DiffBytes:    diffBytes,
		CountedFiles: len(paths),
		Commits:      totalCommits,
		ChangedPaths: paths,
		DiffText:     string(diff),
	}, string(baseTier))
	if tierRes.Telemetry.Mode != "off" {
		tel.stepAttrs("classify_tier", classifyStepStatus(tierRes.Telemetry.Decision), time.Since(t), "", tierRes.Telemetry.LogAttrs()...)
	}
	return tierRes.Escalate && baseTier != routing.TierProtected
}

func classifyStepStatus(decision string) string {
	switch decision {
	case "fail_open":
		return "fail_open"
	case "already_protected", "off":
		return "skipped"
	default:
		return "ok"
	}
}

func (e *Engine) classifyAdvisorySeverities(ctx context.Context, repo, repoDir string, v *contract.Verdict, tel *telemetry) {
	checked := 0
	for _, f := range v.Findings {
		if ctx.Err() != nil {
			return
		}
		if checked >= maxSeverityFindings {
			break
		}
		switch f.Severity {
		case contract.SeverityOptional, contract.SeverityPreExisting, contract.SeverityRuntimeOnlyGap:
		default:
			continue
		}
		checked++
		snippet := readBoundedSnippet(repoDir, f.Path, f.Line, maxSeveritySnippetBytes)
		t := time.Now()
		res := e.classifier.ClassifySeverity(ctx, classifier.SeverityInput{
			Repository:   repo,
			FindingPath:  f.Path,
			FindingLine:  f.Line,
			Severity:     string(f.Severity),
			Summary:      f.Summary,
			Detail:       f.Detail,
			CodeFragment: snippet,
		})
		if res.Telemetry.Mode == "off" {
			break
		}
		tel.stepAttrs("classify_severity", classifyStepStatus(res.Telemetry.Decision), time.Since(t), "", res.Telemetry.LogAttrs()...)
	}
}

func readBoundedSnippet(repoDir, rawPath string, line, maxBytes int) string {
	if repoDir == "" || maxBytes <= 0 || rawPath == "" || strings.ContainsRune(rawPath, 0) || strings.ContainsRune(rawPath, '\\') {
		return ""
	}
	if strings.HasPrefix(rawPath, "/") || (len(rawPath) >= 2 && ((rawPath[0] >= 'A' && rawPath[0] <= 'Z') || (rawPath[0] >= 'a' && rawPath[0] <= 'z')) && rawPath[1] == ':') {
		return ""
	}
	parts := strings.Split(rawPath, "/")
	for _, p := range parts {
		if p == "" || p == "." || p == ".." {
			return ""
		}
	}
	root, err := os.OpenRoot(repoDir)
	if err != nil {
		return ""
	}
	defer func() { _ = root.Close() }()
	cur := ""
	for _, p := range parts {
		if cur == "" {
			cur = p
		} else {
			cur += "/" + p
		}
		info, err := root.Lstat(cur)
		if err != nil || info.Mode()&os.ModeSymlink != 0 {
			return ""
		}
	}
	f, err := root.Open(rawPath)
	if err != nil {
		return ""
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return ""
	}
	data, err := io.ReadAll(io.LimitReader(f, maxSeverityFileBytes))
	if err != nil || bytes.IndexByte(data, 0) >= 0 {
		return ""
	}
	if line <= 0 {
		return truncateUTF8(string(data), maxBytes)
	}
	trimmed := strings.TrimSuffix(strings.TrimSuffix(string(data), "\n"), "\r")
	lines := strings.Split(trimmed, "\n")
	if line > len(lines) {
		return ""
	}
	return truncateUTF8(strings.Join(lines[max(0, line-11):min(len(lines), line+10)], "\n"), maxBytes)
}

func truncateUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	n := maxBytes
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

func validateRunRequest(req *RunRequest) error {
	owner, name, ok := strings.Cut(req.Repository, "/")
	if !ok || strings.Contains(name, "/") || !repoSegmentRe.MatchString(owner) || !repoSegmentRe.MatchString(name) || owner == "." || owner == ".." || name == "." || name == ".." {
		return contract.NewRefusal(contract.RefusalArgumentInvalid, fmt.Sprintf("repository %q must be in OWNER/NAME form", req.Repository))
	}
	if req.PullRequest <= 0 {
		return contract.NewRefusal(contract.RefusalArgumentInvalid, "pull_request must be positive")
	}
	switch req.Post {
	case PostReview, PostComment, PostNone:
	default:
		return contract.NewRefusal(contract.RefusalArgumentInvalid, fmt.Sprintf("invalid post mode %q", req.Post))
	}
	if req.RefreshOnly && req.Post != PostReview {
		return contract.NewRefusal(contract.RefusalArgumentInvalid, "refresh_only requires post mode \"review\"")
	}
	var err error
	if req.ExpectedBase, err = normalizeOptionalSHA40(req.ExpectedBase, "expected_base"); err != nil {
		return err
	}
	if req.ExpectedHead, err = normalizeOptionalSHA40(req.ExpectedHead, "expected_head"); err != nil {
		return err
	}
	if req.SinceHead, err = normalizeOptionalSHA40(req.SinceHead, "since_head"); err != nil {
		return err
	}
	if len(req.Focus) > maxFocusBytes {
		return contract.NewRefusal(contract.RefusalArgumentInvalid, fmt.Sprintf("focus exceeds %d bytes", maxFocusBytes))
	}
	return nil
}

func normalizeOptionalSHA40(raw, field string) (string, error) {
	if raw == "" {
		return "", nil
	}
	return normalizeSHA40(raw, field)
}

func normalizeSHA40(raw, field string) (string, error) {
	if strings.TrimSpace(raw) != raw || !hex40Re.MatchString(raw) {
		return "", contract.NewRefusal(contract.RefusalRefInvalid, fmt.Sprintf("%s must be a 40-character hex commit SHA", field))
	}
	return strings.ToLower(raw), nil
}

func hasOpenMergeConflict(pr *forge.PullRequest) bool {
	return pr != nil && (pr.State == "" || strings.EqualFold(pr.State, "open")) && pr.HasMergeConflict()
}

func mergeConflictDetail(pr *forge.PullRequest) string {
	var parts []string
	if pr.Mergeable != nil && !*pr.Mergeable {
		parts = append(parts, "mergeable=false")
	}
	if strings.EqualFold(strings.TrimSpace(pr.MergeableState), "dirty") {
		parts = append(parts, "mergeable_state=dirty")
	}
	if len(parts) == 0 {
		return "pull request has a merge conflict"
	}
	return "pull request has a merge conflict (" + strings.Join(parts, ", ") + ")"
}

func (e *Engine) verifyPR(ctx context.Context, req RunRequest, identity string, result *contract.ReviewResult) (*forge.PullRequest, error) {
	pr, err := e.forge.GetPullRequest(ctx, req.Repository, req.PullRequest)
	if err != nil {
		return nil, err
	}
	baseSHA, err := normalizeSHA40(pr.BaseSHA, "pull request base_sha")
	if err != nil {
		return nil, err
	}
	headSHA, err := normalizeSHA40(pr.HeadSHA, "pull request head_sha")
	if err != nil {
		return nil, err
	}
	prCopy := *pr
	prCopy.BaseSHA = baseSHA
	prCopy.HeadSHA = headSHA

	result.Base = baseSHA
	result.Head = headSHA
	result.Author = prCopy.Author

	if req.RequireOpen && !strings.EqualFold(prCopy.State, "open") {
		return nil, contract.NewRefusal(contract.RefusalHeadMoved, fmt.Sprintf("pull request is not open (state=%q)", prCopy.State))
	}
	if req.DisallowDraft && prCopy.Draft {
		return nil, contract.NewRefusal(contract.RefusalHeadMoved, "pull request is a draft")
	}

	if req.ExpectedBase != "" && baseSHA != req.ExpectedBase {
		return nil, contract.NewRefusal(contract.RefusalBaseMismatch, fmt.Sprintf("pull request base %s does not match expected %s", baseSHA, req.ExpectedBase))
	}
	if req.ExpectedHead != "" && headSHA != req.ExpectedHead {
		return nil, contract.NewRefusal(contract.RefusalHeadMismatch, fmt.Sprintf("pull request head %s does not match expected %s", headSHA, req.ExpectedHead))
	}
	if hasOpenMergeConflict(&prCopy) {
		return nil, contract.NewRefusal(contract.RefusalMergeConflict, mergeConflictDetail(&prCopy))
	}
	if err := e.checkForkAccess(req.Repository, &prCopy, req.Reviewer, nil, 0, false, false); err != nil {
		return nil, err
	}
	if strings.EqualFold(identity, prCopy.Author) {
		return nil, contract.NewRefusal(contract.RefusalIdentityIsAuthor, "reviewer identity matches pull request author")
	}
	return &prCopy, nil
}

func (e *Engine) checkForkAccess(repo string, pr *forge.PullRequest, overrideReviewer string, changedPaths []string, diffBytes int64, checkRoute, forceProtected bool) error {
	if pr == nil || !pr.IsFork {
		return nil
	}
	if e.policy != nil || e.router != nil {
		if err := routing.CheckForkPolicy(repo, pr, e.effectivePolicy()); err != nil {
			return err
		}
	} else if !e.allowFork {
		return contract.NewRefusal(contract.RefusalForkHead, "fork pull request reviews are disabled")
	}

	if e.router == nil {
		allowed := e.forkAllowedReviewers
		if e.policy != nil {
			allowed = e.policy.ForkAllowedReviewers
		}
		if len(allowed) == 0 || e.reviewerName == "" || !slices.Contains(allowed, e.reviewerName) {
			return contract.NewRefusal(contract.RefusalForkReviewerRefused, fmt.Sprintf("reviewer %q is not allowed to review fork pull requests", e.reviewerName))
		}
		return nil
	}

	if override := strings.TrimSpace(overrideReviewer); override != "" {
		if _, err := routing.FilterForkChain([]string{override}, true, e.effectivePolicy()); err != nil {
			return err
		}
	}
	if checkRoute {
		return e.router.ValidateForkRoute(changedPaths, diffBytes, true, overrideReviewer, forceProtected)
	}
	return nil
}

func (e *Engine) effectivePolicy() config.PolicyConfig {
	if e.policy != nil {
		return *e.policy
	}
	if e.router != nil {
		return e.router.Policy()
	}
	return config.PolicyConfig{}
}

func (e *Engine) fetchHistory(ctx context.Context, repo string, prNum int, includeComments bool) ([]forge.ReviewRecord, []forge.CommentRecord, error) {
	reviews, err := e.forge.ListReviews(ctx, repo, prNum)
	if err != nil {
		return nil, nil, err
	}
	if !includeComments {
		return reviews, nil, nil
	}
	comments, err := e.forge.ListIssueComments(ctx, repo, prNum)
	if err != nil {
		return nil, nil, err
	}
	return reviews, comments, nil
}

func bodyMatchesChange(body, baseSHA, headSHA string, legacyPrefixes []string) bool {
	if recBase, recHead, ok := verdict.ExtractRecordedChange(body, legacyPrefixes...); ok {
		return strings.EqualFold(recHead, headSHA) && (baseSHA == "" || strings.EqualFold(recBase, baseSHA))
	}
	return verdict.NamesHead(body, headSHA, legacyPrefixes...)
}

func hasOwnDuplicateForChange(reviews []forge.ReviewRecord, comments []forge.CommentRecord, identity, baseSHA, headSHA string, post PostMode, legacyPrefixes []string) bool {
	for _, r := range reviews {
		if strings.EqualFold(r.Author, identity) && bodyMatchesChange(r.Body, baseSHA, headSHA, legacyPrefixes) {
			return true
		}
	}
	if post == PostComment {
		for _, c := range comments {
			if strings.EqualFold(c.Author, identity) && bodyMatchesChange(c.Body, baseSHA, headSHA, legacyPrefixes) {
				return true
			}
		}
	}
	return false
}

type refreshCandidate struct {
	elig         contract.CleanRefreshResult
	reviewedBase string
	reviewedHead string
}

func (e *Engine) evaluateRefreshCandidate(ctx context.Context, reviews []forge.ReviewRecord, comments []forge.CommentRecord, identity string) (refreshCandidate, bool) {
	decline := func(reason string) (refreshCandidate, bool) {
		return refreshCandidate{
			elig: contract.CleanRefreshResult{Approved: false, Reason: reason},
		}, false
	}

	for _, c := range comments {
		if !strings.EqualFold(c.Author, identity) {
			continue
		}
		if commentRecordsReviewHead(c.Body, e.legacyPrefixes) {
			return decline("delegated reviewer has an issue-comment review record")
		}
	}

	infos := toReviewInfos(reviews)
	initial := gitproof.CheckRefreshEligibility(gitproof.EligibilityRequest{
		Reviews:          infos,
		ReviewerIdentity: identity,
	})
	if !initial.Approved {
		return refreshCandidate{elig: initial}, false
	}

	idx := -1
	for i, r := range reviews {
		if strconv.FormatInt(r.ID, 10) == initial.ReviewID {
			idx = i
			break
		}
	}
	if idx < 0 {
		return decline("standing approval could not be matched in review history")
	}
	latest := reviews[idx]
	rawBase, rawHead, ok := verdict.ExtractRecordedChange(latest.Body, e.legacyPrefixes...)
	if !ok {
		return decline("standing approval lacks recorded base/head markers")
	}
	if !verdict.HasReadProofEvidence(latest.Body) {
		return decline("standing approval lacks read-proof evidence marker")
	}
	reviewedBase, err := normalizeSHA40(rawBase, "reviewed_base")
	if err != nil {
		return decline("standing approval recorded invalid base SHA")
	}
	reviewedHead, err := normalizeSHA40(rawHead, "reviewed_head")
	if err != nil {
		return decline("standing approval recorded invalid head SHA")
	}
	if strings.TrimSpace(latest.NodeID) == "" {
		return decline("standing approval missing node ID for evidence verification")
	}

	ev, err := e.forge.GetReviewEvidence(ctx, latest.NodeID)
	if err != nil {
		return decline(fmt.Sprintf("failed to inspect review evidence: %v", err))
	}
	if ev == nil {
		return decline("standing approval review evidence was empty")
	}
	infos[idx].LastEditedAt = ev.LastEditedAt

	finalElig := gitproof.CheckRefreshEligibility(gitproof.EligibilityRequest{
		Reviews:           infos,
		ReviewerIdentity:  identity,
		ReviewedBase:      reviewedBase,
		ReviewedHead:      reviewedHead,
		BaseBranchChanged: ev.BaseRefChanged,
	})
	if !finalElig.Approved {
		return refreshCandidate{elig: finalElig}, false
	}
	return refreshCandidate{
		elig:         finalElig,
		reviewedBase: reviewedBase,
		reviewedHead: reviewedHead,
	}, true
}

func (e *Engine) tryCleanRefresh(
	ctx context.Context,
	req RunRequest,
	identity string,
	pr *forge.PullRequest,
	reviews []forge.ReviewRecord,
	comments []forge.CommentRecord,
	result *contract.ReviewResult,
	forceProtected bool,
) (*contract.PostedReview, error) {
	cand, ok := e.evaluateRefreshCandidate(ctx, reviews, comments, identity)
	if !ok {
		result.CleanRefresh = &cand.elig
		return nil, nil
	}

	proof := e.runCleanRefreshProof(ctx, req.Repository, cand.reviewedBase, cand.reviewedHead, pr.BaseSHA, pr.HeadSHA)
	if !proof.Approved {
		if proof.ReviewID == "" {
			proof.ReviewID = cand.elig.ReviewID
		}
		if proof.ReviewedBase == "" {
			proof.ReviewedBase = cand.reviewedBase
		}
		if proof.ReviewedHead == "" {
			proof.ReviewedHead = cand.reviewedHead
		}
		result.CleanRefresh = &proof
		return nil, nil
	}

	result.CleanRefresh = &contract.CleanRefreshResult{
		Approved:     false,
		Reason:       "proven, but no approval is confirmed",
		ReviewID:     cand.elig.ReviewID,
		ReviewedBase: cand.reviewedBase,
		ReviewedHead: cand.reviewedHead,
	}

	unlock, err := acquirePostLock(e.lockRoot, req.Repository, req.PullRequest, identity)
	if err != nil {
		return nil, err
	}
	defer unlock()

	curReviews, curComments, err := e.fetchHistory(ctx, req.Repository, req.PullRequest, true)
	if err != nil {
		return nil, err
	}
	if hasOwnDuplicateForChange(curReviews, curComments, identity, pr.BaseSHA, pr.HeadSHA, PostReview, e.legacyPrefixes) {
		return nil, reviewExists(pr.HeadSHA, identity)
	}
	recheck, stillOK := e.evaluateRefreshCandidate(ctx, curReviews, curComments, identity)
	if !stillOK {
		result.CleanRefresh = &recheck.elig
		return nil, nil
	}
	if recheck.reviewedBase != cand.reviewedBase || recheck.reviewedHead != cand.reviewedHead || recheck.elig.ReviewID != cand.elig.ReviewID {
		result.CleanRefresh = &contract.CleanRefreshResult{
			Approved:     false,
			Reason:       "standing approval changed before posting clean refresh",
			ReviewID:     recheck.elig.ReviewID,
			ReviewedBase: recheck.reviewedBase,
			ReviewedHead: recheck.reviewedHead,
		}
		return nil, nil
	}

	body := verdict.FrameRefreshBody(verdict.RefreshFrameOptions{
		Base:              pr.BaseSHA,
		Head:              pr.HeadSHA,
		ReviewedBase:      cand.reviewedBase,
		ReviewedHead:      cand.reviewedHead,
		ReviewID:          cand.elig.ReviewID,
		ReadProofVerified: true,
	})
	posted, err := e.postAndRecover(ctx, PostReview, req.Repository, req.PullRequest, pr, identity, req.Reviewer, "", result.ChangedPaths, result.DiffBytes, req.RequireOpen, req.DisallowDraft, forceProtected, func() (*contract.PostedReview, error) {
		return e.forge.PostReview(ctx, forge.PostReviewRequest{
			Repository:  req.Repository,
			PullRequest: req.PullRequest,
			CommitID:    pr.HeadSHA,
			Event:       "APPROVE",
			Body:        body,
		})
	})
	if err != nil {
		return nil, err
	}
	if !strings.EqualFold(posted.Event, "APPROVED") {
		return nil, contract.NewRefusal(contract.RefusalForgeError, fmt.Sprintf("clean refresh review returned event %q, want APPROVED", posted.Event))
	}

	result.CleanRefresh.Approved = true
	result.CleanRefresh.Reason = ""
	return posted, nil
}

func (e *Engine) runCleanRefreshProof(ctx context.Context, repo, reviewedBase, reviewedHead, base, head string) contract.CleanRefreshResult {
	if e.proveCleanRefresh != nil {
		return e.proveCleanRefresh(ctx, repo, reviewedBase, reviewedHead, base, head)
	}
	if e.gitFetch == nil {
		return contract.CleanRefreshResult{
			Approved:     false,
			Reason:       "git fetch provider is not configured",
			ReviewedBase: reviewedBase,
			ReviewedHead: reviewedHead,
		}
	}
	fetchOpts, err := e.gitFetch.GitFetchOptions(ctx, repo, base, head)
	if err != nil {
		return contract.CleanRefreshResult{
			Approved:     false,
			Reason:       fmt.Sprintf("failed to prepare git fetch options: %v", err),
			ReviewedBase: reviewedBase,
			ReviewedHead: reviewedHead,
		}
	}
	cloneDir, cleanup, err := gitproof.FetchBloblessBare(ctx, fetchOpts)
	if err != nil {
		return contract.CleanRefreshResult{
			Approved:     false,
			Reason:       fmt.Sprintf("failed to fetch repository history: %v", err),
			ReviewedBase: reviewedBase,
			ReviewedHead: reviewedHead,
		}
	}
	defer cleanup()
	return gitproof.IsCleanRefresh(ctx, cloneDir, reviewedBase, reviewedHead, base, head)
}

func (e *Engine) resolveSinceHead(explicit string, reviews []forge.ReviewRecord, identity string) (string, string) {
	var best *forge.ReviewRecord
	var bestTS time.Time
	hasBestTS := false

	for i := range reviews {
		r := &reviews[i]
		if !strings.EqualFold(r.Author, identity) || !strings.EqualFold(r.State, "CHANGES_REQUESTED") {
			continue
		}
		ts, err := time.Parse(time.RFC3339Nano, r.SubmittedAt)
		tsOK := err == nil
		if best == nil {
			best = r
			bestTS = ts
			hasBestTS = tsOK
			continue
		}
		switch {
		case tsOK && hasBestTS:
			if cmp := ts.Compare(bestTS); cmp > 0 || (cmp == 0 && r.ID > best.ID) {
				best = r
				bestTS = ts
			}
		case tsOK && !hasBestTS:
			best = r
			bestTS = ts
			hasBestTS = true
		case !tsOK && !hasBestTS && r.ID > best.ID:
			best = r
		}
	}

	earlierBody := ""
	sinceHead := explicit
	if best != nil {
		earlierBody = best.Body
		if sinceHead == "" {
			if _, recordedHead, ok := verdict.ExtractRecordedChange(best.Body, e.legacyPrefixes...); ok {
				if norm, err := normalizeSHA40(recordedHead, "since_head"); err == nil {
					sinceHead = norm
				}
			}
		}
	}
	return sinceHead, earlierBody
}

func (e *Engine) fetchInterdiff(ctx context.Context, repo, sinceHead, headSHA string) ([]byte, snapshot.InterdiffStatus, error) {
	if sinceHead == "" || strings.EqualFold(sinceHead, headSHA) {
		return nil, snapshot.InterdiffEmpty, nil
	}
	inter, err := e.forge.CompareDiff(ctx, repo, sinceHead, headSHA, e.maxDiffBytes)
	if err != nil {
		if errors.Is(err, forge.ErrCompareNotAncestor) {
			return nil, snapshot.InterdiffNotAncestor, nil
		}
		if ref, ok := errors.AsType[*contract.RefusalError](err); ok {
			switch ref.Code {
			case contract.RefusalBaseMismatch:
				return nil, snapshot.InterdiffNotAncestor, nil
			case contract.RefusalDiffTooLarge:
				return nil, snapshot.InterdiffTooLarge, nil
			}
		}
		return nil, "", err
	}
	if len(inter.Diff) == 0 {
		return nil, snapshot.InterdiffUnchanged, nil
	}
	return inter.Diff, snapshot.InterdiffIncluded, nil
}

func (e *Engine) downloadTarballTemp(ctx context.Context, repo, ref string) (*os.File, string, error) {
	f, err := os.CreateTemp(e.tempBaseDir, "review-guard-tarball-*")
	if err != nil {
		return nil, "", contract.WrapRefusal(contract.RefusalForgeError, "create tarball temp file", err)
	}
	path := f.Name()
	cleanup := func() {
		_ = f.Close()
		_ = os.Remove(path)
	}
	if err := f.Chmod(0o600); err != nil {
		cleanup()
		return nil, "", contract.WrapRefusal(contract.RefusalForgeError, "chmod tarball temp file", err)
	}
	if _, err := e.forge.DownloadTarball(ctx, repo, ref, e.tarballLimit, f); err != nil {
		cleanup()
		return nil, "", err
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		cleanup()
		return nil, "", contract.WrapRefusal(contract.RefusalForgeError, "seek tarball temp file", err)
	}
	return f, path, nil
}

func validateReviewerVerdict(revRes reviewer.Result) (*contract.Verdict, error) {
	var raw []byte
	if strings.TrimSpace(revRes.RawOutput) != "" {
		raw = []byte(revRes.RawOutput)
	} else {
		data, err := contract.MarshalDeterministicJSON(revRes.Verdict)
		if err != nil {
			return nil, contract.WrapRefusal(contract.RefusalVerdictInvalid, "marshal structured verdict", err)
		}
		raw = data
	}
	parsed, err := verdict.ParseAndValidate(raw)
	if err != nil {
		return nil, err
	}
	if revRes.FilesRead != nil {
		parsed.FilesRead = slices.Clone(revRes.FilesRead)
	}
	return parsed, nil
}

// reviewBody renders the body that is posted for result.
func reviewBody(base, head string, result *contract.ReviewResult) string {
	return verdict.FrameReviewBody(verdict.FrameOptions{
		Base:              base,
		Head:              head,
		Verdict:           result.Verdict,
		Demoted:           result.DemotedFindings,
		Omitted:           result.FindingsOmitted,
		ReadProofVerified: result.Verdict != nil && result.Verdict.Verdict == contract.VerdictApprove,
	})
}

func (e *Engine) postVerdict(ctx context.Context, req RunRequest, identity string, pr *forge.PullRequest, attempt *receipt.Attempt, result *contract.ReviewResult, forceProtected bool) (*contract.PostedReview, error) {
	v, changedPaths, diffBytes := result.Verdict, result.ChangedPaths, result.DiffBytes
	body := reviewBody(pr.BaseSHA, pr.HeadSHA, result)
	ownBody := ""
	if attempt != nil {
		ownBody = body
	}

	unlock, err := acquirePostLock(e.lockRoot, req.Repository, req.PullRequest, identity)
	if err != nil {
		return nil, err
	}
	defer unlock()

	curReviews, curComments, err := e.fetchHistory(ctx, req.Repository, req.PullRequest, req.Post == PostComment)
	if err != nil {
		return nil, err
	}
	if hasOwnDuplicateForChange(curReviews, curComments, identity, pr.BaseSHA, pr.HeadSHA, req.Post, e.legacyPrefixes) {
		return nil, reviewExists(pr.HeadSHA, identity)
	}

	// A refusal here keeps the receipt completed. Inside publish, where
	// postAndRecover checks again, it would leave the receipt uncertain.
	if attempt != nil {
		if err := e.verifyUnmoved(ctx, req.Repository, req.PullRequest, pr, identity, req.Reviewer, changedPaths, diffBytes, req.RequireOpen, req.DisallowDraft, forceProtected); err != nil {
			return nil, err
		}
	}

	return e.publish(req, identity, pr.HeadSHA, attempt, v, func() (*contract.PostedReview, error) {
		return e.postBody(ctx, req, identity, pr, string(v.Verdict), body, ownBody, changedPaths, diffBytes, forceProtected)
	})
}

func (e *Engine) postBody(ctx context.Context, req RunRequest, identity string, pr *forge.PullRequest, event, body, ownBody string, changedPaths []string, diffBytes int64, forceProtected bool) (*contract.PostedReview, error) {
	if req.Post == PostComment {
		return e.postAndRecover(ctx, PostComment, req.Repository, req.PullRequest, pr, identity, req.Reviewer, ownBody, changedPaths, diffBytes, req.RequireOpen, req.DisallowDraft, forceProtected, func() (*contract.PostedReview, error) {
			return e.forge.PostComment(ctx, forge.PostCommentRequest{
				Repository:  req.Repository,
				PullRequest: req.PullRequest,
				Body:        body,
			})
		})
	}

	return e.postAndRecover(ctx, PostReview, req.Repository, req.PullRequest, pr, identity, req.Reviewer, ownBody, changedPaths, diffBytes, req.RequireOpen, req.DisallowDraft, forceProtected, func() (*contract.PostedReview, error) {
		return e.forge.PostReview(ctx, forge.PostReviewRequest{
			Repository:  req.Repository,
			PullRequest: req.PullRequest,
			CommitID:    pr.HeadSHA,
			Event:       event,
			Body:        body,
		})
	})
}

func (e *Engine) verifyUnmoved(ctx context.Context, repo string, prNum int, orig *forge.PullRequest, identity, overrideReviewer string, changedPaths []string, diffBytes int64, requireOpen, disallowDraft, forceProtected bool) error {
	cur, err := e.forge.GetPullRequest(ctx, repo, prNum)
	if err != nil {
		return err
	}
	baseSHA, err := normalizeSHA40(cur.BaseSHA, "pull request base_sha")
	if err != nil {
		return err
	}
	headSHA, err := normalizeSHA40(cur.HeadSHA, "pull request head_sha")
	if err != nil {
		return err
	}
	if requireOpen && !strings.EqualFold(cur.State, "open") {
		return contract.NewRefusal(contract.RefusalHeadMoved, fmt.Sprintf("pull request is no longer open before posting (state=%q)", cur.State))
	}
	if disallowDraft && cur.Draft {
		return contract.NewRefusal(contract.RefusalHeadMoved, "pull request converted to draft before posting")
	}
	if baseSHA != orig.BaseSHA || headSHA != orig.HeadSHA {
		return contract.NewRefusal(contract.RefusalHeadMoved, fmt.Sprintf("pull request moved from %s..%s to %s..%s before posting", orig.BaseSHA, orig.HeadSHA, baseSHA, headSHA))
	}
	if hasOpenMergeConflict(cur) {
		return contract.NewRefusal(contract.RefusalMergeConflict, mergeConflictDetail(cur))
	}
	if err := e.checkForkAccess(repo, cur, overrideReviewer, changedPaths, diffBytes, true, forceProtected); err != nil {
		return err
	}
	if strings.EqualFold(identity, cur.Author) {
		return contract.NewRefusal(contract.RefusalIdentityIsAuthor, "reviewer identity matches pull request author")
	}
	return nil
}

func (e *Engine) postAndRecover(
	ctx context.Context,
	mode PostMode,
	repo string,
	prNum int,
	pr *forge.PullRequest,
	identity string,
	overrideReviewer string,
	ownBody string,
	changedPaths []string,
	diffBytes int64,
	requireOpen bool,
	disallowDraft bool,
	forceProtected bool,
	doPost func() (*contract.PostedReview, error),
) (*contract.PostedReview, error) {
	if moveErr := e.verifyUnmoved(ctx, repo, prNum, pr, identity, overrideReviewer, changedPaths, diffBytes, requireOpen, disallowDraft, forceProtected); moveErr != nil {
		return nil, moveErr
	}
	posted, err := doPost()
	if err == nil {
		return posted, nil
	}
	ref, ok := errors.AsType[*contract.RefusalError](err)
	if !ok {
		return nil, err
	}
	switch ref.Code {
	case contract.RefusalForgeError, contract.RefusalForgeTimeout, contract.RefusalForgeInvalidJSON:
	default:
		return nil, err
	}

	recovered, found, recErr := e.findPostedForChange(ctx, mode, repo, prNum, identity, pr.BaseSHA, pr.HeadSHA, ownBody)
	if recErr != nil {
		return nil, err
	}
	if found && recovered == nil {
		return nil, reviewExists(pr.HeadSHA, identity)
	}
	if found {
		return recovered, nil
	}
	if ref.Code == contract.RefusalForgeInvalidJSON {
		return nil, err
	}
	if moveErr := e.verifyUnmoved(ctx, repo, prNum, pr, identity, overrideReviewer, changedPaths, diffBytes, requireOpen, disallowDraft, forceProtected); moveErr != nil {
		return nil, moveErr
	}
	return doPost()
}

// findPostedForChange looks for a review of baseSHA..headSHA by identity. When
// ownBody is not empty, only a review with that body is returned; found with a
// nil review then means that the change has a review from another run.
func (e *Engine) findPostedForChange(ctx context.Context, mode PostMode, repo string, prNum int, identity, baseSHA, headSHA, ownBody string) (posted *contract.PostedReview, found bool, err error) {
	matches := func(author, body string) bool {
		if !strings.EqualFold(author, identity) || !bodyMatchesChange(body, baseSHA, headSHA, e.legacyPrefixes) {
			return false
		}
		found = true
		return ownBody == "" || verdict.SameBody(body, ownBody)
	}
	if mode == PostComment {
		comments, err := e.forge.ListIssueComments(ctx, repo, prNum)
		if err != nil {
			return nil, false, err
		}
		for _, c := range comments {
			if matches(c.Author, c.Body) {
				return &contract.PostedReview{
					Kind: "comment",
					ID:   strconv.FormatInt(c.ID, 10),
					URL:  c.HTMLURL,
				}, true, nil
			}
		}
		return nil, found, nil
	}

	reviews, err := e.forge.ListReviews(ctx, repo, prNum)
	if err != nil {
		return nil, false, err
	}
	for _, r := range reviews {
		if matches(r.Author, r.Body) {
			return &contract.PostedReview{
				Kind:  "review",
				ID:    strconv.FormatInt(r.ID, 10),
				URL:   r.HTMLURL,
				Event: r.State,
			}, true, nil
		}
	}
	return nil, found, nil
}

func toReviewInfos(reviews []forge.ReviewRecord) []gitproof.ReviewInfo {
	infos := make([]gitproof.ReviewInfo, len(reviews))
	for i, r := range reviews {
		infos[i] = gitproof.ReviewInfo{
			ID:          r.ID,
			Author:      r.Author,
			State:       r.State,
			SubmittedAt: r.SubmittedAt,
			Body:        r.Body,
		}
	}
	return infos
}

func commentRecordsReviewHead(body string, legacyPrefixes []string) bool {
	if _, _, ok := verdict.ExtractRecordedChange(body, legacyPrefixes...); ok {
		return true
	}
	normalized := strings.ReplaceAll(strings.ReplaceAll(body, "\r\n", "\n"), "\r", "\n")
	lines := strings.Split(normalized, "\n")
	if len(lines) == 0 {
		return false
	}

	first := strings.TrimRight(lines[0], " \t")
	if strings.HasPrefix(first, verdict.DefaultMarkerPrefix) {
		return true
	}
	for _, p := range legacyPrefixes {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		prefix := strings.TrimRight(p, ":") + ":"
		if strings.HasPrefix(first, prefix) {
			return true
		}
	}

	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimRight(lines[i], " \t")
		if strings.Trim(line, " \t") == "" {
			continue
		}
		if val, ok := strings.CutPrefix(line, "Reviewed-Head: "); ok {
			if hex40Re.MatchString(strings.TrimSpace(val)) {
				return true
			}
		}
		break
	}
	return false
}
