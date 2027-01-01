package engine

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/mikomiel/review-guard/internal/contract"
	"github.com/mikomiel/review-guard/internal/forge"
	"github.com/mikomiel/review-guard/internal/receipt"
	"github.com/mikomiel/review-guard/internal/receipt/privfile"
	"github.com/mikomiel/review-guard/internal/routing"
	"github.com/mikomiel/review-guard/internal/stoprule"
	"github.com/mikomiel/review-guard/internal/verdict"
)

// streakTries bounds how often a streak commit is decided again after another
// run changed the streak in between.
const streakTries = 3

// writesReceipt reports whether a run is covered by a receipt. Dry runs and
// fork pull requests are not.
func (e *Engine) writesReceipt(req RunRequest, pr *forge.PullRequest) bool {
	return e.stateDir != "" && req.Post != PostNone && !pr.IsFork
}

// usesStopRule limits the rule to posted reviews: a comment blocks no merge, so
// it neither counts as a rejection nor needs a limit.
func (e *Engine) usesStopRule(req RunRequest) bool {
	return e.stopRule.Enabled && req.Post == PostReview
}

// receiptIdentity names one review. Its policy part digests every input that can
// change the review besides the commits, so that a stored result is reused only
// for the same question.
func (e *Engine) receiptIdentity(req RunRequest, identity string, pr *forge.PullRequest, reviews []forge.ReviewRecord, escalated bool) (receipt.Identity, error) {
	// A posted review of this change must not change the identity of the run that
	// posted it, so only reviews of other changes count as earlier.
	earlier := slices.DeleteFunc(slices.Clone(reviews), func(r forge.ReviewRecord) bool {
		return bodyMatchesChange(r.Body, pr.BaseSHA, pr.HeadSHA, e.legacyPrefixes)
	})
	sinceHead, earlierReview := e.resolveSinceHead(req.SinceHead, earlier, identity)
	route := e.reviewerName
	if e.router != nil {
		var err error
		if route, err = e.router.Fingerprint(); err != nil {
			return receipt.Identity{}, err
		}
	}
	parts := []string{
		e.forgeURL, string(req.Post), route, strings.TrimSpace(req.Reviewer), req.Focus,
		sinceHead, earlierReview, pr.Title, pr.Body, e.profile.Digest(),
		strconv.Itoa(e.maxTurns), e.effort, e.timeout.String(),
		strconv.FormatBool(e.stopRule.Enabled), strconv.Itoa(e.stopRule.MaxRejections),
		"approval_evidence:read_proof_v1",
	}
	if e.classifier != nil && e.router != nil && strings.TrimSpace(req.Reviewer) == "" {
		if fp := e.classifier.TierReceiptFingerprint(); fp != "" {
			parts = append(parts, "classifier_tier:"+fp)
		}
	}
	if escalated {
		parts = append(parts, "classifier_escalated:true")
	}
	return receipt.Identity{
		Repository:  strings.ToLower(req.Repository),
		PullRequest: req.PullRequest,
		Base:        pr.BaseSHA,
		Head:        pr.HeadSHA,
		Reviewer:    identity,
		Policy:      privfile.Key(parts...),
	}, nil
}

// openReceipt locks the receipt of this review.
func (e *Engine) openReceipt(id receipt.Identity) (*receipt.Attempt, error) {
	attempt, err := receipt.Acquire(e.stateDir, id)
	if errors.Is(err, receipt.ErrBusy) {
		return nil, contract.WrapRefusal(contract.RefusalReceiptBusy, "another run of this exact review is in progress; wait for it and run again", err)
	}
	return attempt, err
}

// probeStreak proves that the streak is readable before a paid call or a post.
func (e *Engine) probeStreak(req RunRequest, id receipt.Identity) error {
	if !e.usesStopRule(req) {
		return nil
	}
	_, err := stoprule.Decide(e.stopRule, e.stateDir, stoprule.Input{
		Lane: e.lane(req, id.Reviewer), Head: id.Head, FindingsStatus: receipt.FindingsUnavailable,
		Verdict: &contract.Verdict{Verdict: contract.VerdictIncomplete},
	})
	return err
}

// recoverReceipt dispatches on the stored state. It returns true when result now
// holds a stored review and no model call is needed; result.Posted is then set
// only when the forge already has that review. It returns false when a new
// attempt is permitted.
func (e *Engine) recoverReceipt(ctx context.Context, req RunRequest, id receipt.Identity, attempt *receipt.Attempt, duplicate bool, result *contract.ReviewResult) (bool, error) {
	s, err := attempt.Status()
	if err != nil {
		return false, err
	}
	blocked := func(why string) error {
		return contract.NewRefusal(contract.RefusalReceiptBlocked, fmt.Sprintf("%s; inspect %s in state.dir, and remove it to permit a new review", why, id.FileName()))
	}
	recovered := func(posted *contract.PostedReview) {
		*result = *s.Receipt.Result
		result.Repository, result.Posted = req.Repository, posted
	}
	switch s.State {
	case receipt.StatePublicationUncertain:
		canonical := reviewBodyWithOptions(id.Base, id.Head, s.Receipt.Result, false)
		p, found, err := e.findPostedForChange(ctx, req.Post, req.Repository, req.PullRequest, id.Reviewer, id.Base, id.Head, canonical)
		if err == nil && found && p == nil {
			legacy := reviewBodyWithOptions(id.Base, id.Head, s.Receipt.Result, true)
			if !verdict.SameBody(legacy, canonical) {
				p, found, err = e.findPostedForChange(ctx, req.Post, req.Repository, req.PullRequest, id.Reviewer, id.Base, id.Head, legacy)
			}
		}
		if err != nil {
			return false, contract.WrapRefusal(contract.RefusalPublicationUncertain, "an earlier run may have posted this review, and the forge history cannot prove it", err)
		}
		if !found {
			if duplicate {
				return false, reviewExists(id.Head, id.Reviewer)
			}
			if err := attempt.ReconcileProvenNotPosted(); err != nil {
				return false, err
			}
			break
		}
		if p == nil || !recordsVerdict(p, s.Receipt.Result.Verdict) {
			// Another run posted this review; the stored one is not on the forge.
			return false, reviewExists(id.Head, id.Reviewer)
		}
		// Before the local writes, so that a failure of them still shows the post.
		recovered(p)
		if err := e.commitStreak(req, id.Reviewer, id.Head, s.Receipt.Result.Verdict); err != nil {
			return false, err
		}
		if err := attempt.ReconcilePosted(p); err != nil {
			return false, err
		}
		return true, nil
	default:
		if duplicate {
			return false, reviewExists(id.Head, id.Reviewer)
		}
		switch {
		case s.State == receipt.StateNone || s.Action == receipt.ActionRetry:
			return false, nil
		case s.State == receipt.StatePublished:
			return false, blocked("this review was posted, but the forge no longer shows it")
		case s.State == receipt.StateFailed:
			return false, blocked(fmt.Sprintf("the review failed with %s in attempt %d", s.Receipt.FailureCode, s.Receipt.Attempts))
		case s.State == receipt.StateLive:
			return false, blocked(fmt.Sprintf("the review was interrupted in attempt %d", s.Receipt.Attempts))
		}
	}
	recovered(nil)
	return true, nil
}

// recordsVerdict reports whether a review found on the forge can be the
// publication of v. A dismissed review no longer shows its decision, and a
// comment never has one.
func recordsVerdict(p *contract.PostedReview, v *contract.Verdict) bool {
	if p.Kind != "review" || strings.EqualFold(p.Event, "DISMISSED") {
		return true
	}
	want := "APPROVED"
	if v.Verdict == contract.VerdictRequestChanges {
		want = "CHANGES_REQUESTED"
	}
	return strings.EqualFold(p.Event, want)
}

// failReceipt records the failure of a started attempt and returns err. A
// failure with the proof that no model was called uses up no attempt. A second
// error is added when the record cannot be written; the receipt then stays live
// and counts as interrupted.
func failReceipt(attempt *receipt.Attempt, err error, uncalled bool) error {
	code := contract.RefusalReviewerError
	if ref, ok := errors.AsType[*contract.RefusalError](err); ok && contract.IsValidRefusalCode(ref.Code) {
		code = ref.Code
	}
	// The same configuration fails in the same way, so a retry cannot help.
	retryable := code != contract.RefusalConfigInvalid && code != contract.RefusalArgumentInvalid
	record := func() error { return attempt.Fail(code, retryable) }
	if uncalled {
		record = func() error { return attempt.FailUncalled(code) }
	}
	if ferr := record(); ferr != nil {
		return errors.Join(err, ferr)
	}
	return err
}

// completeReceipt applies the stop rule to the validated verdict in result and
// stores what will be posted. After it, result has exactly the stored findings.
// diffRead is the proof of the reviewer that it read the whole diff.
func (e *Engine) completeReceipt(req RunRequest, id receipt.Identity, attempt *receipt.Attempt, result *contract.ReviewResult, diffRead bool) error {
	if e.usesStopRule(req) {
		policy := e.effectivePolicy()
		d, err := stoprule.Decide(e.stopRule, e.stateDir, stoprule.Input{
			Lane:           e.lane(req, id.Reviewer),
			Head:           id.Head,
			Tier:           result.Tier,
			ChangedPaths:   result.ChangedPaths,
			Verdict:        result.Verdict,
			FindingsStatus: receipt.FindingsComplete,
			DiffRead:       diffRead,
			Protected:      func(path string) bool { return routing.IsProtected(path, policy) },
		})
		if err != nil {
			return err
		}
		result.Verdict, result.DemotedFindings = d.Verdict, d.Demoted
	}
	stored := *result
	stored.Repository = id.Repository
	if err := attempt.Complete(&stored); err != nil {
		return err
	}
	s, err := attempt.Status()
	if err != nil {
		return err
	}
	result.Verdict, result.FindingsOmitted = s.Receipt.Result.Verdict, s.Receipt.Result.FindingsOmitted
	return nil
}

// publish runs post inside the receipt. The new streak is committed after the
// forge confirmed the review and before the receipt says published, so a crash
// between the two steps leaves an uncertain receipt that the next run settles.
func (e *Engine) publish(req RunRequest, identity, head string, attempt *receipt.Attempt, v *contract.Verdict, post func() (*contract.PostedReview, error)) (*contract.PostedReview, error) {
	if attempt == nil {
		return post()
	}
	var posted *contract.PostedReview
	err := attempt.Publish(func() (*contract.PostedReview, error) {
		p, err := post()
		if err != nil || p == nil {
			return nil, err
		}
		posted = p
		return p, e.commitStreak(req, identity, head, v)
	})
	return posted, err
}

// lane names the streak of one reviewer identity on one pull request, because a
// rejection counts only against later reviews of the same reviewer.
func (e *Engine) lane(req RunRequest, identity string) string {
	return e.forgeURL + " " + strings.ToLower(identity) + " " + stoprule.LaneKey(strings.ToLower(req.Repository), req.PullRequest)
}

// commitStreak records a published verdict. It decides again on the current
// streak without a Protected function, which can demote nothing.
func (e *Engine) commitStreak(req RunRequest, identity, head string, v *contract.Verdict) error {
	if !e.usesStopRule(req) {
		return nil
	}
	var err error
	for range streakTries {
		var d stoprule.Decision
		d, err = stoprule.Decide(e.stopRule, e.stateDir, stoprule.Input{
			Lane: e.lane(req, identity), Head: head, Verdict: v, FindingsStatus: receipt.FindingsOverflow,
		})
		if err != nil {
			return err
		}
		if err = stoprule.Commit(e.stateDir, d.Transition); !errors.Is(err, stoprule.ErrConflict) {
			return err
		}
	}
	return err
}

func reviewBodyWithOptions(base, head string, res *contract.ReviewResult, preserveOrder bool) string {
	return verdict.FrameReviewBody(verdict.FrameOptions{
		Base:                 base,
		Head:                 head,
		Verdict:              res.Verdict,
		Demoted:              res.DemotedFindings,
		Omitted:              res.FindingsOmitted,
		PreserveFindingOrder: preserveOrder,
		ReadProofVerified:    res.Verdict != nil && res.Verdict.Verdict == contract.VerdictApprove,
	})
}

func reviewExists(head, identity string) error {
	return contract.NewRefusal(contract.RefusalReviewExists, fmt.Sprintf("pull request head %s already has a review from %s", head, identity))
}
