package gitproof

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/mikomiel/review-guard/internal/contract"
)

// MaxCleanRefreshMerges bounds the number of base-branch merge commits accepted
// between reviewedHead and head.
const MaxCleanRefreshMerges = 64

// ReviewInfo carries the minimal forge review metadata used for clean-refresh
// eligibility and external change-request veto checks.
type ReviewInfo struct {
	ID           int64
	Author       string
	State        string
	SubmittedAt  string
	Body         string
	LastEditedAt string
}

// EligibilityRequest holds the inputs evaluated by CheckRefreshEligibility.
type EligibilityRequest struct {
	Reviews           []ReviewInfo
	ReviewerIdentity  string
	ReviewedBase      string
	ReviewedHead      string
	BaseBranchChanged bool
}

type decisiveReview struct {
	id           int64
	author       string
	state        string
	submittedAt  time.Time
	lastEditedAt string
}

// IsCleanRefresh proves whether head only merges the base branch into
// reviewedHead without altering the net diff against base. It fails closed on
// every error, ambiguity, shallow repository, non-merge commit, chain exceeding
// MaxCleanRefreshMerges, or raw diff-tree mismatch.
func IsCleanRefresh(ctx context.Context, cloneDir, reviewedBase, reviewedHead, base, head string) contract.CleanRefreshResult {
	res := contract.CleanRefreshResult{}
	if isValidSHA(reviewedBase) {
		res.ReviewedBase = reviewedBase
	}
	if isValidSHA(reviewedHead) {
		res.ReviewedHead = reviewedHead
	}
	fail := func(reason string) contract.CleanRefreshResult {
		res.Approved = false
		res.Reason = reason
		return res
	}

	if ctx == nil {
		return fail("clean refresh check requires a non-nil context")
	}
	if cloneDir == "" {
		return fail("clone directory is empty")
	}
	if !isValidSHA(reviewedBase) {
		return fail("reviewed_base must be a lowercase 40-hex SHA")
	}
	if !isValidSHA(reviewedHead) {
		return fail("reviewed_head must be a lowercase 40-hex SHA")
	}
	if !isValidSHA(base) {
		return fail("base must be a lowercase 40-hex SHA")
	}
	if !isValidSHA(head) {
		return fail("head must be a lowercase 40-hex SHA")
	}

	runCtx, cancel := context.WithTimeout(ctx, DefaultGitTimeout)
	defer cancel()

	// Shallow clones hide commit parents and cannot prove history.
	shallow := runGit(runCtx, gitCommandSpec{
		repoDir: cloneDir,
		args:    []string{"rev-parse", "--is-shallow-repository"},
	})
	if shallow.err != nil {
		return fail(formatCleanRefreshGitError("failed to check whether clone is shallow", shallow))
	}
	if string(shallow.stdout) != "false\n" {
		if string(shallow.stdout) == "true\n" {
			return fail("shallow clone cannot prove clean refresh")
		}
		return fail("unexpected output checking whether clone is shallow")
	}

	// Multiple or shifted merge bases could allow reverted base changes to
	// reappear without a fresh review.
	mb := runGit(runCtx, gitCommandSpec{
		repoDir: cloneDir,
		args:    []string{"merge-base", "--all", reviewedHead, base},
	})
	if mb.err != nil {
		return fail(formatCleanRefreshGitError("failed to compute merge base between reviewed_head and base", mb))
	}
	if string(mb.stdout) != reviewedBase+"\n" {
		if bytes.Count(mb.stdout, []byte("\n")) > 1 {
			return fail("multiple merge bases between reviewed_head and base")
		}
		return fail("merge base between reviewed_head and base does not match reviewed_base")
	}

	if err := verifyMergeChain(runCtx, cloneDir, reviewedHead, base, head); err != nil {
		return fail(err.Error())
	}

	reviewedDiff := runGit(runCtx, gitCommandSpec{
		repoDir: cloneDir,
		args:    []string{"-c", "diff.renames=false", "diff-tree", "-r", "--raw", "--no-abbrev", "--ignore-submodules=none", reviewedBase, reviewedHead},
	})
	if reviewedDiff.err != nil {
		return fail(formatCleanRefreshGitError("failed to compute reviewed diff-tree", reviewedDiff))
	}
	if len(reviewedDiff.stdout) == 0 {
		return fail("reviewed diff-tree is empty")
	}

	currentDiff := runGit(runCtx, gitCommandSpec{
		repoDir: cloneDir,
		args:    []string{"-c", "diff.renames=false", "diff-tree", "-r", "--raw", "--no-abbrev", "--ignore-submodules=none", base, head},
	})
	if currentDiff.err != nil {
		return fail(formatCleanRefreshGitError("failed to compute current diff-tree", currentDiff))
	}
	if len(currentDiff.stdout) == 0 {
		return fail("current diff-tree is empty")
	}
	if !bytes.Equal(reviewedDiff.stdout, currentDiff.stdout) {
		return fail("raw diff-tree between base and head differs from reviewed diff-tree")
	}

	res.Approved = true
	res.Reason = "clean refresh verified"
	return res
}

func verifyMergeChain(ctx context.Context, cloneDir, reviewedHead, base, head string) error {
	anc := runGit(ctx, gitCommandSpec{
		repoDir: cloneDir,
		args:    []string{"merge-base", "--is-ancestor", base, head},
	})
	if anc.err != nil {
		if anc.exitCode == 1 && ctx.Err() == nil {
			return errors.New("base commit is not an ancestor of head")
		}
		return errors.New(formatCleanRefreshGitError("failed to verify base is ancestor of head", anc))
	}

	revList := runGit(ctx, gitCommandSpec{
		repoDir: cloneDir,
		args: []string{
			"rev-list",
			"--parents",
			"--max-count=" + strconv.Itoa(MaxCleanRefreshMerges+1),
			head,
			"^" + reviewedHead,
			"^" + base,
		},
	})
	if revList.err != nil {
		return errors.New(formatCleanRefreshGitError("failed to list commits in refresh chain", revList))
	}
	if len(revList.stdout) == 0 {
		return errors.New("no merge commits found between reviewed_head and head")
	}
	if bytes.ContainsRune(revList.stdout, '\r') {
		return errors.New("unexpected carriage return in refresh chain output")
	}
	trimmed := strings.TrimSuffix(string(revList.stdout), "\n")
	if trimmed == "" {
		return errors.New("no merge commits found between reviewed_head and head")
	}
	lines := strings.Split(trimmed, "\n")
	if len(lines) > MaxCleanRefreshMerges {
		return fmt.Errorf("refresh chain exceeds maximum of %d merge commits", MaxCleanRefreshMerges)
	}

	type parents struct {
		first  string
		second string
	}
	byCommit := make(map[string]parents, len(lines))
	lineOfReview := make(map[string]bool, len(lines)+1)
	lineOfReview[reviewedHead] = true
	secondParents := make([]string, 0, len(lines))

	for _, line := range lines {
		fields := strings.Split(line, " ")
		if len(fields) != 3 || !isValidSHA(fields[0]) || !isValidSHA(fields[1]) || !isValidSHA(fields[2]) {
			return errors.New("refresh chain contains a non-merge commit or invalid parent entry")
		}
		commit, first, second := fields[0], fields[1], fields[2]
		if _, dup := byCommit[commit]; dup {
			return errors.New("refresh chain contains duplicate commit entry")
		}
		byCommit[commit] = parents{first: first, second: second}
		lineOfReview[commit] = true
		secondParents = append(secondParents, second)
	}

	for _, p := range byCommit {
		if !lineOfReview[p.first] {
			return errors.New("merge commit first parent is outside the reviewed line")
		}
	}

	checkArgs := make([]string, 0, len(secondParents)+3)
	checkArgs = append(checkArgs, "rev-list", "--max-count=1")
	checkArgs = append(checkArgs, secondParents...)
	checkArgs = append(checkArgs, "^"+base)
	outside := runGit(ctx, gitCommandSpec{
		repoDir: cloneDir,
		args:    checkArgs,
	})
	if outside.err != nil {
		return errors.New(formatCleanRefreshGitError("failed to verify merge second parents are contained in base", outside))
	}
	if len(outside.stdout) != 0 {
		return errors.New("merge commit second parent is not contained in base")
	}

	current := head
	visited := 0
	for current != reviewedHead {
		p, ok := byCommit[current]
		if !ok || visited >= len(byCommit) {
			return errors.New("first-parent walk from head does not reach reviewed_head")
		}
		current = p.first
		visited++
	}
	if visited != len(byCommit) {
		return errors.New("first-parent walk from head did not visit every commit in refresh chain")
	}
	return nil
}

func formatCleanRefreshGitError(prefix string, res gitResult) string {
	if res.stderr != "" {
		return fmt.Sprintf("%s: %s", prefix, res.stderr)
	}
	if res.err != nil {
		return fmt.Sprintf("%s: %s", prefix, res.err.Error())
	}
	return prefix
}

type authorIDKey struct {
	author string
	id     int64
}

func recordDecisive(
	seen map[authorIDKey]decisiveReview,
	latest map[string]decisiveReview,
	r ReviewInfo,
	state string,
	roleLabel string,
) error {
	ts, err := parseAwareRFC3339(r.SubmittedAt)
	if err != nil {
		return fmt.Errorf("%s review id=%d by %q has invalid submitted_at timestamp: %s", roleLabel, r.ID, sanitizeText(r.Author, nil), err.Error())
	}
	authorKey := strings.ToLower(r.Author)
	candidate := decisiveReview{
		id:           r.ID,
		author:       r.Author,
		state:        state,
		submittedAt:  ts,
		lastEditedAt: r.LastEditedAt,
	}
	idKey := authorIDKey{author: authorKey, id: r.ID}
	if prev, dup := seen[idKey]; dup {
		if prev.submittedAt.Compare(candidate.submittedAt) == 0 {
			return fmt.Errorf("%s reviewer %q has unorderable reviews with identical timestamp and id=%d", roleLabel, sanitizeText(r.Author, nil), r.ID)
		}
		return fmt.Errorf("%s reviewer %q has duplicate reviews with conflicting timestamps and id=%d", roleLabel, sanitizeText(r.Author, nil), r.ID)
	}
	seen[idKey] = candidate

	if prev, exists := latest[authorKey]; !exists || compareDecisive(candidate, prev) > 0 {
		latest[authorKey] = candidate
	}
	return nil
}

// HasExternalChangeRequest reports whether any non-delegated reviewer blocks a
// clean refresh. It fails closed when reviewerIdentity is empty, when any
// review has an empty author, when any external review has a non-positive ID,
// unknown state, or DISMISSED state, when any decisive external review has a
// missing/naive/invalid timestamp, duplicate ID, or unorderable
// equal-timestamp/equal-ID tie, or when an external reviewer's latest decisive
// review (APPROVED vs CHANGES_REQUESTED) is CHANGES_REQUESTED (including stale).
func HasExternalChangeRequest(reviews []ReviewInfo, reviewerIdentity string) (vetoed bool, reason string) {
	if strings.TrimSpace(reviewerIdentity) == "" {
		return true, "reviewer identity is empty"
	}
	seen := make(map[authorIDKey]decisiveReview)
	latest := make(map[string]decisiveReview)
	for _, r := range reviews {
		if strings.TrimSpace(r.Author) == "" {
			return true, fmt.Sprintf("review id=%d has empty author", r.ID)
		}
		if strings.EqualFold(r.Author, reviewerIdentity) {
			continue
		}
		if r.ID <= 0 {
			return true, fmt.Sprintf("external review by %q has non-positive id=%d", sanitizeText(r.Author, nil), r.ID)
		}
		state := strings.ToUpper(r.State)
		switch state {
		case "DISMISSED":
			return true, fmt.Sprintf("external reviewer %q has a DISMISSED review (id=%d)", sanitizeText(r.Author, nil), r.ID)
		case "PENDING", "COMMENTED":
			continue
		case "APPROVED", "CHANGES_REQUESTED":
			if err := recordDecisive(seen, latest, r, state, "external"); err != nil {
				return true, err.Error()
			}
		default:
			return true, fmt.Sprintf("external review id=%d by %q has unknown state %q", r.ID, sanitizeText(r.Author, nil), sanitizeText(r.State, nil))
		}
	}

	for _, key := range slices.Sorted(maps.Keys(latest)) {
		entry := latest[key]
		if entry.state == "CHANGES_REQUESTED" {
			return true, fmt.Sprintf("external reviewer %q has CHANGES_REQUESTED review (id=%d)", sanitizeText(entry.author, nil), entry.id)
		}
	}
	return false, ""
}

// CheckRefreshEligibility evaluates review-state prerequisites before running
// IsCleanRefresh. It always returns an explicit Reason and carries ReviewedBase
// and ReviewedHead (plus ReviewID when an own review is identified).
func CheckRefreshEligibility(req EligibilityRequest) contract.CleanRefreshResult {
	decline := func(reviewID int64, reason string) contract.CleanRefreshResult {
		res := contract.CleanRefreshResult{
			Approved:     false,
			Reason:       reason,
			ReviewedBase: req.ReviewedBase,
			ReviewedHead: req.ReviewedHead,
		}
		if reviewID > 0 {
			res.ReviewID = strconv.FormatInt(reviewID, 10)
		}
		return res
	}

	if strings.TrimSpace(req.ReviewerIdentity) == "" {
		return decline(0, "reviewer identity is empty")
	}
	if req.BaseBranchChanged {
		return decline(0, "base branch changed; clean refresh declined")
	}
	if vetoed, reason := HasExternalChangeRequest(req.Reviews, req.ReviewerIdentity); vetoed {
		return decline(0, reason)
	}

	seen := make(map[authorIDKey]decisiveReview)
	latest := make(map[string]decisiveReview)
	for _, r := range req.Reviews {
		if !strings.EqualFold(r.Author, req.ReviewerIdentity) {
			continue
		}
		if r.ID <= 0 {
			return decline(0, fmt.Sprintf("delegated reviewer review has non-positive id=%d", r.ID))
		}
		state := strings.ToUpper(r.State)
		switch state {
		case "DISMISSED":
			return decline(r.ID, fmt.Sprintf("delegated reviewer has a DISMISSED review (id=%d)", r.ID))
		case "COMMENTED":
			return decline(r.ID, fmt.Sprintf("delegated reviewer has a comment-based review (id=%d)", r.ID))
		case "PENDING":
			continue
		case "APPROVED", "CHANGES_REQUESTED":
			if err := recordDecisive(seen, latest, r, state, "delegated"); err != nil {
				return decline(r.ID, err.Error())
			}
		default:
			return decline(r.ID, fmt.Sprintf("delegated reviewer review id=%d has unknown state %q", r.ID, sanitizeText(r.State, nil)))
		}
	}

	latestOwn, hasOwn := latest[strings.ToLower(req.ReviewerIdentity)]
	if !hasOwn {
		return decline(0, "no decisive review found from delegated reviewer")
	}
	if latestOwn.state != "APPROVED" {
		return decline(latestOwn.id, fmt.Sprintf("latest decisive review from delegated reviewer is %s (id=%d), not APPROVED", latestOwn.state, latestOwn.id))
	}
	if latestOwn.lastEditedAt != "" {
		return decline(latestOwn.id, fmt.Sprintf("delegated reviewer approval (id=%d) was edited", latestOwn.id))
	}

	return contract.CleanRefreshResult{
		Approved:     true,
		Reason:       "eligible for clean refresh",
		ReviewID:     strconv.FormatInt(latestOwn.id, 10),
		ReviewedBase: req.ReviewedBase,
		ReviewedHead: req.ReviewedHead,
	}
}

func parseAwareRFC3339(raw string) (time.Time, error) {
	if raw == "" {
		return time.Time{}, errors.New("timestamp is missing")
	}
	if !strings.HasSuffix(raw, "Z") && len(raw) >= 6 {
		tail := raw[len(raw)-6:]
		if (tail[0] != '+' && tail[0] != '-') || tail[3] != ':' {
			return time.Time{}, errors.New("timestamp lacks explicit timezone offset")
		}
	} else if !strings.HasSuffix(raw, "Z") {
		return time.Time{}, errors.New("timestamp lacks explicit timezone offset")
	}
	ts, err := time.Parse(time.RFC3339Nano, raw)
	if err != nil {
		return time.Time{}, errors.New("timestamp is not valid RFC3339")
	}
	return ts, nil
}

func compareDecisive(a, b decisiveReview) int {
	if cmp := a.submittedAt.Compare(b.submittedAt); cmp != 0 {
		return cmp
	}
	switch {
	case a.id < b.id:
		return -1
	case a.id > b.id:
		return 1
	default:
		return 0
	}
}
