package engine

import (
	"context"
	"strings"
	"testing"

	"github.com/mikomiel/vethead/internal/contract"
	"github.com/mikomiel/vethead/internal/forge"
	"github.com/mikomiel/vethead/internal/verdict"
)

// A cut comment has no base marker and no footer. It still stops a clean refresh.
func TestFormerNameCommentStopsRefresh(t *testing.T) {
	t.Parallel()

	if !commentRecordsReviewHead(verdict.FormerMarkerPrefix+"cut", nil) {
		t.Error("a comment with only the old head marker was not recognized")
	}
}

func TestFormerNameStandingApprovalCleanRefresh(t *testing.T) {
	t.Parallel()

	oldBody := verdict.FormerMarkerPrefix + testOldHeadSHA + " -->\n" +
		"<!-- review-guard-base:" + testOldBaseSHA + " -->\n" +
		verdict.FormerEvidenceMarker + "\n\n" +
		"**Verdict:** `APPROVE`\n\nReviewed-Head: " + testOldHeadSHA
	ff := newFakeForge(t)
	ff.reviews = []forge.ReviewRecord{{
		ID:          10,
		NodeID:      "PRR_10",
		Author:      testIdentity,
		State:       "APPROVED",
		SubmittedAt: "2026-05-01T10:00:00Z",
		Body:        oldBody,
	}}
	rev := &fakeReviewer{result: approveResult()}
	eng, err := New(Options{
		Forge:    ff,
		Reviewer: rev,
		LockRoot: t.TempDir(),
		ProveCleanRefresh: func(context.Context, string, string, string, string, string) contract.CleanRefreshResult {
			return contract.CleanRefreshResult{Approved: true, ReviewedBase: testOldBaseSHA, ReviewedHead: testOldHeadSHA}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	res, err := eng.Review(context.Background(), RunRequest{Repository: testRepo, PullRequest: 42, Post: PostReview})
	if err != nil || !res.OK {
		t.Fatalf("clean refresh from former-name approval failed: res=%+v err=%v", res, err)
	}
	if rev.calls != 0 {
		t.Fatalf("expected zero LLM calls, got %d", rev.calls)
	}
	if res.CleanRefresh == nil || !res.CleanRefresh.Approved || res.CleanRefresh.Reason != "" {
		t.Fatalf("unexpected CleanRefresh: %+v", res.CleanRefresh)
	}
	if ff.lastReviewReq.Event != "APPROVE" || !strings.HasPrefix(ff.lastReviewReq.Body, verdict.DefaultMarkerPrefix) || !verdict.HasReadProofEvidence(ff.lastReviewReq.Body) {
		t.Fatalf("posted refresh missing new markers: event=%q body=%q", ff.lastReviewReq.Event, ff.lastReviewReq.Body)
	}
}
