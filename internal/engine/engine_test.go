package engine

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"unicode/utf8"

	"github.com/mikomiel/review-guard/internal/classifier"
	"github.com/mikomiel/review-guard/internal/config"
	"github.com/mikomiel/review-guard/internal/contract"
	"github.com/mikomiel/review-guard/internal/forge"
	"github.com/mikomiel/review-guard/internal/prompt"
	"github.com/mikomiel/review-guard/internal/reviewer"
	"github.com/mikomiel/review-guard/internal/routing"
	"github.com/mikomiel/review-guard/internal/snapshot"
	"github.com/mikomiel/review-guard/internal/verdict"
)

const (
	testRepo       = "example-org/example-repo"
	testIdentity   = "my-reviewer[bot]"
	testAuthor     = "contributor"
	testBaseSHA    = "1111111111111111111111111111111111111111"
	testHeadSHA    = "2222222222222222222222222222222222222222"
	testOldBaseSHA = "3333333333333333333333333333333333333333"
	testOldHeadSHA = "4444444444444444444444444444444444444444"
	testMovedSHA   = "5555555555555555555555555555555555555555"
	testSampleDiff = "diff --git a/hello.go b/hello.go\n--- a/hello.go\n+++ b/hello.go\n@@ -1 +1 @@\n-old\n+new\n"
)

func buildTestTarGz(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	content := []byte("package main\n")
	hdr := &tar.Header{
		Name: "repo-head/hello.go",
		Mode: 0o644,
		Size: int64(len(content)),
	}
	if err := tw.WriteHeader(hdr); err != nil {
		t.Fatalf("write tar header: %v", err)
	}
	if _, err := tw.Write(content); err != nil {
		t.Fatalf("write tar body: %v", err)
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("close tar: %v", err)
	}
	if err := gz.Close(); err != nil {
		t.Fatalf("close gzip: %v", err)
	}
	return buf.Bytes()
}

type fakeForge struct {
	mu            sync.Mutex
	identity      string
	pr            *forge.PullRequest
	prSequence    []*forge.PullRequest
	prCalls       int
	reviews       []forge.ReviewRecord
	reviewsAfter  []forge.ReviewRecord
	comments      []forge.CommentRecord
	commentsAfter []forge.CommentRecord
	listRevCalls  int
	listComCalls  int
	evidence      *forge.ReviewEvidence
	evidenceErr   error
	diff          string
	compareDiffFn func(baseSHA, headSHA string, maxBytes int64) (*forge.CompareResult, error)
	tarball       []byte
	tarballCalls  int

	postReviewErrs   []error
	postReviewEvent  string
	postReviewCalls  int
	lastReviewReq    forge.PostReviewRequest
	postCommentErrs  []error
	postCommentCalls int
	lastCommentReq   forge.PostCommentRequest
}

func newFakeForge(t *testing.T) *fakeForge {
	t.Helper()
	return &fakeForge{
		identity: testIdentity,
		pr: &forge.PullRequest{
			Number:     42,
			Repository: testRepo,
			Author:     testAuthor,
			BaseRef:    "main",
			BaseSHA:    testBaseSHA,
			HeadRef:    "topic",
			HeadSHA:    testHeadSHA,
			Title:      "Sensitive Title Marker",
			Body:       "Sensitive Body Marker",
			State:      "open",
		},
		diff:    testSampleDiff,
		tarball: buildTestTarGz(t),
	}
}

func (f *fakeForge) GetIdentity(context.Context) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.identity, nil
}

func (f *fakeForge) GetPullRequest(context.Context, string, int) (*forge.PullRequest, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	idx := f.prCalls
	f.prCalls++
	if idx < len(f.prSequence) {
		cp := *f.prSequence[idx]
		return &cp, nil
	}
	cp := *f.pr
	return &cp, nil
}

func (f *fakeForge) ListReviews(context.Context, string, int) ([]forge.ReviewRecord, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.listRevCalls++
	if f.postReviewCalls > 0 && f.reviewsAfter != nil {
		return append([]forge.ReviewRecord(nil), f.reviewsAfter...), nil
	}
	return append([]forge.ReviewRecord(nil), f.reviews...), nil
}

func (f *fakeForge) ListIssueComments(context.Context, string, int) ([]forge.CommentRecord, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.listComCalls++
	if f.postCommentCalls > 0 && f.commentsAfter != nil {
		return append([]forge.CommentRecord(nil), f.commentsAfter...), nil
	}
	return append([]forge.CommentRecord(nil), f.comments...), nil
}

func (f *fakeForge) ListReviewComments(context.Context, string, int) ([]forge.CommentRecord, error) {
	return nil, nil
}

func (f *fakeForge) CompareDiff(_ context.Context, _, baseSHA, headSHA string, maxBytes int64) (*forge.CompareResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.compareDiffFn != nil {
		return f.compareDiffFn(baseSHA, headSHA, maxBytes)
	}
	data := []byte(f.diff)
	if maxBytes > 0 && int64(len(data)) > maxBytes {
		return nil, contract.NewRefusal(contract.RefusalDiffTooLarge, "diff too large")
	}
	sum := sha256.Sum256(data)
	return &forge.CompareResult{
		Status:       "ahead",
		MergeBaseSHA: baseSHA,
		BaseSHA:      baseSHA,
		HeadSHA:      headSHA,
		Diff:         data,
		DiffSHA256:   hex.EncodeToString(sum[:]),
		DiffBytes:    int64(len(data)),
		ChangedPaths: []string{"hello.go"},
	}, nil
}

func (f *fakeForge) DownloadTarball(_ context.Context, _, _ string, _ int64, dst io.Writer) (int64, error) {
	f.mu.Lock()
	f.tarballCalls++
	data := f.tarball
	f.mu.Unlock()
	n, err := dst.Write(data)
	return int64(n), err
}

func (f *fakeForge) GetReviewEvidence(context.Context, string) (*forge.ReviewEvidence, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.evidenceErr != nil {
		return nil, f.evidenceErr
	}
	if f.evidence == nil {
		return &forge.ReviewEvidence{NodeID: "PRR_1"}, nil
	}
	cp := *f.evidence
	return &cp, nil
}

func (f *fakeForge) PostReview(_ context.Context, req forge.PostReviewRequest) (*contract.PostedReview, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	idx := f.postReviewCalls
	f.postReviewCalls++
	f.lastReviewReq = req
	if idx < len(f.postReviewErrs) && f.postReviewErrs[idx] != nil {
		return nil, f.postReviewErrs[idx]
	}
	state := f.postReviewEvent
	if state == "" {
		state = "APPROVED"
		if req.Event == "REQUEST_CHANGES" {
			state = "CHANGES_REQUESTED"
		}
	}
	return &contract.PostedReview{Kind: "review", ID: "901", URL: "https://example.test/review/901", Event: state}, nil
}

func (f *fakeForge) PostComment(_ context.Context, req forge.PostCommentRequest) (*contract.PostedReview, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	idx := f.postCommentCalls
	f.postCommentCalls++
	f.lastCommentReq = req
	if idx < len(f.postCommentErrs) && f.postCommentErrs[idx] != nil {
		return nil, f.postCommentErrs[idx]
	}
	return &contract.PostedReview{Kind: "comment", ID: "902", URL: "https://example.test/comment/902"}, nil
}

type fakeReviewer struct {
	calls  int
	prompt string // of the last call
	result reviewer.Result
	err    error
}

func (r *fakeReviewer) Review(_ context.Context, req reviewer.Request) (reviewer.Result, error) {
	r.calls++
	r.prompt = req.UserPrompt
	return r.result, r.err
}

func approveResult() reviewer.Result {
	v := contract.Verdict{
		Verdict:      contract.VerdictApprove,
		VerdictBasis: "Sensitive Verdict Text Marker",
	}
	raw, _ := contract.MarshalDeterministicJSON(v)
	return reviewer.Result{
		Verdict:   v,
		RawOutput: string(raw),
		Model:     "test-model",
		Usage:     contract.Usage{InputTokens: 10, OutputTokens: 5},
		FilesRead: []contract.FileRead{{Path: "hello.go", StartLine: 1, EndLine: 1}},
	}
}

func requestChangesResult() reviewer.Result {
	v := contract.Verdict{
		Verdict:      contract.VerdictRequestChanges,
		VerdictBasis: "found blocking defect",
		Findings: []contract.Finding{
			{Severity: contract.SeverityBlocker, Path: "hello.go", Line: 1, Summary: "broken"},
		},
	}
	raw, _ := contract.MarshalDeterministicJSON(v)
	return reviewer.Result{Verdict: v, RawOutput: string(raw), Model: "test-model"}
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

func TestEngineUsesMatchingAddons(t *testing.T) {
	t.Parallel()
	profile, err := prompt.DefaultProfile()
	if err != nil {
		t.Fatal(err)
	}
	profile.Addons = []prompt.Addon{
		{Name: "other", Repositories: []string{"nobody/*"}, Text: "OTHER TEXT"},
		{Name: "go", Repositories: []string{testRepo}, Paths: []string{"*.go"}, Text: "GO TEXT"},
	}
	rev := &fakeReviewer{result: approveResult()}
	eng, err := New(Options{
		Forge: newFakeForge(t), Reviewer: rev, ReviewerName: "primary",
		LockRoot: t.TempDir(), TempBaseDir: t.TempDir(), Profile: profile,
	})
	if err != nil {
		t.Fatal(err)
	}
	res, err := eng.Review(t.Context(), RunRequest{Repository: testRepo, PullRequest: 42, Post: PostNone})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(res.Prompt.Addons, []string{"go"}) {
		t.Errorf("addons in the result = %v", res.Prompt.Addons)
	}
	if !strings.Contains(rev.prompt, "GO TEXT") || strings.Contains(rev.prompt, "OTHER TEXT") {
		t.Errorf("wrong addons in the prompt:\n%s", rev.prompt)
	}
}

func TestEnginePostModesFramingAndTelemetry(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name      string
		post      PostMode
		revResult reviewer.Result
		wantEvent string
		wantPosts int
		wantComs  int
	}{
		{name: "approve review", post: PostReview, revResult: approveResult(), wantEvent: "APPROVE", wantPosts: 1},
		{name: "request changes review", post: PostReview, revResult: requestChangesResult(), wantEvent: "REQUEST_CHANGES", wantPosts: 1},
		{name: "approve comment", post: PostComment, revResult: approveResult(), wantComs: 1},
		{name: "post none skips posting", post: PostNone, revResult: approveResult()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ff := newFakeForge(t)
			rev := &fakeReviewer{result: tc.revResult}
			var logBuf bytes.Buffer
			eng, err := New(Options{
				Forge:        ff,
				Reviewer:     rev,
				ReviewerName: "primary",
				LockRoot:     t.TempDir(),
				TempBaseDir:  t.TempDir(),
				Stderr:       &logBuf,
			})
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			res, err := eng.Review(context.Background(), RunRequest{
				Repository:  testRepo,
				PullRequest: 42,
				Post:        tc.post,
			})
			if err != nil {
				t.Fatalf("Review: %v", err)
			}
			if !res.OK || res.Schema != contract.SchemaVersion || res.InterdiffStatus != string(snapshot.InterdiffEmpty) {
				t.Fatalf("unexpected result: %+v", res)
			}
			if res.Prompt == nil || res.Prompt.Profile != "default" || !strings.HasPrefix(res.Prompt.Digest, "sha256:") {
				t.Fatalf("prompt = %+v", res.Prompt)
			}
			if ff.postReviewCalls != tc.wantPosts || ff.postCommentCalls != tc.wantComs {
				t.Fatalf("post counts review=%d comment=%d, want %d/%d", ff.postReviewCalls, ff.postCommentCalls, tc.wantPosts, tc.wantComs)
			}
			if tc.wantPosts > 0 {
				if ff.lastReviewReq.Event != tc.wantEvent {
					t.Fatalf("event = %q, want %q", ff.lastReviewReq.Event, tc.wantEvent)
				}
				base, head, ok := verdict.ExtractRecordedChange(ff.lastReviewReq.Body)
				if !ok || base != testBaseSHA || head != testHeadSHA {
					t.Fatalf("framed markers missing or wrong: ok=%v base=%q head=%q", ok, base, head)
				}
				if !strings.HasSuffix(ff.lastReviewReq.Body, "\nReviewed-Head: "+testHeadSHA) {
					t.Fatalf("missing final Reviewed-Head footer: %q", ff.lastReviewReq.Body)
				}
			}
			if tc.wantComs > 0 {
				if !verdict.NamesHead(ff.lastCommentReq.Body, testHeadSHA) {
					t.Fatalf("comment missing framed head marker")
				}
			}

			// Verify content-free telemetry JSON lines.
			logs := logBuf.String()
			for _, forbidden := range []string{"Sensitive Title Marker", "Sensitive Body Marker", "Sensitive Verdict Text Marker", "diff --git"} {
				if strings.Contains(logs, forbidden) {
					t.Fatalf("telemetry leaked %q: %s", forbidden, logs)
				}
			}
			for line := range strings.SplitSeq(strings.TrimSpace(logs), "\n") {
				var entry map[string]any
				if err := json.Unmarshal([]byte(line), &entry); err != nil {
					t.Fatalf("invalid telemetry JSON %q: %v", line, err)
				}
				if entry["event"] != "review_step" || entry["repository"] != testRepo {
					t.Fatalf("unexpected telemetry record: %v", entry)
				}
			}
		})
	}
}

func TestEngineSafetyRefusalsAndDuplicateDetection(t *testing.T) {
	t.Parallel()

	// Initial IDENTITY_IS_AUTHOR.
	t.Run("identity_is_author_initial", func(t *testing.T) {
		t.Parallel()
		ff := newFakeForge(t)
		ff.pr.Author = testIdentity
		eng, _ := New(Options{Forge: ff, Reviewer: &fakeReviewer{result: approveResult()}, LockRoot: t.TempDir()})
		res, err := eng.Review(context.Background(), RunRequest{Repository: testRepo, PullRequest: 42, Post: PostReview})
		assertRefusal(t, err, contract.RefusalIdentityIsAuthor)
		if res.OK || res.RefusalCode != contract.RefusalIdentityIsAuthor {
			t.Fatalf("unexpected result: %+v", res)
		}
	})

	// In-lock IDENTITY_IS_AUTHOR.
	t.Run("identity_is_author_in_lock", func(t *testing.T) {
		t.Parallel()
		ff := newFakeForge(t)
		moved := *ff.pr
		moved.Author = testIdentity
		ff.prSequence = []*forge.PullRequest{ff.pr, &moved}
		eng, _ := New(Options{Forge: ff, Reviewer: &fakeReviewer{result: approveResult()}, LockRoot: t.TempDir(), TempBaseDir: t.TempDir()})
		_, err := eng.Review(context.Background(), RunRequest{Repository: testRepo, PullRequest: 42, Post: PostReview})
		assertRefusal(t, err, contract.RefusalIdentityIsAuthor)
	})

	// REVIEW_EXISTS across APPROVED, CHANGES_REQUESTED, DISMISSED even when commit_id differs.
	for _, state := range []string{"APPROVED", "CHANGES_REQUESTED", "DISMISSED"} {
		t.Run("review_exists_"+state, func(t *testing.T) {
			t.Parallel()
			ff := newFakeForge(t)
			body := verdict.FrameReviewBody(verdict.FrameOptions{Base: testBaseSHA, Head: testHeadSHA, Verdict: &contract.Verdict{Verdict: contract.VerdictApprove}})
			ff.reviews = []forge.ReviewRecord{
				{ID: 1, Author: testIdentity, State: state, CommitID: testMovedSHA, SubmittedAt: "2026-05-01T10:00:00Z", Body: body},
			}
			eng, _ := New(Options{Forge: ff, Reviewer: &fakeReviewer{result: approveResult()}, LockRoot: t.TempDir()})
			_, err := eng.Review(context.Background(), RunRequest{Repository: testRepo, PullRequest: 42, Post: PostReview})
			assertRefusal(t, err, contract.RefusalReviewExists)
		})
	}

	// Mutable commit_id matching headSHA without marker in body does NOT trigger REVIEW_EXISTS.
	t.Run("mutable_commit_id_does_not_trigger", func(t *testing.T) {
		t.Parallel()
		ff := newFakeForge(t)
		ff.reviews = []forge.ReviewRecord{
			{ID: 1, Author: testIdentity, State: "COMMENTED", CommitID: testHeadSHA, SubmittedAt: "2026-05-01T10:00:00Z", Body: "unframed note"},
		}
		eng, _ := New(Options{Forge: ff, Reviewer: &fakeReviewer{result: approveResult()}, LockRoot: t.TempDir(), TempBaseDir: t.TempDir()})
		res, err := eng.Review(context.Background(), RunRequest{Repository: testRepo, PullRequest: 42, Post: PostReview})
		if err != nil || !res.OK {
			t.Fatalf("expected success despite matching commit_id, got res=%+v err=%v", res, err)
		}
	})

	// HEAD_MOVED in lock (both head move and base move).
	for _, tc := range []struct {
		name string
		base string
		head string
	}{
		{name: "head_moved_in_lock", base: testBaseSHA, head: testMovedSHA},
		{name: "base_moved_in_lock", base: testMovedSHA, head: testHeadSHA},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ff := newFakeForge(t)
			moved := *ff.pr
			moved.BaseSHA = tc.base
			moved.HeadSHA = tc.head
			ff.prSequence = []*forge.PullRequest{ff.pr, &moved}
			eng, _ := New(Options{Forge: ff, Reviewer: &fakeReviewer{result: approveResult()}, LockRoot: t.TempDir(), TempBaseDir: t.TempDir()})
			_, err := eng.Review(context.Background(), RunRequest{Repository: testRepo, PullRequest: 42, Post: PostReview})
			assertRefusal(t, err, contract.RefusalHeadMoved)
			if ff.postReviewCalls != 0 {
				t.Fatalf("must not post after HEAD_MOVED")
			}
		})
	}
}

func TestEnginePostRecovery(t *testing.T) {
	t.Parallel()

	framedHead := verdict.FrameReviewBody(verdict.FrameOptions{Base: testBaseSHA, Head: testHeadSHA, Verdict: &contract.Verdict{Verdict: contract.VerdictApprove}})

	t.Run("found_in_history_no_retry", func(t *testing.T) {
		t.Parallel()
		ff := newFakeForge(t)
		ff.postReviewErrs = []error{contract.NewRefusal(contract.RefusalForgeTimeout, "timeout")}
		ff.reviewsAfter = []forge.ReviewRecord{
			{ID: 777, Author: testIdentity, State: "APPROVED", Body: framedHead, HTMLURL: "https://example.test/review/777"},
		}
		eng, _ := New(Options{Forge: ff, Reviewer: &fakeReviewer{result: approveResult()}, LockRoot: t.TempDir(), TempBaseDir: t.TempDir()})
		res, err := eng.Review(context.Background(), RunRequest{Repository: testRepo, PullRequest: 42, Post: PostReview})
		if err != nil || !res.OK {
			t.Fatalf("Review failed: res=%+v err=%v", res, err)
		}
		if ff.postReviewCalls != 1 || res.Posted.ID != "777" {
			t.Fatalf("expected recovery without retry: calls=%d posted=%+v", ff.postReviewCalls, res.Posted)
		}
	})

	t.Run("timeout_not_found_retries_once", func(t *testing.T) {
		t.Parallel()
		ff := newFakeForge(t)
		ff.postReviewErrs = []error{contract.NewRefusal(contract.RefusalForgeTimeout, "timeout"), nil}
		ff.reviewsAfter = []forge.ReviewRecord{}
		eng, _ := New(Options{Forge: ff, Reviewer: &fakeReviewer{result: approveResult()}, LockRoot: t.TempDir(), TempBaseDir: t.TempDir()})
		res, err := eng.Review(context.Background(), RunRequest{Repository: testRepo, PullRequest: 42, Post: PostReview})
		if err != nil || !res.OK {
			t.Fatalf("Review failed: res=%+v err=%v", res, err)
		}
		if ff.postReviewCalls != 2 {
			t.Fatalf("postReviewCalls = %d, want 2 (initial + 1 retry)", ff.postReviewCalls)
		}
	})

	t.Run("invalid_json_not_found_no_retry", func(t *testing.T) {
		t.Parallel()
		ff := newFakeForge(t)
		ff.postReviewErrs = []error{contract.NewRefusal(contract.RefusalForgeInvalidJSON, "bad json")}
		ff.reviewsAfter = []forge.ReviewRecord{}
		eng, _ := New(Options{Forge: ff, Reviewer: &fakeReviewer{result: approveResult()}, LockRoot: t.TempDir(), TempBaseDir: t.TempDir()})
		_, err := eng.Review(context.Background(), RunRequest{Repository: testRepo, PullRequest: 42, Post: PostReview})
		assertRefusal(t, err, contract.RefusalForgeInvalidJSON)
		if ff.postReviewCalls != 1 {
			t.Fatalf("postReviewCalls = %d, want 1 (no retry on FORGE_INVALID_JSON)", ff.postReviewCalls)
		}
	})
}

func TestEngineCleanRefreshAndFallbacks(t *testing.T) {
	t.Parallel()

	standingBody := verdict.FrameReviewBody(verdict.FrameOptions{
		Base:              testOldBaseSHA,
		Head:              testOldHeadSHA,
		Verdict:           &contract.Verdict{Verdict: contract.VerdictApprove},
		ReadProofVerified: true,
	})
	standingReview := forge.ReviewRecord{
		ID:          10,
		NodeID:      "PRR_10",
		Author:      testIdentity,
		State:       "APPROVED",
		SubmittedAt: "2026-05-01T10:00:00Z",
		Body:        standingBody,
	}

	t.Run("zero_llm_clean_refresh_approves", func(t *testing.T) {
		t.Parallel()
		ff := newFakeForge(t)
		ff.reviews = []forge.ReviewRecord{standingReview}
		rev := &fakeReviewer{result: approveResult()}
		eng, _ := New(Options{
			Forge:    ff,
			Reviewer: rev,
			LockRoot: t.TempDir(),
			ProveCleanRefresh: func(context.Context, string, string, string, string, string) contract.CleanRefreshResult {
				return contract.CleanRefreshResult{Approved: true, ReviewedBase: testOldBaseSHA, ReviewedHead: testOldHeadSHA}
			},
		})
		res, err := eng.Review(context.Background(), RunRequest{Repository: testRepo, PullRequest: 42, Post: PostReview})
		if err != nil || !res.OK {
			t.Fatalf("Review failed: res=%+v err=%v", res, err)
		}
		if rev.calls != 0 {
			t.Fatalf("expected zero LLM calls on clean refresh, got %d", rev.calls)
		}
		if res.CleanRefresh == nil || !res.CleanRefresh.Approved || res.CleanRefresh.Reason != "" {
			t.Fatalf("unexpected CleanRefresh: %+v", res.CleanRefresh)
		}
		if ff.lastReviewReq.Event != "APPROVE" || !verdict.HasReadProofEvidence(ff.lastReviewReq.Body) {
			t.Fatalf("posted event = %q body missing evidence marker: %q", ff.lastReviewReq.Event, ff.lastReviewReq.Body)
		}
	})

	t.Run("standing_approval_without_evidence_marker_declined", func(t *testing.T) {
		t.Parallel()
		ff := newFakeForge(t)
		legacyApproval := standingReview
		legacyApproval.Body = verdict.FrameReviewBody(verdict.FrameOptions{
			Base:    testOldBaseSHA,
			Head:    testOldHeadSHA,
			Verdict: &contract.Verdict{Verdict: contract.VerdictApprove},
		})
		ff.reviews = []forge.ReviewRecord{legacyApproval}
		rev := &fakeReviewer{result: approveResult()}
		eng, _ := New(Options{
			Forge:    ff,
			Reviewer: rev,
			LockRoot: t.TempDir(),
			ProveCleanRefresh: func(context.Context, string, string, string, string, string) contract.CleanRefreshResult {
				t.Fatal("proof must not run without read-proof evidence marker")
				return contract.CleanRefreshResult{}
			},
		})
		res, err := eng.Review(context.Background(), RunRequest{Repository: testRepo, PullRequest: 42, Post: PostReview})
		if err != nil || !res.OK || rev.calls != 1 {
			t.Fatalf("expected fallback fresh review: res=%+v err=%v calls=%d", res, err, rev.calls)
		}
		if res.CleanRefresh == nil || res.CleanRefresh.Approved || !strings.Contains(res.CleanRefresh.Reason, "lacks read-proof evidence marker") {
			t.Fatalf("unexpected CleanRefresh: %+v", res.CleanRefresh)
		}
		if !verdict.HasReadProofEvidence(ff.lastReviewReq.Body) {
			t.Fatalf("fresh approval missing evidence marker: %q", ff.lastReviewReq.Body)
		}
	})

	for _, tc := range []struct {
		name     string
		req      RunRequest
		evidence *forge.ReviewEvidence
		proofOK  bool
	}{
		{
			name:    "focus_forces_model_review",
			req:     RunRequest{Repository: testRepo, PullRequest: 42, Post: PostReview, Focus: "check auth"},
			proofOK: true,
		},
		{
			name:     "edited_approval_falls_back",
			req:      RunRequest{Repository: testRepo, PullRequest: 42, Post: PostReview},
			evidence: &forge.ReviewEvidence{NodeID: "PRR_10", LastEditedAt: "2026-05-01T11:00:00Z"},
			proofOK:  true,
		},
		{
			name:     "base_branch_changed_falls_back",
			req:      RunRequest{Repository: testRepo, PullRequest: 42, Post: PostReview},
			evidence: &forge.ReviewEvidence{NodeID: "PRR_10", BaseRefChanged: true},
			proofOK:  true,
		},
		{
			name:    "proof_failed_falls_back",
			req:     RunRequest{Repository: testRepo, PullRequest: 42, Post: PostReview},
			proofOK: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ff := newFakeForge(t)
			ff.reviews = []forge.ReviewRecord{standingReview}
			ff.evidence = tc.evidence
			rev := &fakeReviewer{result: approveResult()}
			eng, _ := New(Options{
				Forge:       ff,
				Reviewer:    rev,
				LockRoot:    t.TempDir(),
				TempBaseDir: t.TempDir(),
				ProveCleanRefresh: func(context.Context, string, string, string, string, string) contract.CleanRefreshResult {
					return contract.CleanRefreshResult{Approved: tc.proofOK, Reason: "proof declined"}
				},
			})
			res, err := eng.Review(context.Background(), tc.req)
			if err != nil || !res.OK {
				t.Fatalf("Review failed: res=%+v err=%v", res, err)
			}
			if rev.calls != 1 {
				t.Fatalf("expected fallback to model review (1 call), got %d", rev.calls)
			}
			if res.CleanRefresh == nil || res.CleanRefresh.Approved || res.CleanRefresh.Reason == "" {
				t.Fatalf("expected CleanRefresh declined with reason: %+v", res.CleanRefresh)
			}
		})
	}
}

func TestEngineCleanRefreshNonApprovedEventReturnsForgeError(t *testing.T) {
	t.Parallel()

	standingBody := verdict.FrameReviewBody(verdict.FrameOptions{
		Base:              testOldBaseSHA,
		Head:              testOldHeadSHA,
		Verdict:           &contract.Verdict{Verdict: contract.VerdictApprove},
		ReadProofVerified: true,
	})
	ff := newFakeForge(t)
	ff.reviews = []forge.ReviewRecord{{
		ID:          10,
		NodeID:      "PRR_10",
		Author:      testIdentity,
		State:       "APPROVED",
		SubmittedAt: "2026-05-01T10:00:00Z",
		Body:        standingBody,
	}}
	ff.postReviewEvent = "COMMENTED"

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
		t.Fatalf("New: %v", err)
	}
	res, err := eng.Review(context.Background(), RunRequest{Repository: testRepo, PullRequest: 42, Post: PostReview})
	assertRefusal(t, err, contract.RefusalForgeError)
	if res.OK || res.RefusalCode != contract.RefusalForgeError {
		t.Fatalf("unexpected result: %+v", res)
	}
	if res.CleanRefresh == nil || res.CleanRefresh.Approved {
		t.Fatalf("expected CleanRefresh.Approved == false, got %+v", res.CleanRefresh)
	}
	if rev.calls != 0 {
		t.Fatalf("expected zero LLM calls, got %d", rev.calls)
	}
}

func TestAcquirePostLockUnsafeUnix(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix lock directory permission checks unavailable on windows")
	}
	t.Parallel()

	uid := os.Getuid()

	// Symlink lock dir rejected.
	symRoot := t.TempDir()
	realDir := t.TempDir()
	symDir := filepath.Join(symRoot, fmt.Sprintf("review-guard-locks-%d", uid))
	if err := os.Symlink(realDir, symDir); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	_, err := acquirePostLock(symRoot, testRepo, 42, testIdentity)
	assertRefusal(t, err, contract.RefusalLockUnsafe)

	// World-writable 0777 lock dir rejected.
	openRoot := t.TempDir()
	openDir := filepath.Join(openRoot, fmt.Sprintf("review-guard-locks-%d", uid))
	if err := os.Mkdir(openDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.Chmod(openDir, 0o777); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	_, err = acquirePostLock(openRoot, testRepo, 42, testIdentity)
	assertRefusal(t, err, contract.RefusalLockUnsafe)
}

func TestValidateReviewerVerdictOverridesFilesRead(t *testing.T) {
	t.Parallel()

	rawWithHallucination, err := contract.MarshalDeterministicJSON(contract.Verdict{
		Verdict:      contract.VerdictApprove,
		VerdictBasis: "ok",
		FilesRead:    []contract.FileRead{{Path: "hallucinated.go", StartLine: 1, EndLine: 9}},
	})
	if err != nil {
		t.Fatalf("marshal raw verdict: %v", err)
	}

	verified := []contract.FileRead{{Path: "hello.go", StartLine: 1, EndLine: 3}}
	parsed, err := validateReviewerVerdict(reviewer.Result{
		RawOutput: string(rawWithHallucination),
		FilesRead: verified,
	})
	if err != nil {
		t.Fatalf("validateReviewerVerdict non-empty override: %v", err)
	}
	if len(parsed.FilesRead) != 1 || parsed.FilesRead[0] != verified[0] {
		t.Fatalf("FilesRead = %+v, want %+v", parsed.FilesRead, verified)
	}

	cleared, err := validateReviewerVerdict(reviewer.Result{
		RawOutput: string(rawWithHallucination),
		FilesRead: []contract.FileRead{},
	})
	if err != nil {
		t.Fatalf("validateReviewerVerdict empty non-nil override: %v", err)
	}
	if len(cleared.FilesRead) != 0 {
		t.Fatalf("FilesRead = %+v, want empty slice", cleared.FilesRead)
	}
}

func TestEngineForkReviewerAllowlist(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name                 string
		allowFork            bool
		forkAllowedReviewers []string
		reviewerName         string
		wantRefusal          contract.RefusalCode
		wantRevCalls         int
	}{
		{
			name:        "fork disabled returns FORK_HEAD",
			allowFork:   false,
			wantRefusal: contract.RefusalForkHead,
		},
		{
			name:                 "fork enabled with empty allowlist returns FORK_REVIEWER_REFUSED",
			allowFork:            true,
			forkAllowedReviewers: nil,
			reviewerName:         "primary",
			wantRefusal:          contract.RefusalForkReviewerRefused,
		},
		{
			name:                 "disallowed reviewer returns FORK_REVIEWER_REFUSED without calling reviewer",
			allowFork:            true,
			forkAllowedReviewers: []string{"primary"},
			reviewerName:         "secondary",
			wantRefusal:          contract.RefusalForkReviewerRefused,
		},
		{
			name:                 "allowed reviewer succeeds",
			allowFork:            true,
			forkAllowedReviewers: []string{"primary"},
			reviewerName:         "primary",
			wantRevCalls:         1,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ff := newFakeForge(t)
			ff.pr.IsFork = true
			rev := &fakeReviewer{result: approveResult()}
			eng, err := New(Options{
				Forge:                ff,
				Reviewer:             rev,
				ReviewerName:         tc.reviewerName,
				AllowFork:            tc.allowFork,
				ForkAllowedReviewers: tc.forkAllowedReviewers,
				LockRoot:             t.TempDir(),
				TempBaseDir:          t.TempDir(),
			})
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			res, err := eng.Review(context.Background(), RunRequest{
				Repository:  testRepo,
				PullRequest: 42,
				Post:        PostReview,
			})
			if tc.wantRefusal != "" {
				assertRefusal(t, err, tc.wantRefusal)
				if res.OK || res.RefusalCode != tc.wantRefusal {
					t.Fatalf("unexpected result: %+v", res)
				}
			} else if err != nil || !res.OK {
				t.Fatalf("expected success, got res=%+v err=%v", res, err)
			}
			if rev.calls != tc.wantRevCalls {
				t.Fatalf("reviewer calls = %d, want %d", rev.calls, tc.wantRevCalls)
			}
		})
	}
}

func TestEngineInterdiffErrorClassification(t *testing.T) {
	t.Parallel()

	t.Run("ErrCompareNotAncestor becomes non-fatal interdiff status", func(t *testing.T) {
		t.Parallel()
		ff := newFakeForge(t)
		ff.compareDiffFn = func(baseSHA, headSHA string, _ int64) (*forge.CompareResult, error) {
			if baseSHA == testOldHeadSHA {
				return nil, contract.WrapRefusal(contract.RefusalForgeError, "not found", forge.ErrCompareNotAncestor)
			}
			data := []byte(testSampleDiff)
			sum := sha256.Sum256(data)
			return &forge.CompareResult{
				Status: "ahead", MergeBaseSHA: baseSHA, BaseSHA: baseSHA, HeadSHA: headSHA,
				Diff: data, DiffSHA256: hex.EncodeToString(sum[:]), DiffBytes: int64(len(data)),
				ChangedPaths: []string{"hello.go"},
			}, nil
		}
		eng, _ := New(Options{
			Forge:       ff,
			Reviewer:    &fakeReviewer{result: approveResult()},
			LockRoot:    t.TempDir(),
			TempBaseDir: t.TempDir(),
		})
		res, err := eng.Review(context.Background(), RunRequest{
			Repository:  testRepo,
			PullRequest: 42,
			Post:        PostReview,
			SinceHead:   testOldHeadSHA,
		})
		if err != nil || !res.OK {
			t.Fatalf("expected non-fatal interdiff fallback, got res=%+v err=%v", res, err)
		}
		if res.InterdiffStatus != string(snapshot.InterdiffNotAncestor) {
			t.Fatalf("InterdiffStatus = %q, want %q", res.InterdiffStatus, snapshot.InterdiffNotAncestor)
		}
	})

	for _, tc := range []struct {
		name string
		err  error
		want contract.RefusalCode
	}{
		{
			name: "plain FORGE_ERROR 500 propagates",
			err:  contract.NewRefusal(contract.RefusalForgeError, "compare commits: HTTP 500"),
			want: contract.RefusalForgeError,
		},
		{
			name: "HEAD_MISMATCH propagates",
			err:  contract.NewRefusal(contract.RefusalHeadMismatch, "head mismatch"),
			want: contract.RefusalHeadMismatch,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ff := newFakeForge(t)
			ff.compareDiffFn = func(baseSHA, headSHA string, _ int64) (*forge.CompareResult, error) {
				if baseSHA == testOldHeadSHA {
					return nil, tc.err
				}
				data := []byte(testSampleDiff)
				sum := sha256.Sum256(data)
				return &forge.CompareResult{
					Status: "ahead", MergeBaseSHA: baseSHA, BaseSHA: baseSHA, HeadSHA: headSHA,
					Diff: data, DiffSHA256: hex.EncodeToString(sum[:]), DiffBytes: int64(len(data)),
					ChangedPaths: []string{"hello.go"},
				}, nil
			}
			eng, _ := New(Options{
				Forge:       ff,
				Reviewer:    &fakeReviewer{result: approveResult()},
				LockRoot:    t.TempDir(),
				TempBaseDir: t.TempDir(),
			})
			_, err := eng.Review(context.Background(), RunRequest{
				Repository:  testRepo,
				PullRequest: 42,
				Post:        PostReview,
				SinceHead:   testOldHeadSHA,
			})
			assertRefusal(t, err, tc.want)
		})
	}
}

func TestEngineWithRouterTelemetryAndForkPolicy(t *testing.T) {
	t.Parallel()

	intPtr := func(v int) *int { return &v }
	int64Ptr := func(v int64) *int64 { return &v }

	makeCfg := func() *config.Config {
		return &config.Config{
			Policy: config.PolicyConfig{
				OrdinaryMaxDiffBytes:        int64Ptr(10000),
				OrdinaryMaxFiles:            intPtr(10),
				BudgetSeconds:               intPtr(300),
				StepTimeoutSeconds:          intPtr(120),
				FallbackMarginSeconds:       intPtr(30),
				FirstProgressTimeoutSeconds: intPtr(60),
				IdleTimeoutSeconds:          intPtr(60),
				ProtectedPaths:              []string{"hello.go"},
				Stage1Rejection:             "confirm",
				AllowForkReviews:            true,
				ForkAllowedReviewers:        []string{"primary", "secondary"},
				ForkReviewRepositories:      []string{testRepo},
			},
			Reviewers: map[string]config.ReviewerConfig{
				"primary":   {Kind: "direct", BaseURL: "https://a.example.test/v1", Model: "m-1"},
				"secondary": {Kind: "direct", BaseURL: "https://b.example.test/v1", Model: "m-2"},
				"stage2":    {Kind: "direct", BaseURL: "https://c.example.test/v1", Model: "m-s2"},
			},
			Routing: config.RoutingConfig{
				DefaultReviewer:          "primary",
				TierProtectedStage1Chain: []string{"primary", "secondary"},
				TierProtectedStage2Chain: []string{"stage2"},
			},
		}
	}

	t.Run("fallback_and_stage1_findings_never_leak_to_telemetry", func(t *testing.T) {
		t.Parallel()
		const secretFallbackDetail = "FALLBACK_DETAIL_SENTINEL"
		const secretStage1Finding = "STAGE1_FINDING_SENTINEL"

		cfg := makeCfg()
		router, err := routing.NewRouter(cfg, func(name string) (reviewer.Reviewer, error) {
			switch name {
			case "primary":
				return &fakeReviewer{err: contract.NewRefusal(contract.RefusalReviewerUnavailable, secretFallbackDetail)}, nil
			case "secondary":
				v := contract.Verdict{
					Verdict:      contract.VerdictRequestChanges,
					VerdictBasis: "stage1 issue",
					Findings:     []contract.Finding{{Severity: contract.SeverityImportant, Path: "hello.go", Line: 1, Summary: secretStage1Finding}},
				}
				raw, _ := contract.MarshalDeterministicJSON(v)
				return &fakeReviewer{result: reviewer.Result{Verdict: v, RawOutput: string(raw), Model: "m-2"}}, nil
			case "stage2":
				return &fakeReviewer{result: approveResult()}, nil
			default:
				return nil, errors.New("unexpected")
			}
		})
		if err != nil {
			t.Fatalf("NewRouter: %v", err)
		}
		var logBuf bytes.Buffer
		ff := newFakeForge(t)
		eng, err := New(Options{
			Forge:       ff,
			Router:      router,
			Policy:      &cfg.Policy,
			LockRoot:    t.TempDir(),
			TempBaseDir: t.TempDir(),
			Stderr:      &logBuf,
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		res, err := eng.Review(context.Background(), RunRequest{
			Repository:  testRepo,
			PullRequest: 42,
			Post:        PostReview,
		})
		if err != nil || !res.OK {
			t.Fatalf("Review failed: res=%+v err=%v", res, err)
		}
		if res.Tier != string(routing.TierProtected) || res.TierReason != "protected_path" || res.Stage != "stage2" {
			t.Fatalf("unexpected tier/stage metadata: %+v", res)
		}
		if res.PrimaryReviewer != "primary" || res.PrimaryRefusal != contract.RefusalReviewerUnavailable || res.Stage1Reviewer != "secondary" || res.Stage1Verdict != "REQUEST_CHANGES" {
			t.Fatalf("unexpected fallback/stage1 metadata: %+v", res)
		}
		logs := logBuf.String()
		for _, forbidden := range []string{secretFallbackDetail, secretStage1Finding, "Sensitive Title Marker", "Sensitive Verdict Text Marker"} {
			if strings.Contains(logs, forbidden) {
				t.Fatalf("telemetry leaked %q: %s", forbidden, logs)
			}
		}
	})

	t.Run("fork_policy_blocks_deleted_fork_and_unlisted_repo", func(t *testing.T) {
		t.Parallel()
		cfg := makeCfg()
		router, _ := routing.NewRouter(cfg, func(string) (reviewer.Reviewer, error) {
			t.Fatal("reviewer must not run on blocked fork")
			return nil, nil
		})

		ffDeleted := newFakeForge(t)
		ffDeleted.pr.IsFork = true
		ffDeleted.pr.HeadRepoFullName = ""
		engDeleted, _ := New(Options{Forge: ffDeleted, Router: router, Policy: &cfg.Policy, LockRoot: t.TempDir()})
		_, err := engDeleted.Review(context.Background(), RunRequest{Repository: testRepo, PullRequest: 42, Post: PostReview})
		assertRefusal(t, err, contract.RefusalForkHead)

		ffRepo := newFakeForge(t)
		ffRepo.pr.IsFork = true
		ffRepo.pr.HeadRepoFullName = "fork-user/other-repo"
		cfgOther := makeCfg()
		cfgOther.Policy.ForkReviewRepositories = []string{"other-org/allowed-repo"}
		routerOther, _ := routing.NewRouter(cfgOther, func(string) (reviewer.Reviewer, error) {
			t.Fatal("reviewer must not run on unlisted fork repo")
			return nil, nil
		})
		engRepo, _ := New(Options{Forge: ffRepo, Router: routerOther, Policy: &cfgOther.Policy, LockRoot: t.TempDir()})
		_, err = engRepo.Review(context.Background(), RunRequest{Repository: testRepo, PullRequest: 42, Post: PostReview})
		assertRefusal(t, err, contract.RefusalForkHead)
	})

	t.Run("fork_clean_refresh_blocked_when_route_disallowed", func(t *testing.T) {
		t.Parallel()
		standingBody := verdict.FrameReviewBody(verdict.FrameOptions{
			Base:              testOldBaseSHA,
			Head:              testOldHeadSHA,
			Verdict:           &contract.Verdict{Verdict: contract.VerdictApprove},
			ReadProofVerified: true,
		})
		standingReview := forge.ReviewRecord{
			ID:          10,
			NodeID:      "PRR_10",
			Author:      testIdentity,
			State:       "APPROVED",
			SubmittedAt: "2026-05-01T10:00:00Z",
			Body:        standingBody,
		}

		for _, tc := range []struct {
			name     string
			allowed  []string
			override string
		}{
			{name: "empty fork allowlist blocks clean refresh", allowed: nil},
			{name: "disallowed override blocks clean refresh", allowed: []string{"primary"}, override: "secondary"},
			{name: "stage2 disallowed blocks protected clean refresh", allowed: []string{"primary"}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				cfg := makeCfg()
				cfg.Policy.ForkAllowedReviewers = tc.allowed
				router, _ := routing.NewRouter(cfg, func(string) (reviewer.Reviewer, error) {
					t.Fatal("reviewer must not run when fork route is disallowed")
					return nil, nil
				})
				ff := newFakeForge(t)
				ff.pr.IsFork = true
				ff.pr.HeadRepoFullName = "fork-user/example-repo"
				ff.reviews = []forge.ReviewRecord{standingReview}
				proofCalled := false
				eng, _ := New(Options{
					Forge:    ff,
					Router:   router,
					Policy:   &cfg.Policy,
					LockRoot: t.TempDir(),
					ProveCleanRefresh: func(context.Context, string, string, string, string, string) contract.CleanRefreshResult {
						proofCalled = true
						return contract.CleanRefreshResult{Approved: true}
					},
				})
				_, err := eng.Review(context.Background(), RunRequest{
					Repository:  testRepo,
					PullRequest: 42,
					Post:        PostReview,
					Reviewer:    tc.override,
				})
				assertRefusal(t, err, contract.RefusalForkReviewerRefused)
				if ff.postReviewCalls != 0 || proofCalled {
					t.Fatalf("expected no clean-refresh proof or post (proofCalled=%v posts=%d)", proofCalled, ff.postReviewCalls)
				}
			})
		}
	})

	t.Run("policy_only_without_router_enforces_fork_reviewer_allowlist", func(t *testing.T) {
		t.Parallel()
		cfg := makeCfg()
		cfg.Policy.ForkAllowedReviewers = []string{"primary"}
		ff := newFakeForge(t)
		ff.pr.IsFork = true
		ff.pr.HeadRepoFullName = "fork-user/example-repo"
		rev := &fakeReviewer{result: approveResult()}
		eng, _ := New(Options{
			Forge:        ff,
			Policy:       &cfg.Policy,
			Router:       nil,
			Reviewer:     rev,
			ReviewerName: "secondary",
			LockRoot:     t.TempDir(),
		})
		_, err := eng.Review(context.Background(), RunRequest{
			Repository:  testRepo,
			PullRequest: 42,
			Post:        PostReview,
		})
		assertRefusal(t, err, contract.RefusalForkReviewerRefused)
		if rev.calls != 0 || ff.postReviewCalls != 0 {
			t.Fatalf("disallowed policy-only reviewer must not run or post (calls=%d posts=%d)", rev.calls, ff.postReviewCalls)
		}
	})
}

func TestEngineRefreshOnlyDeclinedSkipsTarballAndReviewer(t *testing.T) {
	t.Parallel()

	oldBase := strings.Repeat("a", 40)
	oldHead := strings.Repeat("b", 40)
	standingReview := forge.ReviewRecord{
		ID:          10,
		NodeID:      "PRR_10",
		Author:      "my-reviewer[bot]",
		State:       "APPROVED",
		SubmittedAt: "2026-01-01T10:00:00Z",
		Body:        "<!-- review-guard:" + oldHead + " -->\n<!-- review-guard-base:" + oldBase + " -->\n" + verdict.DefaultEvidenceMarker + "\n\nReviewed-Head: " + oldHead,
	}

	t.Run("declined refresh returns NOT_A_CLEAN_REFRESH before tarball or reviewer", func(t *testing.T) {
		t.Parallel()
		ff := newFakeForge(t)
		ff.reviews = []forge.ReviewRecord{standingReview}
		rev := &fakeReviewer{result: approveResult()}
		eng, err := New(Options{
			Forge:    ff,
			Reviewer: rev,
			LockRoot: t.TempDir(),
			ProveCleanRefresh: func(context.Context, string, string, string, string, string) contract.CleanRefreshResult {
				return contract.CleanRefreshResult{
					Approved: false,
					Reason:   "non-merge commit found",
				}
			},
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		res, err := eng.Review(context.Background(), RunRequest{
			Repository:  testRepo,
			PullRequest: 42,
			Post:        PostReview,
			RefreshOnly: true,
		})
		assertRefusal(t, err, contract.RefusalNotACleanRefresh)
		if res == nil || res.CleanRefresh == nil || res.CleanRefresh.Reason != "non-merge commit found" {
			t.Fatalf("unexpected clean refresh result: %+v", res)
		}
		if res.RefusalDetail != "non-merge commit found" {
			t.Fatalf("RefusalDetail = %q, want %q", res.RefusalDetail, "non-merge commit found")
		}
		ff.mu.Lock()
		tarballCalls := ff.tarballCalls
		posts := ff.postReviewCalls
		ff.mu.Unlock()
		if tarballCalls != 0 || rev.calls != 0 || posts != 0 {
			t.Fatalf("expected zero tarball/reviewer/post calls, got tarball=%d reviewer=%d posts=%d", tarballCalls, rev.calls, posts)
		}
	})

	t.Run("refresh_only requires post mode review", func(t *testing.T) {
		t.Parallel()
		ff := newFakeForge(t)
		eng, err := New(Options{Forge: ff, LockRoot: t.TempDir()})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		_, err = eng.Review(context.Background(), RunRequest{
			Repository:  testRepo,
			PullRequest: 42,
			Post:        PostNone,
			RefreshOnly: true,
		})
		assertRefusal(t, err, contract.RefusalArgumentInvalid)
	})
}

type callbackReviewer struct {
	calls  int
	fn     func()
	result reviewer.Result
}

func (r *callbackReviewer) Review(context.Context, reviewer.Request) (reviewer.Result, error) {
	r.calls++
	if r.fn != nil {
		r.fn()
	}
	return r.result, nil
}

func TestEngineOpenAndDraftEligibility(t *testing.T) {
	t.Parallel()

	t.Run("RequireOpen refuses closed PR at verifyPR", func(t *testing.T) {
		t.Parallel()
		ff := newFakeForge(t)
		ff.pr.State = "closed"
		rev := &fakeReviewer{result: approveResult()}
		eng, err := New(Options{Forge: ff, Reviewer: rev, LockRoot: t.TempDir()})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		_, err = eng.Review(context.Background(), RunRequest{
			Repository:  testRepo,
			PullRequest: 42,
			Post:        PostReview,
			RequireOpen: true,
		})
		assertRefusal(t, err, contract.RefusalHeadMoved)
		ff.mu.Lock()
		posts := ff.postReviewCalls
		ff.mu.Unlock()
		if rev.calls != 0 || posts != 0 {
			t.Fatalf("expected zero reviewer/post calls, got reviewer=%d posts=%d", rev.calls, posts)
		}
	})

	t.Run("RequireOpen refuses PR closed before posting", func(t *testing.T) {
		t.Parallel()
		ff := newFakeForge(t)
		rev := &callbackReviewer{
			result: approveResult(),
			fn: func() {
				ff.mu.Lock()
				ff.pr.State = "closed"
				ff.mu.Unlock()
			},
		}
		eng, err := New(Options{Forge: ff, Reviewer: rev, LockRoot: t.TempDir()})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		_, err = eng.Review(context.Background(), RunRequest{
			Repository:  testRepo,
			PullRequest: 42,
			Post:        PostReview,
			RequireOpen: true,
		})
		assertRefusal(t, err, contract.RefusalHeadMoved)
		ff.mu.Lock()
		posts := ff.postReviewCalls
		ff.mu.Unlock()
		if rev.calls != 1 || posts != 0 {
			t.Fatalf("expected reviewer=1 posts=0, got reviewer=%d posts=%d", rev.calls, posts)
		}
	})

	t.Run("DisallowDraft refuses draft PR at verifyPR", func(t *testing.T) {
		t.Parallel()
		ff := newFakeForge(t)
		ff.pr.Draft = true
		rev := &fakeReviewer{result: approveResult()}
		eng, err := New(Options{Forge: ff, Reviewer: rev, LockRoot: t.TempDir()})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		_, err = eng.Review(context.Background(), RunRequest{
			Repository:    testRepo,
			PullRequest:   42,
			Post:          PostReview,
			DisallowDraft: true,
		})
		assertRefusal(t, err, contract.RefusalHeadMoved)
		ff.mu.Lock()
		posts := ff.postReviewCalls
		ff.mu.Unlock()
		if rev.calls != 0 || posts != 0 {
			t.Fatalf("expected zero reviewer/post calls, got reviewer=%d posts=%d", rev.calls, posts)
		}
	})

	t.Run("DisallowDraft refuses PR converted to draft before posting", func(t *testing.T) {
		t.Parallel()
		ff := newFakeForge(t)
		rev := &callbackReviewer{
			result: approveResult(),
			fn: func() {
				ff.mu.Lock()
				ff.pr.Draft = true
				ff.mu.Unlock()
			},
		}
		eng, err := New(Options{Forge: ff, Reviewer: rev, LockRoot: t.TempDir()})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		_, err = eng.Review(context.Background(), RunRequest{
			Repository:    testRepo,
			PullRequest:   42,
			Post:          PostReview,
			DisallowDraft: true,
		})
		assertRefusal(t, err, contract.RefusalHeadMoved)
		ff.mu.Lock()
		posts := ff.postReviewCalls
		ff.mu.Unlock()
		if rev.calls != 1 || posts != 0 {
			t.Fatalf("expected reviewer=1 posts=0, got reviewer=%d posts=%d", rev.calls, posts)
		}
	})

	t.Run("default allows explicit manual review on closed draft PR", func(t *testing.T) {
		t.Parallel()
		ff := newFakeForge(t)
		ff.pr.State = "closed"
		ff.pr.Draft = true
		rev := &fakeReviewer{result: approveResult()}
		eng, err := New(Options{Forge: ff, Reviewer: rev, LockRoot: t.TempDir()})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		res, err := eng.Review(context.Background(), RunRequest{
			Repository:  testRepo,
			PullRequest: 42,
			Post:        PostReview,
		})
		if err != nil || !res.OK {
			t.Fatalf("expected default manual review to succeed, got res=%+v err=%v", res, err)
		}
	})
}

type hookFakeForge struct {
	*fakeForge
	onListReviews func(call int)
	onGetEvidence func(call int)
	evCalls       int
}

func (h *hookFakeForge) ListReviews(ctx context.Context, repo string, number int) ([]forge.ReviewRecord, error) {
	h.mu.Lock()
	call := h.listRevCalls + 1
	h.mu.Unlock()
	recs, err := h.fakeForge.ListReviews(ctx, repo, number)
	if h.onListReviews != nil {
		h.onListReviews(call)
	}
	return recs, err
}

func (h *hookFakeForge) GetReviewEvidence(ctx context.Context, nodeID string) (*forge.ReviewEvidence, error) {
	h.mu.Lock()
	h.evCalls++
	call := h.evCalls
	h.mu.Unlock()
	ev, err := h.fakeForge.GetReviewEvidence(ctx, nodeID)
	if h.onGetEvidence != nil {
		h.onGetEvidence(call)
	}
	return ev, err
}

func TestEngineBaseOnlyChangeAndPostWindowLifecycle(t *testing.T) {
	t.Parallel()

	t.Run("base-only change bypasses duplicate check and posts new base marker", func(t *testing.T) {
		t.Parallel()
		oldBase := strings.Repeat("5", 40)
		newBase := testBaseSHA
		head := testHeadSHA
		ff := newFakeForge(t)
		ff.pr.BaseSHA = newBase
		ff.pr.HeadSHA = head
		ff.reviews = []forge.ReviewRecord{{
			ID:          1,
			Author:      testIdentity,
			State:       "APPROVED",
			SubmittedAt: "2026-05-01T10:00:00Z",
			Body:        verdict.FrameReviewBody(verdict.FrameOptions{Base: oldBase, Head: head, Verdict: &contract.Verdict{Verdict: contract.VerdictApprove}}),
		}}
		rev := &fakeReviewer{result: approveResult()}
		eng, err := New(Options{Forge: ff, Reviewer: rev, LockRoot: t.TempDir()})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		res, err := eng.Review(context.Background(), RunRequest{
			Repository:     testRepo,
			PullRequest:    42,
			Post:           PostReview,
			NoCleanRefresh: true,
		})
		if err != nil || !res.OK {
			t.Fatalf("expected review to succeed for base-only change, got res=%+v err=%v", res, err)
		}
		if rev.calls != 1 || ff.postReviewCalls != 1 {
			t.Fatalf("expected reviewer=1 posts=1, got reviewer=%d posts=%d", rev.calls, ff.postReviewCalls)
		}
		recBase, recHead, ok := verdict.ExtractRecordedChange(ff.lastReviewReq.Body)
		if !ok || recBase != newBase || recHead != head {
			t.Fatalf("posted review markers = (%q, %q, %v), want (%q, %q, true)", recBase, recHead, ok, newBase, head)
		}
	})

	for _, tc := range []struct {
		name          string
		mutate        func(ff *fakeForge)
		requireOpen   bool
		disallowDraft bool
	}{
		{
			name:        "full review closes during postVerdict ListReviews",
			mutate:      func(ff *fakeForge) { ff.pr.State = "closed" },
			requireOpen: true,
		},
		{
			name:          "full review converts to draft during postVerdict ListReviews",
			mutate:        func(ff *fakeForge) { ff.pr.Draft = true },
			disallowDraft: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			base := newFakeForge(t)
			hf := &hookFakeForge{
				fakeForge: base,
				onListReviews: func(call int) {
					if call == 2 {
						base.mu.Lock()
						tc.mutate(base)
						base.mu.Unlock()
					}
				},
			}
			rev := &fakeReviewer{result: approveResult()}
			eng, err := New(Options{Forge: hf, Reviewer: rev, LockRoot: t.TempDir()})
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			_, err = eng.Review(context.Background(), RunRequest{
				Repository:    testRepo,
				PullRequest:   42,
				Post:          PostReview,
				RequireOpen:   tc.requireOpen,
				DisallowDraft: tc.disallowDraft,
			})
			assertRefusal(t, err, contract.RefusalHeadMoved)
			base.mu.Lock()
			posts := base.postReviewCalls
			base.mu.Unlock()
			if posts != 0 {
				t.Fatalf("expected 0 PostReview calls, got %d", posts)
			}
		})
	}

	oldBase := strings.Repeat("a", 40)
	oldHead := strings.Repeat("b", 40)
	standingReview := forge.ReviewRecord{
		ID:          10,
		NodeID:      "PRR_10",
		Author:      testIdentity,
		State:       "APPROVED",
		SubmittedAt: "2026-01-01T10:00:00Z",
		Body:        verdict.FrameReviewBody(verdict.FrameOptions{Base: oldBase, Head: oldHead, Verdict: &contract.Verdict{Verdict: contract.VerdictApprove}, ReadProofVerified: true}),
	}
	for _, tc := range []struct {
		name          string
		mutate        func(ff *fakeForge)
		requireOpen   bool
		disallowDraft bool
	}{
		{
			name:        "clean refresh closes during GetReviewEvidence",
			mutate:      func(ff *fakeForge) { ff.pr.State = "closed" },
			requireOpen: true,
		},
		{
			name:          "clean refresh converts to draft during GetReviewEvidence",
			mutate:        func(ff *fakeForge) { ff.pr.Draft = true },
			disallowDraft: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			base := newFakeForge(t)
			base.reviews = []forge.ReviewRecord{standingReview}
			hf := &hookFakeForge{
				fakeForge: base,
				onGetEvidence: func(call int) {
					if call == 2 {
						base.mu.Lock()
						tc.mutate(base)
						base.mu.Unlock()
					}
				},
			}
			eng, err := New(Options{
				Forge:    hf,
				LockRoot: t.TempDir(),
				ProveCleanRefresh: func(context.Context, string, string, string, string, string) contract.CleanRefreshResult {
					return contract.CleanRefreshResult{Approved: true}
				},
			})
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			_, err = eng.Review(context.Background(), RunRequest{
				Repository:    testRepo,
				PullRequest:   42,
				Post:          PostReview,
				RefreshOnly:   true,
				RequireOpen:   tc.requireOpen,
				DisallowDraft: tc.disallowDraft,
			})
			assertRefusal(t, err, contract.RefusalHeadMoved)
			base.mu.Lock()
			posts := base.postReviewCalls
			base.mu.Unlock()
			if posts != 0 {
				t.Fatalf("expected 0 PostReview calls, got %d", posts)
			}
		})
	}
}

func TestEngineMergeConflictRefusal(t *testing.T) {
	t.Parallel()
	newEng := func(t *testing.T, ff *fakeForge, rev reviewer.Reviewer, prove func(context.Context, string, string, string, string, string) contract.CleanRefreshResult) *Engine {
		t.Helper()
		eng, err := New(Options{Forge: ff, Reviewer: rev, LockRoot: t.TempDir(), TempBaseDir: t.TempDir(), ProveCleanRefresh: prove})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		return eng
	}
	newApprove := func() reviewer.Reviewer {
		return &callbackReviewer{result: reviewer.Result{Verdict: contract.Verdict{Verdict: contract.VerdictApprove}}}
	}

	for _, tc := range []struct {
		name, state string
		m           *bool
	}{
		{"verifyPR_mergeable_false", "", new(false)},
		{"verifyPR_null_dirty", "dirty", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ff := newFakeForge(t)
			ff.pr.Mergeable, ff.pr.MergeableState = tc.m, tc.state
			var diffCalls int
			ff.compareDiffFn = func(string, string, int64) (*forge.CompareResult, error) {
				diffCalls++
				return nil, errors.New("unexpected CompareDiff")
			}
			rev := &callbackReviewer{}
			_, err := newEng(t, ff, rev, nil).Review(context.Background(), RunRequest{Repository: testRepo, PullRequest: 42, Post: PostReview})
			assertRefusal(t, err, contract.RefusalMergeConflict)
			if ff.listRevCalls != 0 || diffCalls != 0 || ff.tarballCalls != 0 || rev.calls != 0 || ff.postReviewCalls != 0 {
				t.Fatalf("side effects: listRev=%d diff=%d tarball=%d rev=%d post=%d", ff.listRevCalls, diffCalls, ff.tarballCalls, rev.calls, ff.postReviewCalls)
			}
		})
	}

	for _, tc := range []struct {
		name, state string
		m           *bool
	}{
		{"allow_true_blocked", "blocked", new(true)},
		{"allow_true_unstable", "unstable", new(true)},
		{"allow_true_behind", "behind", new(true)},
		{"allow_null_unknown", "unknown", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ff := newFakeForge(t)
			ff.pr.Mergeable, ff.pr.MergeableState = tc.m, tc.state
			res, err := newEng(t, ff, newApprove(), nil).Review(context.Background(), RunRequest{Repository: testRepo, PullRequest: 42, Post: PostNone})
			if err != nil || !res.OK {
				t.Fatalf("%s: res=%+v err=%v", tc.name, res, err)
			}
		})
	}

	for _, state := range []string{"closed", "merged"} {
		t.Run(state+"_respects_require_open", func(t *testing.T) {
			t.Parallel()
			ff := newFakeForge(t)
			ff.pr.State, ff.pr.Mergeable, ff.pr.MergeableState = state, new(false), "dirty"
			eng := newEng(t, ff, newApprove(), nil)
			if _, err := eng.Review(context.Background(), RunRequest{Repository: testRepo, PullRequest: 42, Post: PostNone}); err != nil {
				t.Fatalf("RequireOpen=false unexpected error: %v", err)
			}
			_, err := eng.Review(context.Background(), RunRequest{Repository: testRepo, PullRequest: 42, Post: PostNone, RequireOpen: true})
			assertRefusal(t, err, contract.RefusalHeadMoved)
		})
	}

	for _, tc := range []struct {
		name, initState, finalState string
		initM, finalM               *bool
	}{
		{"verifyUnmoved_unknown_to_false", "unknown", "dirty", nil, new(false)},
		{"verifyUnmoved_true_to_dirty", "clean", "dirty", new(true), nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ff := newFakeForge(t)
			first, second := *ff.pr, *ff.pr
			first.Mergeable, first.MergeableState = tc.initM, tc.initState
			second.Mergeable, second.MergeableState = tc.finalM, tc.finalState
			ff.prSequence = []*forge.PullRequest{&first, &second}
			_, err := newEng(t, ff, newApprove(), nil).Review(context.Background(), RunRequest{Repository: testRepo, PullRequest: 42, Post: PostReview})
			assertRefusal(t, err, contract.RefusalMergeConflict)
			if ff.postReviewCalls != 0 {
				t.Fatalf("PostReview calls = %d, want 0", ff.postReviewCalls)
			}
		})
	}

	t.Run("refresh_only_refuses_before_git_proof_or_post", func(t *testing.T) {
		t.Parallel()
		ff := newFakeForge(t)
		ff.pr.Mergeable, ff.pr.MergeableState = new(false), "dirty"
		var proveCalls int
		eng := newEng(t, ff, nil, func(context.Context, string, string, string, string, string) contract.CleanRefreshResult {
			proveCalls++
			return contract.CleanRefreshResult{Approved: true}
		})
		_, err := eng.Review(context.Background(), RunRequest{Repository: testRepo, PullRequest: 42, Post: PostReview, RefreshOnly: true})
		assertRefusal(t, err, contract.RefusalMergeConflict)
		if proveCalls != 0 || ff.postReviewCalls != 0 {
			t.Fatalf("unexpected calls: prove=%d post=%d", proveCalls, ff.postReviewCalls)
		}
	})
}

func TestEngineClassifierWiring(t *testing.T) {
	t.Parallel()
	intPtr := func(v int) *int { return &v }
	int64Ptr := func(v int64) *int64 { return &v }
	newCLF := func(t *testing.T, h http.HandlerFunc, clfCfg config.ClassifierConfig) *classifier.Client {
		t.Helper()
		srv := httptest.NewServer(h)
		t.Cleanup(srv.Close)
		clfCfg.Primary = config.ClassifierBackendConfig{URL: srv.URL}
		clf, err := classifier.NewClient(clfCfg)
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}
		return clf
	}
	newRoutedEng := func(t *testing.T, protected []string, clf *classifier.Client) (*Engine, *bytes.Buffer, *[]string) {
		t.Helper()
		cfg := &config.Config{
			Policy: config.PolicyConfig{
				OrdinaryMaxDiffBytes: int64Ptr(10000), OrdinaryMaxFiles: intPtr(10),
				BudgetSeconds: intPtr(300), StepTimeoutSeconds: intPtr(120),
				FallbackMarginSeconds: intPtr(30), FirstProgressTimeoutSeconds: intPtr(60), IdleTimeoutSeconds: intPtr(60),
				ProtectedPaths: protected,
			},
			Reviewers: map[string]config.ReviewerConfig{
				"primary": {Kind: "direct", BaseURL: "https://a.example.test/v1", Model: "m-1"},
				"stage2":  {Kind: "direct", BaseURL: "https://b.example.test/v1", Model: "m-2"},
			},
			Routing: config.RoutingConfig{
				DefaultReviewer: "primary", TierOrdinaryChain: []string{"primary"},
				TierProtectedStage1Chain: []string{"primary"}, TierProtectedStage2Chain: []string{"stage2"},
			},
		}
		var called []string
		router, err := routing.NewRouter(cfg, func(name string) (reviewer.Reviewer, error) {
			called = append(called, name)
			return &fakeReviewer{result: approveResult()}, nil
		})
		if err != nil {
			t.Fatalf("NewRouter: %v", err)
		}
		var logBuf bytes.Buffer
		eng, err := New(Options{Forge: newFakeForge(t), Router: router, Classifier: clf, Policy: &cfg.Policy, LockRoot: t.TempDir(), TempBaseDir: t.TempDir(), Stderr: &logBuf})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		return eng, &logBuf, &called
	}
	findStep := func(t *testing.T, logText, step string) map[string]any {
		t.Helper()
		for line := range strings.SplitSeq(strings.TrimSpace(logText), "\n") {
			var rec map[string]any
			if line != "" && json.Unmarshal([]byte(line), &rec) == nil && rec["event"] == "review_step" && rec["step"] == step {
				return rec
			}
		}
		t.Fatalf("missing review_step %q in %s", step, logText)
		return nil
	}
	escalateCfg := config.ClassifierConfig{Tier: config.ClassifierTaskConfig{Mode: "escalate_only"}}

	t.Run("escalate_only_elevates_ordinary_without_prose", func(t *testing.T) {
		t.Parallel()
		var reqBody atomic.Value
		clf := newCLF(t, func(w http.ResponseWriter, r *http.Request) {
			b, _ := io.ReadAll(r.Body)
			reqBody.Store(string(b))
			_, _ = w.Write([]byte(`{"model":"clf-1","answers":{"needs_deep_audit":{"noul":0.9}}}`))
		}, escalateCfg)
		eng, logBuf, called := newRoutedEng(t, nil, clf)
		res, err := eng.Review(context.Background(), RunRequest{Repository: testRepo, PullRequest: 42, Post: PostNone})
		if err != nil || !res.OK || res.Tier != "tier_protected" || res.TierReason != "classifier_escalated" || res.Stage != "stage2" || strings.Join(*called, ",") != "primary,stage2" {
			t.Fatalf("Review: res=%+v err=%v called=%v", res, err, *called)
		}
		body, _ := reqBody.Load().(string)
		for _, forbidden := range []string{"Sensitive Title Marker", "Sensitive Body Marker", "topic", "main"} {
			if strings.Contains(body, forbidden) || strings.Contains(logBuf.String(), "Sensitive ") {
				t.Fatalf("leaked %q: body=%s log=%s", forbidden, body, logBuf.String())
			}
		}
		if rec := findStep(t, logBuf.String(), "classify_tier"); rec["decision"] != "escalate" || rec["status"] != "ok" {
			t.Fatalf("unexpected classify_tier log: %+v", rec)
		}
	})

	t.Run("protected_tier_skips_http_and_keeps_reason", func(t *testing.T) {
		t.Parallel()
		var calls atomic.Int32
		clf := newCLF(t, func(w http.ResponseWriter, _ *http.Request) {
			calls.Add(1)
			w.WriteHeader(http.StatusInternalServerError)
		}, escalateCfg)
		eng, logBuf, _ := newRoutedEng(t, []string{"hello.go"}, clf)
		res, err := eng.Review(context.Background(), RunRequest{Repository: testRepo, PullRequest: 42, Post: PostNone})
		if err != nil || !res.OK || calls.Load() != 0 || res.Tier != "tier_protected" || res.TierReason != "protected_path" {
			t.Fatalf("calls=%d res=%+v err=%v", calls.Load(), res, err)
		}
		if rec := findStep(t, logBuf.String(), "classify_tier"); rec["decision"] != "already_protected" || rec["status"] != "skipped" {
			t.Fatalf("unexpected classify_tier log: %+v", rec)
		}
	})

	t.Run("classifier_500_fails_open", func(t *testing.T) {
		t.Parallel()
		clf := newCLF(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusInternalServerError) }, escalateCfg)
		eng, logBuf, _ := newRoutedEng(t, nil, clf)
		res, err := eng.Review(context.Background(), RunRequest{Repository: testRepo, PullRequest: 42, Post: PostNone})
		if err != nil || !res.OK || res.Tier != "tier_ordinary" || res.Stage != "" {
			t.Fatalf("res=%+v err=%v", res, err)
		}
		if rec := findStep(t, logBuf.String(), "classify_tier"); rec["decision"] != "fail_open" || rec["status"] != "fail_open" {
			t.Fatalf("unexpected classify_tier log: %+v", rec)
		}
	})

	t.Run("severity_advise_reads_snippet_and_never_mutates", func(t *testing.T) {
		t.Parallel()
		var reqBody atomic.Value
		clf := newCLF(t, func(w http.ResponseWriter, r *http.Request) {
			b, _ := io.ReadAll(r.Body)
			reqBody.Store(string(b))
			_, _ = w.Write([]byte(`{"model":"clf-sev","answers":{"is_blocking_severity":{"noul":0.95}}}`))
		}, config.ClassifierConfig{Tier: config.ClassifierTaskConfig{Enabled: new(false)}, Severity: config.ClassifierTaskConfig{Enabled: new(true), Mode: "advise"}})
		v := contract.Verdict{Verdict: contract.VerdictApprove, VerdictBasis: "minor note", Findings: []contract.Finding{{Severity: contract.SeverityOptional, Path: "hello.go", Line: 1, Summary: "style nit"}}}
		raw, _ := contract.MarshalDeterministicJSON(v)
		var logBuf bytes.Buffer
		eng, err := New(Options{Forge: newFakeForge(t), Reviewer: &fakeReviewer{result: reviewer.Result{Verdict: v, RawOutput: string(raw), Model: "m-1"}}, Classifier: clf, LockRoot: t.TempDir(), TempBaseDir: t.TempDir(), Stderr: &logBuf})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		res, err := eng.Review(context.Background(), RunRequest{Repository: testRepo, PullRequest: 42, Post: PostNone})
		if err != nil || !res.OK || res.Verdict.Verdict != contract.VerdictApprove || res.Verdict.Findings[0].Severity != contract.SeverityOptional {
			t.Fatalf("res=%+v err=%v", res, err)
		}
		if body, _ := reqBody.Load().(string); !strings.Contains(body, "package main") {
			t.Fatalf("severity request missing bounded snippet: %s", body)
		}
		if rec := findStep(t, logBuf.String(), "classify_severity"); rec["decision"] != "advise_blocking" || rec["status"] != "ok" {
			t.Fatalf("unexpected classify_severity log: %+v", rec)
		}
	})

	t.Run("untrusted_response_model_omitted_configured_model_logged", func(t *testing.T) {
		t.Parallel()
		for _, pinned := range []bool{false, true} {
			tierModel, sevModel := "hello.go@@ -1 +1 @@", "package main style nit"
			wantTierLog, wantSevLog := "", ""
			if pinned {
				tierModel, sevModel = "configured-tier-model", "configured-sev-model"
				wantTierLog, wantSevLog = tierModel, sevModel
			}
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = fmt.Fprintf(w, `{"model":%q,"answers":{"needs_deep_audit":{"noul":0.2}}}`, tierModel)
			}))
			t.Cleanup(srv.Close)
			clf, err := classifier.NewClient(config.ClassifierConfig{Primary: config.ClassifierBackendConfig{URL: srv.URL, Model: wantTierLog}, Tier: config.ClassifierTaskConfig{Mode: "escalate_only"}})
			if err != nil {
				t.Fatalf("NewClient tier: %v", err)
			}
			eng, logBuf, _ := newRoutedEng(t, nil, clf)
			if _, err := eng.Review(context.Background(), RunRequest{Repository: testRepo, PullRequest: 42, Post: PostNone}); err != nil {
				t.Fatalf("tier Review: %v", err)
			}
			rec := findStep(t, logBuf.String(), "classify_tier")
			if pinned && rec["model"] != wantTierLog {
				t.Fatalf("configured tier model missing: %+v", rec)
			}
			if !pinned && (rec["model"] != nil || strings.Contains(logBuf.String(), tierModel)) {
				t.Fatalf("untrusted tier model leaked: %s", logBuf.String())
			}

			sevSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = fmt.Fprintf(w, `{"model":%q,"answers":{"is_blocking_severity":{"noul":0.9}}}`, sevModel)
			}))
			t.Cleanup(sevSrv.Close)
			sevCLF, err := classifier.NewClient(config.ClassifierConfig{
				Primary:  config.ClassifierBackendConfig{URL: sevSrv.URL, Model: wantSevLog},
				Tier:     config.ClassifierTaskConfig{Enabled: new(false)},
				Severity: config.ClassifierTaskConfig{Enabled: new(true), Mode: "advise"},
			})
			if err != nil {
				t.Fatalf("NewClient sev: %v", err)
			}
			v := contract.Verdict{Verdict: contract.VerdictApprove, VerdictBasis: "nit", Findings: []contract.Finding{{Severity: contract.SeverityOptional, Path: "hello.go", Line: 1, Summary: "style nit"}}}
			raw, _ := contract.MarshalDeterministicJSON(v)
			logBuf.Reset()
			sevEng, err := New(Options{Forge: newFakeForge(t), Reviewer: &fakeReviewer{result: reviewer.Result{Verdict: v, RawOutput: string(raw), Model: "m-1"}}, Classifier: sevCLF, LockRoot: t.TempDir(), TempBaseDir: t.TempDir(), Stderr: logBuf})
			if err != nil {
				t.Fatalf("New sev: %v", err)
			}
			if _, err := sevEng.Review(context.Background(), RunRequest{Repository: testRepo, PullRequest: 42, Post: PostNone}); err != nil {
				t.Fatalf("sev Review: %v", err)
			}
			sevRec := findStep(t, logBuf.String(), "classify_severity")
			if pinned && sevRec["model"] != wantSevLog {
				t.Fatalf("configured sev model missing: %+v", sevRec)
			}
			if !pinned && (sevRec["model"] != nil || strings.Contains(logBuf.String(), sevModel)) {
				t.Fatalf("untrusted sev model leaked: %s", logBuf.String())
			}
		}
	})

	t.Run("readBoundedSnippet_rejects_unsafe_paths", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "ok.go"), []byte("package ok\n"), 0o600); err != nil {
			t.Fatalf("write: %v", err)
		}
		if got := readBoundedSnippet(dir, "ok.go", 1, maxSeveritySnippetBytes); got != "package ok" {
			t.Fatalf("valid read = %q", got)
		}
		if got := readBoundedSnippet(dir, "ok.go", 2, maxSeveritySnippetBytes); got != "" {
			t.Fatalf("newline-terminated lastLine+1 = %q, want empty", got)
		}
		if err := os.WriteFile(filepath.Join(dir, "crlf.go"), []byte("a\r\nb\r\n"), 0o600); err != nil {
			t.Fatalf("write crlf: %v", err)
		}
		if got := readBoundedSnippet(dir, "crlf.go", 3, maxSeveritySnippetBytes); got != "" {
			t.Fatalf("crlf lastLine+1 = %q, want empty", got)
		}
		var large strings.Builder
		for i := 1; i <= 200; i++ {
			fmt.Fprintf(&large, "// line %03d padding-bytes-0123456789\n", i)
		}
		if err := os.WriteFile(filepath.Join(dir, "large.go"), []byte(large.String()), 0o600); err != nil {
			t.Fatalf("write large: %v", err)
		}
		if got := readBoundedSnippet(dir, "large.go", 150, maxSeveritySnippetBytes); !strings.Contains(got, "line 150") || !strings.Contains(got, "line 140") || !strings.Contains(got, "line 160") || strings.Contains(got, "line 001") || len(got) > maxSeveritySnippetBytes {
			t.Fatalf("large snippet unexpected (len=%d): %q", len(got), got)
		}
		if got := readBoundedSnippet(dir, "large.go", 201, maxSeveritySnippetBytes); got != "" {
			t.Fatalf("actualLastLine+1 = %q, want empty", got)
		}
		if err := os.WriteFile(filepath.Join(dir, "utf8.go"), []byte(strings.Repeat("é", 1200)), 0o600); err != nil {
			t.Fatalf("write utf8: %v", err)
		}
		if got := readBoundedSnippet(dir, "utf8.go", 1, 2047); len(got) != 2046 || !utf8.ValidString(got) {
			t.Fatalf("utf8 truncation len=%d valid=%v", len(got), utf8.ValidString(got))
		}
		for _, bad := range []string{"../secret", "/etc/passwd", "a\\b", "C:/x", "a/./b", "a//b", "a\x00b"} {
			if got := readBoundedSnippet(dir, bad, 1, maxSeveritySnippetBytes); got != "" {
				t.Fatalf("readBoundedSnippet(%q) = %q, want empty", bad, got)
			}
		}
		t.Run("symlink", func(t *testing.T) {
			if err := os.Symlink(filepath.Join(dir, "ok.go"), filepath.Join(dir, "link.go")); err != nil {
				if runtime.GOOS == "windows" {
					t.Skipf("symlink privilege unavailable on windows: %v", err)
				}
				t.Fatalf("symlink: %v", err)
			}
			if got := readBoundedSnippet(dir, "link.go", 1, maxSeveritySnippetBytes); got != "" {
				t.Fatalf("symlink read = %q, want empty", got)
			}
		})
	})
}

func TestEngineForkEscalation(t *testing.T) {
	t.Parallel()
	intPtr := func(v int) *int { return &v }
	int64Ptr := func(v int64) *int64 { return &v }
	newForkEng := func(t *testing.T, handler http.HandlerFunc) (*Engine, *fakeForge, *[]string) {
		t.Helper()
		srv := httptest.NewServer(handler)
		t.Cleanup(srv.Close)
		clf, err := classifier.NewClient(config.ClassifierConfig{
			Primary: config.ClassifierBackendConfig{URL: srv.URL},
			Tier:    config.ClassifierTaskConfig{Mode: "escalate_only"},
		})
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}
		cfg := &config.Config{
			Policy: config.PolicyConfig{
				OrdinaryMaxDiffBytes: int64Ptr(10000), OrdinaryMaxFiles: intPtr(10),
				BudgetSeconds: intPtr(300), StepTimeoutSeconds: intPtr(120),
				FallbackMarginSeconds: intPtr(30), FirstProgressTimeoutSeconds: intPtr(60), IdleTimeoutSeconds: intPtr(60),
				AllowForkReviews: true, ForkReviewRepositories: []string{testRepo},
				ForkAllowedReviewers: []string{"prot1", "prot2"},
			},
			Reviewers: map[string]config.ReviewerConfig{
				"ord":   {Kind: "direct", BaseURL: "https://ord.example.test/v1", Model: "m-ord"},
				"prot1": {Kind: "direct", BaseURL: "https://p1.example.test/v1", Model: "m-p1"},
				"prot2": {Kind: "direct", BaseURL: "https://p2.example.test/v1", Model: "m-p2"},
			},
			Routing: config.RoutingConfig{
				DefaultReviewer: "ord", TierOrdinaryChain: []string{"ord"},
				TierProtectedStage1Chain: []string{"prot1"}, TierProtectedStage2Chain: []string{"prot2"},
			},
		}
		var called []string
		router, err := routing.NewRouter(cfg, func(name string) (reviewer.Reviewer, error) {
			called = append(called, name)
			return &fakeReviewer{result: approveResult()}, nil
		})
		if err != nil {
			t.Fatalf("NewRouter: %v", err)
		}
		ff := newFakeForge(t)
		ff.pr.IsFork = true
		ff.pr.HeadRepoFullName = "fork-user/example-repo"
		eng, err := New(Options{Forge: ff, Router: router, Classifier: clf, Policy: &cfg.Policy, LockRoot: t.TempDir(), TempBaseDir: t.TempDir()})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		return eng, ff, &called
	}

	t.Run("escalated_fork_completes_and_posts", func(t *testing.T) {
		t.Parallel()
		eng, ff, called := newForkEng(t, func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`{"model":"clf-1","answers":{"needs_deep_audit":{"noul":0.9}}}`))
		})
		res, err := eng.Review(context.Background(), RunRequest{Repository: testRepo, PullRequest: 42, Post: PostReview})
		if err != nil || !res.OK || res.Tier != "tier_protected" || res.TierReason != "classifier_escalated" || res.Stage != "stage2" || strings.Join(*called, ",") != "prot1,prot2" || ff.postReviewCalls != 1 {
			t.Fatalf("res=%+v err=%v called=%v posts=%d", res, err, *called, ff.postReviewCalls)
		}
	})

	for _, tc := range []struct {
		name string
		code int
		body string
	}{
		{"below_threshold", http.StatusOK, `{"model":"clf-1","answers":{"needs_deep_audit":{"noul":0.1}}}`},
		{"http_500", http.StatusInternalServerError, ""},
	} {
		t.Run(tc.name+"_refuses_step5", func(t *testing.T) {
			t.Parallel()
			eng, ff, called := newForkEng(t, func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tc.code)
				_, _ = w.Write([]byte(tc.body))
			})
			_, err := eng.Review(context.Background(), RunRequest{Repository: testRepo, PullRequest: 42, Post: PostReview})
			assertRefusal(t, err, contract.RefusalForkReviewerRefused)
			if len(*called) != 0 || ff.postReviewCalls != 0 {
				t.Fatalf("called=%v posts=%d, want none", *called, ff.postReviewCalls)
			}
		})
	}

	t.Run("refresh_only_refuses_without_classifier_call", func(t *testing.T) {
		t.Parallel()
		var clfCalls atomic.Int32
		eng, ff, called := newForkEng(t, func(w http.ResponseWriter, _ *http.Request) {
			clfCalls.Add(1)
			_, _ = w.Write([]byte(`{"model":"clf-1","answers":{"needs_deep_audit":{"noul":0.9}}}`))
		})
		_, err := eng.Review(context.Background(), RunRequest{Repository: testRepo, PullRequest: 42, Post: PostReview, RefreshOnly: true})
		assertRefusal(t, err, contract.RefusalForkReviewerRefused)
		if clfCalls.Load() != 0 || len(*called) != 0 || ff.postReviewCalls != 0 {
			t.Fatalf("clfCalls=%d called=%v posts=%d, want all 0", clfCalls.Load(), *called, ff.postReviewCalls)
		}
	})
}
