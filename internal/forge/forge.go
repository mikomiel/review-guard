// Package forge defines minimal consumer-side interfaces and forge-neutral
// types for pull-request verification, review history inspection, snapshot
// downloads, and review publication.
package forge

import (
	"context"
	"errors"
	"io"
	"strings"

	"github.com/mikomiel/review-guard/internal/contract"
)

// TarballLimit caps compressed repository tarball downloads (64 MiB).
const TarballLimit int64 = 64 << 20

// ErrCompareNotAncestor marks compare failures caused by non-ancestor or
// diverged commit pairs rather than transient forge faults.
var ErrCompareNotAncestor = errors.New("compare commits not ancestor")

// PullRequest holds forge-neutral metadata for a single pull request.
type PullRequest struct {
	Number           int    `json:"number"`
	Repository       string `json:"repository"`
	NodeID           string `json:"node_id,omitzero"`
	Author           string `json:"author"`
	BaseRef          string `json:"base_ref"`
	BaseSHA          string `json:"base_sha"`
	HeadRef          string `json:"head_ref"`
	HeadSHA          string `json:"head_sha"`
	BaseRepoFullName string `json:"base_repo_full_name,omitzero"`
	HeadRepoFullName string `json:"head_repo_full_name,omitzero"`
	IsFork           bool   `json:"is_fork"`
	State            string `json:"state"`
	Draft            bool   `json:"draft"`
	Mergeable        *bool  `json:"mergeable,omitzero"`
	MergeableState   string `json:"mergeable_state,omitzero"`
	Title            string `json:"title,omitzero"`
	Body             string `json:"body,omitzero"`
	HTMLURL          string `json:"html_url,omitzero"`
	CreatedAt        string `json:"created_at,omitzero"`
	UpdatedAt        string `json:"updated_at,omitzero"`
}

// HasMergeConflict reports whether the pull request has a known merge conflict.
func (p *PullRequest) HasMergeConflict() bool {
	if p == nil {
		return false
	}
	return (p.Mergeable != nil && !*p.Mergeable) || strings.EqualFold(strings.TrimSpace(p.MergeableState), "dirty")
}

// MergeabilityUnknown reports whether forge mergeability computation is still pending.
func (p *PullRequest) MergeabilityUnknown() bool {
	if p == nil {
		return false
	}
	return p.Mergeable == nil && strings.EqualFold(strings.TrimSpace(p.MergeableState), "unknown")
}

// ReviewRecord captures a single pull-request review with raw timestamps so
// callers can strictly validate timezone-aware RFC3339 ordering.
type ReviewRecord struct {
	ID          int64  `json:"id"`
	NodeID      string `json:"node_id,omitzero"`
	Author      string `json:"author"`
	State       string `json:"state"`
	Body        string `json:"body,omitzero"`
	CommitID    string `json:"commit_id,omitzero"`
	SubmittedAt string `json:"submitted_at,omitzero"`
	HTMLURL     string `json:"html_url,omitzero"`
}

// CommentRecord captures an issue or inline pull-request review comment.
type CommentRecord struct {
	ID        int64  `json:"id"`
	NodeID    string `json:"node_id,omitzero"`
	Author    string `json:"author"`
	Body      string `json:"body,omitzero"`
	CreatedAt string `json:"created_at,omitzero"`
	UpdatedAt string `json:"updated_at,omitzero"`
	HTMLURL   string `json:"html_url,omitzero"`
}

// CompareResult holds SHA-addressed compare metadata and unified diff output.
type CompareResult struct {
	Status       string   `json:"status"`
	MergeBaseSHA string   `json:"merge_base_sha"`
	BaseSHA      string   `json:"base_sha"`
	HeadSHA      string   `json:"head_sha"`
	AheadBy      int      `json:"ahead_by"`
	BehindBy     int      `json:"behind_by"`
	TotalCommits int      `json:"total_commits"`
	Diff         []byte   `json:"-"`
	DiffSHA256   string   `json:"diff_sha256"`
	DiffBytes    int64    `json:"diff_bytes"`
	ChangedPaths []string `json:"changed_paths,omitzero"`
}

// BaseRefEvent records a base-branch change timeline event on a pull request.
type BaseRefEvent struct {
	Type            string `json:"type"`
	CreatedAt       string `json:"created_at,omitzero"`
	PreviousRefName string `json:"previous_ref_name,omitzero"`
	CurrentRefName  string `json:"current_ref_name,omitzero"`
}

// ReviewEvidence records GraphQL edit metadata and base-ref change events for
// a pull-request review node.
type ReviewEvidence struct {
	NodeID         string         `json:"node_id"`
	SubmittedAt    string         `json:"submitted_at,omitzero"`
	UpdatedAt      string         `json:"updated_at,omitzero"`
	LastEditedAt   string         `json:"last_edited_at,omitzero"`
	BaseRefChanged bool           `json:"base_ref_changed"`
	BaseRefEvents  []BaseRefEvent `json:"base_ref_events,omitzero"`
}

// PostReviewRequest submits a pull-request review anchored to a commit SHA.
type PostReviewRequest struct {
	Repository  string
	PullRequest int
	CommitID    string
	Event       string
	Body        string
}

// PostCommentRequest submits a conversation comment on a pull request.
type PostCommentRequest struct {
	Repository  string
	PullRequest int
	Body        string
}

// Forge abstracts the minimal Git forge operations required by review-guard.
type Forge interface {
	GetIdentity(ctx context.Context) (string, error)
	GetPullRequest(ctx context.Context, repo string, number int) (*PullRequest, error)
	ListReviews(ctx context.Context, repo string, number int) ([]ReviewRecord, error)
	ListIssueComments(ctx context.Context, repo string, number int) ([]CommentRecord, error)
	ListReviewComments(ctx context.Context, repo string, number int) ([]CommentRecord, error)
	CompareDiff(ctx context.Context, repo, baseSHA, headSHA string, maxBytes int64) (*CompareResult, error)
	DownloadTarball(ctx context.Context, repo, ref string, maxBytes int64, dst io.Writer) (int64, error)
	GetReviewEvidence(ctx context.Context, nodeID string) (*ReviewEvidence, error)
	PostReview(ctx context.Context, req PostReviewRequest) (*contract.PostedReview, error)
	PostComment(ctx context.Context, req PostCommentRequest) (*contract.PostedReview, error)
}
