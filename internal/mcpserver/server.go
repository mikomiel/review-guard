// Package mcpserver implements the low-RAM stdio MCP server for review-guard
// using github.com/modelcontextprotocol/go-sdk.
package mcpserver

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"regexp"
	"slices"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/mikomiel/review-guard/internal/contract"
)

const (
	serverName          = "review-guard"
	defaultMaxFocusSize = 2000
	defaultVersion      = "dev"
)

var (
	repoSlugRe     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*/[A-Za-z0-9._-]+$`)
	reviewerNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
)

// Options configures the MCP server metadata, allowlists, logging, and redaction.
type Options struct {
	Version          string
	Mode             string
	AllowedReviewers []string
	MaxFocusBytes    int
	Logger           *slog.Logger
	Secrets          []string
}

// Deps injects forge and review execution backends so mcpserver stays decoupled
// from CLI wiring and network access during testing.
type Deps struct {
	Verify func(ctx context.Context, req VerifyInput) (*contract.ReviewResult, error)
	Review func(ctx context.Context, req ReviewInput) (*contract.ReviewResult, error)
	Status func(ctx context.Context, req StatusInput) (*StatusOutput, error)
}

// VerifyInput defines arguments for verify_pr.
type VerifyInput struct {
	Repository   string `json:"repository" jsonschema:"Target repository in OWNER/NAME form"`
	PullRequest  int    `json:"pull_request" jsonschema:"Pull request number (positive integer)"`
	ExpectedBase string `json:"expected_base,omitempty" jsonschema:"Optional expected base commit SHA (40 or 64 hex chars)"`
	ExpectedHead string `json:"expected_head,omitempty" jsonschema:"Optional expected head commit SHA (40 or 64 hex chars)"`
}

// ReviewInput defines arguments for review_pr.
type ReviewInput struct {
	Repository     string `json:"repository" jsonschema:"Target repository in OWNER/NAME form"`
	PullRequest    int    `json:"pull_request" jsonschema:"Pull request number (positive integer)"`
	Post           string `json:"post,omitempty" jsonschema:"Post mode: none (default), comment, or review"`
	SinceHead      string `json:"since_head,omitempty" jsonschema:"Optional prior reviewed head commit SHA for interdiff"`
	ExpectedBase   string `json:"expected_base,omitempty" jsonschema:"Optional expected base commit SHA (40 hex chars)"`
	ExpectedHead   string `json:"expected_head,omitempty" jsonschema:"Optional expected head commit SHA (40 hex chars)"`
	Focus          string `json:"focus,omitempty" jsonschema:"Optional narrow review focus note"`
	Reviewer       string `json:"reviewer,omitempty" jsonschema:"Optional configured reviewer name from allowlist"`
	NoCleanRefresh bool   `json:"no_clean_refresh,omitempty" jsonschema:"Disable zero-LLM clean-refresh approval shortcut"`
}

// StatusInput defines arguments for review_status.
type StatusInput struct {
	Repository  string `json:"repository" jsonschema:"Target repository in OWNER/NAME form"`
	PullRequest int    `json:"pull_request" jsonschema:"Pull request number (positive integer)"`
}

// OwnReviewStatus summarizes a review authored by the configured reviewer identity.
type OwnReviewStatus struct {
	ID           int64  `json:"id"`
	State        string `json:"state"`
	SubmittedAt  string `json:"submitted_at,omitempty"`
	RecordedBase string `json:"recorded_base,omitempty"`
	RecordedHead string `json:"recorded_head,omitempty"`
	MatchesHead  bool   `json:"matches_head"`
	HTMLURL      string `json:"html_url,omitempty"`
}

// StatusOutput defines the structured response for review_status.
// Slice fields are always initialized to non-nil empty slices.
type StatusOutput struct {
	Repository         string            `json:"repository"`
	PullRequest        int               `json:"pull_request"`
	State              string            `json:"state"`
	Draft              bool              `json:"draft"`
	IsFork             bool              `json:"is_fork"`
	BaseRef            string            `json:"base_ref,omitempty"`
	BaseSHA            string            `json:"base_sha"`
	HeadRef            string            `json:"head_ref,omitempty"`
	HeadSHA            string            `json:"head_sha"`
	Author             string            `json:"author"`
	ReviewerIdentity   string            `json:"reviewer_identity"`
	IdentityIsAuthor   bool              `json:"identity_is_author"`
	OwnReviews         []OwnReviewStatus `json:"own_reviews"`
	MatchingMarkers    []string          `json:"matching_markers"`
	OpenChangeRequests []int64           `json:"open_change_requests"`
	ExternalVeto       bool              `json:"external_veto"`
	ExternalVetoReason string            `json:"external_veto_reason,omitempty"`
}

// PreReviewInput defines the stable schema for the planned pre_review tool.
type PreReviewInput struct {
	Workdir string `json:"workdir,omitempty" jsonschema:"Local worktree path (planned for M4.3)"`
	BaseRef string `json:"base_ref,omitempty" jsonschema:"Base branch or commit ref (planned for M4.3)"`
}

// PreReviewOutput defines the structured response schema for pre_review.
type PreReviewOutput struct {
	OK          bool   `json:"ok"`
	RefusalCode string `json:"refusal_code"`
	Message     string `json:"message"`
}

// ReviewToolOutput mirrors contract.ReviewResult while ensuring slice fields
// serialize as [] rather than null or omitted.
type ReviewToolOutput struct {
	Schema           string                       `json:"schema"`
	OK               bool                         `json:"ok"`
	RefusalCode      contract.RefusalCode         `json:"refusal_code,omitempty"`
	RefusalDetail    string                       `json:"refusal_detail,omitempty"`
	Repository       string                       `json:"repository,omitempty"`
	PullRequest      int                          `json:"pull_request,omitempty"`
	Base             string                       `json:"base,omitempty"`
	Head             string                       `json:"head,omitempty"`
	Author           string                       `json:"author,omitempty"`
	ReviewerIdentity string                       `json:"reviewer_identity,omitempty"`
	Tier             string                       `json:"tier,omitempty"`
	TierReason       string                       `json:"tier_reason,omitempty"`
	Stage            string                       `json:"stage,omitempty"`
	Stage1Reviewer   string                       `json:"stage1_reviewer,omitempty"`
	Stage1Model      string                       `json:"stage1_model,omitempty"`
	Stage1Verdict    string                       `json:"stage1_verdict,omitempty"`
	ReviewerUsed     string                       `json:"reviewer_used,omitempty"`
	ReviewerModel    string                       `json:"reviewer_model,omitempty"`
	PrimaryReviewer  string                       `json:"primary_reviewer,omitempty"`
	PrimaryRefusal   contract.RefusalCode         `json:"primary_refusal,omitempty"`
	FallbackAttempts []contract.FallbackAttempt   `json:"fallback_attempts"`
	CleanRefresh     *contract.CleanRefreshResult `json:"clean_refresh,omitempty"`
	InterdiffStatus  string                       `json:"interdiff_status,omitempty"`
	DiffSHA256       string                       `json:"diff_sha256,omitempty"`
	DiffBytes        int64                        `json:"diff_bytes,omitempty"`
	ChangedPaths     []string                     `json:"changed_paths"`
	Verdict          *contract.Verdict            `json:"verdict,omitempty"`
	DemotedFindings  []contract.Finding           `json:"demoted_findings,omitempty"`
	FindingsOmitted  int                          `json:"findings_omitted,omitempty"`
	Usage            *contract.Usage              `json:"usage,omitempty"`
	Posted           *contract.PostedReview       `json:"posted,omitempty"`
	Prompt           *contract.PromptInfo         `json:"prompt,omitempty"`
	Seconds          float64                      `json:"seconds,omitempty"`
}

// Server wraps an MCP server instance configured with review-guard tools.
type Server struct {
	server           *mcp.Server
	deps             Deps
	allowedReviewers map[string]bool
	maxFocusBytes    int
	logger           *slog.Logger
	secrets          []string
}

// ServerInstructions builds mode-aware instructions describing read-only vs
// posting behavior and core refusal codes.
func ServerInstructions(opts Options) string {
	var b strings.Builder
	b.WriteString("review-guard produces confined, exact-head pull request review evidence and never merges pull requests.\n")
	if opts.Mode != "" {
		fmt.Fprintf(&b, "Server mode: %s.\n", opts.Mode)
	}
	b.WriteString("Read-only tools: verify_pr and review_status do not modify the forge.\n")
	b.WriteString("Review tool: review_pr defaults to post=\"none\" (dry run). Setting post=\"comment\" or post=\"review\" posts framed evidence to the forge.\n")
	b.WriteString("Planned stub: pre_review returns an unimplemented refusal (local worktree pre-review arrives in M4.3) and never indicates a passing review.\n")
	b.WriteString("Guardrails: respect refusal codes including IDENTITY_IS_AUTHOR, FORK_HEAD, FORK_REVIEWER_REFUSED, REVIEW_EXISTS, HEAD_MOVED, BASE_MISMATCH, HEAD_MISMATCH, and REVIEWER_UNAVAILABLE.\n")
	b.WriteString("Pass only configured reviewer names for review_pr.reviewer; binary paths, model IDs, and CLI flags are refused.")
	if len(opts.AllowedReviewers) > 0 {
		names := slices.Clone(opts.AllowedReviewers)
		slices.Sort(names)
		fmt.Fprintf(&b, "\nConfigured reviewers: %s.", strings.Join(names, ", "))
	}
	return b.String()
}

// New constructs a Server with all four typed tools registered.
func New(opts Options, deps Deps) (*Server, error) {
	if deps.Verify == nil {
		return nil, errors.New("mcpserver: Verify dependency is required")
	}
	if deps.Review == nil {
		return nil, errors.New("mcpserver: Review dependency is required")
	}
	if deps.Status == nil {
		return nil, errors.New("mcpserver: Status dependency is required")
	}

	version := strings.TrimSpace(opts.Version)
	if version == "" {
		version = defaultVersion
	}
	maxFocus := opts.MaxFocusBytes
	if maxFocus <= 0 {
		maxFocus = defaultMaxFocusSize
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.New(slog.NewJSONHandler(io.Discard, nil))
	}

	allowed := make(map[string]bool, len(opts.AllowedReviewers))
	for _, name := range opts.AllowedReviewers {
		trimmed := strings.TrimSpace(name)
		if trimmed != "" {
			allowed[trimmed] = true
		}
	}

	s := &Server{
		deps:             deps,
		allowedReviewers: allowed,
		maxFocusBytes:    maxFocus,
		logger:           logger,
		secrets:          slices.Clone(opts.Secrets),
	}

	impl := &mcp.Implementation{
		Name:    serverName,
		Version: version,
	}
	mcpSrv := mcp.NewServer(impl, &mcp.ServerOptions{
		Instructions: ServerInstructions(opts),
		Logger:       logger,
	})
	s.server = mcpSrv
	s.registerTools()
	return s, nil
}

// MCPServer returns the underlying go-sdk server for inspection or custom transports.
func (s *Server) MCPServer() *mcp.Server {
	return s.server
}

// Run serves MCP requests over transport until EOF or ctx cancellation.
func (s *Server) Run(ctx context.Context, transport mcp.Transport) error {
	return s.server.Run(ctx, transport)
}

func (s *Server) registerTools() {
	mcp.AddTool(s.server, &mcp.Tool{
		Name:        "verify_pr",
		Title:       "Verify pull request",
		Description: "Verify forge identity, non-self-approval, exact pull request SHAs, and SHA-addressed compare diff without modifying the forge.",
		Annotations: &mcp.ToolAnnotations{
			Title:           "Verify pull request",
			ReadOnlyHint:    true,
			IdempotentHint:  true,
			DestructiveHint: boolPtr(false),
			OpenWorldHint:   boolPtr(true),
		},
	}, wrapHandler(s, "verify_pr", s.handleVerify))

	mcp.AddTool(s.server, &mcp.Tool{
		Name:        "review_pr",
		Title:       "Review pull request",
		Description: "Run a confined exact-head pull request review. Defaults to post=\"none\" (dry run); post=\"comment\" or post=\"review\" publishes framed evidence.",
		Annotations: &mcp.ToolAnnotations{
			Title:           "Review pull request",
			ReadOnlyHint:    false,
			IdempotentHint:  false,
			DestructiveHint: boolPtr(false),
			OpenWorldHint:   boolPtr(true),
		},
	}, wrapHandler(s, "review_pr", s.handleReview))

	mcp.AddTool(s.server, &mcp.Tool{
		Name:        "review_status",
		Title:       "Check pull request review status",
		Description: "Inspect read-only review status for a pull request including own reviews, markers matching head SHA, open change requests, and external vetoes.",
		Annotations: &mcp.ToolAnnotations{
			Title:           "Check pull request review status",
			ReadOnlyHint:    true,
			IdempotentHint:  true,
			DestructiveHint: boolPtr(false),
			OpenWorldHint:   boolPtr(true),
		},
	}, wrapHandler(s, "review_status", s.handleStatus))

	mcp.AddTool(s.server, &mcp.Tool{
		Name:        "pre_review",
		Title:       "Local worktree pre-review (planned)",
		Description: "Planned local worktree pre-review stub (arriving in M4.3). Always returns an explicit unimplemented refusal.",
		Annotations: &mcp.ToolAnnotations{
			Title:           "Local worktree pre-review (planned)",
			ReadOnlyHint:    true,
			IdempotentHint:  true,
			DestructiveHint: boolPtr(false),
			OpenWorldHint:   boolPtr(false),
		},
	}, wrapHandler(s, "pre_review", s.handlePreReview))
}

func wrapHandler[In, Out any](
	s *Server,
	toolName string,
	fn func(context.Context, *mcp.CallToolRequest, In) (*mcp.CallToolResult, Out, error),
) mcp.ToolHandlerFor[In, Out] {
	return func(ctx context.Context, req *mcp.CallToolRequest, in In) (res *mcp.CallToolResult, out Out, err error) {
		defer func() {
			if rec := recover(); rec != nil {
				s.logger.Error("mcp tool panic recovered", "tool", toolName)
				var zero Out
				res = s.errorResult(contract.NewRefusal(contract.RefusalReviewerError, "internal server error"))
				out = zero
				err = nil
			}
		}()

		if ctxErr := ctx.Err(); ctxErr != nil {
			var zero Out
			return s.errorResult(contract.NewRefusal(contract.RefusalCancelled, "request cancelled")), zero, nil
		}

		res, out, err = fn(ctx, req, in)
		if err != nil {
			var zero Out
			return s.errorResult(err), zero, nil
		}
		return res, out, nil
	}
}

func (s *Server) errorResult(err error) *mcp.CallToolResult {
	msg := scrub(err.Error(), s.secrets)
	return &mcp.CallToolResult{
		IsError: true,
		Content: []mcp.Content{&mcp.TextContent{Text: msg}},
	}
}

func (s *Server) handleVerify(ctx context.Context, _ *mcp.CallToolRequest, in VerifyInput) (*mcp.CallToolResult, ReviewToolOutput, error) {
	if err := validateRepo(in.Repository); err != nil {
		return nil, ReviewToolOutput{}, err
	}
	if err := validatePR(in.PullRequest); err != nil {
		return nil, ReviewToolOutput{}, err
	}
	if err := validateSHA(in.ExpectedBase, "expected_base", true); err != nil {
		return nil, ReviewToolOutput{}, err
	}
	if err := validateSHA(in.ExpectedHead, "expected_head", true); err != nil {
		return nil, ReviewToolOutput{}, err
	}

	s.logger.Info("mcp tool call", "tool", "verify_pr", "repository", in.Repository, "pull_request", in.PullRequest)
	res, err := s.deps.Verify(ctx, in)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ReviewToolOutput{}, contract.NewRefusal(contract.RefusalCancelled, "request cancelled")
		}
		return nil, ReviewToolOutput{}, err
	}
	return nil, s.normalizeReviewOutput(res), nil
}

func (s *Server) handleReview(ctx context.Context, _ *mcp.CallToolRequest, in ReviewInput) (*mcp.CallToolResult, ReviewToolOutput, error) {
	if err := validateRepo(in.Repository); err != nil {
		return nil, ReviewToolOutput{}, err
	}
	if err := validatePR(in.PullRequest); err != nil {
		return nil, ReviewToolOutput{}, err
	}
	postMode := strings.TrimSpace(in.Post)
	if postMode == "" {
		postMode = "none"
	}
	switch postMode {
	case "none", "comment", "review":
	default:
		return nil, ReviewToolOutput{}, contract.NewRefusal(contract.RefusalArgumentInvalid, "post must be none, comment, or review")
	}
	if err := validateSHA(in.ExpectedBase, "expected_base", false); err != nil {
		return nil, ReviewToolOutput{}, err
	}
	if err := validateSHA(in.ExpectedHead, "expected_head", false); err != nil {
		return nil, ReviewToolOutput{}, err
	}
	if err := validateSHA(in.SinceHead, "since_head", false); err != nil {
		return nil, ReviewToolOutput{}, err
	}
	if len(in.Focus) > s.maxFocusBytes {
		return nil, ReviewToolOutput{}, contract.NewRefusal(contract.RefusalArgumentInvalid, fmt.Sprintf("focus exceeds %d bytes", s.maxFocusBytes))
	}
	revName := strings.TrimSpace(in.Reviewer)
	if revName != "" {
		if err := s.validateReviewerSelector(revName); err != nil {
			return nil, ReviewToolOutput{}, err
		}
	}

	req := ReviewInput{
		Repository:     in.Repository,
		PullRequest:    in.PullRequest,
		Post:           postMode,
		SinceHead:      in.SinceHead,
		ExpectedBase:   in.ExpectedBase,
		ExpectedHead:   in.ExpectedHead,
		Focus:          in.Focus,
		Reviewer:       revName,
		NoCleanRefresh: in.NoCleanRefresh,
	}

	s.logger.Info("mcp tool call", "tool", "review_pr", "repository", req.Repository, "pull_request", req.PullRequest, "post", req.Post)
	res, err := s.deps.Review(ctx, req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ReviewToolOutput{}, contract.NewRefusal(contract.RefusalCancelled, "request cancelled")
		}
		return nil, ReviewToolOutput{}, err
	}
	return nil, s.normalizeReviewOutput(res), nil
}

func (s *Server) handleStatus(ctx context.Context, _ *mcp.CallToolRequest, in StatusInput) (*mcp.CallToolResult, StatusOutput, error) {
	if err := validateRepo(in.Repository); err != nil {
		return nil, StatusOutput{}, err
	}
	if err := validatePR(in.PullRequest); err != nil {
		return nil, StatusOutput{}, err
	}

	s.logger.Info("mcp tool call", "tool", "review_status", "repository", in.Repository, "pull_request", in.PullRequest)
	res, err := s.deps.Status(ctx, in)
	if err != nil {
		if ctx.Err() != nil {
			return nil, StatusOutput{}, contract.NewRefusal(contract.RefusalCancelled, "request cancelled")
		}
		return nil, StatusOutput{}, err
	}
	return nil, s.normalizeStatusOutput(res), nil
}

func (s *Server) handlePreReview(_ context.Context, _ *mcp.CallToolRequest, _ PreReviewInput) (*mcp.CallToolResult, PreReviewOutput, error) {
	s.logger.Info("mcp tool call", "tool", "pre_review", "status", "unimplemented")
	err := contract.NewRefusal(contract.RefusalArgumentInvalid, "pre_review is not yet implemented; local worktree pre-review arrives in M4.3")
	return s.errorResult(err), PreReviewOutput{}, nil
}

func (s *Server) validateReviewerSelector(name string) error {
	if strings.HasPrefix(name, "-") || strings.ContainsAny(name, `/\ `) || strings.Contains(name, "..") || !reviewerNameRe.MatchString(name) {
		return contract.NewRefusal(contract.RefusalArgumentInvalid, "reviewer must be a configured reviewer name, not a path, model ID, or flag")
	}
	if len(s.allowedReviewers) == 0 || !s.allowedReviewers[name] {
		return contract.NewRefusal(contract.RefusalConfigInvalid, "reviewer is not in configured allowlist")
	}
	return nil
}

func (s *Server) normalizeReviewOutput(res *contract.ReviewResult) ReviewToolOutput {
	if res == nil {
		return ReviewToolOutput{
			Schema:           contract.SchemaVersion,
			FallbackAttempts: []contract.FallbackAttempt{},
			ChangedPaths:     []string{},
		}
	}
	schema := res.Schema
	if schema == "" {
		schema = contract.SchemaVersion
	}
	changedPaths := res.ChangedPaths
	if changedPaths == nil {
		changedPaths = []string{}
	} else {
		changedPaths = slices.Clone(changedPaths)
	}
	attempts := make([]contract.FallbackAttempt, 0, len(res.FallbackAttempts))
	for _, a := range res.FallbackAttempts {
		attempts = append(attempts, contract.FallbackAttempt{
			Reviewer: a.Reviewer,
			Code:     a.Code,
			Detail:   scrub(a.Detail, s.secrets),
		})
	}
	var verdictCopy *contract.Verdict
	if res.Verdict != nil {
		vc := *res.Verdict
		if vc.Findings == nil {
			vc.Findings = []contract.Finding{}
		}
		if vc.EarlierFindings == nil {
			vc.EarlierFindings = []contract.EarlierFinding{}
		}
		if vc.FilesNotReviewed == nil {
			vc.FilesNotReviewed = []string{}
		}
		if vc.FilesRead == nil {
			vc.FilesRead = []contract.FileRead{}
		}
		verdictCopy = &vc
	}
	var usageCopy *contract.Usage
	if res.Usage != nil {
		uc := *res.Usage
		usageCopy = &uc
	}
	var cleanCopy *contract.CleanRefreshResult
	if res.CleanRefresh != nil {
		cc := *res.CleanRefresh
		cc.Reason = scrub(cc.Reason, s.secrets)
		cleanCopy = &cc
	}
	var postedCopy *contract.PostedReview
	if res.Posted != nil {
		pc := *res.Posted
		postedCopy = &pc
	}
	return ReviewToolOutput{
		Schema:           schema,
		OK:               res.OK,
		RefusalCode:      res.RefusalCode,
		RefusalDetail:    scrub(res.RefusalDetail, s.secrets),
		Repository:       res.Repository,
		PullRequest:      res.PullRequest,
		Base:             res.Base,
		Head:             res.Head,
		Author:           res.Author,
		ReviewerIdentity: res.ReviewerIdentity,
		Tier:             res.Tier,
		TierReason:       res.TierReason,
		Stage:            res.Stage,
		Stage1Reviewer:   res.Stage1Reviewer,
		Stage1Model:      res.Stage1Model,
		Stage1Verdict:    res.Stage1Verdict,
		ReviewerUsed:     res.ReviewerUsed,
		ReviewerModel:    res.ReviewerModel,
		PrimaryReviewer:  res.PrimaryReviewer,
		PrimaryRefusal:   res.PrimaryRefusal,
		FallbackAttempts: attempts,
		CleanRefresh:     cleanCopy,
		InterdiffStatus:  res.InterdiffStatus,
		DiffSHA256:       res.DiffSHA256,
		DiffBytes:        res.DiffBytes,
		ChangedPaths:     changedPaths,
		Verdict:          verdictCopy,
		DemotedFindings:  slices.Clone(res.DemotedFindings),
		FindingsOmitted:  res.FindingsOmitted,
		Usage:            usageCopy,
		Posted:           postedCopy,
		Prompt:           res.Prompt,
		Seconds:          res.Seconds,
	}
}

func (s *Server) normalizeStatusOutput(res *StatusOutput) StatusOutput {
	if res == nil {
		return StatusOutput{
			OwnReviews:         []OwnReviewStatus{},
			MatchingMarkers:    []string{},
			OpenChangeRequests: []int64{},
		}
	}
	out := *res
	if out.OwnReviews == nil {
		out.OwnReviews = []OwnReviewStatus{}
	} else {
		out.OwnReviews = slices.Clone(out.OwnReviews)
	}
	if out.MatchingMarkers == nil {
		out.MatchingMarkers = []string{}
	} else {
		out.MatchingMarkers = slices.Clone(out.MatchingMarkers)
	}
	if out.OpenChangeRequests == nil {
		out.OpenChangeRequests = []int64{}
	} else {
		out.OpenChangeRequests = slices.Clone(out.OpenChangeRequests)
	}
	out.ExternalVetoReason = scrub(out.ExternalVetoReason, s.secrets)
	return out
}

func validateRepo(repo string) error {
	owner, name, ok := strings.Cut(repo, "/")
	if !ok || owner == "" || name == "" || strings.Contains(name, "/") {
		return contract.NewRefusal(contract.RefusalArgumentInvalid, "repository must be in OWNER/NAME form")
	}
	if owner == "." || owner == ".." || name == "." || name == ".." || !repoSlugRe.MatchString(repo) {
		return contract.NewRefusal(contract.RefusalArgumentInvalid, "repository must be in OWNER/NAME form")
	}
	return nil
}

func validatePR(pr int) error {
	if pr <= 0 {
		return contract.NewRefusal(contract.RefusalArgumentInvalid, "pull_request must be positive")
	}
	return nil
}

func validateSHA(raw, field string, allow64 bool) error {
	if raw == "" {
		return nil
	}
	if strings.TrimSpace(raw) != raw {
		return contract.NewRefusal(contract.RefusalRefInvalid, fmt.Sprintf("%s must not have surrounding whitespace", field))
	}
	if len(raw) != 40 && (!allow64 || len(raw) != 64) {
		if allow64 {
			return contract.NewRefusal(contract.RefusalRefInvalid, fmt.Sprintf("%s must be a 40- or 64-character hex SHA", field))
		}
		return contract.NewRefusal(contract.RefusalRefInvalid, fmt.Sprintf("%s must be a 40-character hex SHA", field))
	}
	for i := range len(raw) {
		c := raw[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return contract.NewRefusal(contract.RefusalRefInvalid, fmt.Sprintf("%s must be hexadecimal", field))
		}
	}
	return nil
}

func boolPtr(b bool) *bool { return &b }
