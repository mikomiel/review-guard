package mcpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"reflect"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/mikomiel/review-guard/internal/contract"
)

func connectInMemory(t *testing.T, opts Options, deps Deps) (*mcp.ClientSession, func()) {
	t.Helper()
	srv, err := New(opts, deps)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	serverTransport, clientTransport := mcp.NewInMemoryTransports()
	ctx, cancel := context.WithCancel(context.Background())

	srvDone := make(chan error, 1)
	go func() {
		srvDone <- srv.Run(ctx, serverTransport)
	}()

	client := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "1.0.0"}, nil)
	session, err := client.Connect(ctx, clientTransport, nil)
	if err != nil {
		cancel()
		<-srvDone
		t.Fatalf("client.Connect: %v", err)
	}
	cleanup := func() {
		_ = session.Close()
		cancel()
		<-srvDone
	}
	return session, cleanup
}

func baseDeps() Deps {
	return Deps{
		Verify: func(_ context.Context, req VerifyInput) (*contract.ReviewResult, error) {
			return &contract.ReviewResult{
				Schema:      contract.SchemaVersion,
				OK:          true,
				Repository:  req.Repository,
				PullRequest: req.PullRequest,
			}, nil
		},
		Review: func(_ context.Context, req ReviewInput) (*contract.ReviewResult, error) {
			return &contract.ReviewResult{
				Schema:       contract.SchemaVersion,
				OK:           true,
				Repository:   req.Repository,
				PullRequest:  req.PullRequest,
				ReviewerUsed: req.Reviewer,
			}, nil
		},
		Status: func(_ context.Context, req StatusInput) (*StatusOutput, error) {
			return &StatusOutput{
				Repository:       req.Repository,
				PullRequest:      req.PullRequest,
				State:            "open",
				BaseSHA:          strings.Repeat("a", 40),
				HeadSHA:          strings.Repeat("b", 40),
				Author:           "octocat",
				ReviewerIdentity: "my-reviewer[bot]",
			}, nil
		},
	}
}

func TestListToolsMetadataAndInstructions(t *testing.T) {
	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, nil))

	session, cleanup := connectInMemory(t, Options{
		Version:          "0.1.0",
		Mode:             "read_only_default",
		AllowedReviewers: []string{"secondary", "primary"},
		Logger:           logger,
	}, baseDeps())
	defer cleanup()

	initRes := session.InitializeResult()
	if initRes == nil {
		t.Fatalf("InitializeResult is nil")
	}
	for _, want := range []string{"read_only_default", "post=\"none\"", "pre_review", "IDENTITY_IS_AUTHOR", "primary, secondary"} {
		if !strings.Contains(initRes.Instructions, want) {
			t.Fatalf("Instructions missing %q:\n%s", want, initRes.Instructions)
		}
	}

	listed, err := session.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}
	byName := make(map[string]*mcp.Tool, len(listed.Tools))
	for _, tool := range listed.Tools {
		byName[tool.Name] = tool
	}

	wantTools := []struct {
		name      string
		readOnly  bool
		idemp     bool
		destr     bool
		openWorld bool
	}{
		{"verify_pr", true, true, false, true},
		{"review_pr", false, false, false, true},
		{"review_status", true, true, false, true},
		{"pre_review", true, true, false, false},
	}
	for _, tc := range wantTools {
		tool, ok := byName[tc.name]
		if !ok {
			t.Fatalf("missing tool %q", tc.name)
		}
		if tool.Title == "" || tool.Description == "" {
			t.Fatalf("tool %q missing Title/Description", tc.name)
		}
		if tool.InputSchema == nil || tool.OutputSchema == nil {
			t.Fatalf("tool %q missing input/output schema", tc.name)
		}
		ann := tool.Annotations
		if ann == nil {
			t.Fatalf("tool %q missing annotations", tc.name)
		}
		if ann.ReadOnlyHint != tc.readOnly || ann.IdempotentHint != tc.idemp {
			t.Fatalf("tool %q hints readOnly=%v idemp=%v, want %v/%v", tc.name, ann.ReadOnlyHint, ann.IdempotentHint, tc.readOnly, tc.idemp)
		}
		if ann.DestructiveHint == nil || *ann.DestructiveHint != tc.destr {
			t.Fatalf("tool %q DestructiveHint = %v, want %v", tc.name, ann.DestructiveHint, tc.destr)
		}
		if ann.OpenWorldHint == nil || *ann.OpenWorldHint != tc.openWorld {
			t.Fatalf("tool %q OpenWorldHint = %v, want %v", tc.name, ann.OpenWorldHint, tc.openWorld)
		}
	}
}

func TestVerifyReviewStatusAndEmptySlices(t *testing.T) {
	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, nil))

	var capturedPost string
	var capturedReviewer string
	deps := baseDeps()
	deps.Review = func(_ context.Context, req ReviewInput) (*contract.ReviewResult, error) {
		capturedPost = req.Post
		capturedReviewer = req.Reviewer
		return &contract.ReviewResult{
			Schema:       contract.SchemaVersion,
			OK:           true,
			Repository:   req.Repository,
			PullRequest:  req.PullRequest,
			ReviewerUsed: "primary",
		}, nil
	}

	session, cleanup := connectInMemory(t, Options{
		AllowedReviewers: []string{"primary"},
		Logger:           logger,
	}, deps)
	defer cleanup()

	ctx := context.Background()

	// verify_pr emits [] (never null) for slice fields.
	vRes, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name: "verify_pr",
		Arguments: map[string]any{
			"repository":   "example-org/example-repo",
			"pull_request": 12,
		},
	})
	if err != nil {
		t.Fatalf("verify_pr call error: %v", err)
	}
	if vRes.IsError {
		t.Fatalf("verify_pr unexpected IsError: %+v", vRes.Content)
	}
	vJSON, err := json.Marshal(vRes.StructuredContent)
	if err != nil {
		t.Fatalf("marshal verify_pr structured content: %v", err)
	}
	if !strings.Contains(string(vJSON), `"changed_paths":[]`) || !strings.Contains(string(vJSON), `"fallback_attempts":[]`) {
		t.Fatalf("verify_pr expected empty arrays, got %s", vJSON)
	}

	// review_pr defaults post to "none" and accepts allowlisted reviewer.
	rRes, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name: "review_pr",
		Arguments: map[string]any{
			"repository":   "example-org/example-repo",
			"pull_request": 12,
			"reviewer":     "primary",
		},
	})
	if err != nil || rRes.IsError {
		t.Fatalf("review_pr failed: err=%v res=%+v", err, rRes)
	}
	if capturedPost != "none" || capturedReviewer != "primary" {
		t.Fatalf("review_pr got post=%q reviewer=%q, want none/primary", capturedPost, capturedReviewer)
	}

	// review_status emits [] (never null) for all slice fields.
	sRes, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name: "review_status",
		Arguments: map[string]any{
			"repository":   "example-org/example-repo",
			"pull_request": 12,
		},
	})
	if err != nil || sRes.IsError {
		t.Fatalf("review_status failed: err=%v res=%+v", err, sRes)
	}
	sJSON, err := json.Marshal(sRes.StructuredContent)
	if err != nil {
		t.Fatalf("marshal review_status structured content: %v", err)
	}
	for _, want := range []string{`"own_reviews":[]`, `"matching_markers":[]`, `"open_change_requests":[]`} {
		if !strings.Contains(string(sJSON), want) {
			t.Fatalf("review_status expected %s, got %s", want, sJSON)
		}
	}

	if logs.Len() == 0 {
		t.Fatalf("expected structured slog output on logger")
	}
}

func TestValidationNullArgsAndPreReviewStub(t *testing.T) {
	session, cleanup := connectInMemory(t, Options{
		AllowedReviewers: []string{"primary"},
		MaxFocusBytes:    32,
	}, baseDeps())
	defer cleanup()

	ctx := context.Background()

	// JSON null arguments to pre_review coerce to {} and return explicit stub refusal.
	preRes, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name:      "pre_review",
		Arguments: json.RawMessage("null"),
	})
	if err != nil {
		t.Fatalf("pre_review null args protocol error: %v", err)
	}
	if !preRes.IsError {
		t.Fatalf("pre_review must return IsError=true")
	}
	preText := firstText(t, preRes)
	if !strings.Contains(preText, "M4.3") {
		t.Fatalf("pre_review message %q does not mention M4.3", preText)
	}

	// JSON null arguments to verify_pr fail schema validation cleanly without panicking.
	nullVerify, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name:      "verify_pr",
		Arguments: json.RawMessage("null"),
	})
	if err != nil {
		t.Fatalf("verify_pr null args unexpected protocol error: %v", err)
	}
	if !nullVerify.IsError {
		t.Fatalf("verify_pr null args must return IsError=true")
	}

	cases := []struct {
		name    string
		args    map[string]any
		wantSub string
	}{
		{"invalid-post", map[string]any{"repository": "example-org/example-repo", "pull_request": 1, "post": "merge"}, "ARGUMENT_INVALID"},
		{"reviewer-not-allowlisted", map[string]any{"repository": "example-org/example-repo", "pull_request": 1, "reviewer": "secondary"}, "CONFIG_INVALID"},
		{"reviewer-path", map[string]any{"repository": "example-org/example-repo", "pull_request": 1, "reviewer": "/bin/sh"}, "ARGUMENT_INVALID"},
		{"reviewer-flag", map[string]any{"repository": "example-org/example-repo", "pull_request": 1, "reviewer": "--model"}, "ARGUMENT_INVALID"},
		{"reviewer-traversal", map[string]any{"repository": "example-org/example-repo", "pull_request": 1, "reviewer": "..rev"}, "ARGUMENT_INVALID"},
		{"focus-too-large", map[string]any{"repository": "example-org/example-repo", "pull_request": 1, "focus": strings.Repeat("x", 33)}, "ARGUMENT_INVALID"},
		{"bad-repo", map[string]any{"repository": "bad repo", "pull_request": 1}, "ARGUMENT_INVALID"},
		{"non-positive-pr", map[string]any{"repository": "example-org/example-repo", "pull_request": 0}, "ARGUMENT_INVALID"},
		{"bad-sha", map[string]any{"repository": "example-org/example-repo", "pull_request": 1, "expected_head": "abc"}, "REF_INVALID"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, err := session.CallTool(ctx, &mcp.CallToolParams{
				Name:      "review_pr",
				Arguments: tc.args,
			})
			if err != nil {
				t.Fatalf("review_pr(%s) protocol error: %v", tc.name, err)
			}
			if !res.IsError {
				t.Fatalf("review_pr(%s) expected IsError=true", tc.name)
			}
			got := firstText(t, res)
			if !strings.Contains(got, tc.wantSub) {
				t.Fatalf("review_pr(%s) text = %q, want substring %q", tc.name, got, tc.wantSub)
			}
		})
	}
}

func TestPanicRecoveryCancellationAndSecretRedaction(t *testing.T) {
	const testSecret = "example-mcp-secret-77"
	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, nil))

	deps := baseDeps()
	deps.Verify = func(_ context.Context, _ VerifyInput) (*contract.ReviewResult, error) {
		panic("secret=" + testSecret)
	}
	deps.Review = func(_ context.Context, _ ReviewInput) (*contract.ReviewResult, error) {
		return nil, errors.New("\x1b[31mfailed\x1b[0m key=" + testSecret + " Authorization: Bearer other-tok-99")
	}
	deps.Status = func(ctx context.Context, _ StatusInput) (*StatusOutput, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}

	session, cleanup := connectInMemory(t, Options{
		Logger:  logger,
		Secrets: []string{testSecret},
	}, deps)
	defer cleanup()

	// Panic recovery must never disclose panic string or stack trace.
	panicRes, err := session.CallTool(context.Background(), &mcp.CallToolParams{
		Name:      "verify_pr",
		Arguments: map[string]any{"repository": "example-org/example-repo", "pull_request": 1},
	})
	if err != nil || !panicRes.IsError {
		t.Fatalf("panic verify_pr expected IsError=true, got err=%v res=%+v", err, panicRes)
	}
	panicText := firstText(t, panicRes)
	if strings.Contains(panicText, testSecret) || strings.Contains(panicText, "goroutine") {
		t.Fatalf("panic response leaked internals: %q", panicText)
	}

	// Secret and ANSI redaction on tool error.
	redRes, err := session.CallTool(context.Background(), &mcp.CallToolParams{
		Name:      "review_pr",
		Arguments: map[string]any{"repository": "example-org/example-repo", "pull_request": 1},
	})
	if err != nil || !redRes.IsError {
		t.Fatalf("review_pr error expected IsError=true, got err=%v res=%+v", err, redRes)
	}
	redText := firstText(t, redRes)
	for _, forbidden := range []string{testSecret, "other-tok-99", "\x1b"} {
		if strings.Contains(redText, forbidden) {
			t.Fatalf("tool error leaked %q: %q", forbidden, redText)
		}
	}

	// Context cancellation propagation.
	cancelCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := session.CallTool(cancelCtx, &mcp.CallToolParams{
		Name:      "review_status",
		Arguments: map[string]any{"repository": "example-org/example-repo", "pull_request": 1},
	}); err == nil {
		t.Fatalf("cancelled review_status succeeded, want error")
	}

	if strings.Contains(logs.String(), testSecret) {
		t.Fatalf("logs leaked secret: %s", logs.String())
	}
}

func TestNormalizeReviewOutputPreservesFields(t *testing.T) {
	srv, err := New(Options{Secrets: []string{"secret-val"}}, baseDeps())
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	in := &contract.ReviewResult{
		OK:            true,
		RefusalDetail: "msg secret-val",
		Verdict:       &contract.Verdict{Verdict: contract.VerdictApprove},
		FallbackAttempts: []contract.FallbackAttempt{
			{Reviewer: "primary", Code: contract.RefusalReviewerUnavailable, Detail: "err secret-val"},
		},
	}
	out := srv.normalizeReviewOutput(in)
	if out.Schema != contract.SchemaVersion {
		t.Fatalf("schema = %q, want %q", out.Schema, contract.SchemaVersion)
	}
	if strings.Contains(out.RefusalDetail, "secret-val") || strings.Contains(out.FallbackAttempts[0].Detail, "secret-val") {
		t.Fatalf("normalizeReviewOutput leaked secret: %+v", out)
	}
	if out.ChangedPaths == nil || !reflect.DeepEqual(out.ChangedPaths, []string{}) {
		t.Fatalf("ChangedPaths = %#v, want empty non-nil slice", out.ChangedPaths)
	}
	if out.Verdict.Findings == nil || out.Verdict.EarlierFindings == nil || out.Verdict.FilesNotReviewed == nil || out.Verdict.FilesRead == nil {
		t.Fatalf("verdict slices must be non-nil: %+v", out.Verdict)
	}
}

func TestNewRequiresDependencies(t *testing.T) {
	d := baseDeps()
	d.Verify = nil
	if _, err := New(Options{}, d); err == nil {
		t.Fatalf("expected error for nil Verify")
	}
	d = baseDeps()
	d.Review = nil
	if _, err := New(Options{}, d); err == nil {
		t.Fatalf("expected error for nil Review")
	}
	d = baseDeps()
	d.Status = nil
	if _, err := New(Options{}, d); err == nil {
		t.Fatalf("expected error for nil Status")
	}
}

func TestValidateRepoSegments(t *testing.T) {
	cases := []struct {
		repo   string
		wantOK bool
	}{
		{"example-org/example-repo", true},
		{"example-org/foo..bar", true},
		{"example-org/..", false},
		{"../repo", false},
		{"example-org/.", false},
		{"./repo", false},
		{"a/b/c", false},
		{"", false},
		{"owner/", false},
		{"/repo", false},
	}

	for _, tc := range cases {
		t.Run(tc.repo, func(t *testing.T) {
			err := validateRepo(tc.repo)
			if tc.wantOK && err != nil {
				t.Fatalf("validateRepo(%q) unexpected error: %v", tc.repo, err)
			}
			if !tc.wantOK && err == nil {
				t.Fatalf("validateRepo(%q) succeeded, want error", tc.repo)
			}
		})
	}
}

func firstText(t *testing.T, res *mcp.CallToolResult) string {
	t.Helper()
	if len(res.Content) == 0 {
		t.Fatalf("empty CallToolResult.Content")
	}
	tc, ok := res.Content[0].(*mcp.TextContent)
	if !ok {
		t.Fatalf("content[0] = %T, want *mcp.TextContent", res.Content[0])
	}
	return tc.Text
}
