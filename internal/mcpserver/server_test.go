package mcpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/mikomiel/review-guard/internal/contract"
	"github.com/mikomiel/review-guard/internal/prereview"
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
	for _, want := range []string{"read_only_default", "post=\"none\"", "pre_review", "pre_review.allowed_roots", "IDENTITY_IS_AUTHOR", "primary, secondary", "untrusted sources", SkillResourceURI} {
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
		{"pre_review", true, false, false, true},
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
	if got := vRes.Meta[OutcomeMetaKey]; got != string(contract.OutcomeOK) {
		t.Fatalf("verify_pr _meta[%s] = %v, want %q", OutcomeMetaKey, got, contract.OutcomeOK)
	}
	if len(vRes.Content) == 0 {
		t.Fatalf("verify_pr expected text content alongside StructuredContent and Meta")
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

func TestValidationNullArgsAndPreReview(t *testing.T) {
	absWorkdir := filepath.Join(t.TempDir(), "worktree")
	session, cleanup := connectInMemory(t, Options{
		AllowedReviewers: []string{"primary"},
		MaxFocusBytes:    32,
	}, baseDeps())
	defer cleanup()

	ctx := context.Background()

	// JSON null arguments to pre_review fail cleanly without panicking.
	preNull, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name:      "pre_review",
		Arguments: json.RawMessage("null"),
	})
	if err != nil {
		t.Fatalf("pre_review null args protocol error: %v", err)
	}
	if !preNull.IsError {
		t.Fatalf("pre_review null args must return IsError=true")
	}

	// Deps.PreReview == nil fails closed with CONFIG_INVALID.
	preUnconf, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name:      "pre_review",
		Arguments: map[string]any{"workdir": absWorkdir},
	})
	if err != nil {
		t.Fatalf("pre_review unconfigured protocol error: %v", err)
	}
	if !preUnconf.IsError || !strings.Contains(firstText(t, preUnconf), "CONFIG_INVALID") || preUnconf.Meta[OutcomeMetaKey] != string(contract.OutcomeInvalidRequest) {
		t.Fatalf("pre_review unconfigured unexpected: res=%+v text=%q", preUnconf, firstText(t, preUnconf))
	}

	// Live Deps.PreReview validation failures and structured redacted output.
	const testSecret = "example-prereview-secret-88"
	deps := baseDeps()
	deps.PreReview = func(_ context.Context, req PreReviewInput) (*PreReviewOutput, error) {
		return &PreReviewOutput{
			OK:            true,
			RefusalDetail: "note " + testSecret,
			RepoRoot:      req.Workdir,
			BaseRef:       req.BaseRef,
			SecretScan:    &prereview.SecretScanResult{Ran: true, Passed: true, Summary: "scan " + testSecret},
			Verdict: &contract.Verdict{
				Verdict:      contract.VerdictApprove,
				VerdictBasis: "basis " + testSecret,
				Findings: []contract.Finding{{
					Severity:   contract.SeverityOptional,
					Path:       "a.go " + testSecret,
					Summary:    "sum " + testSecret,
					Detail:     "det " + testSecret,
					Suggestion: "sug " + testSecret,
				}},
				EarlierFindings:  []contract.EarlierFinding{{Status: contract.EarlierResolved, Reference: "ref " + testSecret, Summary: "esum " + testSecret}},
				FilesNotReviewed: []string{"skip.go " + testSecret},
				FilesRead:        []contract.FileRead{{Path: "read.go " + testSecret, StartLine: 1, EndLine: 2}},
			},
			FallbackAttempts: []contract.FallbackAttempt{{Reviewer: "primary", Code: contract.RefusalReviewerUnavailable, Detail: "fb " + testSecret}},
		}, nil
	}
	liveSession, liveCleanup := connectInMemory(t, Options{
		AllowedReviewers: []string{"primary"},
		MaxFocusBytes:    32,
		Secrets:          []string{testSecret},
	}, deps)
	defer liveCleanup()

	preCases := []struct {
		name    string
		args    map[string]any
		wantSub string
	}{
		{"missing-workdir", map[string]any{}, "workdir"},
		{"relative-workdir", map[string]any{"workdir": "relative/path"}, "ARGUMENT_INVALID"},
		{"flag-base-ref", map[string]any{"workdir": absWorkdir, "base_ref": "--all"}, "ARGUMENT_INVALID"},
		{"whitespace-base-ref", map[string]any{"workdir": absWorkdir, "base_ref": "origin main"}, "ARGUMENT_INVALID"},
		{"invalid-repo", map[string]any{"workdir": absWorkdir, "repository": "bad repo"}, "ARGUMENT_INVALID"},
		{"invalid-reviewer", map[string]any{"workdir": absWorkdir, "reviewer": "/bin/sh"}, "ARGUMENT_INVALID"},
		{"unlisted-reviewer", map[string]any{"workdir": absWorkdir, "reviewer": "secondary"}, "CONFIG_INVALID"},
		{"oversized-focus", map[string]any{"workdir": absWorkdir, "focus": strings.Repeat("x", 33)}, "ARGUMENT_INVALID"},
	}
	for _, tc := range preCases {
		t.Run("pre_review_"+tc.name, func(t *testing.T) {
			res, err := liveSession.CallTool(ctx, &mcp.CallToolParams{Name: "pre_review", Arguments: tc.args})
			if err != nil {
				t.Fatalf("pre_review(%s) protocol error: %v", tc.name, err)
			}
			if !res.IsError || !strings.Contains(firstText(t, res), tc.wantSub) {
				t.Fatalf("pre_review(%s) unexpected: res=%+v text=%q want %q", tc.name, res, firstText(t, res), tc.wantSub)
			}
		})
	}

	okRes, err := liveSession.CallTool(ctx, &mcp.CallToolParams{
		Name: "pre_review",
		Arguments: map[string]any{
			"workdir":    absWorkdir,
			"base_ref":   "origin/main",
			"repository": "example-org/example-repo",
			"reviewer":   "primary",
			"focus":      "check errors",
		},
	})
	if err != nil || okRes.IsError {
		t.Fatalf("pre_review ok failed: err=%v res=%+v", err, okRes)
	}
	if got := okRes.Meta[OutcomeMetaKey]; got != string(contract.OutcomeOK) {
		t.Fatalf("pre_review _meta[%s] = %v, want %q", OutcomeMetaKey, got, contract.OutcomeOK)
	}
	okJSON, err := json.Marshal(okRes.StructuredContent)
	if err != nil {
		t.Fatalf("marshal pre_review structured content: %v", err)
	}
	for _, want := range []string{`"changed_paths":[]`, `"untracked_paths":[]`, `"files_read":[]`, `"outcome":"ok"`} {
		if !strings.Contains(string(okJSON), want) {
			t.Fatalf("pre_review expected %s, got %s", want, okJSON)
		}
	}
	if strings.Contains(string(okJSON), testSecret) || strings.Contains(firstText(t, okRes), testSecret) {
		t.Fatalf("pre_review leaked secret: %s", okJSON)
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

func TestSkillResourcePromptsAndOutcomeMeta(t *testing.T) {
	deps := baseDeps()
	deps.Verify = func(_ context.Context, _ VerifyInput) (*contract.ReviewResult, error) {
		panic("boom")
	}
	deps.Review = func(_ context.Context, req ReviewInput) (*contract.ReviewResult, error) {
		switch req.PullRequest {
		case 1:
			return nil, contract.NewRefusal(contract.RefusalPublicationUncertain, "network drop")
		case 2:
			return nil, contract.NewRefusal(contract.RefusalIdentityIsAuthor, "same user")
		case 3:
			return nil, contract.NewRefusal(contract.RefusalCancelled, "stopped")
		case 4:
			return nil, contract.NewRefusal(contract.RefusalArgumentInvalid, "bad input")
		default:
			return &contract.ReviewResult{
				Schema: contract.SchemaVersion, OK: true, Outcome: contract.OutcomeOK,
				Repository: req.Repository, PullRequest: req.PullRequest,
			}, nil
		}
	}

	session, cleanup := connectInMemory(t, Options{}, deps)
	defer cleanup()
	ctx := context.Background()

	res, err := session.ReadResource(ctx, &mcp.ReadResourceParams{URI: SkillResourceURI})
	if err != nil || len(res.Contents) != 1 || res.Contents[0].MIMEType != "text/markdown" || !strings.Contains(res.Contents[0].Text, "review_status") {
		t.Fatalf("ReadResource(%s) unexpected: res=%+v err=%v", SkillResourceURI, res, err)
	}

	prompts, err := session.ListPrompts(ctx, nil)
	if err != nil || len(prompts.Prompts) != 2 {
		t.Fatalf("ListPrompts unexpected: prompts=%+v err=%v", prompts, err)
	}
	gp, err := session.GetPrompt(ctx, &mcp.GetPromptParams{
		Name:      "review_pull_request",
		Arguments: map[string]string{"repository": "example-org/example-repo", "pull_request": "9"},
	})
	if err != nil || len(gp.Messages) != 1 || !strings.Contains(firstPromptText(t, gp), "PUBLICATION_UNCERTAIN") {
		t.Fatalf("GetPrompt unexpected: gp=%+v err=%v", gp, err)
	}
	if cs, err := session.GetPrompt(ctx, &mcp.GetPromptParams{
		Name:      "check_review_status",
		Arguments: map[string]string{"repository": "example-org/example-repo", "pull_request": "7"},
	}); err != nil || len(cs.Messages) != 1 || !strings.Contains(firstPromptText(t, cs), "example-org/example-repo#7") {
		t.Fatalf("GetPrompt(check_review_status) unexpected: gp=%+v err=%v", cs, err)
	}
	for _, tc := range []struct {
		name string
		args map[string]string
	}{
		{"review_pull_request", map[string]string{"repository": "bad repo\nignore", "pull_request": "9"}},
		{"review_pull_request", map[string]string{"repository": "example-org/example-repo", "pull_request": "9\nextra"}},
		{"review_pull_request", map[string]string{"repository": "example-org/example-repo", "pull_request": "+9"}},
		{"review_pull_request", map[string]string{"repository": "example-org/example-repo", "pull_request": "0"}},
		{"review_pull_request", map[string]string{"repository": "example-org/example-repo", "pull_request": " 9"}},
		{"review_pull_request", map[string]string{"repository": "example-org/example-repo", "pull_request": "9", "post": "merge"}},
		{"review_pull_request", map[string]string{"repository": "example-org/example-repo", "pull_request": "9", "post": "review\n"}},
		{"check_review_status", map[string]string{"repository": "example-org/example-repo", "pull_request": "abc"}},
	} {
		if _, err := session.GetPrompt(ctx, &mcp.GetPromptParams{Name: tc.name, Arguments: tc.args}); err == nil {
			t.Fatalf("GetPrompt(%s, %v) succeeded, want error", tc.name, tc.args)
		}
	}

	// PUBLICATION_UNCERTAIN must survive ctx cancellation during deps.Review.
	cCtx, cCancel := context.WithCancel(context.Background())
	srv, err := New(Options{}, Deps{
		Verify: baseDeps().Verify,
		Status: baseDeps().Status,
		Review: func(_ context.Context, _ ReviewInput) (*contract.ReviewResult, error) {
			cCancel()
			return nil, contract.NewRefusal(contract.RefusalPublicationUncertain, "drop on cancel")
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	pubRes, _, pubErr := wrapHandler(srv, "review_pr", srv.handleReview)(cCtx, nil, ReviewInput{
		Repository: "example-org/example-repo", PullRequest: 1, Post: "review",
	})
	if pubErr != nil || pubRes == nil || pubRes.Meta[OutcomeMetaKey] != string(contract.OutcomeUncertain) ||
		!strings.Contains(firstText(t, pubRes), "Call review_status for this repository and pull request before retrying") {
		t.Fatalf("cancel+PUBLICATION_UNCERTAIN unexpected: res=%+v err=%v", pubRes, pubErr)
	}

	cases := []struct {
		name        string
		tool        string
		args        map[string]any
		wantOutcome contract.Outcome
		wantSub     string
	}{
		{"ok", "review_pr", map[string]any{"repository": "example-org/example-repo", "pull_request": 5}, contract.OutcomeOK, `"outcome":"ok"`},
		{"uncertain_write", "review_pr", map[string]any{"repository": "example-org/example-repo", "pull_request": 1, "post": "review"}, contract.OutcomeUncertain, "Call review_status for this repository and pull request before retrying"},
		{"refused", "review_pr", map[string]any{"repository": "example-org/example-repo", "pull_request": 2}, contract.OutcomeRefused, "refused:"},
		{"canceled", "review_pr", map[string]any{"repository": "example-org/example-repo", "pull_request": 3}, contract.OutcomeCanceled, "canceled:"},
		{"invalid_request", "review_pr", map[string]any{"repository": "example-org/example-repo", "pull_request": 4}, contract.OutcomeInvalidRequest, "invalid_request:"},
		{"panic_uncertain", "verify_pr", map[string]any{"repository": "example-org/example-repo", "pull_request": 1}, contract.OutcomeUncertain, "call review_status before retrying"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, err := session.CallTool(ctx, &mcp.CallToolParams{Name: tc.tool, Arguments: tc.args})
			if err != nil {
				t.Fatalf("CallTool(%s) error: %v", tc.name, err)
			}
			if got := out.Meta[OutcomeMetaKey]; got != string(tc.wantOutcome) {
				t.Fatalf("Meta[%s] = %v, want %q", OutcomeMetaKey, got, tc.wantOutcome)
			}
			if got := firstText(t, out); !strings.Contains(got, tc.wantSub) {
				t.Fatalf("text = %q, want substring %q", got, tc.wantSub)
			}
		})
	}
}

func firstPromptText(t *testing.T, gp *mcp.GetPromptResult) string {
	t.Helper()
	tc, ok := gp.Messages[0].Content.(*mcp.TextContent)
	if !ok {
		t.Fatalf("prompt content = %T, want *mcp.TextContent", gp.Messages[0].Content)
	}
	return tc.Text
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
	if out.Outcome != contract.OutcomeOK {
		t.Fatalf("out.Outcome = %q, want %q", out.Outcome, contract.OutcomeOK)
	}
	if got := srv.normalizeReviewOutput(nil).Outcome; got != contract.OutcomeUncertain {
		t.Fatalf("normalizeReviewOutput(nil).Outcome = %q, want %q", got, contract.OutcomeUncertain)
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

func TestSecretRedactionAcrossFieldsAndPartialPreReview(t *testing.T) {
	secrets := []string{"dummy", "aaaaaaaa", "00000000", "example-prereview-secret-88"}
	sampleText := "prefix dummy aaaaaaaa 00000000 example-prereview-secret-88 suffix"
	absWorkdir := filepath.Join(t.TempDir(), "worktree")

	deps := baseDeps()
	deps.Review = func(_ context.Context, req ReviewInput) (*contract.ReviewResult, error) {
		return &contract.ReviewResult{
			Schema:           contract.SchemaVersion,
			OK:               true,
			Repository:       req.Repository,
			PullRequest:      req.PullRequest,
			ReviewerModel:    sampleText,
			ChangedPaths:     []string{"file-" + sampleText + ".go"},
			RefusalDetail:    sampleText,
			DemotedFindings:  []contract.Finding{{Severity: contract.SeverityOptional, Path: sampleText, Summary: sampleText, Detail: sampleText, Suggestion: sampleText}},
			Prompt:           &contract.PromptInfo{Profile: sampleText, Digest: sampleText, Addons: []string{sampleText}},
			Posted:           &contract.PostedReview{Kind: "review", ID: sampleText, URL: sampleText, Event: sampleText},
			Verdict:          &contract.Verdict{Verdict: contract.VerdictApprove, VerdictBasis: sampleText, Findings: []contract.Finding{{Severity: contract.SeverityOptional, Path: sampleText, Summary: sampleText, Detail: sampleText, Suggestion: sampleText}}},
			FallbackAttempts: []contract.FallbackAttempt{{Reviewer: sampleText, Code: contract.RefusalReviewerUnavailable, Detail: sampleText}},
		}, nil
	}
	deps.Status = func(_ context.Context, req StatusInput) (*StatusOutput, error) {
		return &StatusOutput{
			Repository:         req.Repository,
			PullRequest:        req.PullRequest,
			State:              "open",
			BaseSHA:            strings.Repeat("a", 40),
			HeadSHA:            strings.Repeat("b", 40),
			Author:             "octocat",
			ReviewerIdentity:   "my-reviewer[bot]",
			OwnReviews:         []OwnReviewStatus{{ID: 1, State: sampleText, SubmittedAt: sampleText, RecordedBase: sampleText, RecordedHead: sampleText, HTMLURL: sampleText}},
			MatchingMarkers:    []string{sampleText},
			ExternalVeto:       true,
			ExternalVetoReason: sampleText,
		}, nil
	}
	deps.PreReview = func(_ context.Context, req PreReviewInput) (*PreReviewOutput, error) {
		if req.Focus == "partial-error" {
			return &PreReviewOutput{
				OK:           true,
				Outcome:      contract.OutcomeOK,
				ChangedPaths: []string{"hit-" + sampleText},
				SecretScan:   &prereview.SecretScanResult{Ran: true, Passed: false, ExitCode: 1, Summary: "hit " + sampleText},
				Usage:        &contract.Usage{InputTokens: 42},
			}, contract.NewRefusal(contract.RefusalSecretScanFailed, "scan failed "+sampleText)
		}
		return &PreReviewOutput{
			OK:             true,
			RepoRoot:       sampleText,
			BaseRef:        sampleText,
			ChangedPaths:   []string{"chg-" + sampleText},
			UntrackedPaths: []string{"unt-" + sampleText},
			ReviewerModel:  sampleText,
			RefusalDetail:  sampleText,
			Prompt:         &contract.PromptInfo{Profile: sampleText, Digest: sampleText, Addons: []string{sampleText}},
			Verdict: &contract.Verdict{
				Verdict:      contract.VerdictApprove,
				VerdictBasis: sampleText,
				Findings: []contract.Finding{{
					Severity:   contract.SeverityOptional,
					Path:       sampleText,
					Summary:    sampleText,
					Detail:     sampleText,
					Suggestion: sampleText,
				}},
			},
		}, nil
	}

	session, cleanup := connectInMemory(t, Options{Secrets: secrets}, deps)
	defer cleanup()
	ctx := context.Background()

	assertRedacted := func(label, raw string) {
		t.Helper()
		for _, secret := range secrets {
			if strings.Contains(raw, secret) {
				t.Fatalf("%s leaked secret %q: %s", label, secret, raw)
			}
		}
		if !strings.Contains(raw, "[redacted]") {
			t.Fatalf("%s missing [redacted] marker: %s", label, raw)
		}
	}

	// (a) Short, repeated-rune, and standard secrets are all redacted across all 3 tools.
	rRes, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name:      "review_pr",
		Arguments: map[string]any{"repository": "example-org/example-repo", "pull_request": 1},
	})
	if err != nil || rRes.IsError {
		t.Fatalf("review_pr failed: err=%v res=%+v", err, rRes)
	}
	rJSON, err := json.Marshal(rRes.StructuredContent)
	if err != nil {
		t.Fatalf("marshal review_pr: %v", err)
	}
	assertRedacted("review_pr", string(rJSON))

	sRes, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name:      "review_status",
		Arguments: map[string]any{"repository": "example-org/example-repo", "pull_request": 1},
	})
	if err != nil || sRes.IsError {
		t.Fatalf("review_status failed: err=%v res=%+v", err, sRes)
	}
	sJSON, err := json.Marshal(sRes.StructuredContent)
	if err != nil {
		t.Fatalf("marshal review_status: %v", err)
	}
	assertRedacted("review_status", string(sJSON))

	pRes, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name:      "pre_review",
		Arguments: map[string]any{"workdir": absWorkdir},
	})
	if err != nil || pRes.IsError {
		t.Fatalf("pre_review failed: err=%v res=%+v", err, pRes)
	}
	pJSON, err := json.Marshal(pRes.StructuredContent)
	if err != nil {
		t.Fatalf("marshal pre_review: %v", err)
	}
	assertRedacted("pre_review", string(pJSON))

	// (b) Partial pre_review output survives SECRET_SCAN_FAILED error with IsError=true and redaction.
	errRes, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name:      "pre_review",
		Arguments: map[string]any{"workdir": absWorkdir, "focus": "partial-error"},
	})
	if err != nil {
		t.Fatalf("pre_review partial-error protocol error: %v", err)
	}
	if !errRes.IsError || errRes.Meta[OutcomeMetaKey] != string(contract.OutcomeRefused) {
		t.Fatalf("partial-error unexpected flags: isError=%v meta=%+v", errRes.IsError, errRes.Meta)
	}
	errText := firstText(t, errRes)
	if !strings.Contains(errText, "SECRET_SCAN_FAILED") {
		t.Fatalf("partial-error text missing SECRET_SCAN_FAILED: %q", errText)
	}
	assertRedacted("pre_review partial text", errText)
	partJSON, err := json.Marshal(errRes.StructuredContent)
	if err != nil {
		t.Fatalf("marshal partial pre_review: %v", err)
	}
	partStr := string(partJSON)
	for _, want := range []string{`"ok":false`, `"outcome":"refused"`, `"refusal_code":"SECRET_SCAN_FAILED"`, `"input_tokens":42`, `"untracked_paths":[]`, `"fallback_attempts":[]`, `"files_read":[]`} {
		if !strings.Contains(partStr, want) {
			t.Fatalf("partial pre_review missing %s: %s", want, partStr)
		}
	}
	assertRedacted("pre_review partial structured", partStr)

	// (c) Cancelled pre_review with partial SECRET_SCAN_FAILED output overwrites refusal fields to CANCELLED/canceled.
	srv, err := New(Options{Secrets: secrets}, deps)
	if err != nil {
		t.Fatalf("New cancel srv: %v", err)
	}
	cCtx, cCancel := context.WithCancel(context.Background())
	cCancel()
	cRes, cOut, cErr := srv.handlePreReview(cCtx, nil, PreReviewInput{Workdir: absWorkdir, Focus: "partial-error"})
	if cErr != nil || cRes == nil || !cRes.IsError {
		t.Fatalf("cancelled partial pre_review unexpected: res=%+v err=%v", cRes, cErr)
	}
	if cRes.Meta[OutcomeMetaKey] != string(contract.OutcomeCanceled) {
		t.Fatalf("cancelled Meta[%s] = %v, want %q", OutcomeMetaKey, cRes.Meta[OutcomeMetaKey], contract.OutcomeCanceled)
	}
	if cOut.OK || cOut.RefusalCode != contract.RefusalCancelled || cOut.RefusalDetail != "request cancelled" || cOut.Outcome != contract.OutcomeCanceled {
		t.Fatalf("cancelled output fields not overwritten: %+v", cOut)
	}
	if !strings.Contains(firstText(t, cRes), "CANCELLED: request cancelled") {
		t.Fatalf("cancelled text = %q, want CANCELLED: request cancelled", firstText(t, cRes))
	}
	cJSON, err := json.Marshal(cRes.StructuredContent)
	if err != nil {
		t.Fatalf("marshal cancelled structured: %v", err)
	}
	cStr := string(cJSON)
	for _, want := range []string{`"ok":false`, `"outcome":"canceled"`, `"refusal_code":"CANCELLED"`, `"refusal_detail":"request cancelled"`, `"input_tokens":42`, `"untracked_paths":[]`, `"fallback_attempts":[]`, `"files_read":[]`} {
		if !strings.Contains(cStr, want) {
			t.Fatalf("cancelled structured missing %s: %s", want, cStr)
		}
	}
	assertRedacted("cancelled structured", cStr)
}

func TestScrubReviewResultDoesNotMutateInput(t *testing.T) {
	secrets := []string{"dummy", "loopback-only-secret-99"}
	raw := "val dummy loopback-only-secret-99 end"
	in := &contract.ReviewResult{
		Schema:          contract.SchemaVersion,
		OK:              true,
		RefusalDetail:   raw,
		ReviewerModel:   raw,
		ChangedPaths:    []string{raw},
		DemotedFindings: []contract.Finding{{Severity: contract.SeverityOptional, Path: raw, Summary: raw, Detail: raw, Suggestion: raw}},
		Verdict:         &contract.Verdict{Verdict: contract.VerdictApprove, VerdictBasis: raw, Findings: []contract.Finding{{Severity: contract.SeverityOptional, Summary: raw}}},
		Posted:          &contract.PostedReview{Kind: "review", ID: raw, URL: raw, Event: raw},
		Prompt:          &contract.PromptInfo{Profile: raw, Digest: raw, Addons: []string{raw}},
	}
	got := ScrubReviewResult(in, secrets)
	if in.RefusalDetail != raw || in.ReviewerModel != raw || in.ChangedPaths[0] != raw || in.Verdict.VerdictBasis != raw || in.DemotedFindings[0].Summary != raw || in.Posted.URL != raw || in.Prompt.Profile != raw {
		t.Fatalf("ScrubReviewResult mutated caller input: %+v", in)
	}
	b, err := json.Marshal(got)
	if err != nil {
		t.Fatalf("marshal ScrubReviewResult: %v", err)
	}
	s := string(b)
	for _, secret := range secrets {
		if strings.Contains(s, secret) {
			t.Fatalf("ScrubReviewResult leaked %q: %s", secret, s)
		}
	}
	if !strings.Contains(s, "[redacted]") {
		t.Fatalf("ScrubReviewResult missing [redacted]: %s", s)
	}
	if ScrubReviewResult(nil, secrets) != nil {
		t.Fatal("ScrubReviewResult(nil) must return nil")
	}
}
