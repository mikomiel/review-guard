package direct

import (
	"context"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/mikomiel/review-guard/internal/config"
	"github.com/mikomiel/review-guard/internal/contract"
	"github.com/mikomiel/review-guard/internal/reviewer"
)

const (
	defaultMaxTurns     = 20
	defaultSystemPrompt = "You are a read-only code reviewer. Inspect the snapshot using only the provided tools and return only a JSON object matching the review verdict schema."
)

type timeoutCauseKey struct{}

// Options customizes a direct Reviewer for callers and tests.
type Options struct {
	// APIKey overrides environment lookup from cfg.APIKeyEnv when non-empty.
	APIKey string
	// HTTPClient provides a base HTTP client; it is copied and redirects are always refused.
	HTTPClient *http.Client
	// MaxResponseBytes overrides the default 4 MiB upstream response cap when positive.
	MaxResponseBytes int64
	// MaxTokens overrides the default Anthropic max_tokens (4096) when positive.
	MaxTokens int
}

// Reviewer executes a multi-turn, tool-assisted read-only review directly
// against an OpenAI-compatible or Anthropic Messages HTTP endpoint.
type Reviewer struct {
	cfg    config.ReviewerConfig
	apiKey string
	client *Client
}

var _ reviewer.Reviewer = (*Reviewer)(nil)

// New validates cfg and constructs a direct Reviewer.
func New(cfg config.ReviewerConfig, opts Options) (*Reviewer, error) {
	if cfg.Kind != "direct" {
		return nil, contract.NewRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("expected reviewer kind \"direct\", got %q", cfg.Kind))
	}
	apiKey := opts.APIKey
	if apiKey == "" && cfg.APIKeyEnv != "" {
		apiKey = os.Getenv(cfg.APIKeyEnv)
	}
	client, err := NewClient(cfg, apiKey, opts.HTTPClient, opts.MaxResponseBytes, opts.MaxTokens)
	if err != nil {
		return nil, err
	}
	return &Reviewer{
		cfg:    cfg,
		apiKey: apiKey,
		client: client,
	}, nil
}

// Review runs the direct tool loop inside an os.Root-confined snapshot and
// returns a validated structured verdict with accumulated usage and files read.
func (r *Reviewer) Review(ctx context.Context, req reviewer.Request) (res reviewer.Result, err error) {
	defer func() {
		err = scrubRefusal(err, r.apiKey)
	}()
	if err := ctx.Err(); err != nil {
		return reviewer.Result{}, contract.NewRefusal(contract.RefusalCancelled, "review cancelled")
	}
	if strings.TrimSpace(req.SnapshotDir) == "" {
		return reviewer.Result{}, contract.NewRefusal(contract.RefusalArgumentInvalid, "snapshot directory is required")
	}
	if strings.TrimSpace(req.UserPrompt) == "" {
		return reviewer.Result{}, contract.NewRefusal(contract.RefusalArgumentInvalid, "user prompt is required")
	}
	if req.MaxTurns < 0 {
		return reviewer.Result{}, contract.NewRefusal(contract.RefusalArgumentInvalid, "max_turns must not be negative")
	}
	if req.Timeout < 0 {
		return reviewer.Result{}, contract.NewRefusal(contract.RefusalArgumentInvalid, "timeout must not be negative")
	}

	parentCtx := ctx
	runCtx := ctx
	if req.Timeout > 0 {
		var cancel context.CancelFunc
		runCtx, cancel = context.WithTimeout(context.WithValue(ctx, timeoutCauseKey{}, true), req.Timeout)
		defer cancel()
	}

	tb, err := NewToolbox(req.SnapshotDir)
	if err != nil {
		return reviewer.Result{}, contract.NewRefusal(contract.RefusalReviewerError, "open snapshot toolbox: "+scrub(err.Error(), r.apiKey))
	}
	defer func() { _ = tb.Close() }()

	maxTurns := req.MaxTurns
	if maxTurns == 0 {
		maxTurns = r.cfg.MaxTurns
	}
	if maxTurns == 0 {
		maxTurns = defaultMaxTurns
	}
	systemPrompt := req.SystemPrompt
	if systemPrompt == "" {
		systemPrompt = defaultSystemPrompt
	}

	specs := tb.Specs()
	messages := []Message{{Role: "user", Text: req.UserPrompt}}
	var usage contract.Usage
	modelUsed := r.cfg.Model
	start := time.Now()

	for range maxTurns {
		if parentCtx.Err() != nil {
			return reviewer.Result{}, contract.NewRefusal(contract.RefusalCancelled, "review cancelled")
		}
		if runCtx.Err() != nil {
			return reviewer.Result{}, contract.NewRefusal(contract.RefusalReviewerTimeout, "reviewer timed out")
		}

		comp, cerr := r.client.Complete(runCtx, systemPrompt, messages, specs, req.Effort)
		if cerr != nil {
			if parentCtx.Err() != nil {
				return reviewer.Result{}, contract.NewRefusal(contract.RefusalCancelled, "review cancelled")
			}
			return reviewer.Result{}, cerr
		}
		if comp.Model != "" {
			modelUsed = comp.Model
		}
		usage.InputTokens += comp.Usage.InputTokens
		usage.OutputTokens += comp.Usage.OutputTokens
		usage.CacheReadTokens += comp.Usage.CacheReadTokens
		usage.CacheWriteTokens += comp.Usage.CacheWriteTokens

		messages = append(messages, Message{
			Role:      "assistant",
			Text:      comp.Text,
			ToolCalls: comp.ToolCalls,
		})

		if len(comp.ToolCalls) == 0 {
			verdict, verr := parseAndValidateVerdict(comp.Text, r.apiKey)
			if verr != nil {
				return reviewer.Result{}, verr
			}
			filesRead := tb.FilesRead()
			verdict.FilesRead = slices.Clone(filesRead)
			usage.LatencyMS = time.Since(start).Milliseconds()
			return reviewer.Result{
				Verdict:   verdict,
				RawOutput: comp.Text,
				Model:     modelUsed,
				Usage:     usage,
				FilesRead: filesRead,
			}, nil
		}

		for _, tc := range comp.ToolCalls {
			if parentCtx.Err() != nil {
				return reviewer.Result{}, contract.NewRefusal(contract.RefusalCancelled, "review cancelled")
			}
			if runCtx.Err() != nil {
				return reviewer.Result{}, contract.NewRefusal(contract.RefusalReviewerTimeout, "reviewer timed out")
			}
			usage.ToolCalls++
			out, terr := tb.Execute(runCtx, tc.Name, tc.Args)
			if terr != nil {
				if parentCtx.Err() != nil {
					return reviewer.Result{}, contract.NewRefusal(contract.RefusalCancelled, "review cancelled")
				}
				if runCtx.Err() != nil {
					return reviewer.Result{}, contract.NewRefusal(contract.RefusalReviewerTimeout, "reviewer timed out")
				}
				messages = append(messages, Message{
					Role:       "tool",
					ToolCallID: tc.ID,
					ToolName:   tc.Name,
					Text:       "error: " + scrub(terr.Error(), r.apiKey),
					IsError:    true,
				})
				continue
			}
			messages = append(messages, Message{
				Role:       "tool",
				ToolCallID: tc.ID,
				ToolName:   tc.Name,
				Text:       out,
			})
		}
	}

	return reviewer.Result{}, contract.NewRefusal(contract.RefusalReviewerTimeout, fmt.Sprintf("direct reviewer exhausted max_turns (%d)", maxTurns))
}

func scrubRefusal(err error, apiKey string) error {
	if err == nil {
		return nil
	}
	if refErr, ok := errors.AsType[*contract.RefusalError](err); ok {
		var cause error
		if refErr.Err != nil {
			cause = errors.New(scrub(refErr.Err.Error(), apiKey))
		}
		return &contract.RefusalError{
			Code:   refErr.Code,
			Detail: scrub(refErr.Detail, apiKey),
			Err:    cause,
		}
	}
	return contract.NewRefusal(contract.RefusalReviewerError, scrub(err.Error(), apiKey))
}

func parseAndValidateVerdict(raw, apiKey string) (contract.Verdict, error) {
	candidate, err := unwrapSingleJSONFence(raw)
	if err != nil {
		return contract.Verdict{}, scrubRefusal(err, apiKey)
	}

	var v contract.Verdict
	if err := jsonv2.Unmarshal([]byte(candidate), &v, jsonv2.RejectUnknownMembers(true)); err != nil {
		return contract.Verdict{}, contract.NewRefusal(contract.RefusalReviewerMalformed, "decode verdict JSON: invalid JSON or unexpected fields")
	}
	if err := validateVerdict(v); err != nil {
		return contract.Verdict{}, scrubRefusal(err, apiKey)
	}
	return v, nil
}

func unwrapSingleJSONFence(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", contract.NewRefusal(contract.RefusalReviewerMalformed, "empty verdict output")
	}
	if !strings.HasPrefix(trimmed, "```") {
		return trimmed, nil
	}
	nl := strings.IndexByte(trimmed, '\n')
	if nl < 0 {
		return "", contract.NewRefusal(contract.RefusalReviewerMalformed, "unterminated code fence in verdict output")
	}
	lang := strings.TrimSpace(strings.TrimPrefix(trimmed[:nl], "```"))
	if lang != "" && !strings.EqualFold(lang, "json") {
		return "", contract.NewRefusal(contract.RefusalReviewerMalformed, "unexpected code fence language in verdict output")
	}
	rest := trimmed[nl+1:]
	if !strings.HasSuffix(rest, "```") {
		return "", contract.NewRefusal(contract.RefusalReviewerMalformed, "verdict output must end at closing code fence")
	}
	body := strings.TrimSuffix(rest, "```")
	for line := range strings.SplitSeq(body, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "```") {
			return "", contract.NewRefusal(contract.RefusalReviewerMalformed, "verdict output contains multiple code fences")
		}
	}
	body = strings.TrimSpace(body)
	if body == "" {
		return "", contract.NewRefusal(contract.RefusalReviewerMalformed, "empty fenced verdict output")
	}
	return body, nil
}

func validateVerdict(v contract.Verdict) error {
	if !contract.IsValidVerdictDecision(v.Verdict) {
		return contract.NewRefusal(contract.RefusalVerdictInvalid, "invalid verdict decision")
	}

	hasBlocking := false
	for i, f := range v.Findings {
		if !contract.IsValidSeverity(f.Severity) {
			return contract.NewRefusal(contract.RefusalVerdictInvalid, fmt.Sprintf("findings[%d].severity is invalid", i))
		}
		if strings.TrimSpace(f.Summary) == "" {
			return contract.NewRefusal(contract.RefusalVerdictInvalid, fmt.Sprintf("findings[%d].summary must not be empty", i))
		}
		if f.Line < 0 {
			return contract.NewRefusal(contract.RefusalVerdictInvalid, fmt.Sprintf("findings[%d].line must not be negative", i))
		}
		if f.Severity == contract.SeverityBlocker || f.Severity == contract.SeverityImportant {
			hasBlocking = true
		}
	}

	hasStillPresent := false
	for i, ef := range v.EarlierFindings {
		if !contract.IsValidEarlierFindingStatus(ef.Status) {
			return contract.NewRefusal(contract.RefusalVerdictInvalid, fmt.Sprintf("earlier_findings[%d].status is invalid", i))
		}
		if strings.TrimSpace(ef.Reference) == "" {
			return contract.NewRefusal(contract.RefusalVerdictInvalid, fmt.Sprintf("earlier_findings[%d].reference must not be empty", i))
		}
		if ef.Status == contract.EarlierStillPresent {
			hasStillPresent = true
		}
	}

	for i, fr := range v.FilesRead {
		if strings.TrimSpace(fr.Path) == "" {
			return contract.NewRefusal(contract.RefusalVerdictInvalid, fmt.Sprintf("files_read[%d].path must not be empty", i))
		}
		if fr.StartLine < 0 || fr.EndLine < 0 || (fr.EndLine > 0 && fr.StartLine > fr.EndLine) {
			return contract.NewRefusal(contract.RefusalVerdictInvalid, fmt.Sprintf("files_read[%d] has invalid line range", i))
		}
	}

	switch v.Verdict {
	case contract.VerdictApprove:
		if hasBlocking {
			return contract.NewRefusal(contract.RefusalVerdictInconsistent, "APPROVE verdict cannot include BLOCKER or IMPORTANT findings")
		}
		if hasStillPresent {
			return contract.NewRefusal(contract.RefusalVerdictInconsistent, "APPROVE verdict cannot include still_present earlier findings")
		}
		if len(v.FilesNotReviewed) > 0 {
			return contract.NewRefusal(contract.RefusalVerdictInconsistent, "APPROVE verdict cannot list files_not_reviewed")
		}
	case contract.VerdictRequestChanges:
		if !hasBlocking && !hasStillPresent {
			return contract.NewRefusal(contract.RefusalVerdictInconsistent, "REQUEST_CHANGES verdict requires a BLOCKER/IMPORTANT finding or still_present earlier finding")
		}
	}
	return nil
}
