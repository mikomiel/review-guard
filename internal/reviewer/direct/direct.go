package direct

import (
	"context"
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
	"github.com/mikomiel/review-guard/internal/verdict"
)

const (
	defaultMaxTurns     = 20
	candidateDiffFile   = "candidate.diff"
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
	// MaxTokens overrides cfg.MaxTokens and default Anthropic max_tokens (8192) when positive.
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
	var usage contract.Usage
	rejected := false // a complete rejection together with a tool call
	defer func() {
		res.Rejected = rejected
		if err != nil {
			res.Usage = usage // a refused run was paid for too
			res.Answered = res.Answered || rejected
		}
		err = scrubRefusal(err, r.apiKey)
	}()
	called := false
	defer func() { res.NoModelCall = err != nil && !called }()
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
	if req.MaxTokens < 0 {
		return reviewer.Result{}, contract.NewRefusal(contract.RefusalArgumentInvalid, "max_tokens must not be negative")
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

	effort := req.Effort
	if effort == "" {
		effort = r.cfg.Effort
	}

	specs := tb.Specs()
	messages := []Message{{Role: "user", Text: req.UserPrompt}}
	modelUsed := r.cfg.Model
	start := time.Now()
	reminded := false

	for turn := range maxTurns {
		if parentCtx.Err() != nil {
			return reviewer.Result{}, contract.NewRefusal(contract.RefusalCancelled, "review cancelled")
		}
		if runCtx.Err() != nil {
			return reviewer.Result{}, contract.NewRefusal(contract.RefusalReviewerTimeout, "reviewer timed out")
		}

		if req.OnTurnStart != nil {
			req.OnTurnStart()
		}
		called = true
		comp, cerr := r.client.Complete(runCtx, systemPrompt, messages, specs, effort, req.MaxTokens)
		usage.InputTokens += comp.Usage.InputTokens
		usage.OutputTokens += comp.Usage.OutputTokens
		usage.CacheReadTokens += comp.Usage.CacheReadTokens
		usage.CacheWriteTokens += comp.Usage.CacheWriteTokens
		if cerr != nil {
			if _, ok := errors.AsType[notRunError](cerr); ok && turn == 0 {
				called = false
			}
			if parentCtx.Err() != nil {
				return reviewer.Result{}, contract.NewRefusal(contract.RefusalCancelled, "review cancelled")
			}
			return reviewer.Result{Answered: strings.TrimSpace(comp.Text) != ""}, cerr
		}
		if req.OnProgress != nil {
			req.OnProgress()
		}
		if comp.Model != "" {
			modelUsed = comp.Model
		}

		rejected = rejected || verdict.IsRejection(comp.Text) || slices.ContainsFunc(comp.TextParts, verdict.IsRejection)
		messages = append(messages, Message{
			Role:      "assistant",
			Text:      comp.Text,
			ToolCalls: comp.ToolCalls,
		})

		if len(comp.ToolCalls) == 0 {
			parsed, verr := verdict.ParseAndValidate([]byte(comp.Text))
			if verr != nil {
				return reviewer.Result{}, verr
			}
			unread, uerr := tb.unreadLines(candidateDiffFile)
			// An APPROVE counts only when read calls returned the whole change.
			if parsed.Verdict == contract.VerdictApprove {
				if uerr != nil {
					return reviewer.Result{}, contract.NewRefusal(contract.RefusalVerdictIncomplete, "cannot verify that "+candidateDiffFile+" was read: "+scrub(uerr.Error(), r.apiKey))
				}
				if unread != "" {
					// Remind once, only if a read turn and an answer turn remain.
					if !reminded && maxTurns-turn > 2 {
						reminded = true
						messages = append(messages, Message{
							Role: "user",
							Text: fmt.Sprintf("APPROVE is not accepted until the read tool has returned all of %s. Unread lines: %s. Read them (at most %d lines per call), then return the JSON verdict object.", candidateDiffFile, unread, maxReadLines),
						})
						continue
					}
					return reviewer.Result{}, contract.NewRefusal(contract.RefusalVerdictIncomplete, "APPROVE without reading "+candidateDiffFile+" lines "+unread)
				}
			}
			filesRead := tb.FilesRead()
			v := *parsed
			v.FilesRead = slices.Clone(filesRead)
			usage.LatencyMS = time.Since(start).Milliseconds()
			return reviewer.Result{
				Verdict:   v,
				RawOutput: comp.Text,
				Model:     modelUsed,
				Usage:     usage,
				FilesRead: filesRead,
				Answered:  true,
				DiffRead:  uerr == nil && unread == "",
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
				if req.OnProgress != nil {
					req.OnProgress()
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
			if req.OnProgress != nil {
				req.OnProgress()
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
