package direct

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/mikomiel/review-guard/internal/config"
	"github.com/mikomiel/review-guard/internal/contract"
)

const (
	defaultMaxResponseBytes = int64(4 << 20)
	defaultAnthropicTokens  = 8192
	anthropicVersion        = "2023-06-01"
	defaultHTTPTimeout      = 5 * time.Minute
	maxErrorSnippetBytes    = 256
)

var (
	ansiCSIRegex    = regexp.MustCompile(`\x1b\[[0-?]*[ -/]*[@-~]`)
	ansiOSCRegex    = regexp.MustCompile(`\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)`)
	ansiEscRegex    = regexp.MustCompile(`\x1b[@-Z\\-_]`)
	authHeaderRegex = regexp.MustCompile(`(?i)(authorization["']?\s*[:=]\s*["']?)(?:bearer\s+)?[^\s"',;}\]]+`)
	apiKeyHdrRegex  = regexp.MustCompile(`(?i)(x-api-key["']?\s*[:=]\s*["']?)[^\s"',;}\]]+`)
	bearerRegex     = regexp.MustCompile(`(?i)\b(bearer\s+)[^\s"',;}\]]+`)
)

// ToolCall represents one model-requested tool invocation.
type ToolCall struct {
	ID   string         `json:"id"`
	Name string         `json:"name"`
	Args jsontext.Value `json:"args"`
}

// Message is the provider-neutral conversation transcript entry.
type Message struct {
	Role       string     `json:"role"`
	Text       string     `json:"text,omitzero"`
	ToolCalls  []ToolCall `json:"tool_calls,omitzero"`
	ToolCallID string     `json:"tool_call_id,omitzero"`
	ToolName   string     `json:"tool_name,omitzero"`
	IsError    bool       `json:"is_error,omitzero"`
}

// Completion holds one normalized turn response from an LLM API. Next to an
// error it holds what the paid response still contained.
type Completion struct {
	Text      string
	TextParts []string // the blocks of Text, when the API sends more than one
	Model     string
	ToolCalls []ToolCall
	Usage     contract.Usage
}

// Client calls OpenAI-compatible or Anthropic Messages HTTP APIs without
// following redirects and with strict response-size and redaction guards.
type Client struct {
	cfg               config.ReviewerConfig
	endpoint          string
	apiKey            string
	maxRespBytes      int64
	maxTokens         int
	explicitMaxTokens bool
	http              *http.Client
}

// NewClient validates cfg.BaseURL and constructs a hardened HTTP wire client.
func NewClient(cfg config.ReviewerConfig, apiKey string, base *http.Client, maxRespBytes int64, maxTokens int) (*Client, error) {
	if cfg.APIFamily != "openai" && cfg.APIFamily != "anthropic" {
		return nil, contract.NewRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("unsupported api_family %q", cfg.APIFamily))
	}
	if strings.TrimSpace(cfg.Model) == "" {
		return nil, contract.NewRefusal(contract.RefusalConfigInvalid, "reviewer model must not be empty")
	}
	u, err := validateEndpointURL(cfg.BaseURL)
	if err != nil {
		return nil, err
	}

	var endpoint string
	if cfg.APIFamily == "openai" {
		endpoint = resolveOpenAIEndpoint(u)
	} else {
		endpoint = resolveAnthropicEndpoint(u)
	}

	if maxRespBytes <= 0 {
		maxRespBytes = defaultMaxResponseBytes
	}
	if maxTokens <= 0 {
		maxTokens = cfg.MaxTokens
	}
	explicitMaxTokens := maxTokens > 0
	if maxTokens <= 0 {
		maxTokens = defaultAnthropicTokens
	}

	hc := buildHTTPClient(base)
	return &Client{
		cfg:               cfg,
		endpoint:          endpoint,
		apiKey:            apiKey,
		maxRespBytes:      maxRespBytes,
		maxTokens:         maxTokens,
		explicitMaxTokens: explicitMaxTokens,
		http:              hc,
	}, nil
}

func buildHTTPClient(base *http.Client) *http.Client {
	var hc http.Client
	if base != nil {
		hc = *base
	} else {
		var transport http.RoundTripper
		if dt, ok := http.DefaultTransport.(*http.Transport); ok {
			cloned := dt.Clone()
			cloned.TLSHandshakeTimeout = 10 * time.Second
			cloned.ResponseHeaderTimeout = 0
			cloned.IdleConnTimeout = 90 * time.Second
			cloned.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
			transport = cloned
		} else {
			transport = &http.Transport{
				TLSHandshakeTimeout: 10 * time.Second,
				IdleConnTimeout:     90 * time.Second,
				TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
			}
		}
		hc.Transport = transport
	}
	hc.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return &hc
}

func validateEndpointURL(raw string) (*url.URL, error) {
	if raw == "" || strings.TrimSpace(raw) != raw {
		return nil, contract.NewRefusal(contract.RefusalConfigInvalid, "base_url must be a non-empty URL without surrounding whitespace")
	}
	if strings.ContainsRune(raw, 0) {
		return nil, contract.NewRefusal(contract.RefusalConfigInvalid, "base_url contains NUL byte")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, contract.WrapRefusal(contract.RefusalConfigInvalid, "base_url is not a valid URL", err)
	}
	if u.User != nil {
		return nil, contract.NewRefusal(contract.RefusalConfigInvalid, "base_url must not contain userinfo")
	}
	if u.Fragment != "" {
		return nil, contract.NewRefusal(contract.RefusalConfigInvalid, "base_url must not contain a fragment")
	}
	host := u.Hostname()
	if u.Host == "" || host == "" {
		return nil, contract.NewRefusal(contract.RefusalConfigInvalid, "base_url must include a host")
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return u, nil
	case "http":
		if isLoopbackHost(host) {
			return u, nil
		}
		return nil, contract.NewRefusal(contract.RefusalConfigInvalid, "base_url must use https:// (or http:// on loopback only)")
	default:
		return nil, contract.NewRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("base_url scheme %q is not allowed", u.Scheme))
	}
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	addr, err := netip.ParseAddr(host)
	return err == nil && addr.IsLoopback()
}

func resolveOpenAIEndpoint(base *url.URL) string {
	u := *base
	p := strings.TrimRight(u.Path, "/")
	switch {
	case strings.HasSuffix(p, "/chat/completions"):
		u.Path = p
	case strings.HasSuffix(p, "/v1"):
		u.Path = p + "/chat/completions"
	default:
		u.Path = p + "/v1/chat/completions"
	}
	u.RawPath = ""
	return u.String()
}

func resolveAnthropicEndpoint(base *url.URL) string {
	u := *base
	p := strings.TrimRight(u.Path, "/")
	switch {
	case strings.HasSuffix(p, "/messages"):
		u.Path = p
	case strings.HasSuffix(p, "/v1"):
		u.Path = p + "/messages"
	default:
		u.Path = p + "/v1/messages"
	}
	u.RawPath = ""
	return u.String()
}

// notRunError marks a failed turn for which no model can have run: the
// connection was never made, or the provider refused access or quota.
type notRunError struct{ error }

func (e notRunError) Unwrap() error { return e.error }

// Complete sends one turn to the configured API family.
func (c *Client) Complete(ctx context.Context, systemPrompt string, messages []Message, specs []ToolSpec, effort string, maxTokens int) (Completion, error) {
	if err := ctx.Err(); err != nil {
		return Completion{}, mapContextErr(ctx, err)
	}
	if strings.TrimSpace(effort) == "" {
		effort = c.cfg.Effort
	}
	switch c.cfg.APIFamily {
	case "openai":
		return c.completeOpenAI(ctx, systemPrompt, messages, specs, effort, maxTokens)
	case "anthropic":
		return c.completeAnthropic(ctx, systemPrompt, messages, specs, effort, maxTokens)
	default:
		return Completion{}, contract.NewRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("unsupported api_family %q", c.cfg.APIFamily))
	}
}

func (c *Client) doPost(ctx context.Context, headers map[string]string, body []byte) ([]byte, error) {
	reqCtx := ctx
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		reqCtx, cancel = context.WithTimeout(ctx, defaultHTTPTimeout)
		defer cancel()
	}
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, c.endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, contract.NewRefusal(contract.RefusalReviewerError, "build request: "+scrub(err.Error(), c.apiKey))
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}

	resp, err := c.http.Do(req)
	if err != nil {
		mapped := c.mapTransportErr(ctx, "http request failed", err)
		if opErr, ok := errors.AsType[*net.OpError](err); ok && (opErr.Op == "dial" || opErr.Op == "proxyconnect") {
			return nil, notRunError{mapped}
		}
		return nil, mapped
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return nil, contract.NewRefusal(contract.RefusalReviewerError, fmt.Sprintf("upstream redirect refused (HTTP %d)", resp.StatusCode))
	}

	data, err := io.ReadAll(io.LimitReader(resp.Body, c.maxRespBytes+1))
	if err != nil {
		return nil, c.mapTransportErr(ctx, "read response", err)
	}
	if int64(len(data)) > c.maxRespBytes {
		return nil, contract.NewRefusal(contract.RefusalReviewerOutputOverflow, fmt.Sprintf("upstream response exceeds %d bytes", c.maxRespBytes))
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := scrub(strings.TrimSpace(string(data)), c.apiKey)
		snippet := capToolUTF8(msg, maxErrorSnippetBytes)
		code := contract.RefusalReviewerError
		switch resp.StatusCode {
		case http.StatusPaymentRequired,
			http.StatusTooManyRequests,
			http.StatusBadGateway,
			http.StatusServiceUnavailable,
			http.StatusGatewayTimeout:
			code = contract.RefusalReviewerUnavailable
		}
		refusal := contract.NewRefusal(code, fmt.Sprintf("upstream HTTP %d: %s", resp.StatusCode, snippet))
		// A 5xx answer proves nothing: a gateway can lose the answer of a paid run.
		switch resp.StatusCode {
		case http.StatusUnauthorized, http.StatusPaymentRequired, http.StatusForbidden, http.StatusTooManyRequests:
			return nil, notRunError{refusal}
		}
		return nil, refusal
	}
	return data, nil
}

func (c *Client) mapTransportErr(ctx context.Context, action string, err error) error {
	if ctx.Err() != nil {
		return mapContextErr(ctx, ctx.Err())
	}
	if netErr, ok := errors.AsType[interface {
		error
		Timeout() bool
	}](err); ok && netErr.Timeout() {
		return contract.NewRefusal(contract.RefusalReviewerStalled, action+": "+scrub(err.Error(), c.apiKey))
	}
	return contract.NewRefusal(contract.RefusalReviewerError, action+": "+scrub(err.Error(), c.apiKey))
}

func mapContextErr(ctx context.Context, err error) error {
	if ctx.Value(timeoutCauseKey{}) != nil && errors.Is(err, context.DeadlineExceeded) {
		return contract.NewRefusal(contract.RefusalReviewerTimeout, "reviewer timed out")
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return contract.NewRefusal(contract.RefusalCancelled, "review cancelled")
	}
	return contract.NewRefusal(contract.RefusalCancelled, "review cancelled")
}

func (c *Client) completeOpenAI(ctx context.Context, systemPrompt string, messages []Message, specs []ToolSpec, effort string, maxTokens int) (Completion, error) {
	type oaFuncCall struct {
		Name      string `json:"name"`
		Arguments string `json:"arguments"`
	}
	type oaToolCall struct {
		ID       string     `json:"id"`
		Type     string     `json:"type"`
		Function oaFuncCall `json:"function"`
	}
	type oaMsg struct {
		Role       string       `json:"role"`
		Content    string       `json:"content,omitzero"`
		ToolCallID string       `json:"tool_call_id,omitzero"`
		ToolCalls  []oaToolCall `json:"tool_calls,omitzero"`
	}
	type oaToolDef struct {
		Type     string         `json:"type"`
		Function map[string]any `json:"function"`
	}
	type oaReq struct {
		Model               string      `json:"model"`
		Messages            []oaMsg     `json:"messages"`
		Tools               []oaToolDef `json:"tools,omitzero"`
		ReasoningEffort     string      `json:"reasoning_effort,omitzero"`
		MaxCompletionTokens int         `json:"max_completion_tokens,omitzero"`
	}

	oaMsgs := make([]oaMsg, 0, len(messages)+1)
	if systemPrompt != "" {
		oaMsgs = append(oaMsgs, oaMsg{Role: "system", Content: systemPrompt})
	}
	for _, m := range messages {
		switch m.Role {
		case "user":
			oaMsgs = append(oaMsgs, oaMsg{Role: "user", Content: m.Text})
		case "assistant":
			var calls []oaToolCall
			if len(m.ToolCalls) > 0 {
				calls = make([]oaToolCall, 0, len(m.ToolCalls))
				for _, tc := range m.ToolCalls {
					argStr := strings.TrimSpace(string(tc.Args))
					if argStr == "" {
						argStr = "{}"
					}
					calls = append(calls, oaToolCall{
						ID:       tc.ID,
						Type:     "function",
						Function: oaFuncCall{Name: tc.Name, Arguments: argStr},
					})
				}
			}
			oaMsgs = append(oaMsgs, oaMsg{Role: "assistant", Content: m.Text, ToolCalls: calls})
		case "tool":
			oaMsgs = append(oaMsgs, oaMsg{Role: "tool", ToolCallID: m.ToolCallID, Content: m.Text})
		}
	}

	var tools []oaToolDef
	if len(specs) > 0 {
		tools = make([]oaToolDef, 0, len(specs))
		for _, s := range specs {
			tools = append(tools, oaToolDef{
				Type: "function",
				Function: map[string]any{
					"name":        s.Name,
					"description": s.Description,
					"parameters":  s.Schema,
				},
			})
		}
	}

	oaMaxTokens := 0
	if maxTokens > 0 {
		oaMaxTokens = maxTokens
	} else if c.explicitMaxTokens {
		oaMaxTokens = c.maxTokens
	}
	payload, err := jsonv2.Marshal(oaReq{
		Model:               c.cfg.Model,
		Messages:            oaMsgs,
		Tools:               tools,
		ReasoningEffort:     strings.TrimSpace(effort),
		MaxCompletionTokens: oaMaxTokens,
	})
	if err != nil {
		return Completion{}, contract.NewRefusal(contract.RefusalReviewerError, "encode openai request: "+scrub(err.Error(), c.apiKey))
	}

	headers := map[string]string{}
	if c.apiKey != "" {
		headers["Authorization"] = "Bearer " + c.apiKey
	}
	raw, err := c.doPost(ctx, headers, payload)
	if err != nil {
		return Completion{}, err
	}

	var parsed struct {
		Model   string `json:"model"`
		Choices []struct {
			FinishReason string `json:"finish_reason"`
			Message      struct {
				Content   string       `json:"content"`
				ToolCalls []oaToolCall `json:"tool_calls"`
			} `json:"message"`
		} `json:"choices"`
		Usage struct {
			PromptTokens        int64 `json:"prompt_tokens"`
			CompletionTokens    int64 `json:"completion_tokens"`
			PromptTokensDetails struct {
				CachedTokens int64 `json:"cached_tokens"`
			} `json:"prompt_tokens_details"`
		} `json:"usage"`
	}
	if err := jsonv2.Unmarshal(raw, &parsed); err != nil {
		return Completion{}, contract.NewRefusal(contract.RefusalReviewerMalformed, "decode openai response: "+scrub(err.Error(), c.apiKey))
	}
	cached := parsed.Usage.PromptTokensDetails.CachedTokens // is part of PromptTokens
	comp := Completion{
		Model: parsed.Model,
		Usage: contract.Usage{
			InputTokens:     max(0, parsed.Usage.PromptTokens-cached),
			OutputTokens:    parsed.Usage.CompletionTokens,
			CacheReadTokens: cached,
		},
	}
	if len(parsed.Choices) == 0 {
		return comp, contract.NewRefusal(contract.RefusalReviewerMalformed, "openai response contained no choices")
	}
	msg := parsed.Choices[0].Message
	comp.Text = msg.Content
	if parsed.Choices[0].FinishReason == "length" {
		return comp, contract.NewRefusal(contract.RefusalReviewerTruncated, "openai completion truncated at token limit")
	}

	calls := make([]ToolCall, 0, len(msg.ToolCalls))
	for _, tc := range msg.ToolCalls {
		if strings.TrimSpace(tc.Function.Name) == "" {
			return comp, contract.NewRefusal(contract.RefusalReviewerMalformed, "openai tool call missing function name")
		}
		args := strings.TrimSpace(tc.Function.Arguments)
		if args == "" {
			args = "{}"
		}
		calls = append(calls, ToolCall{
			ID:   tc.ID,
			Name: tc.Function.Name,
			Args: jsontext.Value(args),
		})
	}
	comp.ToolCalls = calls
	return comp, nil
}

func (c *Client) completeAnthropic(ctx context.Context, systemPrompt string, messages []Message, specs []ToolSpec, effort string, maxTokens int) (Completion, error) {
	type anBlock struct {
		Type      string         `json:"type"`
		Text      string         `json:"text,omitzero"`
		ID        string         `json:"id,omitzero"`
		Name      string         `json:"name,omitzero"`
		Input     jsontext.Value `json:"input,omitzero"`
		ToolUseID string         `json:"tool_use_id,omitzero"`
		Content   string         `json:"content,omitzero"`
		IsError   bool           `json:"is_error,omitzero"`
	}
	type anMsg struct {
		Role    string    `json:"role"`
		Content []anBlock `json:"content"`
	}
	type anToolDef struct {
		Name        string         `json:"name"`
		Description string         `json:"description"`
		InputSchema map[string]any `json:"input_schema"`
	}
	type anOutputConfig struct {
		Effort string `json:"effort"`
	}
	type anReq struct {
		Model        string          `json:"model"`
		MaxTokens    int             `json:"max_tokens"`
		System       string          `json:"system,omitzero"`
		Messages     []anMsg         `json:"messages"`
		Tools        []anToolDef     `json:"tools,omitzero"`
		OutputConfig *anOutputConfig `json:"output_config,omitzero"`
	}

	anMsgs := make([]anMsg, 0, len(messages))
	for _, m := range messages {
		switch m.Role {
		case "user":
			blk := anBlock{Type: "text", Text: m.Text}
			if len(anMsgs) > 0 && anMsgs[len(anMsgs)-1].Role == "user" {
				anMsgs[len(anMsgs)-1].Content = append(anMsgs[len(anMsgs)-1].Content, blk)
			} else {
				anMsgs = append(anMsgs, anMsg{Role: "user", Content: []anBlock{blk}})
			}
		case "assistant":
			blocks := make([]anBlock, 0, len(m.ToolCalls)+1)
			if m.Text != "" {
				blocks = append(blocks, anBlock{Type: "text", Text: m.Text})
			}
			for _, tc := range m.ToolCalls {
				in := bytes.TrimSpace(tc.Args)
				if len(in) == 0 {
					in = []byte("{}")
				}
				blocks = append(blocks, anBlock{
					Type:  "tool_use",
					ID:    tc.ID,
					Name:  tc.Name,
					Input: jsontext.Value(in),
				})
			}
			if len(blocks) > 0 {
				anMsgs = append(anMsgs, anMsg{Role: "assistant", Content: blocks})
			}
		case "tool":
			blk := anBlock{
				Type:      "tool_result",
				ToolUseID: m.ToolCallID,
				Content:   m.Text,
				IsError:   m.IsError,
			}
			if len(anMsgs) > 0 && anMsgs[len(anMsgs)-1].Role == "user" &&
				len(anMsgs[len(anMsgs)-1].Content) > 0 && anMsgs[len(anMsgs)-1].Content[0].Type == "tool_result" {
				anMsgs[len(anMsgs)-1].Content = append(anMsgs[len(anMsgs)-1].Content, blk)
			} else {
				anMsgs = append(anMsgs, anMsg{Role: "user", Content: []anBlock{blk}})
			}
		}
	}

	var tools []anToolDef
	if len(specs) > 0 {
		tools = make([]anToolDef, 0, len(specs))
		for _, s := range specs {
			tools = append(tools, anToolDef{
				Name:        s.Name,
				Description: s.Description,
				InputSchema: s.Schema,
			})
		}
	}

	var outCfg *anOutputConfig
	if trimmedEffort := strings.TrimSpace(effort); trimmedEffort != "" {
		outCfg = &anOutputConfig{Effort: trimmedEffort}
	}

	anMaxTokens := c.maxTokens
	if maxTokens > 0 {
		anMaxTokens = maxTokens
	}
	payload, err := jsonv2.Marshal(anReq{
		Model:        c.cfg.Model,
		MaxTokens:    anMaxTokens,
		System:       systemPrompt,
		Messages:     anMsgs,
		Tools:        tools,
		OutputConfig: outCfg,
	})
	if err != nil {
		return Completion{}, contract.NewRefusal(contract.RefusalReviewerError, "encode anthropic request: "+scrub(err.Error(), c.apiKey))
	}

	headers := map[string]string{
		"anthropic-version": anthropicVersion,
	}
	if c.apiKey != "" {
		headers["x-api-key"] = c.apiKey
	}
	raw, err := c.doPost(ctx, headers, payload)
	if err != nil {
		return Completion{}, err
	}

	var parsed struct {
		Model      string    `json:"model"`
		StopReason string    `json:"stop_reason"`
		Content    []anBlock `json:"content"`
		Usage      struct {
			InputTokens              int64 `json:"input_tokens"`
			OutputTokens             int64 `json:"output_tokens"`
			CacheReadInputTokens     int64 `json:"cache_read_input_tokens"`
			CacheCreationInputTokens int64 `json:"cache_creation_input_tokens"`
		} `json:"usage"`
	}
	if err := jsonv2.Unmarshal(raw, &parsed); err != nil {
		return Completion{}, contract.NewRefusal(contract.RefusalReviewerMalformed, "decode anthropic response: "+scrub(err.Error(), c.apiKey))
	}
	textParts := make([]string, 0)
	for _, blk := range parsed.Content {
		if blk.Type == "text" && blk.Text != "" {
			textParts = append(textParts, blk.Text)
		}
	}
	comp := Completion{
		Text:      strings.Join(textParts, "\n"),
		TextParts: textParts,
		Model:     parsed.Model,
		Usage: contract.Usage{
			InputTokens:      parsed.Usage.InputTokens,
			OutputTokens:     parsed.Usage.OutputTokens,
			CacheReadTokens:  parsed.Usage.CacheReadInputTokens,
			CacheWriteTokens: parsed.Usage.CacheCreationInputTokens,
		},
	}
	if parsed.StopReason == "max_tokens" {
		return comp, contract.NewRefusal(contract.RefusalReviewerTruncated, "anthropic completion truncated at max_tokens")
	}

	calls := make([]ToolCall, 0)
	for _, blk := range parsed.Content {
		if blk.Type == "tool_use" {
			if strings.TrimSpace(blk.Name) == "" {
				return comp, contract.NewRefusal(contract.RefusalReviewerMalformed, "anthropic tool_use block missing name")
			}
			in := bytes.TrimSpace(blk.Input)
			if len(in) == 0 {
				in = []byte("{}")
			}
			calls = append(calls, ToolCall{
				ID:   blk.ID,
				Name: blk.Name,
				Args: jsontext.Value(in),
			})
		}
	}

	comp.ToolCalls = calls
	return comp, nil
}

// scrub removes the resolved API key, Authorization/x-api-key/Bearer token
// values, ANSI escape sequences, and control characters from diagnostic text.
func scrub(s, apiKey string) string {
	if s == "" {
		return ""
	}
	out := ansiOSCRegex.ReplaceAllString(s, "")
	out = ansiCSIRegex.ReplaceAllString(out, "")
	out = ansiEscRegex.ReplaceAllString(out, "")
	if apiKey != "" {
		out = strings.ReplaceAll(out, apiKey, "[redacted]")
		if esc := url.QueryEscape(apiKey); esc != apiKey {
			out = strings.ReplaceAll(out, esc, "[redacted]")
		}
	}
	out = authHeaderRegex.ReplaceAllString(out, "${1}[redacted]")
	out = apiKeyHdrRegex.ReplaceAllString(out, "${1}[redacted]")
	out = bearerRegex.ReplaceAllString(out, "${1}[redacted]")
	out = stripControlChars(out)
	return sanitizeUTF8(out)
}

func stripControlChars(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\n' || c == '\r' || c == '\t' {
			b.WriteByte(' ')
			continue
		}
		if c < 0x20 || c == 0x7f {
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}
