package direct

import (
	"context"
	"crypto/tls"
	jsonv2 "encoding/json/v2"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mikomiel/review-guard/internal/config"
	"github.com/mikomiel/review-guard/internal/contract"
	"github.com/mikomiel/review-guard/internal/reviewer"
	"github.com/mikomiel/review-guard/internal/verdict"
)

func TestEndpointResolution(t *testing.T) {
	cases := []struct {
		family string
		base   string
		want   string
	}{
		{"openai", "https://api.example.test", "https://api.example.test/v1/chat/completions"},
		{"openai", "https://api.example.test/", "https://api.example.test/v1/chat/completions"},
		{"openai", "https://api.example.test/v1", "https://api.example.test/v1/chat/completions"},
		{"openai", "https://api.example.test/v1/", "https://api.example.test/v1/chat/completions"},
		{"openai", "https://api.example.test/v1/chat/completions", "https://api.example.test/v1/chat/completions"},
		{"openai", "https://api.example.test/v1/chat/completions/", "https://api.example.test/v1/chat/completions"},
		{"openai", "https://api.example.test/proxy/v1", "https://api.example.test/proxy/v1/chat/completions"},
		{"openai", "http://127.0.0.1:8080", "http://127.0.0.1:8080/v1/chat/completions"},
		{"anthropic", "https://api.example.test", "https://api.example.test/v1/messages"},
		{"anthropic", "https://api.example.test/", "https://api.example.test/v1/messages"},
		{"anthropic", "https://api.example.test/v1", "https://api.example.test/v1/messages"},
		{"anthropic", "https://api.example.test/v1/", "https://api.example.test/v1/messages"},
		{"anthropic", "https://api.example.test/v1/messages", "https://api.example.test/v1/messages"},
		{"anthropic", "https://api.example.test/v1/messages/", "https://api.example.test/v1/messages"},
		{"anthropic", "https://api.example.test/proxy/v1", "https://api.example.test/proxy/v1/messages"},
		{"anthropic", "http://[::1]:8080/", "http://[::1]:8080/v1/messages"},
	}

	for _, tc := range cases {
		t.Run(tc.family+"/"+tc.base, func(t *testing.T) {
			cfg := config.ReviewerConfig{
				Kind:      "direct",
				APIFamily: tc.family,
				BaseURL:   tc.base,
				Model:     "test-model",
				APIKeyEnv: "REVIEW_GUARD_TEST_KEY",
			}
			c, err := NewClient(cfg, "", nil, 0, 0)
			if err != nil {
				t.Fatalf("NewClient: %v", err)
			}
			if c.endpoint != tc.want {
				t.Fatalf("endpoint = %q, want %q", c.endpoint, tc.want)
			}
		})
	}
}

func TestEndpointURLValidation(t *testing.T) {
	cases := []struct {
		name    string
		baseURL string
		wantOK  bool
	}{
		{"https-public", "https://api.example.test", true},
		{"http-127", "http://127.0.0.1:8080", true},
		{"http-localhost", "http://localhost:8080", true},
		{"http-ipv6-loopback", "http://[::1]:8080", true},
		{"http-non-loopback", "http://api.example.test", false},
		{"http-localhost-spoof", "http://localhost.example.test", false},
		{"http-ip-spoof", "http://127.0.0.1.example.test", false},
		{"userinfo-https", "https://user:pass@api.example.test", false},
		{"userinfo-loopback", "http://user@127.0.0.1:8080", false},
		{"fragment", "https://api.example.test#frag", false},
		{"ftp-scheme", "ftp://api.example.test", false},
		{"file-scheme", "file:///etc/passwd", false},
		{"empty", "", false},
		{"whitespace", " https://api.example.test ", false},
		{"nul", "https://api.example.test/\x00", false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := NewClient(config.ReviewerConfig{
				Kind:      "direct",
				APIFamily: "openai",
				BaseURL:   tc.baseURL,
				Model:     "test-model",
				APIKeyEnv: "REVIEW_GUARD_TEST_KEY",
			}, "", nil, 0, 0)
			if tc.wantOK && err != nil {
				t.Fatalf("NewClient(%q) unexpected error: %v", tc.baseURL, err)
			}
			if !tc.wantOK {
				assertRefusalCode(t, err, contract.RefusalConfigInvalid)
			}
		})
	}
}

func TestOpenAIMultiTurnReviewLoop(t *testing.T) {
	snap := t.TempDir()
	writeTestFile(t, snap, "main.go", []byte("package main\n\nfunc main() {}\n"))

	const testAuth = "example-key-one"
	var turn atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" {
			t.Errorf("path = %q, want /v1/chat/completions", r.URL.Path)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer "+testAuth {
			t.Errorf("Authorization = %q, want %q", got, "Bearer "+testAuth)
		}

		var body struct {
			Model           string `json:"model"`
			ReasoningEffort string `json:"reasoning_effort"`
			Messages        []struct {
				Role       string `json:"role"`
				Content    string `json:"content"`
				ToolCallID string `json:"tool_call_id"`
			} `json:"messages"`
		}
		if err := jsonv2.UnmarshalRead(r.Body, &body); err != nil {
			t.Errorf("decode request: %v", err)
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		if body.ReasoningEffort != "high" {
			t.Errorf("reasoning_effort = %q, want high", body.ReasoningEffort)
		}

		w.Header().Set("Content-Type", "application/json")
		switch turn.Add(1) {
		case 1:
			_, _ = w.Write([]byte(`{
				"id": "chatcmpl-1",
				"model": "gpt-test-2026",
				"extra_provider_field": true,
				"choices": [{
					"index": 0,
					"message": {
						"role": "assistant",
						"content": null,
						"tool_calls": [
							{"id": "call_1", "type": "function", "function": {"name": "ls", "arguments": "{}"}},
							{"id": "call_2", "type": "function", "function": {"name": "read", "arguments": "{\"path\":\"main.go\"}"}}
						]
					}
				}],
				"usage": {"prompt_tokens": 100, "completion_tokens": 25, "prompt_tokens_details": {"cached_tokens": 40}}
			}`))
		case 2:
			foundLS := false
			foundRead := false
			for _, m := range body.Messages {
				if m.Role == "tool" && m.ToolCallID == "call_1" && strings.Contains(m.Content, "main.go") {
					foundLS = true
				}
				if m.Role == "tool" && m.ToolCallID == "call_2" && strings.Contains(m.Content, "func main()") {
					foundRead = true
				}
			}
			if !foundLS || !foundRead {
				t.Errorf("missing tool results in turn 2: foundLS=%v foundRead=%v", foundLS, foundRead)
			}
			_, _ = w.Write([]byte(`{
				"model": "gpt-test-2026",
				"choices": [{
					"message": {
						"role": "assistant",
						"content": "{\"verdict\":\"APPROVE\",\"verdict_basis\":\"clean\",\"files_read\":[{\"path\":\"hallucinated.go\",\"start_line\":1,\"end_line\":9}]}"
					}
				}],
				"usage": {"prompt_tokens": 150, "completion_tokens": 35, "prompt_tokens_details": {"cached_tokens": 60}}
			}`))
		default:
			t.Errorf("unexpected turn")
		}
	}))
	defer srv.Close()

	r, err := New(config.ReviewerConfig{
		Kind:      "direct",
		APIFamily: "openai",
		BaseURL:   srv.URL + "/",
		Model:     "gpt-test",
		APIKeyEnv: "REVIEW_GUARD_OPENAI_KEY",
		MaxTurns:  5,
	}, Options{APIKey: testAuth})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	res, err := r.Review(context.Background(), reviewer.Request{
		SnapshotDir: snap,
		UserPrompt:  "Review this change.",
		Effort:      "high",
	})
	if err != nil {
		t.Fatalf("Review: %v", err)
	}
	if res.Verdict.Verdict != contract.VerdictApprove {
		t.Fatalf("verdict = %q, want APPROVE", res.Verdict.Verdict)
	}
	if res.Model != "gpt-test-2026" {
		t.Fatalf("model = %q, want gpt-test-2026", res.Model)
	}
	wantFiles := []contract.FileRead{{Path: "main.go", StartLine: 1, EndLine: 3}}
	if !reflect.DeepEqual(res.FilesRead, wantFiles) {
		t.Fatalf("FilesRead = %+v, want %+v", res.FilesRead, wantFiles)
	}
	if !reflect.DeepEqual(res.Verdict.FilesRead, wantFiles) {
		t.Fatalf("Verdict.FilesRead = %+v, want %+v (must override hallucinated entry)", res.Verdict.FilesRead, wantFiles)
	}
	if res.Usage.InputTokens != 250 || res.Usage.OutputTokens != 60 || res.Usage.CacheReadTokens != 100 || res.Usage.ToolCalls != 2 {
		t.Fatalf("unexpected usage: %+v", res.Usage)
	}
}

func TestAnthropicMultiTurnReviewLoop(t *testing.T) {
	snap := t.TempDir()
	writeTestFile(t, snap, "pkg/calc.go", []byte("package pkg\n\nfunc Div(a, b int) int { return a / b }\n"))

	const testAuth = "example-key-two"
	var turn atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/messages" {
			t.Errorf("path = %q, want /v1/messages", r.URL.Path)
		}
		if got := r.Header.Get("x-api-key"); got != testAuth {
			t.Errorf("x-api-key = %q, want %q", got, testAuth)
		}
		if got := r.Header.Get("anthropic-version"); got != anthropicVersion {
			t.Errorf("anthropic-version = %q, want %q", got, anthropicVersion)
		}

		var body struct {
			MaxTokens    int `json:"max_tokens"`
			OutputConfig struct {
				Effort string `json:"effort"`
			} `json:"output_config"`
			Messages []struct {
				Role    string `json:"role"`
				Content []struct {
					Type      string `json:"type"`
					ToolUseID string `json:"tool_use_id"`
					Content   string `json:"content"`
					IsError   bool   `json:"is_error"`
				} `json:"content"`
			} `json:"messages"`
		}
		if err := jsonv2.UnmarshalRead(r.Body, &body); err != nil {
			t.Errorf("decode request: %v", err)
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		if body.MaxTokens != defaultAnthropicTokens {
			t.Errorf("max_tokens = %d, want %d", body.MaxTokens, defaultAnthropicTokens)
		}
		if body.OutputConfig.Effort != "medium" {
			t.Errorf("output_config.effort = %q, want medium", body.OutputConfig.Effort)
		}

		w.Header().Set("Content-Type", "application/json")
		switch turn.Add(1) {
		case 1:
			_, _ = w.Write([]byte(`{
				"id": "msg_1",
				"model": "claude-test-2026",
				"stop_reason": "tool_use",
				"content": [
					{"type": "thinking", "thinking": "checking files"},
					{"type": "tool_use", "id": "tu_1", "name": "find", "input": {"pattern": "*.go"}},
					{"type": "tool_use", "id": "tu_2", "name": "read", "input": {"path": "pkg/calc.go"}},
					{"type": "tool_use", "id": "tu_3", "name": "read", "input": {"path": "../escape"}}
				],
				"usage": {"input_tokens": 120, "output_tokens": 30, "cache_read_input_tokens": 10, "cache_creation_input_tokens": 50}
			}`))
		case 2:
			last := body.Messages[len(body.Messages)-1]
			if last.Role != "user" || len(last.Content) != 3 {
				t.Errorf("turn 2 expected 3 grouped tool_result blocks in one user message, got role=%q len=%d", last.Role, len(last.Content))
			}
			if !last.Content[2].IsError {
				t.Errorf("expected tool_result[2] (traversal) to have is_error=true")
			}
			_, _ = w.Write([]byte(`{
				"model": "claude-test-2026",
				"content": [
					{"type": "text", "text": "{\"verdict\":\"REQUEST_CHANGES\",\"findings\":[{\"severity\":\"BLOCKER\",\"path\":\"pkg/calc.go\",\"line\":3,\"summary\":\"Unchecked division by zero\"}]}"}
				],
				"usage": {"input_tokens": 200, "output_tokens": 45, "cache_read_input_tokens": 80, "cache_creation_input_tokens": 0}
			}`))
		default:
			t.Errorf("unexpected turn")
		}
	}))
	defer srv.Close()

	r, err := New(config.ReviewerConfig{
		Kind:      "direct",
		APIFamily: "anthropic",
		BaseURL:   srv.URL + "/v1",
		Model:     "claude-test",
		APIKeyEnv: "REVIEW_GUARD_ANTHROPIC_KEY",
		MaxTurns:  5,
	}, Options{APIKey: testAuth})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	res, err := r.Review(context.Background(), reviewer.Request{
		SnapshotDir: snap,
		UserPrompt:  "Review pkg/calc.go.",
		Effort:      "medium",
	})
	if err != nil {
		t.Fatalf("Review: %v", err)
	}
	if res.Verdict.Verdict != contract.VerdictRequestChanges {
		t.Fatalf("verdict = %q, want REQUEST_CHANGES", res.Verdict.Verdict)
	}
	if len(res.Verdict.Findings) != 1 || res.Verdict.Findings[0].Severity != contract.SeverityBlocker {
		t.Fatalf("unexpected findings: %+v", res.Verdict.Findings)
	}
	wantFiles := []contract.FileRead{{Path: "pkg/calc.go", StartLine: 1, EndLine: 3}}
	if !reflect.DeepEqual(res.FilesRead, wantFiles) {
		t.Fatalf("FilesRead = %+v, want %+v", res.FilesRead, wantFiles)
	}
	if res.Usage.InputTokens != 320 ||
		res.Usage.OutputTokens != 75 ||
		res.Usage.CacheReadTokens != 90 ||
		res.Usage.CacheWriteTokens != 50 ||
		res.Usage.ToolCalls != 3 {
		t.Fatalf("unexpected usage: %+v", res.Usage)
	}
}

func TestRedirectRefused(t *testing.T) {
	var targetHit atomic.Bool
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		targetHit.Store(true)
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()

	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"?token=secret-loc", http.StatusFound)
	}))
	defer redirector.Close()

	snap := t.TempDir()
	r, err := New(config.ReviewerConfig{
		Kind:      "direct",
		APIFamily: "openai",
		BaseURL:   redirector.URL,
		Model:     "test-model",
		APIKeyEnv: "REVIEW_GUARD_TEST_KEY",
	}, Options{APIKey: "synthetic-key"})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	_, err = r.Review(context.Background(), reviewer.Request{SnapshotDir: snap, UserPrompt: "review"})
	assertRefusalCode(t, err, contract.RefusalReviewerError)
	if targetHit.Load() {
		t.Fatalf("redirect target was contacted; redirects must be refused")
	}
	if strings.Contains(err.Error(), "secret-loc") {
		t.Fatalf("redirect error leaked Location query: %v", err)
	}
}

func TestOversizedResponseRefused(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(strings.Repeat("x", 129)))
	}))
	defer srv.Close()

	snap := t.TempDir()
	r, err := New(config.ReviewerConfig{
		Kind:      "direct",
		APIFamily: "openai",
		BaseURL:   srv.URL,
		Model:     "test-model",
		APIKeyEnv: "REVIEW_GUARD_TEST_KEY",
	}, Options{MaxResponseBytes: 128})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	_, err = r.Review(context.Background(), reviewer.Request{SnapshotDir: snap, UserPrompt: "review"})
	assertRefusalCode(t, err, contract.RefusalReviewerOutputOverflow)
}

func TestMaxTurnsExhausted(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"choices": [{
				"message": {
					"role": "assistant",
					"tool_calls": [{"id": "c1", "type": "function", "function": {"name": "ls", "arguments": "{}"}}]
				}
			}]
		}`))
	}))
	defer srv.Close()

	snap := t.TempDir()
	r, err := New(config.ReviewerConfig{
		Kind:      "direct",
		APIFamily: "openai",
		BaseURL:   srv.URL,
		Model:     "test-model",
		APIKeyEnv: "REVIEW_GUARD_TEST_KEY",
		MaxTurns:  2,
	}, Options{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	_, err = r.Review(context.Background(), reviewer.Request{SnapshotDir: snap, UserPrompt: "review"})
	assertRefusalCode(t, err, contract.RefusalReviewerTimeout)
	if !strings.Contains(err.Error(), "max_turns") {
		t.Fatalf("error %q does not mention max_turns", err.Error())
	}
	if hits.Load() != 2 {
		t.Fatalf("upstream hits = %d, want 2", hits.Load())
	}
}

func TestContextCancellationAndTimeout(t *testing.T) {
	snap := t.TempDir()

	t.Run("pre-cancelled", func(t *testing.T) {
		r, err := New(config.ReviewerConfig{
			Kind:      "direct",
			APIFamily: "openai",
			BaseURL:   "http://127.0.0.1:1",
			Model:     "test-model",
			APIKeyEnv: "REVIEW_GUARD_TEST_KEY",
		}, Options{})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_, err = r.Review(ctx, reviewer.Request{SnapshotDir: snap, UserPrompt: "review"})
		assertRefusalCode(t, err, contract.RefusalCancelled)
	})

	t.Run("in-flight-cancel", func(t *testing.T) {
		started := make(chan struct{})
		release := make(chan struct{})
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			close(started)
			select {
			case <-r.Context().Done():
			case <-release:
			}
		}))
		defer func() {
			close(release)
			srv.Close()
		}()

		r, err := New(config.ReviewerConfig{
			Kind:      "direct",
			APIFamily: "openai",
			BaseURL:   srv.URL,
			Model:     "test-model",
			APIKeyEnv: "REVIEW_GUARD_TEST_KEY",
		}, Options{})
		if err != nil {
			t.Fatalf("New: %v", err)
		}

		ctx, cancel := context.WithCancel(context.Background())
		errCh := make(chan error, 1)
		go func() {
			_, rerr := r.Review(ctx, reviewer.Request{SnapshotDir: snap, UserPrompt: "review"})
			errCh <- rerr
		}()
		<-started
		cancel()
		assertRefusalCode(t, <-errCh, contract.RefusalCancelled)
	})

	t.Run("request-timeout", func(t *testing.T) {
		release := make(chan struct{})
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-r.Context().Done():
			case <-release:
			}
		}))
		defer func() {
			close(release)
			srv.Close()
		}()

		r, err := New(config.ReviewerConfig{
			Kind:      "direct",
			APIFamily: "anthropic",
			BaseURL:   srv.URL,
			Model:     "test-model",
			APIKeyEnv: "REVIEW_GUARD_TEST_KEY",
		}, Options{})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		_, err = r.Review(context.Background(), reviewer.Request{
			SnapshotDir: snap,
			UserPrompt:  "review",
			Timeout:     30 * time.Millisecond,
		})
		assertRefusalCode(t, err, contract.RefusalReviewerTimeout)
	})
}

func TestAPIKeyAndANSIRedaction(t *testing.T) {
	const rawKey = "synthetic/api+key=0042"
	escKey := url.QueryEscape(rawKey)
	cases := []struct {
		family string
		status int
	}{
		{"openai", http.StatusUnauthorized},
		{"openai", http.StatusInternalServerError},
		{"anthropic", http.StatusUnauthorized},
		{"anthropic", http.StatusInternalServerError},
	}

	for _, tc := range cases {
		t.Run(tc.family+"/"+http.StatusText(tc.status), func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte("\x1b]0;win\x07\x1b[31mfailed\x1b[0m key=" + rawKey +
					" q=" + escKey +
					" Authorization: Bearer other-bearer-999" +
					` {"authorization":"Bearer json-bearer-888","x-api-key":"other-hdr-777"}`))
			}))
			defer srv.Close()

			r, err := New(config.ReviewerConfig{
				Kind:      "direct",
				APIFamily: tc.family,
				BaseURL:   srv.URL,
				Model:     "test-model",
				APIKeyEnv: "REVIEW_GUARD_TEST_KEY",
			}, Options{APIKey: rawKey})
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			_, err = r.Review(context.Background(), reviewer.Request{SnapshotDir: t.TempDir(), UserPrompt: "review"})
			assertRefusalCode(t, err, contract.RefusalReviewerError)

			msg := err.Error()
			for _, forbidden := range []string{rawKey, escKey, "other-bearer-999", "json-bearer-888", "other-hdr-777", "\x1b"} {
				if strings.Contains(msg, forbidden) {
					t.Fatalf("error %q leaked forbidden substring %q", msg, forbidden)
				}
			}
		})
	}
}

func TestVerdictErrorDoesNotLeakAPIKey(t *testing.T) {
	const testKey = "example-echo-secret-9001"
	cases := []struct {
		name     string
		content  string
		wantCode contract.RefusalCode
	}{
		{
			name:     "verdict-field",
			content:  `{"verdict":"\u001b[31m` + testKey + `\u001b[0m"}`,
			wantCode: contract.RefusalVerdictInvalid,
		},
		{
			name:     "fence-language",
			content:  "```\x1b[31m" + testKey + "\n{\"verdict\":\"APPROVE\"}\n```",
			wantCode: contract.RefusalVerdictFenced,
		},
		{
			name:     "finding-severity",
			content:  `{"verdict":"APPROVE","findings":[{"severity":"` + testKey + `","summary":"x"}]}`,
			wantCode: contract.RefusalVerdictInvalid,
		},
		{
			name:     "earlier-finding-status",
			content:  `{"verdict":"APPROVE","earlier_findings":[{"status":"` + testKey + `","reference":"r1"}]}`,
			wantCode: contract.RefusalVerdictInvalid,
		},
		{
			name:     "unknown-json-member",
			content:  `{"verdict":"APPROVE","` + testKey + `":true}`,
			wantCode: contract.RefusalVerdictInvalid,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			encodedContent, err := jsonv2.Marshal(tc.content)
			if err != nil {
				t.Fatalf("marshal content: %v", err)
			}
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":` + string(encodedContent) + `}}]}`))
			}))
			defer srv.Close()

			r, err := New(config.ReviewerConfig{
				Kind:      "direct",
				APIFamily: "openai",
				BaseURL:   srv.URL,
				Model:     "test-model",
				APIKeyEnv: "REVIEW_GUARD_TEST_KEY",
			}, Options{APIKey: testKey})
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			_, err = r.Review(context.Background(), reviewer.Request{SnapshotDir: t.TempDir(), UserPrompt: "review"})
			assertRefusalCode(t, err, tc.wantCode)

			msg := err.Error()
			for _, forbidden := range []string{testKey, "\x1b"} {
				if strings.Contains(msg, forbidden) {
					t.Fatalf("error %q leaked forbidden substring %q", msg, forbidden)
				}
			}
		})
	}
}

func TestParseAndValidateVerdictDelegation(t *testing.T) {
	cases := []struct {
		name     string
		raw      string
		wantCode contract.RefusalCode
	}{
		{"approve-direct", `{"verdict":"APPROVE","verdict_basis":"ok"}`, ""},
		{"approve-fenced", "```json\n{\"verdict\":\"APPROVE\"}\n```", contract.RefusalVerdictFenced},
		{"approve-bare-fence", "```\n{\"verdict\":\"APPROVE\"}\n```", contract.RefusalVerdictFenced},
		{"request-changes-blocker", `{"verdict":"REQUEST_CHANGES","findings":[{"severity":"BLOCKER","summary":"bug"}]}`, ""},
		{"request-changes-still-present", `{"verdict":"REQUEST_CHANGES","earlier_findings":[{"status":"still_present","reference":"f1"}]}`, ""},
		{"incomplete", `{"verdict":"REVIEW_INCOMPLETE","files_not_reviewed":["a.go"]}`, ""},
		{"empty", "   ", contract.RefusalVerdictMissing},
		{"invalid-json", "{bad", contract.RefusalVerdictInvalid},
		{"unknown-field", `{"verdict":"APPROVE","unknown":true}`, contract.RefusalVerdictInvalid},
		{"prose-before-fence", "Looks good:\n```json\n{\"verdict\":\"APPROVE\"}\n```", contract.RefusalVerdictInvalid},
		{"multiple-fences", "```json\n{\"verdict\":\"APPROVE\"}\n```\n```json\n{}\n```", contract.RefusalVerdictFenced},
		{"wrong-fence-lang", "```yaml\nverdict: APPROVE\n```", contract.RefusalVerdictFenced},
		{"invalid-decision", `{"verdict":"MERGE_NOW"}`, contract.RefusalVerdictInvalid},
		{"invalid-severity", `{"verdict":"APPROVE","findings":[{"severity":"CRITICAL","summary":"x"}]}`, contract.RefusalVerdictInvalid},
		{"empty-summary", `{"verdict":"APPROVE","findings":[{"severity":"OPTIONAL","summary":" "}]}`, contract.RefusalVerdictInvalid},
		{"negative-line", `{"verdict":"APPROVE","findings":[{"severity":"OPTIONAL","summary":"x","line":-1}]}`, contract.RefusalVerdictInvalid},
		{"invalid-earlier-status", `{"verdict":"APPROVE","earlier_findings":[{"status":"ignored","reference":"r1"}]}`, contract.RefusalVerdictInvalid},
		{"invalid-files-read-range", `{"verdict":"APPROVE","files_read":[{"path":"a.go","start_line":10,"end_line":5}]}`, contract.RefusalVerdictInvalid},
		{"approve-with-blocker", `{"verdict":"APPROVE","findings":[{"severity":"BLOCKER","summary":"oops"}]}`, contract.RefusalVerdictInconsistent},
		{"approve-with-important", `{"verdict":"APPROVE","findings":[{"severity":"IMPORTANT","summary":"oops"}]}`, contract.RefusalVerdictInconsistent},
		{"approve-with-still-present", `{"verdict":"APPROVE","earlier_findings":[{"status":"still_present","reference":"r1"}]}`, contract.RefusalVerdictInconsistent},
		{"approve-with-unreviewed", `{"verdict":"APPROVE","files_not_reviewed":["a.go"]}`, contract.RefusalVerdictIncomplete},
		{"request-changes-only-optional", `{"verdict":"REQUEST_CHANGES","findings":[{"severity":"OPTIONAL","summary":"nit"}]}`, contract.RefusalVerdictInconsistent},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := verdict.ParseAndValidate([]byte(tc.raw))
			err = scrubRefusal(err, "synthetic-key")
			if tc.wantCode == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			assertRefusalCode(t, err, tc.wantCode)
		})
	}
}

func TestReviewVerdictIncompleteAndFenced(t *testing.T) {
	cases := []struct {
		name     string
		content  string
		wantCode contract.RefusalCode
	}{
		{
			name:     "approve-with-files-not-reviewed",
			content:  `{"verdict":"APPROVE","files_not_reviewed":["other.go"]}`,
			wantCode: contract.RefusalVerdictIncomplete,
		},
		{
			name:     "fenced-json",
			content:  "```json\n{\"verdict\":\"APPROVE\"}\n```",
			wantCode: contract.RefusalVerdictFenced,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			encoded, err := jsonv2.Marshal(tc.content)
			if err != nil {
				t.Fatalf("marshal content: %v", err)
			}
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":` + string(encoded) + `}}]}`))
			}))
			defer srv.Close()

			r, err := New(config.ReviewerConfig{
				Kind:      "direct",
				APIFamily: "openai",
				BaseURL:   srv.URL,
				Model:     "test-model",
				APIKeyEnv: "REVIEW_GUARD_TEST_KEY",
			}, Options{APIKey: "example-key-three"})
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			_, err = r.Review(context.Background(), reviewer.Request{SnapshotDir: t.TempDir(), UserPrompt: "review"})
			assertRefusalCode(t, err, tc.wantCode)
		})
	}
}

func TestNewValidationAndEnvKeyLookup(t *testing.T) {
	if _, err := New(config.ReviewerConfig{Kind: "claude"}, Options{}); err == nil {
		t.Fatalf("New with non-direct kind succeeded, want error")
	} else {
		assertRefusalCode(t, err, contract.RefusalConfigInvalid)
	}
	if _, err := New(config.ReviewerConfig{Kind: "direct", APIFamily: "other", BaseURL: "https://api.example.test", Model: "m"}, Options{}); err == nil {
		t.Fatalf("New with invalid api_family succeeded, want error")
	} else {
		assertRefusalCode(t, err, contract.RefusalConfigInvalid)
	}

	const envName = "REVIEW_GUARD_DIRECT_ENV_TEST"
	const envVal = "synthetic-env-key-123"
	t.Setenv(envName, envVal)
	r, err := New(config.ReviewerConfig{
		Kind:      "direct",
		APIFamily: "openai",
		BaseURL:   "https://api.example.test",
		Model:     "m",
		APIKeyEnv: envName,
	}, Options{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if r.apiKey != envVal || r.client.apiKey != envVal {
		t.Fatalf("env key not loaded")
	}
}

func TestTruncationUnavailableProgressAndConfigOverrides(t *testing.T) {
	t.Run("openai-finish-reason-length", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{
				"model": "gpt-test",
				"choices": [{
					"finish_reason": "length",
					"message": {"role": "assistant", "content": "{\"verdict\":\"APPRO"}
				}]
			}`))
		}))
		defer srv.Close()

		r, err := New(config.ReviewerConfig{
			Kind:      "direct",
			APIFamily: "openai",
			BaseURL:   srv.URL,
			Model:     "gpt-test",
			APIKeyEnv: "REVIEW_GUARD_TEST_KEY",
		}, Options{})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		_, err = r.Review(context.Background(), reviewer.Request{SnapshotDir: t.TempDir(), UserPrompt: "review"})
		assertRefusalCode(t, err, contract.RefusalReviewerTruncated)
	})

	t.Run("anthropic-stop-reason-max-tokens", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{
				"model": "claude-test",
				"stop_reason": "max_tokens",
				"content": [{"type": "text", "text": "{truncated"}]
			}`))
		}))
		defer srv.Close()

		r, err := New(config.ReviewerConfig{
			Kind:      "direct",
			APIFamily: "anthropic",
			BaseURL:   srv.URL,
			Model:     "claude-test",
			APIKeyEnv: "REVIEW_GUARD_TEST_KEY",
		}, Options{})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		_, err = r.Review(context.Background(), reviewer.Request{SnapshotDir: t.TempDir(), UserPrompt: "review"})
		assertRefusalCode(t, err, contract.RefusalReviewerTruncated)
	})

	t.Run("http-unavailable-status-codes", func(t *testing.T) {
		codes := []int{
			http.StatusPaymentRequired,
			http.StatusTooManyRequests,
			http.StatusBadGateway,
			http.StatusServiceUnavailable,
			http.StatusGatewayTimeout,
		}
		for _, status := range codes {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(status)
				_, _ = w.Write([]byte("temporary failure"))
			}))
			r, err := New(config.ReviewerConfig{
				Kind:      "direct",
				APIFamily: "openai",
				BaseURL:   srv.URL,
				Model:     "gpt-test",
				APIKeyEnv: "REVIEW_GUARD_TEST_KEY",
			}, Options{})
			if err != nil {
				srv.Close()
				t.Fatalf("New(%d): %v", status, err)
			}
			_, err = r.Review(context.Background(), reviewer.Request{SnapshotDir: t.TempDir(), UserPrompt: "review"})
			srv.Close()
			assertRefusalCode(t, err, contract.RefusalReviewerUnavailable)
		}
	})

	t.Run("openai-effort-max-completion-tokens-and-progress", func(t *testing.T) {
		snap := t.TempDir()
		writeTestFile(t, snap, "a.go", []byte("package a\n"))

		var turn atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var body struct {
				ReasoningEffort     string `json:"reasoning_effort"`
				MaxCompletionTokens int    `json:"max_completion_tokens"`
			}
			if err := jsonv2.UnmarshalRead(r.Body, &body); err != nil {
				t.Errorf("decode request: %v", err)
				http.Error(w, "bad json", http.StatusBadRequest)
				return
			}
			if body.ReasoningEffort != "high" {
				t.Errorf("reasoning_effort = %q, want high", body.ReasoningEffort)
			}
			if body.MaxCompletionTokens != 2048 {
				t.Errorf("max_completion_tokens = %d, want 2048", body.MaxCompletionTokens)
			}
			w.Header().Set("Content-Type", "application/json")
			if turn.Add(1) == 1 {
				_, _ = w.Write([]byte(`{
					"choices": [{
						"finish_reason": "tool_calls",
						"message": {
							"role": "assistant",
							"tool_calls": [
								{"id": "t1", "type": "function", "function": {"name": "ls", "arguments": "{}"}},
								{"id": "t2", "type": "function", "function": {"name": "read", "arguments": "{\"path\":\"a.go\"}"}}
							]
						}
					}]
				}`))
				return
			}
			_, _ = w.Write([]byte(`{
				"choices": [{
					"finish_reason": "stop",
					"message": {"role": "assistant", "content": "{\"verdict\":\"APPROVE\"}"}
				}]
			}`))
		}))
		defer srv.Close()

		r, err := New(config.ReviewerConfig{
			Kind:      "direct",
			APIFamily: "openai",
			BaseURL:   srv.URL,
			Model:     "gpt-test",
			APIKeyEnv: "REVIEW_GUARD_TEST_KEY",
			Effort:    "high",
			MaxTokens: 2048,
		}, Options{})
		if err != nil {
			t.Fatalf("New: %v", err)
		}

		var progress atomic.Int32
		_, err = r.Review(context.Background(), reviewer.Request{
			SnapshotDir: snap,
			UserPrompt:  "review",
			OnProgress: func() {
				progress.Add(1)
			},
		})
		if err != nil {
			t.Fatalf("Review: %v", err)
		}
		// 2 completed model turns + 2 completed tool executions = 4.
		if got := progress.Load(); got != 4 {
			t.Fatalf("OnProgress count = %d, want 4", got)
		}
	})

	t.Run("req-max-tokens-overrides-cfg-and-opts", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var body struct {
				MaxTokens int `json:"max_tokens"`
			}
			if err := jsonv2.UnmarshalRead(r.Body, &body); err != nil {
				t.Errorf("decode request: %v", err)
				http.Error(w, "bad json", http.StatusBadRequest)
				return
			}
			if body.MaxTokens != 4096 {
				t.Errorf("max_tokens = %d, want 4096", body.MaxTokens)
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"stop_reason":"end_turn","content":[{"type":"text","text":"{\"verdict\":\"APPROVE\"}"}]}`))
		}))
		defer srv.Close()

		r, err := New(config.ReviewerConfig{
			Kind:      "direct",
			APIFamily: "anthropic",
			BaseURL:   srv.URL,
			Model:     "claude-test",
			APIKeyEnv: "REVIEW_GUARD_TEST_KEY",
			MaxTokens: 1024,
		}, Options{MaxTokens: 2048})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		_, err = r.Review(context.Background(), reviewer.Request{
			SnapshotDir: t.TempDir(),
			UserPrompt:  "review",
			MaxTokens:   4096,
		})
		if err != nil {
			t.Fatalf("Review: %v", err)
		}
	})

	t.Run("openai-omits-max-completion-tokens-when-unset", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var raw map[string]any
			if err := jsonv2.UnmarshalRead(r.Body, &raw); err != nil {
				t.Errorf("decode request: %v", err)
				http.Error(w, "bad json", http.StatusBadRequest)
				return
			}
			if _, present := raw["max_completion_tokens"]; present {
				t.Errorf("max_completion_tokens unexpectedly set when unconfigured: %v", raw["max_completion_tokens"])
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"choices":[{"finish_reason":"stop","message":{"role":"assistant","content":"{\"verdict\":\"APPROVE\"}"}}]}`))
		}))
		defer srv.Close()

		r, err := New(config.ReviewerConfig{
			Kind:      "direct",
			APIFamily: "openai",
			BaseURL:   srv.URL,
			Model:     "gpt-test",
			APIKeyEnv: "REVIEW_GUARD_TEST_KEY",
		}, Options{})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		if _, err := r.Review(context.Background(), reviewer.Request{SnapshotDir: t.TempDir(), UserPrompt: "review"}); err != nil {
			t.Fatalf("Review: %v", err)
		}
	})
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestTransportTimeoutOnTurnStartAndDefaultHTTPClient(t *testing.T) {
	t.Run("transport-timeout-with-live-context-returns-stalled", func(t *testing.T) {
		release := make(chan struct{})
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-r.Context().Done():
			case <-release:
			}
		}))
		defer func() {
			close(release)
			srv.Close()
		}()

		r, err := New(config.ReviewerConfig{
			Kind:      "direct",
			APIFamily: "openai",
			BaseURL:   srv.URL,
			Model:     "gpt-test",
			APIKeyEnv: "REVIEW_GUARD_TEST_KEY",
		}, Options{HTTPClient: &http.Client{Timeout: 25 * time.Millisecond}})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		_, err = r.Review(context.Background(), reviewer.Request{
			SnapshotDir: t.TempDir(),
			UserPrompt:  "review",
		})
		assertRefusalCode(t, err, contract.RefusalReviewerStalled)
	})

	t.Run("on-turn-start-called-before-each-complete", func(t *testing.T) {
		snap := t.TempDir()
		writeTestFile(t, snap, "a.go", []byte("package a\n"))

		var turnStarts atomic.Int32
		var httpTurns atomic.Int32
		var progress atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			cur := httpTurns.Add(1)
			if got := turnStarts.Load(); got != cur {
				t.Errorf("OnTurnStart count before HTTP turn %d = %d, want %d", cur, got, cur)
			}
			w.Header().Set("Content-Type", "application/json")
			if cur == 1 {
				_, _ = w.Write([]byte(`{
					"choices": [{
						"finish_reason": "tool_calls",
						"message": {
							"role": "assistant",
							"tool_calls": [{"id": "t1", "type": "function", "function": {"name": "read", "arguments": "{\"path\":\"a.go\"}"}}]
						}
					}]
				}`))
				return
			}
			_, _ = w.Write([]byte(`{
				"choices": [{
					"finish_reason": "stop",
					"message": {"role": "assistant", "content": "{\"verdict\":\"APPROVE\"}"}
				}]
			}`))
		}))
		defer srv.Close()

		r, err := New(config.ReviewerConfig{
			Kind:      "direct",
			APIFamily: "openai",
			BaseURL:   srv.URL,
			Model:     "gpt-test",
			APIKeyEnv: "REVIEW_GUARD_TEST_KEY",
		}, Options{})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		_, err = r.Review(context.Background(), reviewer.Request{
			SnapshotDir: snap,
			UserPrompt:  "review",
			OnTurnStart: func() { turnStarts.Add(1) },
			OnProgress:  func() { progress.Add(1) },
		})
		if err != nil {
			t.Fatalf("Review: %v", err)
		}
		if got := turnStarts.Load(); got != 2 {
			t.Fatalf("OnTurnStart count = %d, want 2", got)
		}
		if got := progress.Load(); got != 3 {
			t.Fatalf("OnProgress count = %d, want 3", got)
		}
	})

	t.Run("default-http-client-timeouts-and-dopost-deadline", func(t *testing.T) {
		hc := buildHTTPClient(nil)
		if hc.Timeout != 0 {
			t.Fatalf("default hc.Timeout = %v, want 0", hc.Timeout)
		}
		tr, ok := hc.Transport.(*http.Transport)
		if !ok {
			t.Fatalf("default hc.Transport = %T, want *http.Transport", hc.Transport)
		}
		if tr.ResponseHeaderTimeout != 0 {
			t.Fatalf("default ResponseHeaderTimeout = %v, want 0", tr.ResponseHeaderTimeout)
		}
		if tr.TLSHandshakeTimeout != 10*time.Second || tr.IdleConnTimeout != 90*time.Second {
			t.Fatalf("unexpected transport timeouts: tls=%v idle=%v", tr.TLSHandshakeTimeout, tr.IdleConnTimeout)
		}
		if tr.TLSClientConfig == nil || tr.TLSClientConfig.MinVersion != tls.VersionTLS12 {
			t.Fatalf("unexpected TLS MinVersion: %+v", tr.TLSClientConfig)
		}

		var gotDeadline time.Time
		var hasDeadline bool
		c, err := NewClient(config.ReviewerConfig{
			Kind:      "direct",
			APIFamily: "openai",
			BaseURL:   "https://api.example.test",
			Model:     "gpt-test",
			APIKeyEnv: "REVIEW_GUARD_TEST_KEY",
		}, "", &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				gotDeadline, hasDeadline = r.Context().Deadline()
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       http.NoBody,
					Header:     make(http.Header),
				}, nil
			}),
		}, 0, 0)
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}

		before := time.Now()
		if _, err := c.doPost(context.Background(), nil, []byte(`{}`)); err != nil {
			t.Fatalf("doPost without deadline: %v", err)
		}
		if !hasDeadline {
			t.Fatalf("doPost did not apply fallback deadline when ctx had none")
		}
		rem := gotDeadline.Sub(before)
		if rem <= 0 || rem > defaultHTTPTimeout+time.Second {
			t.Fatalf("fallback deadline remaining = %v, want in (0, %v]", rem, defaultHTTPTimeout)
		}

		longDeadline := time.Now().Add(10 * time.Minute)
		longCtx, cancel := context.WithDeadline(context.Background(), longDeadline)
		defer cancel()
		if _, err := c.doPost(longCtx, nil, []byte(`{}`)); err != nil {
			t.Fatalf("doPost with long deadline: %v", err)
		}
		if !hasDeadline || !gotDeadline.Equal(longDeadline) {
			t.Fatalf("doPost altered caller deadline: got %v, want %v", gotDeadline, longDeadline)
		}
	})
}

func assertRefusalCode(t *testing.T, err error, want contract.RefusalCode) {
	t.Helper()
	if err == nil {
		t.Fatalf("got nil error, want refusal %s", want)
	}
	refErr, ok := errors.AsType[*contract.RefusalError](err)
	if !ok {
		t.Fatalf("error %T (%v) is not *contract.RefusalError (want %s)", err, err, want)
	}
	if refErr.Code != want {
		t.Fatalf("refusal code = %s, want %s (err=%v)", refErr.Code, want, err)
	}
}
