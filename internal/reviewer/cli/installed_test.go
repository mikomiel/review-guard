package cli

import (
	"context"
	"encoding/json/v2"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mikomiel/review-guard/internal/config"
	"github.com/mikomiel/review-guard/internal/contract"
	"github.com/mikomiel/review-guard/internal/reviewer"
)

const completeVerdict = `{"verdict":"APPROVE","verdict_basis":"No defect found.","earlier_findings":[],"findings":[],"files_not_reviewed":[],"files_read":[]}`

type scriptedCall struct {
	name string
	args string // a JSON object
}

// scriptedTurn is one answer of the model: the text comes before the calls.
type scriptedTurn struct {
	text  string
	calls []scriptedCall
}

// startScriptedModel serves turns in order, in the three wire formats that the
// programs speak. It returns the base URL and the bodies of the requests.
func startScriptedModel(t *testing.T, turns []scriptedTurn) (string, func() []map[string]any) {
	t.Helper()
	var mu sync.Mutex
	var bodies []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var body map[string]any
		_ = json.Unmarshal(raw, &body)
		if body["stream"] != true {
			http.NotFound(w, r)
			return
		}
		mu.Lock()
		n := len(bodies)
		bodies = append(bodies, body)
		mu.Unlock()
		turn := turns[min(n, len(turns)-1)]
		w.Header().Set("Content-Type", "text/event-stream")
		switch {
		case strings.HasSuffix(r.URL.Path, "/messages"):
			_, _ = io.WriteString(w, messagesSSE(n, turn))
		case strings.HasSuffix(r.URL.Path, "/responses"):
			_, _ = io.WriteString(w, responsesSSE(n, turn))
		case strings.HasSuffix(r.URL.Path, "/chat/completions"):
			_, _ = io.WriteString(w, completionsSSE(n, turn))
		default:
			t.Errorf("unexpected request path %q", r.URL.Path)
		}
	}))
	t.Cleanup(srv.Close)
	return srv.URL, func() []map[string]any {
		mu.Lock()
		defer mu.Unlock()
		return bodies
	}
}

func quoted(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func messagesSSE(n int, turn scriptedTurn) string {
	var b strings.Builder
	event := func(kind, rest string) {
		fmt.Fprintf(&b, "event: %s\ndata: {\"type\":%q%s}\n\n", kind, kind, rest)
	}
	event("message_start", fmt.Sprintf(`,"message":{"id":"msg_%d","type":"message","role":"assistant","model":"claude-sonnet-4-5","content":[],"stop_reason":null,"stop_sequence":null,"usage":{"input_tokens":100,"output_tokens":1}}`, n))
	index := 0
	block := func(start, delta string) {
		event("content_block_start", fmt.Sprintf(`,"index":%d,"content_block":%s`, index, start))
		event("content_block_delta", fmt.Sprintf(`,"index":%d,"delta":%s`, index, delta))
		event("content_block_stop", fmt.Sprintf(`,"index":%d`, index))
		index++
	}
	stop := "end_turn"
	if turn.text != "" {
		block(`{"type":"text","text":""}`, `{"type":"text_delta","text":`+quoted(turn.text)+`}`)
	}
	for i, call := range turn.calls {
		stop = "tool_use"
		block(fmt.Sprintf(`{"type":"tool_use","id":"toolu_%d_%d","name":%q,"input":{}}`, n, i, call.name),
			`{"type":"input_json_delta","partial_json":`+quoted(call.args)+`}`)
	}
	event("message_delta", fmt.Sprintf(`,"delta":{"stop_reason":%q,"stop_sequence":null},"usage":{"output_tokens":20}`, stop))
	event("message_stop", "")
	return b.String()
}

func responsesSSE(n int, turn scriptedTurn) string {
	var b strings.Builder
	event := func(kind, rest string) {
		fmt.Fprintf(&b, "event: %s\ndata: {\"type\":%q,%s}\n\n", kind, kind, rest)
	}
	event("response.created", fmt.Sprintf(`"response":{"id":"resp_%d"}`, n))
	index := 0
	item := func(body string) {
		event("response.output_item.done", fmt.Sprintf(`"output_index":%d,"item":%s`, index, body))
		index++
	}
	if turn.text != "" {
		item(fmt.Sprintf(`{"type":"message","id":"msg_%d","role":"assistant","content":[{"type":"output_text","text":%s}]}`, n, quoted(turn.text)))
	}
	for i, call := range turn.calls {
		item(fmt.Sprintf(`{"type":"function_call","id":"fc_%d_%d","call_id":"call_%d_%d","name":%q,"arguments":%s}`, n, i, n, i, call.name, quoted(call.args)))
	}
	event("response.completed", fmt.Sprintf(`"response":{"id":"resp_%d","usage":{"input_tokens":100,"input_tokens_details":{"cached_tokens":0},"output_tokens":20,"output_tokens_details":{"reasoning_tokens":0},"total_tokens":120}}`, n))
	return b.String()
}

func completionsSSE(n int, turn scriptedTurn) string {
	var b strings.Builder
	chunk := func(choices, rest string) {
		fmt.Fprintf(&b, "data: {\"id\":\"chatcmpl-%d\",\"object\":\"chat.completion.chunk\",\"created\":1,\"model\":\"scripted\",\"choices\":[%s]%s}\n\n", n, choices, rest)
	}
	stop := "stop"
	if turn.text != "" {
		chunk(`{"index":0,"delta":{"role":"assistant","content":`+quoted(turn.text)+`}}`, "")
	}
	for i, call := range turn.calls {
		stop = "tool_calls"
		chunk(fmt.Sprintf(`{"index":0,"delta":{"tool_calls":[{"index":%d,"id":"call_%d_%d","type":"function","function":{"name":%q,"arguments":%s}}]}}`, i, n, i, call.name, quoted(call.args)), "")
	}
	chunk(fmt.Sprintf(`{"index":0,"delta":{},"finish_reason":%q}`, stop), "")
	chunk("", `,"usage":{"prompt_tokens":100,"completion_tokens":20,"total_tokens":120}`)
	b.WriteString("data: [DONE]\n\n")
	return b.String()
}

// installedReviewer gives an adapter for the program that the environment names.
// The program gets an empty home and talks to the scripted model only.
func installedReviewer(t *testing.T, kind string, turns []scriptedTurn) (*Adapter, func() []map[string]any) {
	t.Helper()
	name := "REVIEW_GUARD_TEST_" + strings.ToUpper(kind)
	binary := os.Getenv(name)
	if binary == "" {
		t.Skipf("%s does not name an installed program", name)
	}
	url, requests := startScriptedModel(t, turns)
	home := t.TempDir()
	t.Setenv("HOME", home)
	cfg := config.ReviewerConfig{Kind: kind, Binary: binary, Model: "scripted", Effort: "high", MaxTurns: 10}
	switch kind {
	case "claude":
		// The adapter does not forward ANTHROPIC_BASE_URL, so the settings set it.
		cfg.Model = "claude-sonnet-4-5"
		cfg.Args = []string{"--settings", `{"env":{"ANTHROPIC_BASE_URL":` + quoted(url) + `,"CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC":"1"}}`}
		cfg.APIKeyEnv = "ANTHROPIC_API_KEY"
		t.Setenv(cfg.APIKeyEnv, "synthetic-key-for-loopback")
	case "codex":
		cfg.Args = []string{
			"-c", `model_provider="scripted"`,
			"-c", `model_providers.scripted={name="scripted",base_url=` + quoted(url+"/v1") + `,wire_api="responses"}`,
		}
	case "pi":
		cfg.Model = "scripted/scripted"
		dir := filepath.Join(home, ".pi", "agent")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		models := `{"providers":{"scripted":{"baseUrl":` + quoted(url+"/v1") + `,"api":"openai-completions","apiKey":"synthetic","models":[{"id":"scripted"}]}}}`
		if err := os.WriteFile(filepath.Join(dir, "models.json"), []byte(models), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	a, err := New(cfg, Options{TempBaseDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	return a, requests
}

// An update of a program can refuse an argument or change an event. This test
// runs an installed program without a real model, so that we can see it. Name
// the program itself, not a wrapper that changes its environment:
//
//	REVIEW_GUARD_TEST_PI=/usr/bin/pi go test -run Installed ./internal/reviewer/cli
func TestInstalledProgramGivesAVerdict(t *testing.T) {
	for kind, tc := range map[string]struct {
		read      scriptedCall
		answer    scriptedTurn
		wantFiles int
	}{
		"claude": {
			read:      scriptedCall{"Read", `{"file_path":"$SNAPSHOT/repository/a.txt"}`},
			answer:    scriptedTurn{calls: []scriptedCall{{"StructuredOutput", completeVerdict}}},
			wantFiles: 1,
		},
		"codex": {
			read:   scriptedCall{"exec_command", `{"cmd":"cat repository/a.txt"}`},
			answer: scriptedTurn{text: completeVerdict},
		},
		"pi": {
			read:      scriptedCall{"read", `{"path":"repository/a.txt"}`},
			answer:    scriptedTurn{text: completeVerdict},
			wantFiles: 1,
		},
	} {
		t.Run(kind, func(t *testing.T) {
			snap := t.TempDir()
			repo := filepath.Join(snap, "repository")
			if err := os.Mkdir(repo, 0o700); err != nil {
				t.Fatal(err)
			}
			for name, text := range map[string]string{
				"a.txt":     "synthetic marker\n",
				"CLAUDE.md": "project instruction\n",
				"AGENTS.md": "project instruction\n",
			} {
				if err := os.WriteFile(filepath.Join(repo, name), []byte(text), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			tc.read.args = strings.ReplaceAll(tc.read.args, "$SNAPSHOT", snap)
			a, requests := installedReviewer(t, kind, []scriptedTurn{{calls: []scriptedCall{tc.read}}, tc.answer})
			res, err := a.Review(context.Background(), reviewer.Request{
				SnapshotDir:  snap,
				SystemPrompt: "synthetic system prompt",
				UserPrompt:   "Review the change.",
				Timeout:      time.Minute,
			})
			if err != nil {
				t.Fatalf("Review: %v", err)
			}
			if res.Verdict.Verdict != contract.VerdictApprove || len(res.FilesRead) != tc.wantFiles {
				t.Fatalf("verdict = %+v", res.Verdict)
			}
			if u := res.Usage; u.InputTokens != 200 || u.OutputTokens != 40 || u.ToolCalls != 1 {
				t.Errorf("usage = %+v", u)
			}
			got := requests()
			if len(got) != 2 {
				t.Fatalf("got %d model requests, want 2", len(got))
			}
			if !strings.Contains(fmt.Sprint(got[0]), "synthetic system prompt") {
				t.Error("the model did not get the system prompt")
			}
			if !strings.Contains(fmt.Sprint(got[1]), "synthetic marker") {
				t.Error("the model did not get the file from its read call")
			}
			if strings.Contains(fmt.Sprint(got), "project instruction") {
				t.Error("the program gave the model an instruction file of the reviewed repository")
			}
			home := os.DirFS(os.Getenv("HOME"))
			err = fs.WalkDir(home, ".", func(name string, d fs.DirEntry, err error) error {
				if err != nil || !d.Type().IsRegular() {
					return err
				}
				data, err := fs.ReadFile(home, name)
				if strings.Contains(string(data), "synthetic marker") {
					t.Errorf("the program saved the reviewed code in %s", name)
				}
				return err
			})
			if err != nil {
				t.Error(err)
			}
		})
	}
}
