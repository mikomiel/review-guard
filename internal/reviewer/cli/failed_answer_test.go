package cli

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/mikomiel/review-guard/internal/config"
	"github.com/mikomiel/review-guard/internal/contract"
	"github.com/mikomiel/review-guard/internal/reviewer"
	"github.com/mikomiel/review-guard/internal/routing"
)

type approver struct{}

func (approver) Review(context.Context, reviewer.Request) (reviewer.Result, error) {
	return reviewer.Result{RawOutput: `{"verdict":"APPROVE","verdict_basis":"ok"}`, Model: "m-2"}, nil
}

// A CLI run that failed after the model wrote answer text stops the chain. A
// remark before a tool call is no answer, so the next reviewer still runs.
func TestFailedCLIRunReachesTheNextReviewerOnlyWithoutAnswerText(t *testing.T) {
	t.Parallel()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	const (
		usage     = `"usage":{"input_tokens":7,"output_tokens":3}`
		rejection = `{\"verdict\":\"REQUEST_CHANGES\",\"findings\":[{\"severity\":\"BLOCKER\",\"summary\":\"s\"}]}`
		answer    = `[{"type":"text","text":"` + rejection + `"}]`
		remark    = `[{"type":"text","text":"I read the diff first."}]`

		two = `[{"type":"text","text":"` + rejection + `"},{"type":"text","text":"I read on."}]`

		piRemark = `{"type":"message_end","message":{"role":"assistant","stopReason":"toolUse","content":` + remark + `}}`
		piTool   = `{"type":"tool_execution_start","toolCallId":"r","toolName":"read","args":{"path":"a.go"}}`
		piCut    = `{"type":"message_end","message":{"role":"assistant","stopReason":"length",` + usage + `,"content":`

		both     = `[{"type":"text","text":"I read."},{"type":"toolCall","id":"r","name":"read"}]`
		piBoth   = `{"type":"message_end","message":{"role":"assistant","stopReason":"toolUse","content":` + both + `}}`
		piUpdate = `{"type":"message_update","message":{"role":"assistant","usage":{"input":0,"input_tokens":0,"output_tokens":0},"content":`

		claudeText  = `{"type":"assistant","message":{"role":"assistant",` + usage + `,"content":` + answer + `}}`
		claudeRead  = `{"type":"assistant","message":{"role":"assistant",` + usage + `,"content":[{"type":"text","text":"I read."},{"type":"tool_use","id":"r","name":"Read","input":{"file_path":"a.go"}}]}}`
		claudeDone  = `{"type":"user","message":{"role":"user","content":[{"type":"tool_result","tool_use_id":"r"}]}}`
		claudeLimit = `{"type":"assistant","message":{"role":"assistant","usage":{"input_tokens":0,"output_tokens":0},"content":[{"type":"text","text":"Usage limit reached"}]}}`
		claudeError = `{"type":"result","is_error":true,"result":"failed",` + usage + `}`
		claudeOK    = `{"type":"result","result":"` + rejection + `",` + usage + `}`

		claudeSchema = `{"type":"assistant","message":{"id":"m1","role":"assistant",` + usage + `,"content":[{"type":"tool_use","id":"r","name":"StructuredOutput","input":{"verdict":"REQUEST_CHANGES"}}]}}`
		claudeThink  = `{"type":"assistant","message":{"id":"m1","role":"assistant",` + usage + `,"content":[{"type":"thinking","thinking":"The lock"}]}}`
		claudeCall   = `{"type":"assistant","message":{"id":"m1","role":"assistant",` + usage + `,"content":[{"type":"tool_use","id":"r","name":"Read","input":{"file_path":"a.go"}}]}}`
		claudeThink2 = `{"type":"assistant","message":{"id":"m2","role":"assistant",` + usage + `,"content":[{"type":"thinking","thinking":"The test"}]}}`

		// Text after a call is an answer: neither the start nor the result of
		// that call makes it a remark. A new call does.
		claudeAfter  = `{"type":"assistant","message":{"role":"assistant",` + usage + `,"content":[{"type":"tool_use","id":"r","name":"Read","input":{"file_path":"a.go"}},{"type":"text","text":"` + rejection + `"}]}}`
		claudeReject = `{"type":"assistant","message":{"role":"assistant",` + usage + `,"content":[{"type":"text","text":"` + rejection + `"},{"type":"tool_use","id":"r","name":"Read","input":{"file_path":"a.go"}}]}}`
		claudeNext   = `{"type":"assistant","message":{"role":"assistant","content":[{"type":"tool_use","id":"n","name":"Read","input":{"file_path":"b.go"}}]}}`
		piAfter      = `{"type":"message_end","message":{"role":"assistant","stopReason":"toolUse","content":[{"type":"toolCall","id":"r","name":"read"},{"type":"text","text":"` + rejection + `"}]}}`
		piNext       = `{"type":"tool_execution_start","toolCallId":"n","toolName":"read","args":{"path":"b.go"}}`
		piToolEnd    = `{"type":"tool_execution_end","toolCallId":"r","toolName":"read"}`
		piEmpty      = `{"type":"message_end","message":{"role":"assistant","stopReason":"stop","content":[]}}`
		piEnd        = `{"type":"agent_end","willRetry":false}`

		codexNote = `{"type":"item.started","item":{"type":"reasoning","id":"q"}}`
		codexZero = `{"type":"turn.completed","usage":{"input_tokens":0,"cached_input_tokens":0,"output_tokens":0}}`
		codexDone = `{"type":"turn.completed","usage":{"input_tokens":9,"cached_input_tokens":2,"output_tokens":1}}`
		codexText = `{"type":"item.completed","item":{"type":"agent_message","text":"` + rejection + `"}}`
		codexSay  = `{"type":"item.completed","item":{"type":"agent_message","text":"I read the diff first."}}`
		codexTwo  = `{"type":"item.completed","item":{"type":"agent_message","content":` + two + `}}`
		codexRole = `{"type":"item.completed","item":{"type":"message","role":"assistant","content":` + two + `}}`
		codexTool = `{"type":"item.started","item":{"type":"command_execution","id":"r"}}`
	)
	for name, tc := range map[string]struct {
		kind   string
		stream []string
		end    string
		want   contract.RefusalCode
		next   bool
		tokens int64
	}{
		"cut text":                    {"pi", []string{piCut + answer + `}}`}, "ok", contract.RefusalReviewerTruncated, false, 7},
		"cut text after a tool call":  {"pi", []string{piRemark, piTool, piCut + answer + `}}`}, "ok", contract.RefusalReviewerTruncated, false, 7},
		"cut reasoning":               {"pi", []string{piCut + `[{"type":"thinking","thinking":"The lock"}]}}`}, "ok", contract.RefusalReviewerTruncated, true, 7},
		"cut call after a remark":     {"pi", []string{piRemark, piTool, piCut + `[{"type":"toolCall","name":"read"}]}}`}, "ok", contract.RefusalReviewerTruncated, true, 7},
		"text, then an error":         {"claude", []string{claudeText, claudeError}, "fail", contract.RefusalReviewerError, false, 7},
		"remark, then an error":       {"claude", []string{claudeRead, claudeDone, claudeLimit, claudeError}, "fail", contract.RefusalReviewerError, true, 7},
		"full answer, then exit 3":    {"claude", []string{claudeText, claudeOK}, "fail", contract.RefusalReviewerError, false, 7},
		"full answer, then a hang":    {"claude", []string{claudeText, claudeOK}, "hang", contract.RefusalReviewerStalled, false, 7},
		"schema answer, then a hang":  {"claude", []string{claudeSchema, claudeDone}, "hang", contract.RefusalReviewerStalled, false, 7},
		"usage once per message":      {"claude", []string{claudeThink, claudeCall, claudeDone, claudeThink2}, "hang", contract.RefusalReviewerStalled, true, 14},
		"codex answer, zero usage":    {"codex", []string{codexText, codexZero}, "ok", contract.RefusalReviewerNotStarted, false, 0},
		"one message, then an error":  {"claude", []string{claudeRead, claudeError}, "fail", contract.RefusalReviewerError, true, 7},
		"one message, then a hang":    {"pi", []string{piUpdate + both + `}}`, piBoth}, "hang", contract.RefusalReviewerStalled, true, 0},
		"text after a call, error":    {"claude", []string{claudeAfter, claudeDone, claudeError}, "fail", contract.RefusalReviewerError, false, 7},
		"text after a call, hang":     {"claude", []string{claudeAfter, claudeDone}, "hang", contract.RefusalReviewerStalled, false, 7},
		"text between two calls":      {"claude", []string{claudeAfter, claudeDone, claudeNext, claudeError}, "fail", contract.RefusalReviewerError, false, 7},
		"remark between two calls":    {"claude", []string{strings.Replace(claudeAfter, rejection, "I read.", 1), claudeDone, claudeNext, claudeError}, "fail", contract.RefusalReviewerError, true, 7},
		"rejection and call, error":   {"claude", []string{claudeReject, claudeDone, claudeError}, "fail", contract.RefusalReviewerError, false, 7},
		"rejection, calls, hang":      {"pi", []string{piAfter, piTool, piNext}, "hang", contract.RefusalReviewerStalled, false, 0},
		"text after a call that ran":  {"pi", []string{piAfter, piTool, piToolEnd}, "hang", contract.RefusalReviewerStalled, false, 0},
		"codex text, then reasoning":  {"codex", []string{codexText, codexNote}, "hang", contract.RefusalReviewerStalled, false, 0},
		"cut text before a call":      {"pi", []string{piCut + both + `}}`}, "ok", contract.RefusalReviewerTruncated, false, 7},
		"partial, zero usage, hang":   {"pi", []string{piUpdate + answer + `}}`}, "hang", contract.RefusalReviewerStalled, false, 0},
		"partial, zero usage, end":    {"pi", []string{piUpdate + answer + `}}`}, "ok", contract.RefusalReviewerNotStarted, false, 0},
		"partial message, then hang":  {"pi", []string{`{"type":"message_update","message":{"role":"assistant","content":` + answer + `}}`}, "hang", contract.RefusalReviewerStalled, false, 0},
		"codex text, then a hang":     {"codex", []string{codexText}, "hang", contract.RefusalReviewerStalled, false, 0},
		"codex two texts, tool, hang": {"codex", []string{codexTwo, codexTool}, "hang", contract.RefusalReviewerStalled, false, 0},
		"codex message, tool, hang":   {"codex", []string{codexRole, codexTool}, "hang", contract.RefusalReviewerStalled, false, 0},
		"claude rejection in error":   {"claude", []string{`{"type":"result","is_error":true,"result":"` + rejection + `"}`}, "fail", contract.RefusalReviewerError, false, 0},
		"codex remark, tool, hang":    {"codex", []string{codexSay, codexTool}, "hang", contract.RefusalReviewerStalled, true, 0},
		"codex rejection, tool, hang": {"codex", []string{codexText, codexTool}, "hang", contract.RefusalReviewerStalled, false, 0},
		"codex remark, tool, end":     {"codex", []string{codexSay, codexTool, codexDone}, "ok", contract.RefusalReviewerNotStarted, true, 7},
		"codex rejection, tool, end":  {"codex", []string{codexText, codexTool, codexDone}, "ok", contract.RefusalReviewerNotStarted, false, 7},
		"pi text, call, then end":     {"pi", []string{piBoth, piTool, piEmpty, piEnd}, "ok", contract.RefusalReviewerNotStarted, true, 0},
		"command answer, then exit 3": {"command", []string{strings.ReplaceAll(rejection, `\"`, `"`)}, "fail", contract.RefusalReviewerError, false, 0},
		"command without output":      {"command", nil, "fail", contract.RefusalReviewerError, true, 0},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			idle := 30 // a race build needs a second to exit with status 0
			if tc.end == "hang" {
				idle = 1
			}
			second := 0
			r, err := routing.NewRouter(&config.Config{
				Policy:  config.PolicyConfig{IdleTimeoutSeconds: &idle},
				Routing: config.RoutingConfig{TierOrdinaryChain: []string{"primary", "secondary"}},
			}, func(name string) (reviewer.Reviewer, error) {
				if name == "secondary" {
					second++
					return approver{}, nil
				}
				return New(config.ReviewerConfig{Kind: tc.kind, Binary: exe,
					Args: helperArgs("replay", strings.Join(append(tc.stream, ""), "\n"), tc.end)}, Options{TempBaseDir: t.TempDir()})
			})
			if err != nil {
				t.Fatal(err)
			}
			res, err := r.Run(context.Background(), routing.RunRequest{SnapshotDir: t.TempDir(), UserPrompt: "review", ChangedPaths: []string{"main.go"}, DiffBytes: 10})
			if res.PrimaryRefusal != tc.want {
				t.Fatalf("primary refusal = %s, want %s (err = %v)", res.PrimaryRefusal, tc.want, err)
			}
			if tc.next {
				if err != nil || second != 1 || res.Verdict == nil {
					t.Fatalf("err = %v, second = %d, verdict = %+v", err, second, res.Verdict)
				}
			} else {
				assertRefusal(t, err, tc.want)
				if second != 0 || res.Verdict != nil {
					t.Fatalf("second reviewer started %d times, verdict = %+v", second, res.Verdict)
				}
			}
			if res.Usage.InputTokens != tc.tokens {
				t.Fatalf("input tokens = %d, want %d", res.Usage.InputTokens, tc.tokens)
			}
		})
	}
}

func TestStructuredOutputRejectionLatches(t *testing.T) {
	t.Parallel()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	const (
		usage      = `"usage":{"input_tokens":7,"output_tokens":3}`
		fullReject = `{"verdict":"REQUEST_CHANGES","verdict_basis":"bug","findings":[{"severity":"BLOCKER","summary":"s"}]}`
		incomplete = `{"type":"result","result":"{\"verdict\":\"REVIEW_INCOMPLETE\",\"verdict_basis\":\"missing\"}",` + usage + `}`
		schemaFull = `{"type":"assistant","message":{"id":"m1","role":"assistant",` + usage + `,"content":[{"type":"tool_use","id":"s1","name":"StructuredOutput","input":` + fullReject + `}]}}`
		schemaPart = `{"type":"assistant","message":{"id":"m1","role":"assistant",` + usage + `,"content":[{"type":"tool_use","id":"s1","name":"StructuredOutput","input":{"verdict":"REQUEST_CHANGES"}}]}}`
		schemaSub  = `{"type":"assistant","parent_tool_use_id":"sub1","message":{"id":"m1","role":"assistant",` + usage + `,"content":[{"type":"tool_use","id":"s1","name":"StructuredOutput","input":` + fullReject + `}]}}`
	)

	for name, tc := range map[string]struct {
		stream       []string
		wantRejected bool
		wantSecond   int
	}{
		"complete_structured_output_latches": {[]string{schemaFull, incomplete}, true, 0},
		"incomplete_structured_output_clear": {[]string{schemaPart, incomplete}, false, 1},
		"subagent_structured_output_ignored": {[]string{schemaSub, incomplete}, false, 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			rev, err := New(config.ReviewerConfig{
				Kind: "claude", Binary: exe,
				Args: helperArgs("replay", strings.Join(append(tc.stream, ""), "\n"), "ok"),
			}, Options{TempBaseDir: t.TempDir()})
			if err != nil {
				t.Fatal(err)
			}
			directRes, err := rev.Review(context.Background(), reviewer.Request{SnapshotDir: t.TempDir(), UserPrompt: "review"})
			if err != nil || directRes.Rejected != tc.wantRejected {
				t.Fatalf("direct Review: rejected=%v (want %v) err=%v", directRes.Rejected, tc.wantRejected, err)
			}

			second := 0
			r, err := routing.NewRouter(&config.Config{
				Routing: config.RoutingConfig{TierOrdinaryChain: []string{"primary", "secondary"}},
			}, func(n string) (reviewer.Reviewer, error) {
				if n == "secondary" {
					second++
					return approver{}, nil
				}
				return rev, nil
			})
			if err != nil {
				t.Fatal(err)
			}
			_, runErr := r.Run(context.Background(), routing.RunRequest{SnapshotDir: t.TempDir(), UserPrompt: "review", ChangedPaths: []string{"main.go"}, DiffBytes: 10})
			if second != tc.wantSecond {
				t.Fatalf("secondary calls = %d, want %d (err=%v)", second, tc.wantSecond, runErr)
			}
			if tc.wantRejected {
				assertRefusal(t, runErr, contract.RefusalVerdictIncomplete)
			} else if runErr != nil {
				t.Fatalf("unexpected router error: %v", runErr)
			}
		})
	}
}
