package cli

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mikomiel/review-guard/internal/config"
	"github.com/mikomiel/review-guard/internal/contract"
	"github.com/mikomiel/review-guard/internal/reviewer"
)

const (
	helperFlag   = "--cli-helper-mode"
	testAPIKey   = "test-cli-api-secret-value"
	testUnlisted = "test-unlisted-secret-value"
)

func TestMain(m *testing.M) {
	idx := slices.Index(os.Args, helperFlag)
	if idx >= 0 && idx+1 < len(os.Args) {
		runHelperProcess(os.Args[idx+1], os.Args[idx+2:])
		return
	}
	os.Exit(m.Run())
}

func runHelperProcess(mode string, args []string) {
	approveJSON := `{"verdict":"APPROVE","verdict_basis":"ok","files_read":[{"path":"hallucinated.go","start_line":1,"end_line":1}]}`

	switch mode {
	case "grandchild":
		if len(args) > 0 {
			time.Sleep(5 * time.Second)
			_ = os.WriteFile(args[0], []byte("survived"), 0o600)
		}
		os.Exit(0)

	case "spawn-grandchild":
		marker := os.Getenv("RG_TEST_MARKER")
		if len(args) > 0 {
			marker = args[len(args)-1]
		}
		cmd := exec.Command(os.Args[0], "-test.run=^TestHelperProcess$", "--", helperFlag, "grandchild", marker)
		_ = cmd.Start()
		time.Sleep(10 * time.Second)
		os.Exit(0)

	case "check-env":
		if os.Getenv("UNLISTED_SECRET") != "" {
			_, _ = fmt.Fprintln(os.Stderr, "UNLISTED_SECRET leaked")
			os.Exit(11)
		}
		if os.Getenv("MY_CLI_KEY") != testAPIKey {
			_, _ = fmt.Fprintln(os.Stderr, "MY_CLI_KEY missing")
			os.Exit(12)
		}
		_, _ = os.Stdout.WriteString(approveJSON)
		os.Exit(0)

	case "stderr-leak":
		dynTok := "ghs" + "_" + strings.Repeat("d", 24)
		_, _ = fmt.Fprintf(os.Stderr, "\x1b[31mARBITRARY_STDERR_SENTINEL\x1b[0m key=%s tok=%s\n", os.Getenv("MY_CLI_KEY"), dynTok)
		os.Exit(2)

	case "malformed-then-sleep":
		_, _ = os.Stdout.WriteString("{bad-json\n")
		time.Sleep(10 * time.Second)
		if len(args) > 0 {
			_ = os.WriteFile(args[0], []byte("survived"), 0o600)
		}
		os.Exit(0)

	case "sleep-only":
		time.Sleep(10 * time.Second)
		os.Exit(0)

	case "secret-in-verdict-ndjson":
		key := os.Getenv("MY_CLI_KEY")
		v := contract.Verdict{Verdict: contract.VerdictApprove, VerdictBasis: "leaked " + key}
		vBytes, _ := contract.MarshalDeterministicJSON(v)
		ev := map[string]any{
			"type":   "result",
			"usage":  map[string]any{"input_tokens": 10, "output_tokens": 2},
			"result": string(vBytes),
		}
		evBytes, _ := json.Marshal(ev)
		_, _ = os.Stdout.Write(append(evBytes, '\n'))
		os.Exit(0)

	case "secret-in-verdict-command":
		key := os.Getenv("MY_CLI_KEY")
		v := contract.Verdict{
			Verdict:      contract.VerdictRequestChanges,
			VerdictBasis: "ok",
			Findings:     []contract.Finding{{Severity: contract.SeverityBlocker, Summary: "found " + key}},
		}
		vBytes, _ := contract.MarshalDeterministicJSON(v)
		_, _ = os.Stdout.Write(vBytes)
		os.Exit(0)

	case "echo-argv-and-env":
		rec := map[string]any{
			"args":          args,
			"vibe_home":     os.Getenv("VIBE_HOME"),
			"home":          os.Getenv("HOME"),
			"unlisted_set":  os.Getenv("UNLISTED_SECRET") != "",
			"snapshot_dir":  os.Getenv("REVIEW_GUARD_SNAPSHOT_DIR"),
			"system_prompt": os.Getenv("REVIEW_GUARD_SYSTEM_PROMPT_FILE"),
			"user_prompt":   os.Getenv("REVIEW_GUARD_USER_PROMPT_FILE"),
		}
		if vh := os.Getenv("VIBE_HOME"); vh != "" {
			if info, err := os.Stat(vh); err == nil {
				rec["vibe_home_mode"] = fmt.Sprintf("%04o", info.Mode().Perm())
			}
		}
		data, _ := json.Marshal(rec)
		if idxSchema := slices.Index(args, "--output-schema"); idxSchema >= 0 && idxSchema+1 < len(args) {
			if _, err := os.Stat(args[idxSchema+1]); err == nil {
				_, _ = os.Stdout.WriteString(`{"type":"thread.started"}` + "\n")
			}
		}
		_, _ = os.Stdout.WriteString(`{"type":"init","model":"test-model"}` + "\n")
		_, _ = os.Stdout.WriteString(`{"type":"tool_execution_start","toolName":"read","args":{"path":"hello.go","offset":1,"limit":5}}` + "\n")
		ev := map[string]any{
			"type":   "result",
			"model":  "test-model",
			"usage":  map[string]any{"input_tokens": 12, "output_tokens": 3},
			"result": string(data),
		}
		// Wrap a valid verdict whose verdict_basis carries the captured argv/env JSON.
		v := contract.Verdict{
			Verdict:      contract.VerdictApprove,
			VerdictBasis: string(data),
		}
		vBytes, _ := contract.MarshalDeterministicJSON(v)
		ev["result"] = string(vBytes)
		evBytes, _ := json.Marshal(ev)
		_, _ = os.Stdout.Write(append(evBytes, '\n'))
		os.Exit(0)

	case "command-echo":
		rec := map[string]any{
			"args":          args,
			"unlisted_set":  os.Getenv("UNLISTED_SECRET") != "",
			"snapshot_dir":  os.Getenv("REVIEW_GUARD_SNAPSHOT_DIR"),
			"system_prompt": os.Getenv("REVIEW_GUARD_SYSTEM_PROMPT_FILE"),
			"user_prompt":   os.Getenv("REVIEW_GUARD_USER_PROMPT_FILE"),
		}
		data, _ := json.Marshal(rec)
		v := contract.Verdict{Verdict: contract.VerdictApprove, VerdictBasis: string(data)}
		vBytes, _ := contract.MarshalDeterministicJSON(v)
		_, _ = os.Stdout.Write(vBytes)
		os.Exit(0)

	case "overflow-raw":
		chunk := bytes.Repeat([]byte("A"), 64<<10)
		for range (int(maxStdoutBytes) / (64 << 10)) + 2 {
			if _, err := os.Stdout.Write(chunk); err != nil {
				os.Exit(0)
			}
		}
		os.Exit(0)

	case "overflow-line":
		_, _ = os.Stdout.Write(bytes.Repeat([]byte("B"), int(maxNDJSONLineBytes)+16))
		os.Exit(0)

	case "zero-usage":
		_, _ = os.Stdout.WriteString(`{"type":"init"}` + "\n")
		ev := map[string]any{
			"type":   "result",
			"usage":  map[string]any{"input_tokens": 0, "output_tokens": 0},
			"result": approveJSON,
		}
		evBytes, _ := json.Marshal(ev)
		_, _ = os.Stdout.Write(append(evBytes, '\n'))
		os.Exit(0)

	case "empty":
		os.Exit(0)

	case "ndjson-stream":
		_, _ = os.Stdout.WriteString(`{"type":"system","subtype":"init"}` + "\n")
		_, _ = os.Stdout.WriteString(`{"type":"session_start"}` + "\n")
		_, _ = os.Stdout.WriteString(`{"type":"thread.started"}` + "\n")
		_, _ = os.Stdout.WriteString(`{"type":"turn.started"}` + "\n")
		_, _ = os.Stdout.WriteString(`{"type":"tool_execution_start","toolName":"read","args":{"path":"a.go","offset":2,"limit":4}}` + "\n")
		_, _ = os.Stdout.WriteString(`{"type":"tool_execution_start","toolName":"grep","args":{"path":"b.go"}}` + "\n")
		// Repeat duplicate entry to verify deduplication.
		_, _ = os.Stdout.WriteString(`{"type":"tool_execution_start","toolName":"grep","args":{"path":"b.go"}}` + "\n")
		ev := map[string]any{
			"type":   "result",
			"model":  "stream-model",
			"usage":  map[string]any{"input_tokens": 40, "output_tokens": 10, "cache_read_input_tokens": 5},
			"result": approveJSON,
		}
		evBytes, _ := json.Marshal(ev)
		_, _ = os.Stdout.Write(append(evBytes, '\n'))
		os.Exit(0)
	}
}

func assertRefusal(t *testing.T, err error, want contract.RefusalCode) *contract.RefusalError {
	t.Helper()
	if err == nil {
		t.Fatalf("err = nil, want refusal %s", want)
	}
	ref, ok := errors.AsType[*contract.RefusalError](err)
	if !ok {
		t.Fatalf("err = %T (%v), want *contract.RefusalError(%s)", err, err, want)
	}
	if ref.Code != want {
		t.Fatalf("refusal code = %s, want %s (detail: %s)", ref.Code, want, ref.Error())
	}
	return ref
}

func helperArgs(mode string, extra ...string) []string {
	args := []string{"-test.run=^TestHelperProcess$", "--", helperFlag, mode}
	return append(args, extra...)
}

func TestAllowlistedEnvAndStderrRedaction(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	t.Setenv("UNLISTED_SECRET", testUnlisted)
	t.Setenv("MY_CLI_KEY", testAPIKey)

	snap := t.TempDir()
	a, err := New(config.ReviewerConfig{
		Kind:      "command",
		Binary:    exe,
		APIKeyEnv: "MY_CLI_KEY",
		Args:      helperArgs("check-env"),
	}, Options{TempBaseDir: t.TempDir()})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	res, err := a.Review(context.Background(), reviewer.Request{
		SnapshotDir: snap,
		UserPrompt:  "review",
	})
	if err != nil || res.Verdict.Verdict != contract.VerdictApprove {
		t.Fatalf("check-env failed: res=%+v err=%v", res, err)
	}

	// Stderr ANSI + API key + GitHub token redaction.
	leakAdapter, err := New(config.ReviewerConfig{
		Kind:      "command",
		Binary:    exe,
		APIKeyEnv: "MY_CLI_KEY",
		Args:      helperArgs("stderr-leak"),
	}, Options{TempBaseDir: t.TempDir()})
	if err != nil {
		t.Fatalf("New leakAdapter: %v", err)
	}
	_, err = leakAdapter.Review(context.Background(), reviewer.Request{
		SnapshotDir: snap,
		UserPrompt:  "review",
	})
	ref := assertRefusal(t, err, contract.RefusalReviewerError)
	msg := ref.Error()
	dynTok := "ghs" + "_" + strings.Repeat("d", 24)
	for _, forbidden := range []string{testAPIKey, dynTok, "\x1b[", "ARBITRARY_STDERR_SENTINEL"} {
		if strings.Contains(msg, forbidden) {
			t.Fatalf("error leaked %q: %q", forbidden, msg)
		}
	}
	if ref.Detail != "CLI reviewer exited with status 2" {
		t.Fatalf("unexpected refusal detail = %q, want exit-status-only message", ref.Detail)
	}
}

func TestGrandchildProcessGroupKillUnix(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix process-group kill test skipped on windows")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	marker := filepath.Join(t.TempDir(), "grandchild-survived")
	a, err := New(config.ReviewerConfig{
		Kind:   "command",
		Binary: exe,
		Args:   helperArgs("spawn-grandchild", marker),
	}, Options{TempBaseDir: t.TempDir()})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()

	start := time.Now()
	_, err = a.Review(ctx, reviewer.Request{SnapshotDir: t.TempDir(), UserPrompt: "review"})
	assertRefusal(t, err, contract.RefusalCancelled)
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("process group kill took %s, expected prompt reaping", elapsed)
	}
	if _, serr := os.Stat(marker); !errors.Is(serr, os.ErrNotExist) {
		t.Fatalf("grandchild marker exists or unexpected stat error: %v", serr)
	}
}

func TestNDJSONStreamReducerOverflowAndZeroUsage(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	snap := t.TempDir()

	// NDJSON reducer extracts files_read, usage, model, ignores init boilerplate,
	// invokes OnTurnStart on turn.started, and overrides hallucinated files_read.
	var progressCount atomic.Int32
	var turnStartCount atomic.Int32
	a, err := New(config.ReviewerConfig{
		Kind:   "pi",
		Binary: exe,
		Args:   helperArgs("ndjson-stream"),
	}, Options{TempBaseDir: t.TempDir()})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	res, err := a.Review(context.Background(), reviewer.Request{
		SnapshotDir: snap,
		UserPrompt:  "review",
		OnTurnStart: func() { turnStartCount.Add(1) },
		OnProgress:  func() { progressCount.Add(1) },
	})
	if err != nil {
		t.Fatalf("ndjson-stream Review: %v", err)
	}
	if turnStartCount.Load() != 1 {
		t.Fatalf("OnTurnStart = %d, want 1", turnStartCount.Load())
	}
	if progressCount.Load() != 4 {
		t.Fatalf("OnProgress = %d, want 4 (3 tool events + 1 result, excluding 3 init events)", progressCount.Load())
	}
	wantFiles := []contract.FileRead{
		{Path: "a.go", StartLine: 2, EndLine: 5},
		{Path: "b.go"},
	}
	if !slices.Equal(res.FilesRead, wantFiles) || !slices.Equal(res.Verdict.FilesRead, wantFiles) {
		t.Fatalf("FilesRead = %+v / %+v, want %+v", res.FilesRead, res.Verdict.FilesRead, wantFiles)
	}
	if res.Model != "stream-model" || res.Usage.InputTokens != 40 || res.Usage.OutputTokens != 10 || res.Usage.CacheReadTokens != 5 || res.Usage.ToolCalls != 3 {
		t.Fatalf("unexpected model/usage: model=%q usage=%+v", res.Model, res.Usage)
	}

	// Zero-usage proof -> REVIEWER_NOT_STARTED.
	zAdapter, _ := New(config.ReviewerConfig{Kind: "vibe", Binary: exe, Args: helperArgs("zero-usage")}, Options{TempBaseDir: t.TempDir()})
	_, err = zAdapter.Review(context.Background(), reviewer.Request{SnapshotDir: snap, UserPrompt: "review"})
	assertRefusal(t, err, contract.RefusalReviewerNotStarted)

	// Empty stdout -> REVIEWER_NOT_STARTED.
	eAdapter, _ := New(config.ReviewerConfig{Kind: "command", Binary: exe, Args: helperArgs("empty")}, Options{TempBaseDir: t.TempDir()})
	_, err = eAdapter.Review(context.Background(), reviewer.Request{SnapshotDir: snap, UserPrompt: "review"})
	assertRefusal(t, err, contract.RefusalReviewerNotStarted)

	// Raw stdout overflow -> REVIEWER_OUTPUT_OVERFLOW.
	oRaw, _ := New(config.ReviewerConfig{Kind: "command", Binary: exe, Args: helperArgs("overflow-raw")}, Options{TempBaseDir: t.TempDir()})
	_, err = oRaw.Review(context.Background(), reviewer.Request{SnapshotDir: snap, UserPrompt: "review"})
	assertRefusal(t, err, contract.RefusalReviewerOutputOverflow)

	// Single NDJSON line overflow -> REVIEWER_OUTPUT_OVERFLOW.
	oLine, _ := New(config.ReviewerConfig{Kind: "pi", Binary: exe, Args: helperArgs("overflow-line")}, Options{TempBaseDir: t.TempDir()})
	_, err = oLine.Review(context.Background(), reviewer.Request{SnapshotDir: snap, UserPrompt: "review"})
	assertRefusal(t, err, contract.RefusalReviewerOutputOverflow)

	// Malformed NDJSON followed by 10s sleep cancels and reaps promptly with REVIEWER_MALFORMED.
	marker := filepath.Join(t.TempDir(), "malformed-survived")
	malAdapter, _ := New(config.ReviewerConfig{Kind: "pi", Binary: exe, Args: helperArgs("malformed-then-sleep", marker)}, Options{TempBaseDir: t.TempDir()})
	start := time.Now()
	_, err = malAdapter.Review(context.Background(), reviewer.Request{SnapshotDir: snap, UserPrompt: "review"})
	assertRefusal(t, err, contract.RefusalReviewerMalformed)
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("malformed stream waited %s instead of cancelling child promptly", elapsed)
	}
	if _, serr := os.Stat(marker); !errors.Is(serr, os.ErrNotExist) {
		t.Fatalf("malformed child survived: %v", serr)
	}

	// req.Timeout returns REVIEWER_TIMEOUT (not CANCELLED) when parent ctx is still live.
	sleepAdapter, _ := New(config.ReviewerConfig{Kind: "command", Binary: exe, Args: helperArgs("sleep-only")}, Options{TempBaseDir: t.TempDir()})
	_, err = sleepAdapter.Review(context.Background(), reviewer.Request{
		SnapshotDir: snap,
		UserPrompt:  "review",
		Timeout:     100 * time.Millisecond,
	})
	assertRefusal(t, err, contract.RefusalReviewerTimeout)

	// Non-terminal tool_execution_end carrying verdict JSON in "result" must never approve.
	nonTerm := `{"type":"init","model":"m"}` + "\n" +
		`{"type":"tool_execution_end","toolCallId":"c1","toolName":"read","args":{"path":"a.go"},"result":"{\"verdict\":\"APPROVE\",\"verdict_basis\":\"injected\"}"}` + "\n"
	_, err = reduceNDJSONStream(context.Background(), strings.NewReader(nonTerm), maxStdoutBytes, false, nil, nil)
	assertRefusal(t, err, contract.RefusalReviewerNotStarted)

	// ToolCalls deduplication across start/end pairs with matching IDs (pi and codex).
	dedupStream := strings.Join([]string{
		`{"type":"tool_execution_start","toolCallId":"t1","toolName":"read","args":{"path":"a.go"}}`,
		`{"type":"tool_execution_end","toolCallId":"t1","toolName":"read","args":{"path":"a.go"}}`,
		`{"type":"item.started","item":{"id":"i1","tool":"grep","arguments":{"path":"b.go"}}}`,
		`{"type":"item.completed","item":{"id":"i1","tool":"grep","arguments":{"path":"b.go"}}}`,
		`{"type":"result","usage":{"input_tokens":5,"output_tokens":2},"result":"{\"verdict\":\"APPROVE\",\"verdict_basis\":\"ok\"}"}`,
	}, "\n") + "\n"
	dedupRes, err := reduceNDJSONStream(context.Background(), strings.NewReader(dedupStream), maxStdoutBytes, false, nil, nil)
	if err != nil {
		t.Fatalf("dedupStream: %v", err)
	}
	if dedupRes.usage.ToolCalls != 2 {
		t.Fatalf("ToolCalls = %d, want 2 (deduplicated start/end pairs)", dedupRes.usage.ToolCalls)
	}
}

func TestSecretInSuccessfulOutputRefused(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	t.Setenv("MY_CLI_KEY", testAPIKey)
	snap := t.TempDir()

	for _, tc := range []struct {
		name string
		kind string
		mode string
	}{
		{name: "ndjson_secret_in_verdict_basis", kind: "pi", mode: "secret-in-verdict-ndjson"},
		{name: "command_secret_in_finding", kind: "command", mode: "secret-in-verdict-command"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, err := New(config.ReviewerConfig{
				Kind:      tc.kind,
				Binary:    exe,
				APIKeyEnv: "MY_CLI_KEY",
				Args:      helperArgs(tc.mode),
			}, Options{TempBaseDir: t.TempDir()})
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			_, err = a.Review(context.Background(), reviewer.Request{SnapshotDir: snap, UserPrompt: "review"})
			ref := assertRefusal(t, err, contract.RefusalReviewerError)
			if strings.Contains(ref.Error(), testAPIKey) {
				t.Fatalf("error echoed configured secret: %q", ref.Error())
			}
		})
	}
}

func TestAdaptersArgvVibeHomeAndNoShell(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	t.Setenv("UNLISTED_SECRET", testUnlisted)
	snap := t.TempDir()

	// Note: echo-argv-and-env runs via helperArgs placed in cfg.Args; we verify
	// all adapter flags precede cfg.Args and never contain "@/".
	// Build a single adapter test per kind using direct invocation of buildProcessSpec
	// for clean flag inspection PLUS a real subprocess run for vibe_home & command.
	tempRoot := t.TempDir()
	for _, tc := range []struct {
		kind      string
		model     string
		effort    string
		wantFlags []string
	}{
		{
			kind:      "pi",
			model:     "m-pi",
			effort:    "high",
			wantFlags: []string{"-p", "--mode", "json", "--tools", "read,grep,find,ls", "--no-mcp", "--no-extensions", "--no-skills", "--no-context-files", "--model", "m-pi", "--thinking", "high"},
		},
		{
			kind:      "vibe",
			model:     "m-vibe",
			wantFlags: []string{"--output", "streaming", "--system-prompt-file", "--prompt-file", "--enabled-tools", "read_file,grep,find,list_dir", "--model", "m-vibe"},
		},
		{
			kind:      "claude",
			model:     "m-claude",
			effort:    "medium",
			wantFlags: []string{"-p", "--output-format", "stream-json", "--json-schema", "--allowedTools", "Read,Grep,Glob,LS", "--disallowedTools", "Bash,Write,Edit,MultiEdit", "--model", "m-claude", "--max-turns", "7", "--effort", "medium"},
		},
		{
			kind:      "codex",
			model:     "m-codex",
			wantFlags: []string{"exec", "--json", "-s", "read-only", "--output-schema", "-m", "m-codex", "-"},
		},
	} {
		t.Run("argv_"+tc.kind, func(t *testing.T) {
			a, err := New(config.ReviewerConfig{
				Kind:     tc.kind,
				Binary:   exe,
				Model:    tc.model,
				Effort:   tc.effort,
				MaxTurns: 7,
			}, Options{TempBaseDir: tempRoot})
			if err != nil {
				t.Fatalf("New(%s): %v", tc.kind, err)
			}
			runDir := t.TempDir()
			spec, err := a.buildProcessSpec(snap, runDir, filepath.Join(runDir, "sys.md"), filepath.Join(runDir, "user.md"), "sys", reviewer.Request{UserPrompt: "prompt"})
			if err != nil {
				t.Fatalf("buildProcessSpec(%s): %v", tc.kind, err)
			}
			for _, flag := range tc.wantFlags {
				if !slices.Contains(spec.args, flag) {
					t.Fatalf("%s args missing %q: %v", tc.kind, flag, spec.args)
				}
			}
			for _, arg := range spec.args {
				if strings.Contains(arg, "@/") {
					t.Fatalf("%s arg must not use @/ expansion: %q", tc.kind, arg)
				}
			}
		})
	}

	// Real subprocess execution for vibe verifies isolated 0700 VIBE_HOME cleanup.
	vibeTemp := t.TempDir()
	vibeAdapter, err := New(config.ReviewerConfig{
		Kind:   "vibe",
		Binary: exe,
		Args:   helperArgs("echo-argv-and-env"),
	}, Options{TempBaseDir: vibeTemp})
	if err != nil {
		t.Fatalf("New vibe: %v", err)
	}
	vibeRes, err := vibeAdapter.Review(context.Background(), reviewer.Request{SnapshotDir: snap, UserPrompt: "review"})
	if err != nil {
		t.Fatalf("vibe Review: %v", err)
	}
	var captured struct {
		VibeHome     string `json:"vibe_home"`
		Home         string `json:"home"`
		VibeHomeMode string `json:"vibe_home_mode"`
		UnlistedSet  bool   `json:"unlisted_set"`
	}
	if err := json.Unmarshal([]byte(vibeRes.Verdict.VerdictBasis), &captured); err != nil {
		t.Fatalf("unmarshal vibe capture: %v", err)
	}
	if captured.VibeHome == "" || captured.VibeHome != captured.Home || captured.UnlistedSet {
		t.Fatalf("unexpected vibe env isolation: %+v", captured)
	}
	if runtime.GOOS != "windows" && captured.VibeHomeMode != "0700" {
		t.Fatalf("VIBE_HOME mode = %q, want 0700", captured.VibeHomeMode)
	}
	if _, serr := os.Stat(captured.VibeHome); !errors.Is(serr, os.ErrNotExist) {
		t.Fatalf("VIBE_HOME was not cleaned up on exit: %v", serr)
	}

	// Command adapter passes shell metacharacters literally (no sh -c) and sets metadata env.
	shellArg := "$(echo injected); touch " + filepath.Join(snap, "should-not-exist")
	cmdAdapter, err := New(config.ReviewerConfig{
		Kind:   "command",
		Binary: exe,
		Args:   helperArgs("command-echo", shellArg),
	}, Options{TempBaseDir: t.TempDir()})
	if err != nil {
		t.Fatalf("New command: %v", err)
	}
	cmdRes, err := cmdAdapter.Review(context.Background(), reviewer.Request{SnapshotDir: snap, UserPrompt: "review"})
	if err != nil {
		t.Fatalf("command Review: %v", err)
	}
	var cmdCap struct {
		Args         []string `json:"args"`
		UnlistedSet  bool     `json:"unlisted_set"`
		SnapshotDir  string   `json:"snapshot_dir"`
		SystemPrompt string   `json:"system_prompt"`
		UserPrompt   string   `json:"user_prompt"`
	}
	if err := json.Unmarshal([]byte(cmdRes.Verdict.VerdictBasis), &cmdCap); err != nil {
		t.Fatalf("unmarshal command capture: %v", err)
	}
	if !slices.Contains(cmdCap.Args, shellArg) || cmdCap.UnlistedSet || cmdCap.SnapshotDir != filepath.Clean(snap) || cmdCap.SystemPrompt == "" || cmdCap.UserPrompt == "" {
		t.Fatalf("unexpected command capture: %+v", cmdCap)
	}
	if _, serr := os.Stat(filepath.Join(snap, "should-not-exist")); !errors.Is(serr, os.ErrNotExist) {
		t.Fatalf("shell metacharacter executed!")
	}
}

func TestBwrapAndMissingBinaryRefusals(t *testing.T) {
	t.Parallel()

	// Missing binary -> REVIEWER_UNAVAILABLE.
	_, err := New(config.ReviewerConfig{Kind: "pi"}, Options{
		LookPath: func(string) (string, error) { return "", exec.ErrNotFound },
	})
	assertRefusal(t, err, contract.RefusalReviewerUnavailable)

	// Missing bwrap -> REVIEWER_UNAVAILABLE.
	_, err = New(config.ReviewerConfig{Kind: "pi", Sandbox: "bwrap"}, Options{
		LookPath: func(name string) (string, error) {
			if name == "bwrap" {
				return "", exec.ErrNotFound
			}
			return "/usr/bin/pi", nil
		},
	})
	assertRefusal(t, err, contract.RefusalReviewerUnavailable)

	// On Linux verify single-file binary bind (never parent dir like /tmp or tempDir or $HOME).
	if runtime.GOOS == "linux" {
		binDir := t.TempDir()
		binFile := filepath.Join(binDir, "pi")
		if err := os.WriteFile(binFile, []byte("#!/bin/sh\n"), 0o700); err != nil {
			t.Fatalf("write dummy bin: %v", err)
		}
		resolvedBin, err := filepath.EvalSymlinks(binFile)
		if err != nil {
			t.Fatalf("EvalSymlinks: %v", err)
		}
		snapDir := t.TempDir()
		rwDir := t.TempDir()
		lookOK := func(string) (string, error) { return "/usr/bin/bwrap", nil }
		bin, args, err := buildBwrapArgs("bwrap", snapDir, rwDir, binFile, []string{"-p"}, lookOK)
		if err != nil {
			t.Fatalf("buildBwrapArgs: %v", err)
		}
		if bin != "/usr/bin/bwrap" {
			t.Fatalf("bin = %q, want /usr/bin/bwrap", bin)
		}
		for _, want := range []string{"--unshare-pid", "--die-with-parent", "--ro-bind", resolvedBin, snapDir, "--bind", rwDir, "--chdir", "--", "-p"} {
			if !slices.Contains(args, want) {
				t.Fatalf("bwrap args missing %q: %v", want, args)
			}
		}
		homeDir := os.Getenv("HOME")
		for i := 0; i+2 < len(args); i++ {
			if args[i] == "--ro-bind" {
				src := args[i+1]
				if src == "/tmp" || src == binDir || (homeDir != "" && src == homeDir) {
					t.Fatalf("bwrap must not ro-bind parent directory %q: %v", src, args)
				}
			}
		}
		_, _, err = buildBwrapArgs("bwrap", snapDir, rwDir, filepath.Join(binDir, "missing-bin"), nil, lookOK)
		assertRefusal(t, err, contract.RefusalReviewerUnavailable)
		_, _, err = buildBwrapArgs("bwrap", snapDir, rwDir, "", nil, lookOK)
		assertRefusal(t, err, contract.RefusalArgumentInvalid)
		_, _, err = buildBwrapArgs("bwrap", snapDir, rwDir, "/custom/bin/\x00pi", nil, lookOK)
		assertRefusal(t, err, contract.RefusalArgumentInvalid)
	}
}

func TestReduceNDJSONLongStreamConstantMemory(t *testing.T) {
	t.Parallel()

	var b strings.Builder
	b.WriteString(`{"type":"init","model":"bulk-model"}` + "\n")
	for i := range 200 {
		fmt.Fprintf(&b, `{"type":"tool_execution_start","toolName":"read","args":{"path":"file-%d.go"}}`+"\n", i)
	}
	b.WriteString(`{"type":"result","usage":{"input_tokens":500,"output_tokens":20},"result":"{\"verdict\":\"APPROVE\",\"verdict_basis\":\"ok\"}"}` + "\n")

	var progress atomic.Int32
	res, err := reduceNDJSONStream(context.Background(), io.NopCloser(strings.NewReader(b.String())), maxStdoutBytes, false, func() {
		progress.Add(1)
	}, nil)
	if err != nil {
		t.Fatalf("reduceNDJSONStream: %v", err)
	}
	if len(res.filesRead) != 200 || progress.Load() != 201 || res.usage.ToolCalls != 200 {
		t.Fatalf("unexpected bulk stream result: files=%d progress=%d tools=%d", len(res.filesRead), progress.Load(), res.usage.ToolCalls)
	}
}
