package cli

import (
	"context"
	"encoding/json/v2"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/pelletier/go-toml/v2"

	"github.com/mikomiel/review-guard/internal/config"
	"github.com/mikomiel/review-guard/internal/contract"
	"github.com/mikomiel/review-guard/internal/reviewer"
)

const (
	vibeUser      = `{"type":"message","id":"message-1","role":"user","content":[{"type":"text","text":"review"}],"outcome":null}`
	vibeReasoning = `{"type":"reasoning","id":"reasoning-1","text":"The lock","outcome":{"type":"committed"}}`
	vibeOK        = `{"outcome":"finished","error":null,"usage":{"input_tokens":100,"output_tokens":9,"cached_input_tokens":60,"total_tokens":109},"exit_code":0}`
	vibeZero      = `{"outcome":"finished","error":null,"usage":{"input_tokens":0,"output_tokens":0,"cached_input_tokens":0,"total_tokens":0},"exit_code":0}`
	vibeApprove   = `{"verdict":"APPROVE","verdict_basis":"ok"}`
)

// runVibeHelper acts as the Vibe CLI: <stdout> <export> <status> [capture file].
func runVibeHelper(args []string) {
	_, _ = os.Stdout.WriteString(args[0])
	if i := slices.Index(os.Args, "--output-dir"); i >= 0 && args[1] != "" {
		export := strings.ReplaceAll(args[1], "API_KEY", os.Getenv("MY_CLI_KEY"))
		_ = os.WriteFile(filepath.Join(os.Args[i+1], "export.json"), []byte(export), 0o600)
	}
	if len(args) > 3 {
		home := os.Getenv("VIBE_HOME")
		rec := map[string]string{"vibe_home": home, "home": os.Getenv("HOME"), "unlisted": os.Getenv("UNLISTED_SECRET")}
		for _, name := range []string{".", "config.toml", "trusted_folders.toml"} {
			if info, err := os.Stat(filepath.Join(home, name)); err == nil {
				rec["mode "+name] = fmt.Sprintf("%04o", info.Mode().Perm())
			}
			data, _ := os.ReadFile(filepath.Join(home, name))
			rec[name] = string(data)
		}
		data, _ := json.Marshal(rec)
		_ = os.WriteFile(args[3], data, 0o600)
	}
	status, err := strconv.Atoi(args[2])
	if err != nil { // "hang"
		time.Sleep(10 * time.Second)
	}
	os.Exit(status)
}

func vibeText(text, outcome string) string {
	return fmt.Sprintf(`{"type":"message","id":"assistant-1","role":"assistant","content":[{"type":"text","text":%q}],"outcome":{"type":%q}}`, text, outcome)
}

func vibeRead(id, status, path string, start, lines int) string {
	return fmt.Sprintf(`{"type":"effect","id":%q,"detail":{"toolName":"file_system.read_file","kind":"file_read","input":{"filePath":%q,"offset":null,"limit":2000}},"state":{"status":%q,"output":{"filePath":%q,"content":"x\n","startLine":%d,"numLines":%d,"wasTruncated":false}}}`,
		id, path, status, path, start, lines)
}

func reviewWithVibe(t *testing.T, snap string, stream []string, export string, status int, extra ...string) (reviewer.Result, int, error) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	args := append([]string{strings.Join(append(stream, ""), "\n"), export, strconv.Itoa(status)}, extra...)
	a, err := New(config.ReviewerConfig{Kind: "vibe", Binary: exe, Model: "m-vibe", APIKeyEnv: "MY_CLI_KEY", Args: helperArgs("vibe", args...)}, Options{TempBaseDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	progress := 0
	res, err := a.Review(context.Background(), reviewer.Request{SnapshotDir: snap, UserPrompt: "review", OnProgress: func() { progress++ }})
	return res, progress, err
}

func TestVibeRunGivesVerdictUsageAndFilesRead(t *testing.T) {
	snap, outside := snapshotWithDiff(t, ""), filepath.Join(t.TempDir(), "c.go")
	inside := filepath.Join(snap, "a.go")
	for _, path := range []string{inside, outside} {
		if err := os.WriteFile(path, []byte("x\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	res, progress, err := reviewWithVibe(t, snap, []string{
		vibeUser, vibeReasoning,
		vibeRead("effect-1", "running", inside, 3, 12),
		vibeRead("effect-1", "completed", inside, 3, 12),
		vibeRead("effect-2", "completed", inside, 3, 12),
		vibeRead("effect-3", "completed", snap, 1, 2), // a directory
		vibeRead("effect-4", "failed", inside, 1, 1),
		vibeRead("effect-5", "completed", outside, 1, 1),
		vibeText(vibeApprove, "committed"),
		vibeText("half an ans", "discarded"),
	}, vibeOK, 0)
	if err != nil {
		t.Fatal(err)
	}
	if res.Verdict.Verdict != contract.VerdictApprove || !res.Answered || res.Model != "m-vibe" {
		t.Fatalf("result = %+v", res)
	}
	if want := []contract.FileRead{{Path: "a.go", StartLine: 3, EndLine: 14}}; !slices.Equal(res.FilesRead, want) {
		t.Fatalf("files read = %+v, want %+v", res.FilesRead, want)
	}
	res.Usage.LatencyMS = 0
	if want := (contract.Usage{InputTokens: 40, OutputTokens: 9, CacheReadTokens: 60, ToolCalls: 5}); res.Usage != want {
		t.Fatalf("usage = %+v, want %+v", res.Usage, want)
	}
	if progress != 9 {
		t.Fatalf("progress = %d, want 9: each event but the user message", progress)
	}
}

func TestVibeRefusals(t *testing.T) {
	t.Setenv("MY_CLI_KEY", testAPIKey)
	failed := func(outcome, message string) string {
		return fmt.Sprintf(`{"outcome":%q,"error":{"message":%q,"code":"c"},"usage":{"input_tokens":7,"output_tokens":1,"cached_input_tokens":0}}`, outcome, message)
	}
	answer := vibeText(vibeApprove, "committed")
	call := vibeRead("effect-1", "failed", "a.go", 1, 1)
	rejection := `{"verdict":"REQUEST_CHANGES","findings":[{"severity":"BLOCKER","summary":"s"}]}`
	twoBlocks := strings.Replace(vibeText(rejection, "committed"), `}],"outcome"`, `},{"type":"text","text":"I read on."}],"outcome"`, 1)
	down := failed("infrastructure_failure", "down")
	for name, tc := range map[string]struct {
		stream   []string
		export   string
		status   int
		want     contract.RefusalCode
		detail   string
		answered bool
		tokens   int64
	}{
		"API failure":              {[]string{vibeUser}, failed("infrastructure_failure", "Invalid model: nope, key API_KEY"), 2, contract.RefusalReviewerError, "Invalid model: nope, key [REDACTED]", false, 7},
		"long error message":       {[]string{vibeUser}, failed("infrastructure_failure", strings.Repeat("x", 5000)), 2, contract.RefusalReviewerError, "...", false, 7},
		"answer, then a failure":   {[]string{answer}, down, 2, contract.RefusalReviewerError, "down", true, 7},
		"remark, then a failure":   {[]string{vibeText("I read.", "committed"), call}, down, 2, contract.RefusalReviewerError, "down", false, 7},
		"rejection, then a call":   {[]string{vibeText(rejection, "committed"), call}, down, 2, contract.RefusalReviewerError, "down", true, 7},
		"rejection in two blocks":  {[]string{twoBlocks, call}, down, 2, contract.RefusalReviewerError, "down", true, 7},
		"finished after rejection": {[]string{vibeText(rejection, "committed"), call}, vibeOK, 0, contract.RefusalReviewerNotStarted, "verdict message", true, 40},
		"discarded, then failure":  {[]string{vibeText(vibeApprove, "discarded")}, down, 2, contract.RefusalReviewerError, "down", false, 7},
		"deadline":                 {[]string{vibeReasoning}, failed("deadline", ""), 3, contract.RefusalReviewerTimeout, "", false, 7},
		"length":                   {[]string{answer}, failed("length", ""), 3, contract.RefusalReviewerTruncated, "", true, 7},
		"turn limit":               {[]string{vibeReasoning}, failed("turn_limit", ""), 3, contract.RefusalReviewerTimeout, "max_turns", false, 7},
		"other outcome, status 0":  {[]string{answer}, failed("refusal", ""), 0, contract.RefusalReviewerMalformed, "refusal", true, 7},
		"no export":                {[]string{answer}, "", 0, contract.RefusalReviewerMalformed, "export.json", true, 0},
		"no export, status 5":      {[]string{answer}, "", 5, contract.RefusalReviewerError, "status 5", true, 0},
		"broken export":            {[]string{answer}, "{", 0, contract.RefusalReviewerMalformed, "export.json", true, 0},
		"finished, but status 5":   {[]string{answer}, vibeOK, 5, contract.RefusalReviewerError, "status 5", true, 40},
		"no activity, zero usage":  {[]string{vibeUser}, vibeZero, 0, contract.RefusalReviewerNotStarted, "", false, 0},
		"API failure with headers": {[]string{vibeUser}, failed("infrastructure_failure", "sent Authorization: Bearer opaque-1"), 2, contract.RefusalReviewerError, "sent Authorization: Bearer [REDACTED]", false, 7},
		"finished after a remark":  {[]string{answer, call}, vibeOK, 0, contract.RefusalReviewerNotStarted, "verdict message", false, 40},
		"finished without text":    {[]string{vibeUser, vibeReasoning}, vibeOK, 0, contract.RefusalReviewerNotStarted, "", false, 40},
	} {
		t.Run(name, func(t *testing.T) {
			res, _, err := reviewWithVibe(t, t.TempDir(), tc.stream, tc.export, tc.status)
			ref := assertRefusal(t, err, tc.want)
			if !strings.Contains(ref.Detail, tc.detail) || strings.Contains(ref.Detail, testAPIKey) || len(ref.Detail) > maxErrorSnippetBytes+3 {
				t.Fatalf("detail = %q, want %q in it", ref.Detail, tc.detail)
			}
			if res.Answered != tc.answered || res.Usage.InputTokens != tc.tokens {
				t.Fatalf("answered = %t, input tokens = %d, want %t and %d", res.Answered, res.Usage.InputTokens, tc.answered, tc.tokens)
			}
		})
	}
}

func TestVibeStepTimeoutWinsOverTheExport(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	export := strings.Replace(vibeOK, "finished", "infrastructure_failure", 1)
	a, err := New(config.ReviewerConfig{Kind: "vibe", Binary: exe, Args: helperArgs("vibe", vibeReasoning+"\n", export, "hang")}, Options{TempBaseDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	_, err = a.Review(context.Background(), reviewer.Request{SnapshotDir: t.TempDir(), UserPrompt: "review", Timeout: time.Second})
	assertRefusal(t, err, contract.RefusalReviewerTimeout)
}

func TestVibeExportMustBeASmallRegularFile(t *testing.T) {
	dir := t.TempDir()
	good, big, link := filepath.Join(dir, "good"), filepath.Join(dir, "big"), filepath.Join(dir, "link")
	for path, data := range map[string]string{good: vibeOK, big: vibeOK + strings.Repeat(" ", int(maxNDJSONLineBytes))} {
		if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := readVibeExport(good); err != nil {
		t.Fatal(err)
	}
	bad := []string{big, dir}
	if os.Symlink(good, link) == nil {
		bad = append(bad, link)
	}
	for _, path := range bad {
		if _, err := readVibeExport(path); err == nil {
			t.Errorf("%s was accepted", filepath.Base(path))
		}
	}
}

func TestVibeArgv(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	a, err := New(config.ReviewerConfig{Kind: "vibe", Binary: exe, Model: "m-vibe", Effort: "high", MaxTurns: 7, Args: []string{"--user-arg"}}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	runDir := t.TempDir()
	spec, err := a.buildProcessSpec(t.TempDir(), runDir, "sys.md", "user.md", "sys", reviewer.Request{UserPrompt: "review"})
	if err != nil {
		t.Fatal(err)
	}
	// The full list also proves that no flag trusts the directory or approves calls.
	want := []string{
		"--output", "streaming", "--output-dir", filepath.Join(runDir, "vibe-export"),
		"--system-prompt-file", "sys.md", "--prompt-file", "user.md",
		"--approval-policy", "ask", "--enabled-tools", "read_file",
		"--model", "m-vibe", "--thinking", "high", "--max-turns", "7", "--user-arg",
	}
	if !slices.Equal(spec.args, want) {
		t.Fatalf("args = %q\nwant %q", spec.args, want)
	}
}

func TestVibeHomeIsPrivateAndClosed(t *testing.T) {
	t.Setenv("UNLISTED_SECRET", testUnlisted)
	base := t.TempDir()
	name := "it's a \"snap\""
	if runtime.GOOS == "windows" {
		name = "it's a snap"
	}
	snap, link := filepath.Join(base, name), filepath.Join(base, "link")
	if err := os.Mkdir(snap, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(snap, link); err != nil {
		link = snap
	}
	if err := os.WriteFile(filepath.Join(snap, candidateDiffFile), nil, 0o600); err != nil { // an empty diff needs no read
		t.Fatal(err)
	}
	resolved, err := filepath.EvalSymlinks(snap)
	if err != nil {
		t.Fatal(err)
	}
	capture := filepath.Join(base, "capture.json")
	if _, _, err := reviewWithVibe(t, link, []string{vibeText(vibeApprove, "committed")}, vibeOK, 0, capture); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(capture)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]string
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	if got["vibe_home"] == "" || got["vibe_home"] != got["home"] || got["unlisted"] != "" {
		t.Fatalf("environment = %v", got)
	}
	if runtime.GOOS != "windows" && (got["mode ."] != "0700" || got["mode config.toml"] != "0600") {
		t.Fatalf("modes = %s, %s", got["mode ."], got["mode config.toml"])
	}
	if _, err := os.Stat(got["vibe_home"]); !os.IsNotExist(err) {
		t.Fatalf("VIBE_HOME is still there: %v", err)
	}
	if got["trusted_folders.toml"] != "trusted = []\nuntrusted = []\n" {
		t.Fatalf("trusted folders = %q", got["trusted_folders.toml"])
	}
	var cfg map[string]any
	if err := toml.Unmarshal([]byte(got["config.toml"]), &cfg); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{
		"default_approval_policy": "ask", "outside_workdir": "deny",
		"enable_subagents": false, "enable_background_processes": false, "enable_telemetry": false,
		"enable_notifications": false, "enable_connectors": false, "enable_mcp": false,
		"skill_paths": []any{}, "mcp_servers": []any{}, "enabled_tools": []any{"read_file"},
		"tools": map[string]any{"read_file": map[string]any{
			"permission": "ask", "outside_workdir": "deny",
			"allowlist": []any{"vibe-path:directory_recursive:" + resolved},
		}},
	}
	if !reflect.DeepEqual(cfg, want) {
		t.Fatalf("config = %v\nwant %v", cfg, want)
	}
}
