package cli

import (
	"context"
	"encoding/json/v2"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"

	"github.com/mikomiel/review-guard/internal/config"
	"github.com/mikomiel/review-guard/internal/contract"
	"github.com/mikomiel/review-guard/internal/reviewer"
	"github.com/mikomiel/review-guard/internal/verdict"
)

// The programs refuse to start when an argument is missing or unknown, so the
// test compares the whole list. TestInstalledProgramGivesAVerdict shows that
// the programs take it.
func TestExactArgumentsOfEachProgram(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	runDir := t.TempDir()
	sys := filepath.Join(runDir, "sys.md")
	for kind, want := range map[string][]string{
		"claude": {
			"-p", "--output-format", "stream-json", "--verbose", "--no-session-persistence", "--json-schema", verdictJSONSchema,
			"--allowedTools", "Read,Grep,Glob,LS", "--disallowedTools", "Bash,Write,Edit,MultiEdit",
			"--setting-sources", "user", "--system-prompt-file", sys,
			"--model", "m", "--max-turns", "7", "--effort", "high", "--own-arg",
		},
		"codex": {
			"exec", "--json", "-s", "read-only", "--skip-git-repo-check", "--ephemeral",
			"--output-schema", filepath.Join(runDir, "verdict-schema.json"), "-m", "m", "--own-arg", "-",
		},
		"pi": {
			"-p", "--mode", "json", "--tools", "read,grep,find,ls", "--no-mcp", "--no-extensions",
			"--no-skills", "--no-context-files", "--no-session", "--system-prompt", sys,
			"--model", "m", "--thinking", "high", "--own-arg",
		},
	} {
		t.Run(kind, func(t *testing.T) {
			a, err := New(config.ReviewerConfig{Kind: kind, Binary: exe, Model: "m", Effort: "high", MaxTurns: 7, Args: []string{"--own-arg"}}, Options{})
			if err != nil {
				t.Fatal(err)
			}
			spec, err := a.buildProcessSpec(t.TempDir(), runDir, sys, filepath.Join(runDir, "user.md"), "sys", reviewer.Request{UserPrompt: "prompt"})
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(spec.args, want) {
				t.Fatalf("args =\n%q\nwant\n%q", spec.args, want)
			}
		})
	}
}

// Strict mode of the OpenAI API needs each property in "required" and no other
// properties. A provider refuses the whole request otherwise.
func TestVerdictSchemaIsValidInStrictMode(t *testing.T) {
	var schema map[string]any
	if err := json.Unmarshal([]byte(verdictJSONSchema), &schema); err != nil {
		t.Fatal(err)
	}
	objects := 0
	var check func(path string, node map[string]any)
	check = func(path string, node map[string]any) {
		if items, ok := node["items"].(map[string]any); ok {
			check(path+"[]", items)
		}
		props, ok := node["properties"].(map[string]any)
		if !ok {
			return
		}
		objects++
		var required []string
		list, _ := node["required"].([]any)
		for _, name := range list {
			required = append(required, name.(string))
		}
		slices.Sort(required)
		if names := slices.Sorted(maps.Keys(props)); !slices.Equal(required, names) {
			t.Errorf("%s: required = %q, properties = %q", path, required, names)
		}
		if node["additionalProperties"] != false {
			t.Errorf("%s: additionalProperties must be false", path)
		}
		for name, prop := range props {
			check(path+"."+name, prop.(map[string]any))
		}
	}
	check("verdict", schema)
	if objects != 4 {
		t.Fatalf("checked %d objects, want 4", objects)
	}
	empty := `{"verdict":"REQUEST_CHANGES","verdict_basis":"","earlier_findings":[{"status":"resolved","reference":"r","summary":""}],"findings":[{"severity":"IMPORTANT","path":"","line":0,"summary":"s","detail":"","suggestion":""}],"files_not_reviewed":[],"files_read":[{"path":"p","start_line":0,"end_line":0}]}`
	if _, err := verdict.ParseAndValidate([]byte(empty)); err != nil {
		t.Fatalf("an answer with empty values must be valid: %v", err)
	}
}

// The streams come from claude 2.1.358, codex-cli 0.180.0 and pi 1.12.0 with a
// scripted model. Names, times, cache counts and tool lists are replaced or shortened.
func TestRealStreamsGiveAVerdict(t *testing.T) {
	for kind, want := range map[string]struct {
		model string
		usage contract.Usage
		files []contract.FileRead
	}{
		"claude": {"claude-sonnet-4-5", contract.Usage{InputTokens: 200, OutputTokens: 40, ToolCalls: 1}, []contract.FileRead{{Path: "/snapshot/candidate.diff"}}},
		"codex":  {"", contract.Usage{InputTokens: 130, OutputTokens: 40, CacheReadTokens: 60, CacheWriteTokens: 10, ToolCalls: 1}, nil},
		"pi":     {"scripted", contract.Usage{InputTokens: 130, OutputTokens: 40, CacheReadTokens: 60, CacheWriteTokens: 10, ToolCalls: 1}, []contract.FileRead{{Path: "candidate.diff"}}},
	} {
		t.Run(kind, func(t *testing.T) {
			f, err := os.Open(filepath.Join("testdata", kind+".ndjson"))
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = f.Close() }()
			got, err := reduceNDJSONStream(context.Background(), f, maxStdoutBytes, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			v, err := verdict.ParseAndValidate([]byte(got.finalText))
			if err != nil || v.Verdict != contract.VerdictApprove {
				t.Fatalf("final text %q: %v", got.finalText, err)
			}
			if got.model != want.model || got.usage != want.usage || !reflect.DeepEqual(got.filesRead, want.files) || !got.answered {
				t.Fatalf("model=%q usage=%+v files=%+v answered=%v", got.model, got.usage, got.filesRead, got.answered)
			}
		})
	}
}

// codex reads files with shell commands, so the adapter has no record of the
// reads. The list that the model claims must not take its place.
func TestCodexHasNoReadRecord(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	claim := `{"verdict":"REQUEST_CHANGES","findings":[{"severity":"BLOCKER","summary":"s"}],"files_read":[{"path":"candidate.diff"}]}`
	stream := `{"type":"item.completed","item":{"id":"i","type":"agent_message","text":` + quoted(claim) + `}}
{"type":"turn.completed","usage":{"input_tokens":1,"output_tokens":1}}
`
	a, err := New(config.ReviewerConfig{Kind: "codex", Binary: exe, Args: helperArgs("replay", stream, "ok")}, Options{TempBaseDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	res, err := a.Review(context.Background(), reviewer.Request{SnapshotDir: t.TempDir(), UserPrompt: "p"})
	if err != nil || res.FilesRead != nil || res.Verdict.FilesRead != nil {
		t.Fatalf("result = %+v, err = %v", res, err)
	}
}
