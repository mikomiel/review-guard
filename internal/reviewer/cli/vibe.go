package cli

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/pelletier/go-toml/v2"

	"github.com/mikomiel/review-guard/internal/contract"
)

// vibeReadTool is the only built-in read tool of Vibe that works in a run
// without a terminal and without a shell. It also lists directories.
const vibeReadTool = "read_file"

type vibeConfig struct {
	DefaultApprovalPolicy     string                    `toml:"default_approval_policy"`
	OutsideWorkdir            string                    `toml:"outside_workdir"`
	EnableSubagents           bool                      `toml:"enable_subagents"`
	EnableBackgroundProcesses bool                      `toml:"enable_background_processes"`
	EnableTelemetry           bool                      `toml:"enable_telemetry"`
	EnableNotifications       bool                      `toml:"enable_notifications"`
	EnableConnectors          bool                      `toml:"enable_connectors"`
	EnableMCP                 bool                      `toml:"enable_mcp"`
	SkillPaths                []string                  `toml:"skill_paths"`
	MCPServers                []string                  `toml:"mcp_servers"`
	EnabledTools              []string                  `toml:"enabled_tools"`
	Tools                     map[string]vibeToolConfig `toml:"tools"`
}

type vibeToolConfig struct {
	Permission     string   `toml:"permission"`
	OutsideWorkdir string   `toml:"outside_workdir"`
	Allowlist      []string `toml:"allowlist"`
}

// vibeRun holds the private directories of one run of the Vibe CLI.
type vibeRun struct {
	home      string
	exportDir string
	snapshot  string // absolute, symlinks resolved
	proof     *diffProof
}

func prepareVibe(cleanSnap, runDir string, bwrap bool) (vibeRun, error) {
	run := vibeRun{home: filepath.Join(runDir, "vibe-home"), exportDir: filepath.Join(runDir, "vibe-export")}
	absSnap, err := filepath.Abs(cleanSnap)
	if err != nil {
		return run, err
	}
	if run.snapshot, err = filepath.EvalSymlinks(absSnap); err != nil {
		return run, err
	}
	allowed := run.snapshot
	if bwrap {
		allowed = absSnap // the sandbox has a real directory at this path
	}
	cfg, err := toml.Marshal(vibeConfig{
		DefaultApprovalPolicy: "ask",
		OutsideWorkdir:        "deny",
		SkillPaths:            []string{},
		MCPServers:            []string{},
		EnabledTools:          []string{vibeReadTool},
		Tools: map[string]vibeToolConfig{vibeReadTool: {
			Permission:     "ask",
			OutsideWorkdir: "deny",
			Allowlist:      []string{"vibe-path:directory_recursive:" + allowed},
		}},
	})
	if err != nil {
		return run, err
	}
	for _, dir := range []string{run.home, run.exportDir} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			return run, err
		}
	}
	if err := writePrivateFile(filepath.Join(run.home, "config.toml"), cfg); err != nil {
		return run, err
	}
	return run, writePrivateFile(filepath.Join(run.home, "trusted_folders.toml"), []byte("trusted = []\nuntrusted = []\n"))
}

type vibeEvent struct {
	Type    string `json:"type"`
	Role    string `json:"role"`
	ID      string `json:"id"`
	Content any    `json:"content"`
	Outcome struct {
		Type string `json:"type"`
	} `json:"outcome"`
	Detail struct {
		Kind string `json:"kind"`
	} `json:"detail"`
	State struct {
		Status string         `json:"status"`
		Output jsontext.Value `json:"output"`
	} `json:"state"`
	ToolCallID any `json:"toolCallId"`
}

// readStream reads the events of `--output streaming`. The stream has no
// terminal event and no usage: finish takes both from the export.
func (v vibeRun) readStream(ctx context.Context, r io.Reader, limit int64, onProgress, _ func()) (out streamResult, err error) {
	seenFiles := make(map[contract.FileRead]struct{})
	seenCalls := make(map[string]struct{})
	_, err = eachNDJSONLine(ctx, r, limit, func(line []byte) error {
		var ev vibeEvent
		if err := json.Unmarshal(line, &ev); err != nil {
			return contract.NewRefusal(contract.RefusalReviewerMalformed, "CLI reviewer emitted invalid NDJSON event")
		}
		v.proof.observeVibe(ev)
		switch {
		case ev.Type == "reasoning":
		case ev.Type == "message" && ev.Role == "assistant":
			if s := extractContentText(ev.Content); ev.Outcome.Type != "discarded" && strings.TrimSpace(s) != "" {
				out.noteAssistantText(s)
				out.noteRejection(ev.Content)
			}
		case ev.Type == "effect":
			out.noteToolCall(ev.ID)
			recordToolCallInit(ev.ID, &out, seenCalls)
			if ev.Detail.Kind != "file_read" || ev.State.Status != "completed" {
				break
			}
			if entry, ok := v.fileRead(ev.State.Output); ok {
				if _, dup := seenFiles[entry]; !dup {
					seenFiles[entry] = struct{}{}
					out.filesRead = append(out.filesRead, entry)
				}
			}
		default: // the echo of the user prompt is no progress
			return nil
		}
		out.sawProgressEvnt = true
		if onProgress != nil {
			onProgress()
		}
		return nil
	})
	return out, err
}

type vibeReadOutput struct {
	Path    string `json:"filePath"`
	Start   int    `json:"startLine"`
	Lines   int    `json:"numLines"`
	Content string `json:"content"`
}

func parseVibeRead(raw jsontext.Value) (res vibeReadOutput, ok bool) {
	err := json.Unmarshal(raw, &res)
	return res, err == nil && res.Start >= 1 && res.Lines >= 1
}

// fileRead gives the path relative to the snapshot. A directory listing looks
// the same as a file in the stream, so the file system must decide.
func (v vibeRun) fileRead(raw jsontext.Value) (contract.FileRead, bool) {
	res, ok := parseVibeRead(raw)
	if !ok {
		return contract.FileRead{}, false
	}
	resolved, err := filepath.EvalSymlinks(res.Path)
	if err != nil {
		return contract.FileRead{}, false
	}
	rel, err := filepath.Rel(v.snapshot, resolved)
	if err != nil || !filepath.IsLocal(rel) {
		return contract.FileRead{}, false
	}
	if info, err := os.Stat(resolved); err != nil || !info.Mode().IsRegular() {
		return contract.FileRead{}, false
	}
	return contract.FileRead{Path: filepath.ToSlash(rel), StartLine: res.Start, EndLine: res.Start + res.Lines - 1}, true
}

type vibeExport struct {
	Outcome string `json:"outcome"`
	Error   struct {
		Message string `json:"message"`
	} `json:"error"`
	Usage struct {
		Input  int64 `json:"input_tokens"`
		Output int64 `json:"output_tokens"`
		Cached int64 `json:"cached_input_tokens"`
	} `json:"usage"`
}

// finish adds the usage and the outcome from the export. exitErr is nil when
// the process exited with status 0; finish leaves a plain failure to the caller.
func (v vibeRun) finish(out *streamResult, exitErr error, secrets []string) error {
	exp, err := readVibeExport(filepath.Join(v.exportDir, "export.json"))
	if err != nil {
		if exitErr != nil {
			return nil
		}
		return contract.NewRefusal(contract.RefusalReviewerMalformed, "CLI reviewer left no readable export.json")
	}
	// Vibe counts cached tokens as input too.
	out.usage.InputTokens = max(0, exp.Usage.Input-exp.Usage.Cached)
	out.usage.CacheReadTokens = exp.Usage.Cached
	out.usage.OutputTokens = exp.Usage.Output

	switch exp.Outcome {
	case "finished":
		if exitErr != nil {
			return nil
		}
		if out.takeAnswer(); strings.TrimSpace(out.finalText) == "" {
			return contract.NewRefusal(contract.RefusalReviewerNotStarted, "CLI reviewer exited without producing a verdict message")
		}
		return nil
	case "deadline":
		return contract.NewRefusal(contract.RefusalReviewerTimeout, "CLI reviewer reached its time limit")
	case "turn_limit":
		return contract.NewRefusal(contract.RefusalReviewerTimeout, "CLI reviewer reached max_turns")
	case "length":
		return contract.NewRefusal(contract.RefusalReviewerTruncated, "CLI reviewer answer was truncated")
	}
	code := contract.RefusalReviewerError
	if exitErr == nil && exp.Outcome != "infrastructure_failure" {
		code = contract.RefusalReviewerMalformed
	}
	return contract.NewRefusal(code, redactText(fmt.Sprintf("CLI reviewer ended with outcome %q: %s", exp.Outcome, exp.Error.Message), secrets))
}

func readVibeExport(path string) (exp vibeExport, err error) {
	info, err := os.Lstat(path)
	if err != nil {
		return exp, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxNDJSONLineBytes {
		return exp, errors.New("export is not a regular file of a permitted size")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return exp, err
	}
	return exp, json.Unmarshal(data, &exp)
}
