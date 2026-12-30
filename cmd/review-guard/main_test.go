package main

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mikomiel/review-guard/internal/buildinfo"
	"github.com/mikomiel/review-guard/internal/config"
)

type failingWriter struct {
	err error
}

func (f failingWriter) Write([]byte) (int, error) {
	return 0, f.err
}

func TestRun(t *testing.T) {
	t.Parallel()

	wantVersionLine := `{"name":"review-guard","version":"` + buildinfo.Version() + "\"}\n"

	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()

	tests := []struct {
		name           string
		ctx            context.Context
		args           []string
		wantCode       int
		wantStdout     string
		wantStdoutHas  string
		wantStderr     string
		wantStderrHas  string
		failStdoutWith error
	}{
		{
			name:       "double-dash version",
			args:       []string{"--version"},
			wantCode:   0,
			wantStdout: wantVersionLine,
		},
		{
			name:       "single-dash version",
			args:       []string{"-version"},
			wantCode:   0,
			wantStdout: wantVersionLine,
		},
		{
			name:       "version subcommand",
			args:       []string{"version"},
			wantCode:   0,
			wantStdout: wantVersionLine,
		},
		{
			name:          "short help flag",
			args:          []string{"-h"},
			wantCode:      0,
			wantStdoutHas: "config init",
		},
		{
			name:          "long help flag",
			args:          []string{"--help"},
			wantCode:      0,
			wantStdoutHas: "Usage: review-guard [options] [command]",
		},
		{
			name:          "no arguments prints usage to stderr",
			args:          nil,
			wantCode:      2,
			wantStderrHas: "Usage: review-guard [options] [command]",
		},
		{
			name:          "version=false with no command prints usage to stderr",
			args:          []string{"--version=false"},
			wantCode:      2,
			wantStderrHas: "Usage: review-guard [options] [command]",
		},
		{
			name:          "unknown flag",
			args:          []string{"--unknown"},
			wantCode:      2,
			wantStderrHas: "flag provided but not defined",
		},
		{
			name:          "unknown command",
			args:          []string{"bogus"},
			wantCode:      2,
			wantStderrHas: `unknown command "bogus"`,
		},
		{
			name:          "unexpected extra argument with --version",
			args:          []string{"--version", "extra"},
			wantCode:      2,
			wantStderrHas: "unexpected arguments with --version",
		},
		{
			name:          "unexpected extra argument with version subcommand",
			args:          []string{"version", "extra"},
			wantCode:      2,
			wantStderrHas: "unexpected arguments for version",
		},
		{
			name:          "config without subcommand",
			args:          []string{"config"},
			wantCode:      2,
			wantStderrHas: "Usage: review-guard config <subcommand>",
		},
		{
			name:          "config help",
			args:          []string{"config", "--help"},
			wantCode:      0,
			wantStdoutHas: "Usage: review-guard config <subcommand>",
		},
		{
			name:          "config unknown subcommand",
			args:          []string{"config", "bogus"},
			wantCode:      2,
			wantStderrHas: `unknown config subcommand "bogus"`,
		},
		{
			name:          "config init help",
			args:          []string{"config", "init", "--help"},
			wantCode:      0,
			wantStdoutHas: "Usage: review-guard config init",
		},
		{
			name:          "config init extra positional argument",
			args:          []string{"config", "init", "extra"},
			wantCode:      2,
			wantStderrHas: "unexpected arguments for config init",
		},
		{
			name:          "config init empty output flag",
			args:          []string{"config", "init", "--output", ""},
			wantCode:      2,
			wantStderrHas: "--output must not be empty",
		},
		{
			name:       "config init to stdout minimal",
			args:       []string{"config", "init", "--output", "-"},
			wantCode:   0,
			wantStdout: config.StarterTOML(false),
		},
		{
			name:       "config init to stdout tiered",
			args:       []string{"config", "init", "--output", "-", "--tiered"},
			wantCode:   0,
			wantStdout: config.StarterTOML(true),
		},
		{
			name:           "config init stdout write error",
			args:           []string{"config", "init", "--output", "-"},
			failStdoutWith: errors.New("broken pipe"),
			wantCode:       1,
			wantStderrHas:  "write starter config: broken pipe",
		},
		{
			name:          "canceled context",
			ctx:           canceledCtx,
			args:          []string{"--version"},
			wantCode:      1,
			wantStderrHas: "context canceled",
		},
		{
			name:           "stdout write error on version",
			args:           []string{"--version"},
			failStdoutWith: errors.New("broken pipe"),
			wantCode:       1,
			wantStderrHas:  "write json output: broken pipe",
		},
		{
			name:           "stdout write error on help",
			args:           []string{"--help"},
			failStdoutWith: errors.New("broken pipe"),
			wantCode:       1,
			wantStderrHas:  "write usage: broken pipe",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx := tc.ctx
			if ctx == nil {
				ctx = context.Background()
			}
			var stdoutBuf, stderrBuf bytes.Buffer
			var stdout = &stdoutBuf
			code := 0
			if tc.failStdoutWith != nil {
				code = run(ctx, tc.args, failingWriter{err: tc.failStdoutWith}, &stderrBuf)
			} else {
				code = run(ctx, tc.args, stdout, &stderrBuf)
			}

			if code != tc.wantCode {
				t.Fatalf("exit code = %d, want %d (stdout=%q stderr=%q)", code, tc.wantCode, stdoutBuf.String(), stderrBuf.String())
			}
			if tc.failStdoutWith == nil {
				gotOut := stdoutBuf.String()
				if tc.wantStdout != "" && gotOut != tc.wantStdout {
					t.Fatalf("stdout = %q, want %q", gotOut, tc.wantStdout)
				}
				if tc.wantStdout == "" && tc.wantStdoutHas == "" && gotOut != "" {
					t.Fatalf("unexpected stdout = %q", gotOut)
				}
				if tc.wantStdoutHas != "" && !strings.Contains(gotOut, tc.wantStdoutHas) {
					t.Fatalf("stdout = %q, want substring %q", gotOut, tc.wantStdoutHas)
				}
			}
			gotErr := stderrBuf.String()
			if tc.wantStderr != "" && gotErr != tc.wantStderr {
				t.Fatalf("stderr = %q, want %q", gotErr, tc.wantStderr)
			}
			if tc.wantStderr == "" && tc.wantStderrHas == "" && gotErr != "" {
				t.Fatalf("unexpected stderr = %q", gotErr)
			}
			if tc.wantStderrHas != "" && !strings.Contains(gotErr, tc.wantStderrHas) {
				t.Fatalf("stderr = %q, want substring %q", gotErr, tc.wantStderrHas)
			}
		})
	}
}

func TestConfigInitFiles(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	minPath := filepath.Join(dir, "review-guard.toml")
	tieredPath := filepath.Join(dir, "tiered.toml")

	// Initial minimal write succeeds and emits deterministic JSON confirmation.
	var stdout, stderr bytes.Buffer
	code := run(context.Background(), []string{"config", "init", "--output", minPath}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("minimal init exit = %d, stderr = %q", code, stderr.String())
	}
	wantJSONBytes, err := json.Marshal(configInitOutput{OK: true, Path: minPath, Tiered: false}, json.Deterministic(true))
	if err != nil {
		t.Fatalf("marshal expected JSON: %v", err)
	}
	if got := stdout.String(); got != string(wantJSONBytes)+"\n" {
		t.Fatalf("stdout = %q, want %q", got, string(wantJSONBytes)+"\n")
	}
	gotContent, err := os.ReadFile(minPath)
	if err != nil {
		t.Fatalf("read minPath: %v", err)
	}
	if string(gotContent) != config.StarterTOML(false) {
		t.Fatalf("minPath content mismatch")
	}
	assertNoInitTempFiles(t, dir)

	// Refuses overwriting existing file when --force is omitted.
	stdout.Reset()
	stderr.Reset()
	sentinel := "# keep me\n"
	if err := os.WriteFile(minPath, []byte(sentinel), 0o644); err != nil {
		t.Fatalf("seed sentinel: %v", err)
	}
	code = run(context.Background(), []string{"config", "init", "--output", minPath}, &stdout, &stderr)
	if code != 2 {
		t.Fatalf("existing file init exit = %d, want 2 (stderr=%q)", code, stderr.String())
	}
	if stdout.Len() != 0 {
		t.Fatalf("unexpected stdout on refusal: %q", stdout.String())
	}
	if !strings.Contains(stderr.String(), "refuse to overwrite") {
		t.Fatalf("stderr = %q, want overwrite refusal", stderr.String())
	}
	afterRefusal, err := os.ReadFile(minPath)
	if err != nil {
		t.Fatalf("read after refusal: %v", err)
	}
	if string(afterRefusal) != sentinel {
		t.Fatalf("file was modified on refusal: %q", string(afterRefusal))
	}
	assertNoInitTempFiles(t, dir)

	// Overwrites with --force and writes tiered content.
	stdout.Reset()
	stderr.Reset()
	code = run(context.Background(), []string{"config", "init", "--output", minPath, "--tiered", "--force"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("force tiered init exit = %d, stderr = %q", code, stderr.String())
	}
	afterForce, err := os.ReadFile(minPath)
	if err != nil {
		t.Fatalf("read after force: %v", err)
	}
	if string(afterForce) != config.StarterTOML(true) {
		t.Fatalf("minPath after --force --tiered mismatch")
	}
	assertNoInitTempFiles(t, dir)

	// Failing atomic rename (target is a directory) returns exit 1 and cleans up temp file.
	subDir := filepath.Join(dir, "existing-dir")
	if err := os.Mkdir(subDir, 0o700); err != nil {
		t.Fatalf("mkdir subDir: %v", err)
	}
	stdout.Reset()
	stderr.Reset()
	code = run(context.Background(), []string{"config", "init", "--output", subDir, "--force"}, &stdout, &stderr)
	if code != 1 {
		t.Fatalf("force overwrite dir exit = %d, want 1 (stderr=%q)", code, stderr.String())
	}
	assertNoInitTempFiles(t, dir)

	// Dedicated tiered path succeeds.
	stdout.Reset()
	stderr.Reset()
	code = run(context.Background(), []string{"config", "init", "--output", tieredPath, "--tiered"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("tiered init exit = %d, stderr = %q", code, stderr.String())
	}
	var parsed configInitOutput
	if err := json.Unmarshal(stdout.Bytes(), &parsed); err != nil {
		t.Fatalf("unmarshal stdout JSON: %v", err)
	}
	if !parsed.OK || parsed.Path != tieredPath || !parsed.Tiered {
		t.Fatalf("parsed JSON = %+v", parsed)
	}
	assertNoInitTempFiles(t, dir)
}

func assertNoInitTempFiles(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("readdir %q: %v", dir, err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".review-guard-init-") {
			t.Fatalf("leftover temp file found: %q", entry.Name())
		}
	}
}
