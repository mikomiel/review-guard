package main

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/mikomiel/review-guard/internal/buildinfo"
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
			wantStdoutHas: "Usage: review-guard [options] [command]",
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
