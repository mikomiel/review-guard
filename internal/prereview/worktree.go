// Package prereview provides read-only local Git worktree inspection and an
// isolated optional secret-scan runner for pre-review workflows.
package prereview

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"

	"github.com/mikomiel/review-guard/internal/contract"
)

// DefaultMaxDiffBytes bounds unified diff output (2 MiB).
const (
	DefaultMaxDiffBytes int64 = 2 << 20
	maxMetaBytes        int64 = 256 << 10
)

var allowedEnvKeys = map[string]bool{"PATH": true, "HOME": true, "TMPDIR": true, "TMP": true, "TEMP": true, "SYSTEMROOT": true, "WINDIR": true, "LANG": true, "LC_ALL": true}

// InspectOptions configures InspectWorktree.
type InspectOptions struct {
	Dir, BaseRef string
	MaxDiffBytes int64
}

// WorktreeReport summarizes read-only changes in a local Git worktree.
type WorktreeReport struct {
	RepoRoot, HeadSHA, BaseRef   string
	UnbornHead                   bool
	ChangedPaths, UntrackedPaths []string
	DiffStat, DiffText           string
	DiffBytes                    int64
}

type boundedWriter struct {
	buf      bytes.Buffer
	limit    int64
	overflow bool
	onLimit  func()
}

func (w *boundedWriter) Write(p []byte) (int, error) {
	if !w.overflow {
		if rem := w.limit - int64(w.buf.Len()); int64(len(p)) > rem {
			w.buf.Write(p[:max(rem, 0)])
			w.overflow = true
			w.onLimit()
		} else {
			w.buf.Write(p)
		}
	}
	return len(p), nil
}

func minimalEnv() (out []string) {
	for _, entry := range os.Environ() {
		if k, _, ok := strings.Cut(entry, "="); ok && allowedEnvKeys[strings.ToUpper(k)] {
			out = append(out, entry)
		}
	}
	return out
}

func hasBadTokenChars(s string) bool {
	for i := range len(s) {
		if s[i] <= 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func runROGit(ctx context.Context, dir string, limit int64, args ...string) ([]byte, error) {
	runCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(runCtx, "git", append([]string{"--no-optional-locks", "-c", "core.fsmonitor=false", "-c", "core.hooksPath=" + os.DevNull}, args...)...)
	cmd.Dir, cmd.Stdin, cmd.Stderr = dir, nil, io.Discard
	cmd.Env = append(minimalEnv(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_NO_REPLACE_OBJECTS=1", "GIT_GRAFT_FILE="+os.DevNull, "GIT_NO_LAZY_FETCH=1", "GIT_TERMINAL_PROMPT=0", "GIT_ATTR_NOSYSTEM=1", "GIT_ALLOW_PROTOCOL=")
	configureProc(cmd)
	out := &boundedWriter{limit: limit, onLimit: cancel}
	cmd.Stdout = out
	err := cmd.Run()
	switch {
	case out.overflow:
		return nil, contract.NewRefusal(contract.RefusalDiffTooLarge, fmt.Sprintf("git output exceeded %d bytes", limit))
	case err == nil:
		return out.buf.Bytes(), nil
	case ctx.Err() != nil:
		return nil, contract.WrapRefusal(contract.RefusalCancelled, "git inspection cancelled", ctx.Err())
	}
	return nil, err
}

func splitSortedLines(raw []byte) (out []string) {
	for line := range strings.SplitSeq(string(raw), "\n") {
		if s := strings.TrimSuffix(line, "\r"); s != "" {
			out = append(out, s)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// InspectWorktree gathers diff, stat, changed, and untracked paths without
// modifying the repository. On unborn HEAD, BaseRef is refused and staged plus
// unstaged diffs are combined.
func InspectWorktree(ctx context.Context, opts InspectOptions) (*WorktreeReport, error) {
	if ctx == nil {
		return nil, contract.NewRefusal(contract.RefusalArgumentInvalid, "context is required")
	}
	if err := ctx.Err(); err != nil {
		return nil, contract.WrapRefusal(contract.RefusalCancelled, "worktree inspection cancelled", err)
	}
	if info, err := os.Stat(opts.Dir); strings.TrimSpace(opts.Dir) == "" || err != nil || !info.IsDir() {
		return nil, contract.NewRefusal(contract.RefusalArgumentInvalid, "worktree directory does not exist or is not a directory")
	}
	if opts.BaseRef != "" && (strings.HasPrefix(opts.BaseRef, "-") || hasBadTokenChars(opts.BaseRef)) {
		return nil, contract.NewRefusal(contract.RefusalArgumentInvalid, "invalid base_ref")
	}
	maxDiff := opts.MaxDiffBytes
	if maxDiff <= 0 {
		maxDiff = DefaultMaxDiffBytes
	}
	topRaw, err := runROGit(ctx, opts.Dir, maxMetaBytes, "rev-parse", "--show-toplevel")
	if err != nil {
		return nil, contract.NewRefusal(contract.RefusalArgumentInvalid, "directory is not inside a git worktree")
	}
	rep := &WorktreeReport{RepoRoot: strings.TrimSpace(string(topRaw)), BaseRef: opts.BaseRef}
	headRaw, err := runROGit(ctx, rep.RepoRoot, maxMetaBytes, "rev-parse", "--verify", "-q", "HEAD")
	rep.UnbornHead, rep.HeadSHA = err != nil, strings.TrimSpace(string(headRaw))
	targets := [][]string{{"HEAD"}}
	switch {
	case rep.UnbornHead && opts.BaseRef != "":
		return nil, contract.NewRefusal(contract.RefusalArgumentInvalid, "base_ref is not supported on an unborn HEAD")
	case rep.UnbornHead:
		targets = [][]string{{"--cached"}, nil}
	case opts.BaseRef != "":
		if _, err := runROGit(ctx, rep.RepoRoot, maxMetaBytes, "rev-parse", "--verify", "-q", opts.BaseRef+"^{commit}"); err != nil {
			return nil, contract.NewRefusal(contract.RefusalArgumentInvalid, "base_ref does not resolve to a commit")
		}
		mbRaw, err := runROGit(ctx, rep.RepoRoot, maxMetaBytes, "merge-base", opts.BaseRef, "HEAD")
		if err != nil {
			return nil, contract.NewRefusal(contract.RefusalArgumentInvalid, "cannot compute merge-base for base_ref")
		}
		targets = [][]string{{strings.TrimSpace(string(mbRaw))}}
	}
	var outs [3][]byte
	for _, extra := range targets {
		lims := [3]int64{maxDiff - int64(len(outs[0])), maxMetaBytes, maxMetaBytes}
		for i, flag := range [][]string{nil, {"--stat"}, {"--name-only"}} {
			args := append(append([]string{"diff", "--no-ext-diff", "--no-textconv", "--no-color"}, flag...), extra...)
			b, err := runROGit(ctx, rep.RepoRoot, lims[i], args...)
			if err != nil {
				return nil, err
			}
			outs[i] = append(outs[i], b...)
		}
	}
	untrackedRaw, err := runROGit(ctx, rep.RepoRoot, maxMetaBytes, "ls-files", "--others", "--exclude-standard")
	if err != nil {
		return nil, err
	}
	rep.DiffText, rep.DiffBytes, rep.DiffStat = string(outs[0]), int64(len(outs[0])), strings.TrimSpace(string(outs[1]))
	rep.ChangedPaths, rep.UntrackedPaths = splitSortedLines(outs[2]), splitSortedLines(untrackedRaw)
	return rep, nil
}
