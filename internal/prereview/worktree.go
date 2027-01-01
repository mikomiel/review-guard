// Package prereview provides read-only local Git worktree inspection and an
// isolated optional secret-scan runner for pre-review workflows.
package prereview

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"

	"github.com/mikomiel/review-guard/internal/contract"
)

// DefaultMaxDiffBytes bounds unified diff output (2 MiB).
const DefaultMaxDiffBytes, maxMetaBytes int64 = 2 << 20, 256 << 10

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

type gitExitError struct {
	code   int
	stderr string
}

func (e *gitExitError) Error() string {
	return fmt.Sprintf("git exited with status %d", e.code)
}

func (w *boundedWriter) Write(p []byte) (int, error) {
	if !w.overflow {
		if rem := w.limit - int64(w.buf.Len()); int64(len(p)) > rem {
			w.buf.Write(p[:max(rem, 0)])
			w.overflow = true
			if w.onLimit != nil {
				w.onLimit()
			}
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

func isGitExit(err error, codes ...int) bool {
	if _, isRefusal := errors.AsType[*contract.RefusalError](err); isRefusal {
		return false
	}
	exitErr, ok := errors.AsType[*gitExitError](err)
	return ok && slices.Contains(codes, exitErr.code)
}

func runROGit(ctx context.Context, dir string, limit int64, args ...string) ([]byte, error) {
	runCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(runCtx, "git", append([]string{"--no-optional-locks", "-c", "core.fsmonitor=false", "-c", "core.hooksPath=" + os.DevNull, "-c", "core.attributesFile=" + os.DevNull, "-c", "diff.external=", "-c", "core.pager=cat", "-c", "core.sshCommand=false", "-c", "protocol.allow=never"}, args...)...)
	cmd.Dir, cmd.Stdin = dir, nil
	cmd.Env = append(minimalEnv(), "LC_MESSAGES=C", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_NO_REPLACE_OBJECTS=1", "GIT_GRAFT_FILE="+os.DevNull, "GIT_NO_LAZY_FETCH=1", "GIT_TERMINAL_PROMPT=0", "GIT_ATTR_NOSYSTEM=1", "GIT_ALLOW_PROTOCOL=")
	configureProc(cmd)
	out, stderr := &boundedWriter{limit: limit, onLimit: cancel}, &boundedWriter{limit: 1 << 10}
	cmd.Stdout, cmd.Stderr = out, stderr
	err := cmd.Run()
	switch {
	case out.overflow:
		return nil, contract.NewRefusal(contract.RefusalDiffTooLarge, fmt.Sprintf("git output exceeded %d bytes", limit))
	case err == nil:
		return out.buf.Bytes(), nil
	case ctx.Err() != nil:
		return nil, contract.WrapRefusal(contract.RefusalCancelled, "git inspection cancelled", ctx.Err())
	case runCtx.Err() != nil:
		return nil, contract.WrapRefusal(contract.RefusalCancelled, "git command timed out", runCtx.Err())
	}
	if exitErr, ok := errors.AsType[*exec.ExitError](err); ok {
		return nil, &gitExitError{code: exitErr.ExitCode(), stderr: stderr.buf.String()}
	}
	return nil, err
}

func splitSortedNUL(raw []byte) (out []string) {
	for part := range strings.SplitSeq(string(raw), "\x00") {
		if part != "" {
			out = append(out, part)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func neutralizeGitArgs(ctx context.Context, root string) ([]string, error) {
	emptyRaw, err := runROGit(ctx, root, maxMetaBytes, "hash-object", "-t", "tree", os.DevNull)
	if err != nil {
		return nil, err
	}
	// --attr-source is a top-level git(1) option (Git 2.40+), not a diff subcommand flag.
	safe := []string{"--attr-source=" + strings.TrimSpace(string(emptyRaw))}
	cfgRaw, err := runROGit(ctx, root, maxMetaBytes, "config", "--includes", "--null", "--name-only", "--get-regexp", `^(filter|diff)\..*\.(clean|smudge|process|required|command|textconv)$`)
	if err != nil && !isGitExit(err, 1) {
		return nil, err
	}
	for _, k := range splitSortedNUL(cfgRaw) {
		if lower := strings.ToLower(k); strings.HasSuffix(lower, ".required") {
			safe = append(safe, "-c", k+"=false")
		} else {
			safe = append(safe, "-c", k+"=")
			if idx := strings.LastIndexByte(k, '.'); strings.HasPrefix(lower, "filter.") && idx > 0 {
				safe = append(safe, "-c", k[:idx]+".required=false")
			}
		}
	}
	return safe, nil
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
		if ge, ok := errors.AsType[*gitExitError](err); ok && ge.code == 128 && strings.Contains(strings.ToLower(ge.stderr), "not a git repository") {
			return nil, contract.NewRefusal(contract.RefusalArgumentInvalid, "directory is not inside a git worktree")
		}
		return nil, err
	}
	rep := &WorktreeReport{RepoRoot: strings.TrimSpace(string(topRaw)), BaseRef: opts.BaseRef}
	if headRaw, err := runROGit(ctx, rep.RepoRoot, maxMetaBytes, "rev-parse", "--verify", "-q", "HEAD"); isGitExit(err, 1) {
		rep.UnbornHead = true
	} else if err != nil {
		return nil, err
	} else {
		rep.HeadSHA = strings.TrimSpace(string(headRaw))
	}
	targets := [][]string{{"HEAD"}}
	switch {
	case rep.UnbornHead && opts.BaseRef != "":
		return nil, contract.NewRefusal(contract.RefusalArgumentInvalid, "base_ref is not supported on an unborn HEAD")
	case rep.UnbornHead:
		targets = [][]string{{"--cached"}, nil}
	case opts.BaseRef != "":
		if _, err := runROGit(ctx, rep.RepoRoot, maxMetaBytes, "rev-parse", "--verify", "-q", opts.BaseRef+"^{commit}"); isGitExit(err, 1) {
			return nil, contract.NewRefusal(contract.RefusalArgumentInvalid, "base_ref does not resolve to a commit")
		} else if err != nil {
			return nil, err
		}
		mbRaw, err := runROGit(ctx, rep.RepoRoot, maxMetaBytes, "merge-base", opts.BaseRef, "HEAD")
		if isGitExit(err, 1) {
			return nil, contract.NewRefusal(contract.RefusalArgumentInvalid, "cannot compute merge-base for base_ref")
		} else if err != nil {
			return nil, err
		}
		targets = [][]string{{strings.TrimSpace(string(mbRaw))}}
	}
	safeArgs, err := neutralizeGitArgs(ctx, rep.RepoRoot)
	if err != nil {
		return nil, err
	}
	var outs [3][]byte
	for _, extra := range targets {
		lims := [3]int64{maxDiff - int64(len(outs[0])), maxMetaBytes, maxMetaBytes}
		for i, flag := range [][]string{nil, {"--stat"}, {"--no-renames", "--name-only", "-z"}} {
			args := append(slices.Clone(safeArgs), append(append([]string{"diff", "--no-ext-diff", "--no-textconv", "--no-color"}, flag...), extra...)...)
			b, err := runROGit(ctx, rep.RepoRoot, lims[i], args...)
			if err != nil {
				return nil, err
			}
			outs[i] = append(outs[i], b...)
		}
	}
	untrackedRaw, err := runROGit(ctx, rep.RepoRoot, maxMetaBytes, append(slices.Clone(safeArgs), "ls-files", "-z", "--others", "--exclude-standard")...)
	if err != nil {
		return nil, err
	}
	rep.DiffText, rep.DiffBytes, rep.DiffStat = string(outs[0]), int64(len(outs[0])), strings.TrimSpace(string(outs[1]))
	rep.ChangedPaths, rep.UntrackedPaths = splitSortedNUL(outs[2]), splitSortedNUL(untrackedRaw)
	return rep, nil
}
