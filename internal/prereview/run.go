package prereview

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/mikomiel/review-guard/internal/contract"
	"github.com/mikomiel/review-guard/internal/prompt"
	"github.com/mikomiel/review-guard/internal/reviewer"
	"github.com/mikomiel/review-guard/internal/routing"
	"github.com/mikomiel/review-guard/internal/verdict"
)

// Default limits for local pre-review runs.
const (
	DefaultMaxFocusBytes    = 2000
	DefaultMaxSnapshotFiles = 10_000
	DefaultMaxSnapshotBytes = 50 << 20
	maxListFilesBytes       = 4 << 20
)

var repoSlugRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*/[A-Za-z0-9._-]+$`)

// RunOptions configures Run for local, forge-free pre-review execution.
type RunOptions struct {
	Dir               string
	BaseRef           string
	AllowedRoots      []string
	Repository        string
	Focus             string
	Reviewer          string
	Profile           prompt.Profile
	Router            *routing.Router
	ReviewerBackend   reviewer.Reviewer
	SecretScanCmd     []string
	SecretScanTimeout time.Duration
	MaxDiffBytes      int64
	MaxFocusBytes     int
	MaxSnapshotFiles  int
	MaxSnapshotBytes  int64
	MaxTurns          int
	MaxTokens         int
	Effort            string
	Timeout           time.Duration
	TempBaseDir       string
}

// Result summarizes a local pre-review run without mutating the worktree.
type Result struct {
	Report           *WorktreeReport
	SecretScan       *SecretScanResult
	Verdict          *contract.Verdict
	Prompt           *contract.PromptInfo
	Tier             string
	TierReason       string
	Stage            string
	Stage1Reviewer   string
	Stage1Model      string
	Stage1Verdict    string
	ReviewerUsed     string
	ReviewerModel    string
	PrimaryReviewer  string
	PrimaryRefusal   contract.RefusalCode
	FallbackAttempts []contract.FallbackAttempt
	Usage            contract.Usage
	FilesRead        []contract.FileRead
}

// CheckAllowedRoot resolves symlinks and verifies dir is inside at least one
// configured root. It fails closed when allowedRoots is empty or dir escapes.
func CheckAllowedRoot(dir string, allowedRoots []string) (string, error) {
	if len(allowedRoots) == 0 {
		return "", contract.NewRefusal(contract.RefusalArgumentInvalid, "no pre-review allowed_roots configured")
	}
	if strings.TrimSpace(dir) == "" || strings.ContainsRune(dir, 0) {
		return "", contract.NewRefusal(contract.RefusalArgumentInvalid, "pre-review directory is invalid")
	}
	resolvedDir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return "", contract.WrapRefusal(contract.RefusalArgumentInvalid, "cannot resolve pre-review directory", err)
	}
	absDir, err := filepath.Abs(resolvedDir)
	if err != nil {
		return "", contract.WrapRefusal(contract.RefusalArgumentInvalid, "cannot normalize pre-review directory", err)
	}
	if info, err := os.Stat(absDir); err != nil || !info.IsDir() {
		return "", contract.NewRefusal(contract.RefusalArgumentInvalid, "pre-review path is not a directory")
	}
	for _, root := range allowedRoots {
		if root == "" || strings.TrimSpace(root) != root || !filepath.IsAbs(root) || strings.ContainsRune(root, 0) {
			continue
		}
		resolvedRoot, err := filepath.EvalSymlinks(root)
		if err != nil {
			continue
		}
		absRoot, err := filepath.Abs(resolvedRoot)
		if err != nil {
			continue
		}
		rel, err := filepath.Rel(absRoot, absDir)
		if err == nil && (rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))) {
			return absDir, nil
		}
	}
	return "", contract.NewRefusal(contract.RefusalArgumentInvalid, "directory is outside configured pre-review allowed_roots")
}

// Run inspects a local Git worktree, optionally runs secret scanning, stages a
// bounded read-only snapshot into a private temporary directory, and executes
// the configured router or reviewer backend without calling any forge.
func Run(ctx context.Context, opts RunOptions) (*Result, error) {
	if ctx == nil {
		return nil, contract.NewRefusal(contract.RefusalArgumentInvalid, "context is required")
	}
	if err := ctx.Err(); err != nil {
		return nil, contract.WrapRefusal(contract.RefusalCancelled, "pre-review cancelled", err)
	}
	maxFocus := opts.MaxFocusBytes
	if maxFocus <= 0 {
		maxFocus = DefaultMaxFocusBytes
	}
	if len(opts.Focus) > maxFocus {
		return nil, contract.NewRefusal(contract.RefusalArgumentInvalid, fmt.Sprintf("focus exceeds %d bytes", maxFocus))
	}
	if opts.Repository != "" && !validRepoSlug(opts.Repository) {
		return nil, contract.NewRefusal(contract.RefusalArgumentInvalid, "repository must be in OWNER/NAME form")
	}
	if opts.Router == nil && opts.ReviewerBackend == nil {
		return nil, contract.NewRefusal(contract.RefusalArgumentInvalid, "router or reviewer backend is required")
	}

	if _, err := CheckAllowedRoot(opts.Dir, opts.AllowedRoots); err != nil {
		return nil, err
	}
	rep, err := InspectWorktree(ctx, InspectOptions{Dir: opts.Dir, BaseRef: opts.BaseRef, MaxDiffBytes: opts.MaxDiffBytes})
	if err != nil {
		return nil, err
	}
	if _, err := CheckAllowedRoot(rep.RepoRoot, opts.AllowedRoots); err != nil {
		return nil, err
	}
	if len(rep.ChangedPaths) == 0 && len(rep.UntrackedPaths) == 0 && rep.DiffText == "" {
		return nil, contract.NewRefusal(contract.RefusalArgumentInvalid, "no local changes to review")
	}
	res := &Result{Report: rep}
	if len(opts.SecretScanCmd) > 0 {
		scan, err := RunSecretScan(ctx, SecretScanOptions{Dir: rep.RepoRoot, Command: opts.SecretScanCmd, Timeout: opts.SecretScanTimeout})
		res.SecretScan = scan
		if err != nil {
			if ref, ok := errors.AsType[*contract.RefusalError](err); ok && ref.Code == contract.RefusalCancelled {
				return res, err
			}
			if scan != nil && !scan.Passed {
				return res, contract.NewRefusal(contract.RefusalSecretScanFailed, scan.Summary)
			}
			return res, err
		}
		if !scan.Passed {
			return res, contract.NewRefusal(contract.RefusalSecretScanFailed, scan.Summary)
		}
	}

	snapDir, err := os.MkdirTemp(opts.TempBaseDir, "review-guard-prereview-*")
	if err != nil {
		return res, err
	}
	defer func() { _ = os.RemoveAll(snapDir) }()
	stagedModes, err := stageSnapshot(ctx, rep.RepoRoot, filepath.Join(snapDir, "repository"), opts.MaxSnapshotFiles, opts.MaxSnapshotBytes)
	if err != nil {
		return res, err
	}
	maxDiff := opts.MaxDiffBytes
	if maxDiff <= 0 {
		maxDiff = DefaultMaxDiffBytes
	}
	candidateDiffBytes, err := writeCandidateDiff(snapDir, rep.DiffText, rep.UntrackedPaths, stagedModes, maxDiff)
	if err != nil {
		return res, err
	}
	rep.DiffBytes = candidateDiffBytes

	allPaths := slices.Concat(rep.ChangedPaths, rep.UntrackedPaths)
	slices.Sort(allPaths)
	allPaths = slices.Compact(allPaths)
	prof, err := opts.Profile.Resolve()
	if err != nil {
		return res, err
	}
	addons := routing.SelectAddons(prof, opts.Repository, allPaths)
	res.Prompt = prof.Info(addons...)
	userPrompt, err := prompt.BuildPreReviewPrompt(prompt.PreReviewPromptOptions{
		Profile: prof, Addons: addons, BaseRef: rep.BaseRef, HeadSHA: rep.HeadSHA, UnbornHead: rep.UnbornHead,
		ChangedPaths: rep.ChangedPaths, UntrackedPaths: rep.UntrackedPaths, DiffStat: rep.DiffStat, DiffText: rep.DiffText,
		Focus: opts.Focus, HasRepositoryDir: true, RepositoryDir: "repository",
	})
	if err != nil {
		return res, err
	}

	if opts.Router != nil {
		rr, err := opts.Router.Run(ctx, routing.RunRequest{
			SnapshotDir: snapDir, UserPrompt: userPrompt, ChangedPaths: allPaths, DiffBytes: candidateDiffBytes,
			IsFork: false, OverrideReviewer: opts.Reviewer, MaxTurns: opts.MaxTurns, Effort: opts.Effort, MaxTokens: opts.MaxTokens,
		})
		if rr != nil {
			res.Verdict, res.Usage, res.FilesRead = rr.Verdict, rr.Usage, slices.Clone(rr.FilesRead)
			res.Tier, res.TierReason, res.Stage = string(rr.Tier), rr.TierReason, rr.Stage
			res.Stage1Reviewer, res.Stage1Model, res.Stage1Verdict = rr.Stage1Reviewer, rr.Stage1Model, rr.Stage1Verdict
			res.ReviewerUsed, res.ReviewerModel = rr.ReviewerUsed, rr.ReviewerModel
			res.PrimaryReviewer, res.PrimaryRefusal, res.FallbackAttempts = rr.PrimaryReviewer, rr.PrimaryRefusal, slices.Clone(rr.FallbackAttempts)
		}
		if err != nil {
			return res, err
		}
	} else {
		revRes, err := opts.ReviewerBackend.Review(ctx, reviewer.Request{
			SnapshotDir: snapDir, UserPrompt: userPrompt, MaxTurns: opts.MaxTurns,
			MaxTokens: opts.MaxTokens, Effort: opts.Effort, Timeout: opts.Timeout,
		})
		res.ReviewerModel, res.Usage, res.FilesRead = revRes.Model, revRes.Usage, slices.Clone(revRes.FilesRead)
		if err != nil {
			return res, err
		}
		parsed, err := parseReviewerVerdict(revRes)
		if err != nil {
			return res, err
		}
		res.Verdict = parsed
	}
	if res.Verdict == nil || res.Verdict.Verdict == contract.VerdictIncomplete {
		return res, contract.NewRefusal(contract.RefusalVerdictIncomplete, "pre-review verdict is incomplete")
	}
	return res, nil
}

func writeCandidateDiff(snapDir, diffText string, untrackedPaths []string, stagedModes map[string]fs.FileMode, maxDiffBytes int64) (int64, error) {
	if maxDiffBytes <= 0 {
		maxDiffBytes = DefaultMaxDiffBytes
	}
	var buf bytes.Buffer
	buf.WriteString(diffText)
	if int64(buf.Len()) > maxDiffBytes {
		return 0, contract.NewRefusal(contract.RefusalDiffTooLarge, fmt.Sprintf("candidate diff exceeded %d bytes", maxDiffBytes))
	}
	if len(untrackedPaths) > 0 {
		repoRoot, err := os.OpenRoot(filepath.Join(snapDir, "repository"))
		if err != nil {
			return 0, err
		}
		defer func() { _ = repoRoot.Close() }()
		for _, rel := range untrackedPaths {
			mode, ok := stagedModes[rel]
			if !ok {
				return 0, contract.NewRefusal(contract.RefusalArgumentInvalid, "untracked path cannot be staged for review: "+rel)
			}
			uf, err := repoRoot.Open(filepath.FromSlash(rel))
			if err != nil {
				return 0, err
			}
			rem := maxDiffBytes - int64(buf.Len())
			data, rerr := io.ReadAll(io.LimitReader(uf, rem+1))
			_ = uf.Close()
			if rerr != nil {
				return 0, rerr
			}
			if int64(len(data)) > rem {
				return 0, contract.NewRefusal(contract.RefusalDiffTooLarge, fmt.Sprintf("candidate diff exceeded %d bytes", maxDiffBytes))
			}
			if buf.Len() > 0 && buf.Bytes()[buf.Len()-1] != '\n' {
				buf.WriteByte('\n')
			}
			fileMode := "100644"
			if mode&0o111 != 0 {
				fileMode = "100755"
			}
			aPath, bPath := formatDiffPath("a/", rel), formatDiffPath("b/", rel)
			fmt.Fprintf(&buf, "diff --git %s %s\nnew file mode %s\n", aPath, bPath, fileMode)
			switch {
			case bytes.IndexByte(data, 0) >= 0:
				fmt.Fprintf(&buf, "Binary files /dev/null and %s differ\n", bPath)
			case len(data) > 0:
				hasTrailingNewline := data[len(data)-1] == '\n'
				lines := strings.Split(string(data), "\n")
				if hasTrailingNewline {
					lines = lines[:len(lines)-1]
				}
				fmt.Fprintf(&buf, "--- /dev/null\n+++ %s\n@@ -0,0 +1,%d @@\n", bPath, len(lines))
				for _, line := range lines {
					buf.WriteByte('+')
					buf.WriteString(line)
					buf.WriteByte('\n')
				}
				if !hasTrailingNewline {
					buf.WriteString("\\ No newline at end of file\n")
				}
			}
			if int64(buf.Len()) > maxDiffBytes {
				return 0, contract.NewRefusal(contract.RefusalDiffTooLarge, fmt.Sprintf("candidate diff exceeded %d bytes", maxDiffBytes))
			}
		}
	}
	root, err := os.OpenRoot(snapDir)
	if err != nil {
		return 0, err
	}
	defer func() { _ = root.Close() }()
	f, err := root.OpenFile("candidate.diff", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return 0, err
	}
	_, werr := f.Write(buf.Bytes())
	if cerr := f.Close(); werr != nil {
		return 0, werr
	} else if cerr != nil {
		return 0, cerr
	}
	return int64(buf.Len()), nil
}

func formatDiffPath(prefix, rel string) string {
	s := prefix + rel
	needsQuote := false
	for i := range len(s) {
		c := s[i]
		if c < 0x20 || c >= 0x7f || c == '"' || c == '\\' {
			needsQuote = true
			break
		}
	}
	if !needsQuote {
		return s
	}
	var b strings.Builder
	b.Grow(len(s) + 8)
	b.WriteByte('"')
	for i := range len(s) {
		switch c := s[i]; c {
		case '\\':
			b.WriteString(`\\`)
		case '"':
			b.WriteString(`\"`)
		case '\a':
			b.WriteString(`\a`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		case '\v':
			b.WriteString(`\v`)
		default:
			if c < 0x20 || c >= 0x7f {
				fmt.Fprintf(&b, `\%03o`, c)
			} else {
				b.WriteByte(c)
			}
		}
	}
	b.WriteByte('"')
	return b.String()
}

func validRepoSlug(repo string) bool {
	owner, name, ok := strings.Cut(repo, "/")
	return ok && owner != "." && owner != ".." && name != "." && name != ".." && repoSlugRe.MatchString(repo)
}

func validSnapshotRelPath(rel string) bool {
	if rel == "" || strings.HasPrefix(rel, "/") || strings.ContainsAny(rel, "\\\x00") || filepath.VolumeName(rel) != "" {
		return false
	}
	for seg := range strings.SplitSeq(rel, "/") {
		if seg == "" || seg == "." || seg == ".." || strings.EqualFold(seg, ".git") {
			return false
		}
	}
	return true
}

func stageSnapshot(ctx context.Context, repoRoot, dstDir string, maxFiles int, maxBytes int64) (map[string]fs.FileMode, error) {
	if maxFiles <= 0 {
		maxFiles = DefaultMaxSnapshotFiles
	}
	if maxBytes <= 0 {
		maxBytes = DefaultMaxSnapshotBytes
	}
	if err := os.Mkdir(dstDir, 0o700); err != nil {
		return nil, err
	}
	safeArgs, err := neutralizeGitArgs(ctx, repoRoot)
	if err != nil {
		return nil, err
	}
	listRaw, err := runROGit(ctx, repoRoot, maxListFilesBytes, append(slices.Clone(safeArgs), "ls-files", "-z", "--cached", "--others", "--exclude-standard")...)
	if err != nil {
		return nil, err
	}
	srcRoot, err := os.OpenRoot(repoRoot)
	if err != nil {
		return nil, err
	}
	defer func() { _ = srcRoot.Close() }()
	dstRoot, err := os.OpenRoot(dstDir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = dstRoot.Close() }()

	stagedModes := make(map[string]fs.FileMode)
	var files int
	var totalBytes int64
	for _, rel := range splitSortedNUL(listRaw) {
		if err := ctx.Err(); err != nil {
			return nil, contract.WrapRefusal(contract.RefusalCancelled, "snapshot staging cancelled", err)
		}
		if !validSnapshotRelPath(rel) {
			return nil, contract.NewRefusal(contract.RefusalArgumentInvalid, fmt.Sprintf("unsafe path in worktree listing: %q", rel))
		}
		n, mode, copied, err := copySnapshotFile(srcRoot, dstRoot, rel, maxBytes-totalBytes, files >= maxFiles)
		if err != nil {
			return nil, err
		}
		if copied {
			files++
			totalBytes += n
			stagedModes[rel] = mode
		}
	}
	return stagedModes, nil
}

func copySnapshotFile(srcRoot, dstRoot *os.Root, rel string, remaining int64, fileLimitHit bool) (int64, fs.FileMode, bool, error) {
	fsPath := filepath.FromSlash(rel)
	if dir := filepath.Dir(fsPath); dir != "." && dir != "" {
		cur := ""
		for seg := range strings.SplitSeq(dir, string(filepath.Separator)) {
			if seg == "" || seg == "." {
				continue
			}
			if cur == "" {
				cur = seg
			} else {
				cur = filepath.Join(cur, seg)
			}
			pinfo, err := srcRoot.Lstat(cur)
			if errors.Is(err, fs.ErrNotExist) || (err == nil && (pinfo.Mode()&os.ModeSymlink != 0 || !pinfo.IsDir())) {
				return 0, 0, false, nil
			}
			if err != nil {
				return 0, 0, false, err
			}
		}
	}
	info, err := srcRoot.Lstat(fsPath)
	if errors.Is(err, fs.ErrNotExist) || (err == nil && !info.Mode().IsRegular()) {
		return 0, 0, false, nil
	}
	if err != nil {
		return 0, 0, false, err
	}
	src, err := srcRoot.Open(fsPath)
	if errors.Is(err, fs.ErrNotExist) {
		return 0, 0, false, nil
	}
	if err != nil {
		return 0, 0, false, err
	}
	defer func() { _ = src.Close() }()
	finfo, err := src.Stat()
	if err != nil {
		return 0, 0, false, err
	}
	if !finfo.Mode().IsRegular() {
		return 0, 0, false, nil
	}
	if err := rejectMultipleHardLinks(src, finfo, rel); err != nil {
		return 0, 0, false, err
	}
	if fileLimitHit {
		return 0, 0, false, contract.NewRefusal(contract.RefusalDiffTooLarge, "worktree snapshot exceeds maximum file count")
	}
	if finfo.Size() > remaining {
		return 0, 0, false, contract.NewRefusal(contract.RefusalDiffTooLarge, "worktree snapshot exceeds maximum byte size")
	}
	if err := mkdirAllRoot(dstRoot, filepath.Dir(fsPath)); err != nil {
		return 0, 0, false, err
	}
	dst, err := dstRoot.OpenFile(fsPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return 0, 0, false, err
	}
	n, copyErr := io.Copy(dst, io.LimitReader(src, remaining+1))
	closeErr := dst.Close()
	if copyErr != nil {
		return 0, 0, false, copyErr
	}
	if n > remaining {
		return 0, 0, false, contract.NewRefusal(contract.RefusalDiffTooLarge, "worktree snapshot exceeds maximum byte size")
	}
	if closeErr != nil {
		return 0, 0, false, closeErr
	}
	return n, finfo.Mode(), true, nil
}

func mkdirAllRoot(root *os.Root, dir string) error {
	clean := filepath.Clean(dir)
	if clean == "." || clean == "" {
		return nil
	}
	cur := ""
	for seg := range strings.SplitSeq(clean, string(filepath.Separator)) {
		if seg == "" || seg == "." {
			continue
		}
		if cur == "" {
			cur = seg
		} else {
			cur = filepath.Join(cur, seg)
		}
		if err := root.Mkdir(cur, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
			return err
		}
	}
	return nil
}

func parseReviewerVerdict(res reviewer.Result) (*contract.Verdict, error) {
	raw := []byte(res.RawOutput)
	if strings.TrimSpace(res.RawOutput) == "" {
		data, err := contract.MarshalDeterministicJSON(res.Verdict)
		if err != nil {
			return nil, contract.WrapRefusal(contract.RefusalVerdictInvalid, "marshal structured verdict", err)
		}
		raw = data
	}
	parsed, err := verdict.ParseAndValidate(raw)
	if err != nil {
		return nil, err
	}
	if res.FilesRead != nil {
		parsed.FilesRead = slices.Clone(res.FilesRead)
	}
	return parsed, nil
}
