package forgejo

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/mikomiel/review-guard/internal/contract"
	"github.com/mikomiel/review-guard/internal/forge"
	"github.com/mikomiel/review-guard/internal/gitproof"
	"github.com/mikomiel/review-guard/internal/routing"
	"github.com/mikomiel/review-guard/internal/verdict"
)

const (
	maxGitStdoutBytes  = 32 << 20
	maxGitStderrBytes  = 64 << 10
	diffPathBatchSize  = 200
	localTarWrapperDir = "snapshot"
)

var (
	errCommitObjectMissing = errors.New("bare repository commit object missing")
	allowedBaseGitEnv      = map[string]bool{
		"PATH":          true,
		"SYSTEMROOT":    true,
		"WINDIR":        true,
		"COMSPEC":       true,
		"PATHEXT":       true,
		"TMP":           true,
		"TEMP":          true,
		"TMPDIR":        true,
		"LANG":          true,
		"LC_ALL":        true,
		"LC_CTYPE":      true,
		"SSL_CERT_FILE": true,
		"SSL_CERT_DIR":  true,
	}
	allowedGitEnv = map[string]bool{
		"GIT_SSL_CAINFO": true,
		"GIT_SSL_CAPATH": true,
	}
)

// SnapshotOptions configures local bare-repository snapshot materialization.
type SnapshotOptions struct {
	Repository   string
	BaseSHA      string
	HeadSHA      string
	MaxDiffBytes int64
	MaxFiles     int
	MaxBytes     int64
	TempBaseDir  string
}

// MaterializedSnapshot holds an isolated 0700 temporary directory populated
// from a local bare repository with private_path_globs excluded before diffing,
// classification, or tree exposure.
type MaterializedSnapshot struct {
	Dir                  string
	RepositoryDir        string
	Compare              *forge.CompareResult
	FilteredChangedPaths []string
	SkippedPaths         []string
}

// Cleanup removes the isolated temporary snapshot directory.
func (s *MaterializedSnapshot) Cleanup() error {
	if s == nil || s.Dir == "" {
		return nil
	}
	return os.RemoveAll(s.Dir)
}

// CleanRefreshRequest supplies inputs for CheckCleanRefresh.
type CleanRefreshRequest struct {
	Repository        string
	ReviewedBase      string
	ReviewedHead      string
	BaseSHA           string
	HeadSHA           string
	Reviews           []forge.ReviewRecord
	EditedReviewIDs   map[int64]string
	BaseBranchChanged bool
	EvidenceVerified  bool
}

// HasExternalChangeRequest delegates non-delegated change-request veto checks
// directly to internal/gitproof.
func HasExternalChangeRequest(reviews []forge.ReviewRecord, reviewerIdentity string) (bool, string) {
	return gitproof.HasExternalChangeRequest(toGitProofReviews(reviews, nil), reviewerIdentity)
}

// CheckCleanRefresh evaluates review eligibility and clean-refresh DAG/diff-tree
// proof against the read-only local bare repository using internal/gitproof.
func (c *Client) CheckCleanRefresh(ctx context.Context, req CleanRefreshRequest) (contract.CleanRefreshResult, error) {
	if c.localBareRepoRoot == "" {
		return contract.CleanRefreshResult{}, contract.NewRefusal(contract.RefusalConfigInvalid, "CheckCleanRefresh requires local_bare_repo_root")
	}
	if !req.EvidenceVerified {
		return contract.CleanRefreshResult{
			Approved:     false,
			Reason:       "review edit and base-ref change evidence is unavailable",
			ReviewedBase: strings.ToLower(req.ReviewedBase),
			ReviewedHead: strings.ToLower(req.ReviewedHead),
		}, nil
	}
	if !commitSHARe.MatchString(req.ReviewedBase) ||
		!commitSHARe.MatchString(req.ReviewedHead) ||
		!commitSHARe.MatchString(req.BaseSHA) ||
		!commitSHARe.MatchString(req.HeadSHA) {
		return contract.CleanRefreshResult{
			Approved:     false,
			Reason:       "clean refresh requires full commit SHAs",
			ReviewedBase: strings.ToLower(req.ReviewedBase),
			ReviewedHead: strings.ToLower(req.ReviewedHead),
		}, nil
	}
	reviewedBase := strings.ToLower(req.ReviewedBase)
	reviewedHead := strings.ToLower(req.ReviewedHead)
	for _, r := range req.Reviews {
		if c.redactor.containsSecretFold(r.Author) || c.redactor.containsSecretFold(r.State) {
			return contract.CleanRefreshResult{
				Approved:     false,
				Reason:       "review history contains unsafe field value",
				ReviewedBase: reviewedBase,
				ReviewedHead: reviewedHead,
			}, nil
		}
	}
	bareDir, err := c.resolveBareRepo(ctx, req.Repository)
	if err != nil {
		return contract.CleanRefreshResult{}, err
	}
	elig := gitproof.CheckRefreshEligibility(gitproof.EligibilityRequest{
		Reviews:           toGitProofReviews(req.Reviews, req.EditedReviewIDs),
		ReviewerIdentity:  c.identity,
		ReviewedBase:      reviewedBase,
		ReviewedHead:      reviewedHead,
		BaseBranchChanged: req.BaseBranchChanged,
	})
	if !elig.Approved {
		if elig.Reason != "" {
			elig.Reason = c.redactor.sanitize(elig.Reason)
		}
		return elig, nil
	}
	var matched *forge.ReviewRecord
	for i := range req.Reviews {
		if strconv.FormatInt(req.Reviews[i].ID, 10) == elig.ReviewID {
			matched = &req.Reviews[i]
			break
		}
	}
	if matched == nil {
		return contract.CleanRefreshResult{
			Approved:     false,
			Reason:       "selected approval review not found",
			ReviewID:     elig.ReviewID,
			ReviewedBase: reviewedBase,
			ReviewedHead: reviewedHead,
		}, nil
	}
	if matched.CommitID == "" || !strings.EqualFold(matched.CommitID, reviewedHead) {
		return contract.CleanRefreshResult{
			Approved:     false,
			Reason:       "selected approval commit_id does not match reviewed head",
			ReviewID:     elig.ReviewID,
			ReviewedBase: reviewedBase,
			ReviewedHead: reviewedHead,
		}, nil
	}
	recBase, recHead, ok := verdict.ExtractRecordedChange(matched.Body)
	if !ok || !strings.EqualFold(recBase, reviewedBase) || !strings.EqualFold(recHead, reviewedHead) {
		return contract.CleanRefreshResult{
			Approved:     false,
			Reason:       "selected approval body markers do not match reviewed base and head",
			ReviewID:     elig.ReviewID,
			ReviewedBase: reviewedBase,
			ReviewedHead: reviewedHead,
		}, nil
	}
	proof := gitproof.IsCleanRefresh(
		ctx,
		bareDir,
		reviewedBase,
		reviewedHead,
		strings.ToLower(req.BaseSHA),
		strings.ToLower(req.HeadSHA),
	)
	if proof.ReviewID == "" {
		proof.ReviewID = elig.ReviewID
	}
	if proof.Reason != "" {
		proof.Reason = c.redactor.sanitize(proof.Reason)
	}
	return proof, nil
}

func toGitProofReviews(reviews []forge.ReviewRecord, edited map[int64]string) []gitproof.ReviewInfo {
	out := make([]gitproof.ReviewInfo, 0, len(reviews))
	for _, r := range reviews {
		out = append(out, gitproof.ReviewInfo{
			ID:           r.ID,
			Author:       r.Author,
			State:        r.State,
			SubmittedAt:  r.SubmittedAt,
			Body:         r.Body,
			LastEditedAt: edited[r.ID],
		})
	}
	return out
}

// MaterializeSnapshot materializes headSHA from the configured read-only local
// bare repository into an isolated 0700 temp directory via os.Root, excluding
// private_path_globs before diffing, classifying, or writing repository files.
func (c *Client) MaterializeSnapshot(ctx context.Context, opts SnapshotOptions) (_ *MaterializedSnapshot, retErr error) {
	if c.localBareRepoRoot == "" {
		return nil, contract.NewRefusal(contract.RefusalConfigInvalid, "MaterializeSnapshot requires local_bare_repo_root")
	}
	if !commitSHARe.MatchString(opts.BaseSHA) || !commitSHARe.MatchString(opts.HeadSHA) {
		return nil, contract.NewRefusal(contract.RefusalRefInvalid, "base and head must be full commit SHAs")
	}
	baseSHA := strings.ToLower(opts.BaseSHA)
	headSHA := strings.ToLower(opts.HeadSHA)
	bareDir, err := c.resolveBareRepo(ctx, opts.Repository)
	if err != nil {
		return nil, err
	}

	maxDiff := opts.MaxDiffBytes
	if maxDiff <= 0 {
		maxDiff = c.maxDiffBytes
	}
	maxFiles := opts.MaxFiles
	if maxFiles <= 0 {
		maxFiles = defaultMaxSnapshotFiles
	}
	maxBytes := opts.MaxBytes
	if maxBytes <= 0 {
		maxBytes = defaultMaxSnapshotBytes
	}

	// Compute filtered diff and changed paths BEFORE exposing any repository tree.
	cmp, err := c.compareBareRepo(ctx, bareDir, baseSHA, headSHA, maxDiff, false)
	if err != nil {
		return nil, err
	}

	entries, err := c.listTreeEntries(ctx, bareDir, headSHA)
	if err != nil {
		return nil, err
	}

	var allowed []treeEntry
	var skipped []string
	for _, e := range entries {
		if isPrivatePath(e.path, c.privatePathGlobs) {
			continue
		}
		if e.mode == "120000" || e.mode == "160000" {
			skipped = append(skipped, e.path)
			continue
		}
		if err := validateRelativeRepoPath(e.path); err != nil {
			return nil, contract.WrapRefusal(contract.RefusalArgumentInvalid, "unsafe repository path in bare repo tree", err)
		}
		allowed = append(allowed, e)
		if len(allowed) > maxFiles {
			return nil, contract.NewRefusal(contract.RefusalDiffTooLarge, fmt.Sprintf("snapshot exceeds max file count (%d)", maxFiles))
		}
	}

	snapDir, err := os.MkdirTemp(opts.TempBaseDir, "review-guard-forgejo-*")
	if err != nil {
		return nil, fmt.Errorf("create Forgejo snapshot dir: %w", err)
	}
	defer func() {
		if retErr != nil {
			_ = os.RemoveAll(snapDir)
		}
	}()
	if err := os.Chmod(snapDir, 0o700); err != nil {
		return nil, fmt.Errorf("chmod Forgejo snapshot dir: %w", err)
	}

	repoDir := filepath.Join(snapDir, "repository")
	if err := os.Mkdir(repoDir, 0o700); err != nil {
		return nil, fmt.Errorf("create Forgejo snapshot repository dir: %w", err)
	}

	root, err := os.OpenRoot(repoDir)
	if err != nil {
		return nil, fmt.Errorf("open Forgejo snapshot root: %w", err)
	}
	rootClosed := false
	defer func() {
		if !rootClosed {
			_ = root.Close()
		}
	}()

	absBase, err := filepath.Abs(root.Name())
	if err != nil {
		return nil, fmt.Errorf("resolve snapshot root dir: %w", err)
	}
	prefix := absBase
	if !strings.HasSuffix(prefix, string(os.PathSeparator)) {
		prefix += string(os.PathSeparator)
	}

	if err := c.writeBlobsToRoot(ctx, bareDir, allowed, root, absBase, prefix, maxBytes); err != nil {
		return nil, err
	}

	if err := root.Close(); err != nil {
		return nil, fmt.Errorf("close Forgejo snapshot root: %w", err)
	}
	rootClosed = true

	slices.Sort(skipped)
	return &MaterializedSnapshot{
		Dir:                  snapDir,
		RepositoryDir:        repoDir,
		Compare:              cmp,
		FilteredChangedPaths: append([]string(nil), cmp.ChangedPaths...),
		SkippedPaths:         skipped,
	}, nil
}

func (c *Client) compareLocalDiff(ctx context.Context, repo, baseSHA, headSHA string, maxBytes int64) (*forge.CompareResult, error) {
	bareDir, err := c.resolveBareRepo(ctx, repo)
	if err != nil {
		return nil, err
	}
	return c.compareBareRepo(ctx, bareDir, baseSHA, headSHA, maxBytes, true)
}

func (c *Client) verifyCommitObject(ctx context.Context, bareDir, ref string) (string, error) {
	if !commitSHARe.MatchString(ref) {
		return "", contract.NewRefusal(contract.RefusalRefInvalid, "bare repository ref must be a full commit SHA")
	}
	norm := strings.ToLower(ref)

	fmtOut, err := c.runLocalGit(ctx, bareDir, []string{"rev-parse", "--show-object-format"}, 64)
	if err != nil {
		var rerr *contract.RefusalError
		if errors.As(err, &rerr) {
			return "", err
		}
		return "", contract.WrapRefusal(contract.RefusalRefInvalid, "determine bare repository object format", err)
	}
	objFmt := strings.TrimSpace(string(fmtOut))
	var wantLen int
	switch objFmt {
	case "sha1":
		wantLen = 40
	case "sha256":
		wantLen = 64
	default:
		return "", contract.NewRefusal(contract.RefusalRefInvalid, fmt.Sprintf("unsupported bare repository object format %q", objFmt))
	}
	if len(norm) != wantLen {
		return "", contract.NewRefusal(contract.RefusalRefInvalid, fmt.Sprintf("bare repository ref length %d does not match %s object format", len(norm), objFmt))
	}

	out, err := c.runLocalGitWithStdin(ctx, bareDir, []string{"cat-file", "--batch-check=%(objectname) %(objecttype)"}, strings.NewReader(norm+"\n"), 128)
	if err != nil {
		var rerr *contract.RefusalError
		if errors.As(err, &rerr) {
			return "", err
		}
		return "", contract.WrapRefusal(contract.RefusalForgeError, "inspect bare repository commit object", err)
	}
	trimmed := strings.TrimRight(string(out), "\r\n")
	if strings.Contains(trimmed, "\n") {
		return "", contract.NewRefusal(contract.RefusalRefInvalid, "unexpected multi-line response inspecting bare repository commit object")
	}
	fields := strings.Fields(trimmed)
	if len(fields) == 2 && strings.EqualFold(fields[0], norm) && fields[1] == "missing" {
		return "", contract.WrapRefusal(contract.RefusalRefInvalid, "bare repository commit object not found", errCommitObjectMissing)
	}
	if len(fields) != 2 {
		return "", contract.NewRefusal(contract.RefusalRefInvalid, "unexpected response inspecting bare repository commit object")
	}
	if !strings.EqualFold(fields[0], norm) {
		return "", contract.NewRefusal(contract.RefusalRefInvalid, "bare repository ref did not resolve to the exact commit object ID")
	}
	if fields[1] != "commit" {
		return "", contract.NewRefusal(contract.RefusalRefInvalid, fmt.Sprintf("bare repository ref %s is %q, want commit", norm, fields[1]))
	}
	return norm, nil
}

var gitGlobEscaper = strings.NewReplacer(
	`\`, `\\`,
	`*`, `\*`,
	`?`, `\?`,
	`[`, `\[`,
	`]`, `\]`,
)

func escapeGitGlob(p string) string {
	return gitGlobEscaper.Replace(p)
}

type gitExitError struct {
	code int
	msg  string
}

func (e *gitExitError) Error() string {
	if e.msg != "" {
		return e.msg
	}
	return fmt.Sprintf("git exited with status %d", e.code)
}

func (c *Client) compareBareRepo(ctx context.Context, bareDir, baseSHA, headSHA string, maxBytes int64, allowMissingBaseNotAncestor bool) (*forge.CompareResult, error) {
	normBase, err := c.verifyCommitObject(ctx, bareDir, baseSHA)
	if err != nil {
		if allowMissingBaseNotAncestor && errors.Is(err, errCommitObjectMissing) {
			return nil, contract.WrapRefusal(contract.RefusalRefInvalid, "bare repository base commit object not found", forge.ErrCompareNotAncestor)
		}
		return nil, err
	}
	normHead, err := c.verifyCommitObject(ctx, bareDir, headSHA)
	if err != nil {
		return nil, err
	}
	baseSHA, headSHA = normBase, normHead
	mbRes, err := c.runLocalGit(ctx, bareDir, []string{"merge-base", "--", baseSHA, headSHA}, maxGitStdoutBytes)
	if err != nil {
		var ref *contract.RefusalError
		if errors.As(err, &ref) {
			return nil, err
		}
		var gerr *gitExitError
		if errors.As(err, &gerr) && gerr.code == 1 && strings.TrimSpace(gerr.msg) == "" {
			return nil, contract.WrapRefusal(
				contract.RefusalBaseMismatch,
				fmt.Sprintf("base %s is not an ancestor of head %s", baseSHA, headSHA),
				forge.ErrCompareNotAncestor,
			)
		}
		return nil, contract.WrapRefusal(contract.RefusalForgeError, "compute merge-base in bare repository", err)
	}
	mergeBase := strings.TrimSpace(string(mbRes))
	if !commitSHARe.MatchString(mergeBase) {
		return nil, contract.NewRefusal(contract.RefusalForgeError, "invalid merge-base SHA from bare repository")
	}

	if !strings.EqualFold(mergeBase, baseSHA) {
		return nil, contract.WrapRefusal(
			contract.RefusalBaseMismatch,
			fmt.Sprintf("base %s is not an ancestor of head %s", baseSHA, headSHA),
			forge.ErrCompareNotAncestor,
		)
	}
	status := "ahead"
	if baseSHA == headSHA {
		status = "identical"
	}

	aheadBy := 0
	if status == "ahead" {
		cntRaw, err := c.runLocalGit(ctx, bareDir, []string{"rev-list", "--count", mergeBase + ".." + headSHA}, 1024)
		if err != nil {
			var ref *contract.RefusalError
			if errors.As(err, &ref) {
				return nil, err
			}
			return nil, contract.WrapRefusal(contract.RefusalForgeError, "count ahead commits in bare repository", err)
		}
		n, err := strconv.Atoi(strings.TrimSpace(string(cntRaw)))
		if err != nil || n < 0 {
			return nil, contract.NewRefusal(contract.RefusalForgeError, "invalid commit count from bare repository")
		}
		aheadBy = n
	}

	// List all changed paths without reading blob contents, then filter out
	// private paths BEFORE running git diff.
	dtRes, err := c.runLocalGit(ctx, bareDir, []string{
		"diff-tree", "-r", "-z", "--no-commit-id", "--name-only", "--no-renames", mergeBase, headSHA,
	}, maxGitStdoutBytes)
	if err != nil {
		return nil, wrapLocalGitError("list changed paths from bare repository", err)
	}

	var allPaths []string
	var allowedPaths []string
	seenAll := make(map[string]struct{})
	seenAllowed := make(map[string]struct{})
	for _, raw := range bytes.Split(dtRes, []byte{0}) {
		if len(raw) == 0 {
			continue
		}
		p := string(raw)
		if _, dup := seenAll[p]; !dup {
			seenAll[p] = struct{}{}
			allPaths = append(allPaths, p)
		}
		if isPrivatePath(p, c.privatePathGlobs) {
			continue
		}
		if err := validateRelativeRepoPath(p); err != nil {
			return nil, contract.WrapRefusal(contract.RefusalArgumentInvalid, "unsafe changed path in bare repository diff", err)
		}
		if _, dup := seenAllowed[p]; dup {
			continue
		}
		seenAllowed[p] = struct{}{}
		allowedPaths = append(allowedPaths, p)
	}
	slices.Sort(allPaths)
	slices.Sort(allowedPaths)

	hasChildPath := func(p string) bool {
		pfx := p + "/"
		idx, _ := slices.BinarySearch(allPaths, pfx)
		return idx < len(allPaths) && strings.HasPrefix(allPaths[idx], pfx)
	}

	var plainPaths []string
	var collidingPaths []string
	for _, p := range allowedPaths {
		if hasChildPath(p) {
			collidingPaths = append(collidingPaths, p)
		} else {
			plainPaths = append(plainPaths, p)
		}
	}

	var diffBuf bytes.Buffer
	appendDiff := func(pathspecs []string) error {
		args := make([]string, 0, 8+len(pathspecs))
		args = append(args, "diff", "--no-renames", "--no-ext-diff", "--no-textconv", "--binary", "--no-color", mergeBase, headSHA, "--")
		args = append(args, pathspecs...)
		rem := maxBytes - int64(diffBuf.Len())
		if rem < 0 {
			return contract.NewRefusal(contract.RefusalDiffTooLarge, fmt.Sprintf("filtered Forgejo diff exceeded %d bytes", maxBytes))
		}
		if rem == math.MaxInt64 || rem >= int64(math.MaxInt)-1 {
			return contract.NewRefusal(contract.RefusalConfigInvalid, "max diff bytes limit overflows platform int")
		}
		chunk, err := c.runLocalGit(ctx, bareDir, args, int(rem+1))
		if err != nil {
			return wrapLocalGitError("compute filtered diff from bare repository", err)
		}
		if int64(diffBuf.Len())+int64(len(chunk)) > maxBytes {
			return contract.NewRefusal(contract.RefusalDiffTooLarge, fmt.Sprintf("filtered Forgejo diff exceeded %d bytes", maxBytes))
		}
		diffBuf.Write(chunk)
		return nil
	}

	for start := 0; start < len(plainPaths); start += diffPathBatchSize {
		end := min(start+diffPathBatchSize, len(plainPaths))
		specs := make([]string, 0, end-start)
		for _, p := range plainPaths[start:end] {
			specs = append(specs, ":(literal)"+p)
		}
		if err := appendDiff(specs); err != nil {
			return nil, err
		}
	}
	for _, p := range collidingPaths {
		specs := []string{
			":(literal)" + p,
			":(exclude,glob)" + escapeGitGlob(p) + "/**",
		}
		if err := appendDiff(specs); err != nil {
			return nil, err
		}
	}

	diffBytes := diffBuf.Bytes()
	sum := sha256.Sum256(diffBytes)
	return &forge.CompareResult{
		Status:       status,
		MergeBaseSHA: mergeBase,
		BaseSHA:      baseSHA,
		HeadSHA:      headSHA,
		AheadBy:      aheadBy,
		TotalCommits: aheadBy,
		Diff:         diffBytes,
		DiffSHA256:   hex.EncodeToString(sum[:]),
		DiffBytes:    int64(len(diffBytes)),
		ChangedPaths: allowedPaths,
	}, nil
}

func (c *Client) writeLocalTarGz(ctx context.Context, repo, ref string, maxBytes int64, dst io.Writer) (int64, error) {
	if !commitSHARe.MatchString(ref) {
		return 0, contract.NewRefusal(contract.RefusalRefInvalid, "local bare-repo tarball ref must be a full commit SHA")
	}
	ref = strings.ToLower(ref)
	bareDir, err := c.resolveBareRepo(ctx, repo)
	if err != nil {
		return 0, err
	}
	entries, err := c.listTreeEntries(ctx, bareDir, ref)
	if err != nil {
		return 0, err
	}
	var allowed []treeEntry
	for _, e := range entries {
		if isPrivatePath(e.path, c.privatePathGlobs) {
			continue
		}
		if e.mode == "120000" || e.mode == "160000" {
			continue
		}
		if err := validateRelativeRepoPath(e.path); err != nil {
			return 0, contract.WrapRefusal(contract.RefusalArgumentInvalid, "unsafe repository path in bare repo tree", err)
		}
		allowed = append(allowed, e)
		if len(allowed) > defaultMaxSnapshotFiles {
			return 0, contract.NewRefusal(contract.RefusalDiffTooLarge, fmt.Sprintf("tarball exceeds max file count (%d)", defaultMaxSnapshotFiles))
		}
	}

	cw := &countingWriter{w: dst, limit: maxBytes}
	gz := gzip.NewWriter(cw)
	tw := tar.NewWriter(gz)

	// Wrap every entry in a synthetic top-level directory so downstream
	// single-root stripping removes only snapshot/ and never a real directory
	// such as src/, and so an all-private tree still extracts cleanly.
	if err := tw.WriteHeader(&tar.Header{
		Name:     localTarWrapperDir + "/",
		Typeflag: tar.TypeDir,
		Mode:     0o755,
	}); err != nil {
		_ = tw.Close()
		_ = gz.Close()
		return cw.n, err
	}

	if err := c.streamBlobs(ctx, bareDir, allowed, defaultMaxSnapshotBytes, func(e treeEntry, size int64, r io.Reader) error {
		mode := int64(0o644)
		if e.mode == "100755" {
			mode = 0o755
		}
		if err := tw.WriteHeader(&tar.Header{
			Name:     localTarWrapperDir + "/" + e.path,
			Typeflag: tar.TypeReg,
			Mode:     mode,
			Size:     size,
		}); err != nil {
			return err
		}
		written, err := io.Copy(tw, io.LimitReader(r, size))
		if err != nil {
			return err
		}
		if written != size {
			return contract.NewRefusal(contract.RefusalForgeError, "short read streaming blob to tarball")
		}
		return nil
	}); err != nil {
		_ = tw.Close()
		_ = gz.Close()
		return cw.n, err
	}
	if err := tw.Close(); err != nil {
		_ = gz.Close()
		return cw.n, err
	}
	if err := gz.Close(); err != nil {
		return cw.n, err
	}
	return cw.n, nil
}

type countingWriter struct {
	w     io.Writer
	limit int64
	n     int64
}

func (w *countingWriter) Write(p []byte) (int, error) {
	if int64(len(p)) > w.limit-w.n {
		return 0, contract.NewRefusal(contract.RefusalDiffTooLarge, fmt.Sprintf("Forgejo tarball exceeded %d bytes", w.limit))
	}
	nw, err := w.w.Write(p)
	w.n += int64(nw)
	return nw, err
}

type treeEntry struct {
	mode string
	oid  string
	path string
}

func (c *Client) listTreeEntries(ctx context.Context, bareDir, ref string) ([]treeEntry, error) {
	norm, err := c.verifyCommitObject(ctx, bareDir, ref)
	if err != nil {
		return nil, err
	}
	out, err := c.runLocalGit(ctx, bareDir, []string{"ls-tree", "-r", "-z", "--full-tree", norm, "--"}, maxGitStdoutBytes)
	if err != nil {
		return nil, wrapLocalGitError("list bare repository tree", err)
	}
	var entries []treeEntry
	for _, rec := range bytes.Split(out, []byte{0}) {
		if len(rec) == 0 {
			continue
		}
		meta, filePath, ok := bytes.Cut(rec, []byte{'\t'})
		if !ok {
			return nil, contract.NewRefusal(contract.RefusalForgeError, "malformed ls-tree output")
		}
		fields := strings.Fields(string(meta))
		if len(fields) != 3 {
			return nil, contract.NewRefusal(contract.RefusalForgeError, "malformed ls-tree metadata")
		}
		if fields[1] != "blob" && fields[1] != "commit" {
			continue
		}
		entries = append(entries, treeEntry{
			mode: fields[0],
			oid:  fields[2],
			path: string(filePath),
		})
	}
	return entries, nil
}

func (c *Client) writeBlobsToRoot(
	ctx context.Context,
	bareDir string,
	entries []treeEntry,
	root *os.Root,
	absBase string,
	prefix string,
	maxBytes int64,
) error {
	seenDirs := make(map[string]struct{})
	return c.streamBlobs(ctx, bareDir, entries, maxBytes, func(e treeEntry, size int64, r io.Reader) (retErr error) {
		parent := path.Dir(e.path)
		if parent != "." {
			parts := strings.Split(parent, "/")
			cur := ""
			for _, part := range parts {
				if cur == "" {
					cur = part
				} else {
					cur = cur + "/" + part
				}
				if _, ok := seenDirs[cur]; ok {
					continue
				}
				relDir := filepath.FromSlash(cur)
				targetDir := filepath.Join(absBase, relDir)
				if !strings.HasPrefix(targetDir, prefix) {
					return contract.NewRefusal(contract.RefusalArgumentInvalid, "unsafe snapshot directory path")
				}
				if err := root.Mkdir(relDir, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
					return contract.WrapRefusal(contract.RefusalArgumentInvalid, "create snapshot directory", err)
				}
				seenDirs[cur] = struct{}{}
			}
		}

		rel := filepath.FromSlash(e.path)
		target := filepath.Join(absBase, rel)
		if !strings.HasPrefix(target, prefix) {
			return contract.NewRefusal(contract.RefusalArgumentInvalid, "unsafe snapshot file path")
		}
		mode := os.FileMode(0o600)
		if e.mode == "100755" {
			mode = 0o700
		}
		f, err := root.OpenFile(rel, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
		if err != nil {
			return contract.WrapRefusal(contract.RefusalArgumentInvalid, "create snapshot file", err)
		}
		defer func() {
			if err := f.Close(); err != nil && retErr == nil {
				retErr = fmt.Errorf("close snapshot file: %w", err)
			}
		}()
		written, err := io.Copy(f, io.LimitReader(r, size))
		if err != nil {
			return err
		}
		if written != size {
			return contract.NewRefusal(contract.RefusalForgeError, "short read streaming blob from bare repository")
		}
		return nil
	})
}

func wrapLocalGitError(op string, err error) error {
	var rerr *contract.RefusalError
	if errors.As(err, &rerr) {
		return err
	}
	return contract.WrapRefusal(contract.RefusalForgeError, op, err)
}

func (c *Client) streamBlobs(
	ctx context.Context,
	bareDir string,
	entries []treeEntry,
	maxTotalBytes int64,
	consume func(e treeEntry, size int64, r io.Reader) error,
) error {
	if ctx == nil {
		return contract.NewRefusal(contract.RefusalArgumentInvalid, "context is required")
	}
	if err := ctx.Err(); err != nil {
		return contract.WrapRefusal(contract.RefusalCancelled, "bare repository read cancelled", err)
	}
	if len(entries) == 0 {
		return nil
	}
	runCtx, cancel := context.WithTimeout(ctx, c.gitTimeout)
	defer cancel()

	cmd := exec.CommandContext(runCtx, "git", buildIsolatedGitArgs(bareDir, []string{"cat-file", "--batch"})...)
	cmd.Env = buildIsolatedGitEnv(os.Environ())
	configureGitCmd(cmd)

	stdin, err := cmd.StdinPipe()
	if err != nil {
		return fmt.Errorf("open git cat-file stdin: %w", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdin.Close()
		return fmt.Errorf("open git cat-file stdout: %w", err)
	}
	stderr := &limitedBuf{limit: maxGitStderrBytes}
	cmd.Stderr = stderr

	if err := cmd.Start(); err != nil {
		_ = stdin.Close()
		_ = stdout.Close()
		if ctxErr := runCtx.Err(); ctxErr != nil {
			return contract.WrapRefusal(contract.RefusalCancelled, "bare repository read cancelled", ctxErr)
		}
		return contract.WrapRefusal(contract.RefusalForgeError, "start git cat-file", errors.New(c.redactor.sanitize(err.Error())))
	}

	writeErrCh := make(chan error, 1)
	go func() {
		var werr error
		for _, e := range entries {
			if _, err := io.WriteString(stdin, e.oid+"\n"); err != nil {
				werr = err
				break
			}
		}
		if cerr := stdin.Close(); cerr != nil && werr == nil {
			werr = cerr
		}
		writeErrCh <- werr
	}()

	reader := bufio.NewReader(stdout)
	var totalBytes int64
	var consumeErr error
	for _, e := range entries {
		if err := runCtx.Err(); err != nil {
			consumeErr = contract.WrapRefusal(contract.RefusalCancelled, "bare repository read cancelled", err)
			break
		}
		hdrLine, err := reader.ReadString('\n')
		if err != nil {
			if ctxErr := runCtx.Err(); ctxErr != nil {
				consumeErr = contract.WrapRefusal(contract.RefusalCancelled, "bare repository read cancelled", ctxErr)
				break
			}
			consumeErr = contract.WrapRefusal(contract.RefusalForgeError, "read git cat-file header", err)
			break
		}
		fields := strings.Fields(strings.TrimSpace(hdrLine))
		if len(fields) != 3 || fields[1] != "blob" {
			consumeErr = contract.NewRefusal(contract.RefusalForgeError, "unexpected git cat-file object header")
			break
		}
		size, err := strconv.ParseInt(fields[2], 10, 64)
		if err != nil || size < 0 {
			consumeErr = contract.NewRefusal(contract.RefusalForgeError, "invalid git cat-file blob size")
			break
		}
		if size > maxTotalBytes-totalBytes {
			consumeErr = contract.NewRefusal(contract.RefusalDiffTooLarge, fmt.Sprintf("snapshot exceeds max extracted bytes (%d)", maxTotalBytes))
			break
		}
		if err := consume(e, size, reader); err != nil {
			if ctxErr := runCtx.Err(); ctxErr != nil {
				consumeErr = contract.WrapRefusal(contract.RefusalCancelled, "bare repository read cancelled", ctxErr)
				break
			}
			consumeErr = err
			break
		}
		lf, err := reader.ReadByte()
		if err != nil || lf != '\n' {
			if ctxErr := runCtx.Err(); ctxErr != nil {
				consumeErr = contract.WrapRefusal(contract.RefusalCancelled, "bare repository read cancelled", ctxErr)
				break
			}
			consumeErr = contract.NewRefusal(contract.RefusalForgeError, "malformed git cat-file record terminator")
			break
		}
		totalBytes += size
	}

	if consumeErr != nil {
		cancel()
		_ = stdout.Close()
		<-writeErrCh
		_ = cmd.Wait()
		return consumeErr
	}

	writeErr := <-writeErrCh
	waitErr := cmd.Wait()
	if writeErr != nil {
		if ctxErr := runCtx.Err(); ctxErr != nil {
			return contract.WrapRefusal(contract.RefusalCancelled, "bare repository read cancelled", ctxErr)
		}
		return contract.WrapRefusal(contract.RefusalForgeError, "write git cat-file stdin", writeErr)
	}
	if waitErr != nil {
		if ctxErr := runCtx.Err(); ctxErr != nil {
			return contract.WrapRefusal(contract.RefusalCancelled, "bare repository read cancelled", ctxErr)
		}
		detail := c.redactor.sanitize(stderr.buf.String())
		if detail == "" {
			detail = c.redactor.sanitize(waitErr.Error())
		}
		return contract.NewRefusal(contract.RefusalForgeError, "git cat-file failed: "+detail)
	}
	return nil
}

func (c *Client) resolveBareRepo(ctx context.Context, repo string) (string, error) {
	owner, name, err := splitRepo(repo)
	if err != nil {
		return "", err
	}
	absRoot, err := filepath.Abs(c.localBareRepoRoot)
	if err != nil {
		return "", contract.WrapRefusal(contract.RefusalConfigInvalid, "resolve local_bare_repo_root", err)
	}
	resolvedRoot, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		return "", contract.WrapRefusal(contract.RefusalForgeError, "open local_bare_repo_root", err)
	}
	rootPrefix := resolvedRoot
	if !strings.HasSuffix(rootPrefix, string(os.PathSeparator)) {
		rootPrefix += string(os.PathSeparator)
	}

	candidates := []string{
		filepath.Join(absRoot, owner, name+".git"),
		filepath.Join(absRoot, owner, name),
	}
	var chosen string
	for _, cand := range candidates {
		info, statErr := os.Stat(cand)
		if statErr != nil || !info.IsDir() {
			continue
		}
		resolvedCand, evalErr := filepath.EvalSymlinks(cand)
		if evalErr != nil {
			continue
		}
		if !strings.HasPrefix(resolvedCand, rootPrefix) {
			return "", contract.NewRefusal(contract.RefusalArgumentInvalid, "bare repository path escapes local_bare_repo_root")
		}
		chosen = resolvedCand
		break
	}
	if chosen == "" {
		return "", contract.NewRefusal(contract.RefusalForgeError, "bare repository not found under local_bare_repo_root")
	}

	out, err := c.runLocalGit(ctx, chosen, []string{"rev-parse", "--is-bare-repository"}, 1024)
	if err != nil {
		var rerr *contract.RefusalError
		if errors.As(err, &rerr) {
			return "", err
		}
		return "", contract.NewRefusal(contract.RefusalConfigInvalid, "configured Forgejo local repository must be a bare repository")
	}
	if string(out) != "true\n" {
		return "", contract.NewRefusal(contract.RefusalConfigInvalid, "configured Forgejo local repository must be a bare repository")
	}
	return chosen, nil
}

func (c *Client) runLocalGit(ctx context.Context, repoDir string, args []string, maxStdout int) ([]byte, error) {
	return c.runLocalGitWithStdin(ctx, repoDir, args, nil, maxStdout)
}

func (c *Client) runLocalGitWithStdin(ctx context.Context, repoDir string, args []string, stdin io.Reader, maxStdout int) ([]byte, error) {
	if ctx == nil {
		return nil, contract.NewRefusal(contract.RefusalArgumentInvalid, "context is required")
	}
	runCtx, cancel := context.WithTimeout(ctx, c.gitTimeout)
	defer cancel()

	cmd := exec.CommandContext(runCtx, "git", buildIsolatedGitArgs(repoDir, args)...)
	cmd.Env = buildIsolatedGitEnv(os.Environ())
	cmd.Stdin = stdin
	configureGitCmd(cmd)

	stdout := &limitedBuf{limit: maxStdout, onLimit: cancel}
	stderr := &limitedBuf{limit: maxGitStderrBytes}
	cmd.Stdout = stdout
	cmd.Stderr = stderr

	err := cmd.Run()
	if stdout.overflow {
		return nil, contract.NewRefusal(contract.RefusalDiffTooLarge, fmt.Sprintf("git output exceeded %d bytes", maxStdout))
	}
	if err != nil {
		if ctxErr := runCtx.Err(); ctxErr != nil {
			return nil, contract.WrapRefusal(contract.RefusalCancelled, "local git command stopped", ctxErr)
		}
		msg := c.redactor.sanitize(stderr.buf.String())
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return nil, &gitExitError{code: exitErr.ExitCode(), msg: msg}
		}
		if msg == "" {
			msg = c.redactor.sanitize(err.Error())
		}
		return nil, errors.New(msg)
	}
	return stdout.buf.Bytes(), nil
}

func buildIsolatedGitArgs(repoDir string, args []string) []string {
	out := make([]string, 0, len(args)+12)
	if repoDir != "" {
		out = append(out, "-C", repoDir)
	}
	out = append(out,
		"-c", "core.hooksPath="+os.DevNull,
		"-c", "fetch.fsckObjects=true",
		"-c", "http.followRedirects=false",
		"-c", "advice.graftFileDeprecated=false",
	)
	out = append(out, args...)
	return out
}

func buildIsolatedGitEnv(baseEnv []string) []string {
	env := make([]string, 0, len(allowedBaseGitEnv)+len(allowedGitEnv)+8)
	for _, entry := range baseEnv {
		key, _, ok := strings.Cut(entry, "=")
		if !ok || key == "" {
			continue
		}
		upper := strings.ToUpper(key)
		if strings.HasPrefix(upper, "GIT_") {
			if allowedGitEnv[upper] {
				env = append(env, entry)
			}
			continue
		}
		if allowedBaseGitEnv[upper] {
			env = append(env, entry)
		}
	}
	return append(env,
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL="+os.DevNull,
		"GIT_NO_REPLACE_OBJECTS=1",
		"GIT_GRAFT_FILE="+os.DevNull,
		"GIT_NO_LAZY_FETCH=1",
		"GIT_TERMINAL_PROMPT=0",
		"GIT_ATTR_NOSYSTEM=1",
		"GIT_ALLOW_PROTOCOL=",
	)
}

type limitedBuf struct {
	buf      bytes.Buffer
	limit    int
	overflow bool
	onLimit  func()
}

func (b *limitedBuf) Write(p []byte) (int, error) {
	if b.overflow {
		return len(p), nil
	}
	rem := b.limit - b.buf.Len()
	if len(p) > rem {
		if rem > 0 {
			_, _ = b.buf.Write(p[:rem])
		}
		b.overflow = true
		if b.onLimit != nil {
			b.onLimit()
		}
		return len(p), nil
	}
	_, _ = b.buf.Write(p)
	return len(p), nil
}

func isPrivatePath(relPath string, globs []string) bool {
	for _, glob := range globs {
		if routing.MatchGlob(glob, relPath) {
			return true
		}
	}
	return false
}

func validateRelativeRepoPath(raw string) error {
	if raw == "" || strings.IndexByte(raw, 0) >= 0 || strings.IndexByte(raw, '\\') >= 0 {
		return errors.New("empty, NUL, or backslash path")
	}
	if strings.HasPrefix(raw, "/") || hasWindowsDrivePrefix(raw) {
		return errors.New("absolute path")
	}
	for _, seg := range strings.Split(raw, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return errors.New("invalid path segment")
		}
		trimmed := strings.TrimRight(seg, ". ")
		if trimmed == "" || strings.EqualFold(trimmed, ".git") {
			return errors.New("forbidden .git or empty trimmed segment")
		}
	}
	return nil
}

func hasWindowsDrivePrefix(s string) bool {
	if len(s) < 2 || s[1] != ':' {
		return false
	}
	c := s[0]
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}
