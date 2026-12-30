// Package snapshot creates isolated, bounded review snapshot directories
// containing diffs, deterministic PR metadata, optional earlier review notes,
// and an os.Root-confined extracted repository tree.
package snapshot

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
	"path"
	"path/filepath"
	"strings"

	"github.com/mikomiel/review-guard/internal/contract"
)

// Default snapshot resource limits.
const (
	DefaultMaxDiffBytes          int64 = 4 << 20
	DefaultMaxTarCompressedBytes int64 = 64 << 20
	DefaultMaxTarExtractedBytes  int64 = 128 << 20
	DefaultMaxTarEntries               = 20_000
	MaxEarlierReviewBytes        int64 = 4 << 20
)

// InterdiffStatus records whether since-head.diff was written and why.
type InterdiffStatus string

const (
	InterdiffIncluded    InterdiffStatus = "included"
	InterdiffUnchanged   InterdiffStatus = "unchanged"
	InterdiffNotAncestor InterdiffStatus = "not_ancestor"
	InterdiffTooLarge    InterdiffStatus = "too_large"
	InterdiffEmpty       InterdiffStatus = "empty"
)

// IsValidInterdiffStatus reports whether s is a known InterdiffStatus.
func IsValidInterdiffStatus(s InterdiffStatus) bool {
	switch s {
	case InterdiffIncluded,
		InterdiffUnchanged,
		InterdiffNotAncestor,
		InterdiffTooLarge,
		InterdiffEmpty:
		return true
	default:
		return false
	}
}

// PRMetadata is written deterministically to pr.json inside each snapshot.
// PRAuthor and ReviewerIdentity remain distinct unambiguous keys.
type PRMetadata struct {
	Repository       string          `json:"repository"`
	PullRequest      int             `json:"pull_request"`
	Base             string          `json:"base"`
	Head             string          `json:"head"`
	PRAuthor         string          `json:"pr_author"`
	ReviewerIdentity string          `json:"reviewer_identity"`
	Title            string          `json:"title"`
	Body             string          `json:"body"`
	InterdiffStatus  InterdiffStatus `json:"interdiff_status"`
	ChangedPaths     []string        `json:"changed_paths"`
}

// BuildOptions configures snapshot creation.
type BuildOptions struct {
	Repository       string
	PullRequest      int
	Base             string
	Head             string
	PRAuthor         string
	ReviewerIdentity string
	Title            string
	Body             string

	CandidateDiff []byte
	MaxDiffBytes  int64

	SinceHeadDiff   []byte
	InterdiffStatus InterdiffStatus

	EarlierReview string

	// Supply at most one of TarballReader or TarballBytes.
	TarballReader         io.Reader
	TarballBytes          []byte
	MaxTarCompressedBytes int64
	MaxTarExtractedBytes  int64
	MaxTarEntries         int

	// ChangedPaths overrides automatic parsing of CandidateDiff when non-empty.
	ChangedPaths []string

	// TempBaseDir overrides os.TempDir() for creating the isolated directory.
	TempBaseDir string
}

// Snapshot holds paths and summary metadata for a built review snapshot.
type Snapshot struct {
	Dir               string
	MetadataPath      string
	CandidateDiffPath string
	SinceHeadDiffPath string
	EarlierReviewPath string
	RepositoryDir     string
	InterdiffStatus   InterdiffStatus
	ChangedPaths      []string
	DiffSHA256        string
	DiffBytes         int64
}

// Cleanup removes the isolated snapshot directory and its contents.
func (s *Snapshot) Cleanup() error {
	if s == nil || s.Dir == "" {
		return nil
	}
	return os.RemoveAll(s.Dir)
}

// Build creates an isolated 0700 snapshot directory containing candidate.diff,
// pr.json, and optional since-head.diff, earlier-review.md, and safely
// extracted repository files.
func Build(ctx context.Context, opts BuildOptions) (*Snapshot, error) {
	if err := ctx.Err(); err != nil {
		return nil, contract.WrapRefusal(contract.RefusalCancelled, "snapshot build cancelled", err)
	}

	maxDiff := opts.MaxDiffBytes
	if maxDiff <= 0 {
		maxDiff = DefaultMaxDiffBytes
	}
	maxCompressed := opts.MaxTarCompressedBytes
	if maxCompressed <= 0 {
		maxCompressed = DefaultMaxTarCompressedBytes
	}
	maxExtracted := opts.MaxTarExtractedBytes
	if maxExtracted <= 0 {
		maxExtracted = DefaultMaxTarExtractedBytes
	}
	maxEntries := opts.MaxTarEntries
	if maxEntries <= 0 {
		maxEntries = DefaultMaxTarEntries
	}

	if int64(len(opts.CandidateDiff)) > maxDiff {
		return nil, contract.NewRefusal(
			contract.RefusalDiffTooLarge,
			fmt.Sprintf("candidate diff is %d bytes, limit is %d", len(opts.CandidateDiff), maxDiff),
		)
	}

	if opts.TarballReader != nil && len(opts.TarballBytes) > 0 {
		return nil, contract.NewRefusal(
			contract.RefusalArgumentInvalid,
			"supply at most one of TarballReader or TarballBytes",
		)
	}
	if opts.InterdiffStatus != "" && !IsValidInterdiffStatus(opts.InterdiffStatus) {
		return nil, contract.NewRefusal(
			contract.RefusalArgumentInvalid,
			fmt.Sprintf("invalid interdiff status %q", opts.InterdiffStatus),
		)
	}
	if int64(len(opts.EarlierReview)) > MaxEarlierReviewBytes {
		return nil, contract.NewRefusal(
			contract.RefusalDiffTooLarge,
			fmt.Sprintf("earlier review is %d bytes, limit is %d", len(opts.EarlierReview), MaxEarlierReviewBytes),
		)
	}

	interdiffStatus, writeSinceHead, err := resolveInterdiff(opts.InterdiffStatus, opts.SinceHeadDiff, maxDiff)
	if err != nil {
		return nil, err
	}

	var changedPaths []string
	if len(opts.ChangedPaths) > 0 {
		changedPaths = append([]string(nil), opts.ChangedPaths...)
	} else {
		parsed, err := DiffHeaderPaths(opts.CandidateDiff)
		if err != nil {
			return nil, err
		}
		changedPaths = parsed
	}
	if changedPaths == nil {
		changedPaths = []string{}
	}

	dir, err := os.MkdirTemp(opts.TempBaseDir, "review-guard-snapshot-*")
	if err != nil {
		return nil, fmt.Errorf("create snapshot dir: %w", err)
	}
	succeeded := false
	defer func() {
		if !succeeded {
			_ = os.RemoveAll(dir)
		}
	}()
	if err := os.Chmod(dir, 0o700); err != nil {
		return nil, fmt.Errorf("chmod snapshot dir: %w", err)
	}

	snapRoot, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("open snapshot root: %w", err)
	}
	rootClosed := false
	defer func() {
		if !rootClosed {
			_ = snapRoot.Close()
		}
	}()

	diffSum := sha256.Sum256(opts.CandidateDiff)
	snap := &Snapshot{
		Dir:             dir,
		InterdiffStatus: interdiffStatus,
		ChangedPaths:    changedPaths,
		DiffSHA256:      hex.EncodeToString(diffSum[:]),
		DiffBytes:       int64(len(opts.CandidateDiff)),
	}

	if err := writeRootFile(snapRoot, "candidate.diff", opts.CandidateDiff, 0o600); err != nil {
		return nil, fmt.Errorf("write candidate.diff: %w", err)
	}
	snap.CandidateDiffPath = filepath.Join(dir, "candidate.diff")

	if writeSinceHead {
		if err := writeRootFile(snapRoot, "since-head.diff", opts.SinceHeadDiff, 0o600); err != nil {
			return nil, fmt.Errorf("write since-head.diff: %w", err)
		}
		snap.SinceHeadDiffPath = filepath.Join(dir, "since-head.diff")
	}

	if strings.TrimSpace(opts.EarlierReview) != "" {
		if err := writeRootFile(snapRoot, "earlier-review.md", []byte(opts.EarlierReview), 0o600); err != nil {
			return nil, fmt.Errorf("write earlier-review.md: %w", err)
		}
		snap.EarlierReviewPath = filepath.Join(dir, "earlier-review.md")
	}

	meta := PRMetadata{
		Repository:       opts.Repository,
		PullRequest:      opts.PullRequest,
		Base:             opts.Base,
		Head:             opts.Head,
		PRAuthor:         opts.PRAuthor,
		ReviewerIdentity: opts.ReviewerIdentity,
		Title:            opts.Title,
		Body:             opts.Body,
		InterdiffStatus:  interdiffStatus,
		ChangedPaths:     changedPaths,
	}
	metaBytes, err := contract.MarshalDeterministicJSON(meta)
	if err != nil {
		return nil, fmt.Errorf("marshal pr.json: %w", err)
	}
	if err := writeRootFile(snapRoot, "pr.json", metaBytes, 0o600); err != nil {
		return nil, fmt.Errorf("write pr.json: %w", err)
	}
	snap.MetadataPath = filepath.Join(dir, "pr.json")

	if err := snapRoot.Close(); err != nil {
		return nil, fmt.Errorf("close snapshot root: %w", err)
	}
	rootClosed = true

	var tarSrc io.Reader
	switch {
	case opts.TarballReader != nil:
		tarSrc = opts.TarballReader
	case opts.TarballBytes != nil:
		if int64(len(opts.TarballBytes)) > maxCompressed {
			return nil, contract.NewRefusal(
				contract.RefusalDiffTooLarge,
				fmt.Sprintf("tarball compressed size is %d bytes, limit is %d", len(opts.TarballBytes), maxCompressed),
			)
		}
		tarSrc = bytes.NewReader(opts.TarballBytes)
	}
	if tarSrc != nil {
		repoDir := filepath.Join(dir, "repository")
		if err := extractTarGz(ctx, tarSrc, dir, repoDir, maxCompressed, maxExtracted, maxEntries); err != nil {
			return nil, err
		}
		snap.RepositoryDir = repoDir
	}

	succeeded = true
	return snap, nil
}

func resolveInterdiff(explicit InterdiffStatus, diff []byte, maxDiff int64) (InterdiffStatus, bool, error) {
	if explicit == "" {
		if len(diff) == 0 {
			return InterdiffEmpty, false, nil
		}
		if int64(len(diff)) > maxDiff {
			return InterdiffTooLarge, false, nil
		}
		return InterdiffIncluded, true, nil
	}
	if explicit == InterdiffIncluded {
		if len(diff) == 0 {
			return "", false, contract.NewRefusal(
				contract.RefusalArgumentInvalid,
				"interdiff_status is included but since-head diff is empty",
			)
		}
		if int64(len(diff)) > maxDiff {
			return InterdiffTooLarge, false, nil
		}
		return InterdiffIncluded, true, nil
	}
	return explicit, false, nil
}

func writeRootFile(root *os.Root, name string, data []byte, perm os.FileMode) (retErr error) {
	f, err := root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, perm)
	if err != nil {
		return err
	}
	defer func() {
		if err := f.Close(); err != nil && retErr == nil {
			retErr = err
		}
	}()
	if _, err := f.Write(data); err != nil {
		return err
	}
	return nil
}

type limitCountingReader struct {
	r     io.Reader
	limit int64
	read  int64
	over  bool
	label string
}

func (l *limitCountingReader) Read(p []byte) (int, error) {
	label := l.label
	if label == "" {
		label = "tarball stream"
	}
	if l.over {
		return 0, contract.NewRefusal(
			contract.RefusalDiffTooLarge,
			fmt.Sprintf("%s exceeds %d bytes", label, l.limit),
		)
	}
	if len(p) == 0 {
		return 0, nil
	}
	// Read at most one byte past limit so overflow fails immediately.
	rem := l.limit - l.read
	if rem < int64(len(p))-1 {
		p = p[:rem+1]
	}
	n, err := l.r.Read(p)
	l.read += int64(n)
	if l.read > l.limit {
		l.over = true
		return n, contract.NewRefusal(
			contract.RefusalDiffTooLarge,
			fmt.Sprintf("%s exceeds %d bytes", label, l.limit),
		)
	}
	return n, err
}

func extractTarGz(
	ctx context.Context,
	src io.Reader,
	snapDir string,
	repoDir string,
	maxCompressed int64,
	maxExtracted int64,
	maxEntries int,
) (retErr error) {
	const headerOverhead = int64(1 << 20)
	const maxSafeEntries = (math.MaxInt64 - headerOverhead) / 4096
	if int64(maxEntries) > maxSafeEntries {
		return contract.NewRefusal(contract.RefusalArgumentInvalid, "tarball entry limit overflows")
	}
	headerAllowance := int64(maxEntries)*4096 + headerOverhead
	if maxExtracted > math.MaxInt64-headerAllowance {
		return contract.NewRefusal(contract.RefusalArgumentInvalid, "tarball extraction limit overflows")
	}
	maxDecompressed := maxExtracted + headerAllowance

	stageDir := filepath.Join(snapDir, "repository-stage")
	if err := os.Mkdir(stageDir, 0o700); err != nil {
		return fmt.Errorf("create repository staging dir: %w", err)
	}
	defer func() {
		if retErr != nil {
			_ = os.RemoveAll(stageDir)
		}
	}()

	stageRoot, err := os.OpenRoot(stageDir)
	if err != nil {
		return fmt.Errorf("open repository staging root: %w", err)
	}
	stageClosed := false
	defer func() {
		if !stageClosed {
			_ = stageRoot.Close()
		}
	}()

	counted := &limitCountingReader{
		r:     src,
		limit: maxCompressed,
		label: "tarball compressed stream",
	}
	// Supply our own bufio.Reader so gzip.Reader does not hide trailing bytes
	// inside an inaccessible internal buffer after EOF.
	br := bufio.NewReader(counted)
	gz, err := gzip.NewReader(br)
	if err != nil {
		var ref *contract.RefusalError
		if errors.As(err, &ref) {
			return ref
		}
		return contract.WrapRefusal(contract.RefusalArgumentInvalid, "invalid gzip tarball", err)
	}
	gz.Multistream(false)
	gzClosed := false
	defer func() {
		if !gzClosed {
			_ = gz.Close()
		}
	}()

	// Bound ALL decompressed bytes (PAX/GNU extended headers, tar framing, and
	// file bodies) before archive/tar parses headers.
	decompressed := &limitCountingReader{
		r:     gz,
		limit: maxDecompressed,
		label: "tarball decompressed stream",
	}
	tr := tar.NewReader(decompressed)
	seenFiles := make(map[string]struct{})
	seenExplicitDirs := make(map[string]struct{})
	implicitDirs := make(map[string]struct{})
	topLevel := make(map[string]struct{})
	var (
		hasTopLevelFile bool
		seenRootDot     bool
		entries         int
		totalExtracted  int64
	)

	for {
		if err := ctx.Err(); err != nil {
			return contract.WrapRefusal(contract.RefusalCancelled, "tarball extraction cancelled", err)
		}
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			if decompressed.over {
				return contract.NewRefusal(
					contract.RefusalDiffTooLarge,
					fmt.Sprintf("tarball decompressed stream exceeds %d bytes", maxDecompressed),
				)
			}
			if counted.over {
				return contract.NewRefusal(
					contract.RefusalDiffTooLarge,
					fmt.Sprintf("tarball compressed stream exceeds %d bytes", maxCompressed),
				)
			}
			var ref *contract.RefusalError
			if errors.As(err, &ref) {
				return ref
			}
			return contract.WrapRefusal(contract.RefusalArgumentInvalid, "read tar entry", err)
		}

		entries++
		if entries > maxEntries {
			return contract.NewRefusal(
				contract.RefusalArgumentInvalid,
				fmt.Sprintf("tarball exceeds max entries (%d)", maxEntries),
			)
		}

		norm, isRootDot, err := validateTarPath(hdr.Name)
		if err != nil {
			return contract.WrapRefusal(contract.RefusalArgumentInvalid, "unsafe tarball path", err)
		}

		switch hdr.Typeflag {
		case tar.TypeDir:
			if hdr.Size != 0 {
				return contract.NewRefusal(contract.RefusalArgumentInvalid, "tarball directory entry has non-zero size")
			}
			if isRootDot {
				if seenRootDot {
					return contract.NewRefusal(contract.RefusalArgumentInvalid, "duplicate root directory entry in tarball")
				}
				seenRootDot = true
				continue
			}
			if _, exists := seenExplicitDirs[norm]; exists {
				return contract.NewRefusal(contract.RefusalArgumentInvalid, fmt.Sprintf("duplicate tarball path %q", norm))
			}
			if _, exists := seenFiles[norm]; exists {
				return contract.NewRefusal(contract.RefusalArgumentInvalid, fmt.Sprintf("tarball path conflict %q", norm))
			}
			if err := ensureDirPath(stageRoot, norm, seenFiles, seenExplicitDirs, implicitDirs); err != nil {
				return err
			}
			seenExplicitDirs[norm] = struct{}{}
			first := firstPathSegment(norm)
			topLevel[first] = struct{}{}

		case tar.TypeReg:
			if isRootDot {
				return contract.NewRefusal(contract.RefusalArgumentInvalid, "tarball file entry cannot be root directory")
			}
			if hdr.Size < 0 {
				return contract.NewRefusal(contract.RefusalArgumentInvalid, "tarball entry has negative size")
			}
			if hdr.Size > maxExtracted-totalExtracted {
				return contract.NewRefusal(
					contract.RefusalDiffTooLarge,
					fmt.Sprintf("tarball exceeds max extracted bytes (%d)", maxExtracted),
				)
			}
			if _, exists := seenFiles[norm]; exists {
				return contract.NewRefusal(contract.RefusalArgumentInvalid, fmt.Sprintf("duplicate tarball path %q", norm))
			}
			if _, exists := seenExplicitDirs[norm]; exists {
				return contract.NewRefusal(contract.RefusalArgumentInvalid, fmt.Sprintf("tarball path conflict %q", norm))
			}
			if _, exists := implicitDirs[norm]; exists {
				return contract.NewRefusal(contract.RefusalArgumentInvalid, fmt.Sprintf("tarball path conflict %q", norm))
			}

			parent := path.Dir(norm)
			if parent != "." {
				if err := ensureDirPath(stageRoot, parent, seenFiles, seenExplicitDirs, implicitDirs); err != nil {
					return err
				}
			}

			mode := os.FileMode(0o600)
			if hdr.Mode&0o111 != 0 {
				mode = 0o700
			}
			written, err := copyTarFile(ctx, stageRoot, norm, mode, tr, hdr.Size, maxExtracted-totalExtracted)
			if err != nil {
				return err
			}
			totalExtracted += written
			seenFiles[norm] = struct{}{}

			first := firstPathSegment(norm)
			topLevel[first] = struct{}{}
			if !strings.ContainsRune(norm, '/') {
				hasTopLevelFile = true
			}

		default:
			return contract.NewRefusal(
				contract.RefusalArgumentInvalid,
				fmt.Sprintf("disallowed tarball entry type %q for %q", string(hdr.Typeflag), norm),
			)
		}
	}

	if err := ctx.Err(); err != nil {
		return contract.WrapRefusal(contract.RefusalCancelled, "tarball extraction cancelled", err)
	}
	// Drain remaining gzip bytes through the decompressed bound so gzip CRC32/ISIZE
	// are verified and post-tar padding inside the member counts toward the cap.
	if _, err := io.Copy(io.Discard, decompressed); err != nil {
		var ref *contract.RefusalError
		if errors.As(err, &ref) {
			return ref
		}
		return contract.WrapRefusal(contract.RefusalArgumentInvalid, "verify gzip tarball stream", err)
	}

	if err := gz.Close(); err != nil {
		var ref *contract.RefusalError
		if errors.As(err, &ref) {
			return ref
		}
		return contract.WrapRefusal(contract.RefusalArgumentInvalid, "close gzip stream", err)
	}
	gzClosed = true

	// Refuse any trailing bytes after the single gzip member (including buffered
	// bytes, concatenated streams, or over-cap suffixes).
	if counted.over {
		return contract.NewRefusal(
			contract.RefusalDiffTooLarge,
			fmt.Sprintf("tarball compressed stream exceeds %d bytes", maxCompressed),
		)
	}
	if br.Buffered() > 0 {
		return contract.NewRefusal(contract.RefusalArgumentInvalid, "tarball contains trailing data after gzip stream")
	}
	var trailing [1]byte
	tn, terr := br.Read(trailing[:])
	if tn > 0 {
		return contract.NewRefusal(contract.RefusalArgumentInvalid, "tarball contains trailing data after gzip stream")
	}
	if terr != nil && !errors.Is(terr, io.EOF) {
		var ref *contract.RefusalError
		if errors.As(terr, &ref) {
			return ref
		}
		return contract.WrapRefusal(contract.RefusalArgumentInvalid, "read trailing tarball data", terr)
	}

	// Close stageRoot before renaming directories (required on Windows).
	if err := stageRoot.Close(); err != nil {
		return fmt.Errorf("close repository staging root: %w", err)
	}
	stageClosed = true

	if len(topLevel) == 1 && !hasTopLevelFile {
		var single string
		for name := range topLevel {
			single = name
		}
		if single == "" || single == "." || single == ".." || strings.ContainsAny(single, "/\\\x00") || hasWindowsDrivePrefix(single) {
			return contract.NewRefusal(contract.RefusalArgumentInvalid, "unsafe top-level tarball directory name")
		}
		absStage, err := filepath.Abs(stageDir)
		if err != nil {
			return fmt.Errorf("resolve repository staging dir: %w", err)
		}
		singlePath := filepath.Join(absStage, filepath.FromSlash(single))
		prefix := absStage
		if !strings.HasSuffix(prefix, string(os.PathSeparator)) {
			prefix += string(os.PathSeparator)
		}
		if !strings.HasPrefix(singlePath, prefix) {
			return contract.NewRefusal(contract.RefusalArgumentInvalid, "unsafe top-level tarball directory name")
		}
		if err := os.Rename(singlePath, repoDir); err != nil {
			return fmt.Errorf("promote stripped repository root: %w", err)
		}
		if err := os.Remove(stageDir); err != nil {
			return fmt.Errorf("remove repository staging dir: %w", err)
		}
		return nil
	}

	if err := os.Rename(stageDir, repoDir); err != nil {
		return fmt.Errorf("promote repository dir: %w", err)
	}
	return nil
}

func copyTarFile(
	ctx context.Context,
	root *os.Root,
	norm string,
	mode os.FileMode,
	tr io.Reader,
	declaredSize int64,
	maxRemaining int64,
) (written int64, retErr error) {
	rel := filepath.FromSlash(norm)
	absBase, err := filepath.Abs(root.Name())
	if err != nil {
		return 0, fmt.Errorf("resolve snapshot root dir: %w", err)
	}
	target := filepath.Join(absBase, rel)
	prefix := absBase
	if !strings.HasSuffix(prefix, string(os.PathSeparator)) {
		prefix += string(os.PathSeparator)
	}
	if !strings.HasPrefix(target, prefix) {
		return 0, contract.NewRefusal(contract.RefusalArgumentInvalid, "unsafe tarball file path")
	}
	f, err := root.OpenFile(rel, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if err != nil {
		return 0, contract.WrapRefusal(contract.RefusalArgumentInvalid, fmt.Sprintf("create tarball file %q", norm), err)
	}
	defer func() {
		if err := f.Close(); err != nil && retErr == nil {
			retErr = fmt.Errorf("close tarball file %q: %w", norm, err)
		}
	}()

	limited := io.LimitReader(tr, maxRemaining+1)
	buf := make([]byte, 32<<10)
	for {
		if err := ctx.Err(); err != nil {
			return written, contract.WrapRefusal(contract.RefusalCancelled, "tarball extraction cancelled", err)
		}
		n, rerr := limited.Read(buf)
		if n > 0 {
			if int64(n) > maxRemaining-written {
				return written, contract.NewRefusal(
					contract.RefusalDiffTooLarge,
					"tarball exceeds max extracted bytes",
				)
			}
			nw, werr := f.Write(buf[:n])
			written += int64(nw)
			if werr != nil {
				return written, fmt.Errorf("write tarball file %q: %w", norm, werr)
			}
			if nw != n {
				return written, io.ErrShortWrite
			}
		}
		if errors.Is(rerr, io.EOF) {
			break
		}
		if rerr != nil {
			var ref *contract.RefusalError
			if errors.As(rerr, &ref) {
				return written, ref
			}
			return written, contract.WrapRefusal(contract.RefusalArgumentInvalid, fmt.Sprintf("read tarball file %q", norm), rerr)
		}
	}
	if written != declaredSize {
		return written, contract.NewRefusal(
			contract.RefusalArgumentInvalid,
			fmt.Sprintf("tarball file %q size mismatch: wrote %d, declared %d", norm, written, declaredSize),
		)
	}
	return written, nil
}

func ensureDirPath(
	root *os.Root,
	norm string,
	seenFiles map[string]struct{},
	seenExplicitDirs map[string]struct{},
	implicitDirs map[string]struct{},
) error {
	absBase, err := filepath.Abs(root.Name())
	if err != nil {
		return fmt.Errorf("resolve snapshot root dir: %w", err)
	}
	prefix := absBase
	if !strings.HasSuffix(prefix, string(os.PathSeparator)) {
		prefix += string(os.PathSeparator)
	}
	parts := strings.Split(norm, "/")
	cur := ""
	for _, part := range parts {
		if cur == "" {
			cur = part
		} else {
			cur = cur + "/" + part
		}
		if _, isFile := seenFiles[cur]; isFile {
			return contract.NewRefusal(contract.RefusalArgumentInvalid, fmt.Sprintf("tarball path conflict %q", cur))
		}
		if _, exists := seenExplicitDirs[cur]; exists {
			continue
		}
		if _, exists := implicitDirs[cur]; exists {
			continue
		}
		rel := filepath.FromSlash(cur)
		target := filepath.Join(absBase, rel)
		if !strings.HasPrefix(target, prefix) {
			return contract.NewRefusal(contract.RefusalArgumentInvalid, "unsafe tarball directory path")
		}
		if err := root.Mkdir(rel, 0o700); err != nil {
			return contract.WrapRefusal(contract.RefusalArgumentInvalid, fmt.Sprintf("create tarball directory %q", cur), err)
		}
		implicitDirs[cur] = struct{}{}
	}
	return nil
}

func validateTarPath(raw string) (norm string, isRootDot bool, err error) {
	if raw == "" {
		return "", false, fmt.Errorf("empty entry name")
	}
	if strings.IndexByte(raw, 0) >= 0 {
		return "", false, fmt.Errorf("NUL byte in entry name")
	}
	if strings.IndexByte(raw, '\\') >= 0 {
		return "", false, fmt.Errorf("backslash in entry name")
	}
	if strings.HasPrefix(raw, "/") {
		return "", false, fmt.Errorf("absolute path")
	}
	if hasWindowsDrivePrefix(raw) {
		return "", false, fmt.Errorf("Windows drive prefix")
	}

	rawParts := strings.Split(raw, "/")
	// Allow trailing slash(es) on directory paths; reject interior empty segments.
	for len(rawParts) > 0 && rawParts[len(rawParts)-1] == "" {
		rawParts = rawParts[:len(rawParts)-1]
	}
	if len(rawParts) == 0 {
		return "", false, fmt.Errorf("empty path after trimming slashes")
	}

	// Strip leading "." segments (e.g. "./file.go" or ".").
	i := 0
	for i < len(rawParts) && rawParts[i] == "." {
		i++
	}
	if i == len(rawParts) {
		return ".", true, nil
	}

	clean := make([]string, 0, len(rawParts)-i)
	for ; i < len(rawParts); i++ {
		seg := rawParts[i]
		if seg == "" {
			return "", false, fmt.Errorf("empty path segment")
		}
		if seg == "." {
			return "", false, fmt.Errorf("non-leading dot segment")
		}
		if seg == ".." {
			return "", false, fmt.Errorf("parent directory traversal")
		}
		if hasWindowsDrivePrefix(seg) {
			return "", false, fmt.Errorf("Windows drive prefix")
		}
		trimmed := strings.TrimRight(seg, ". ")
		if trimmed == "" {
			return "", false, fmt.Errorf("dot/space-only path segment")
		}
		if strings.EqualFold(trimmed, ".git") {
			return "", false, fmt.Errorf(".git path segment is forbidden")
		}
		clean = append(clean, seg)
	}
	return strings.Join(clean, "/"), false, nil
}

func hasWindowsDrivePrefix(s string) bool {
	if len(s) < 2 || s[1] != ':' {
		return false
	}
	c := s[0]
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func firstPathSegment(norm string) string {
	first, _, _ := strings.Cut(norm, "/")
	return first
}
