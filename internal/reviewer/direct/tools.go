// Package direct implements a pure-Go direct LLM reviewer backend with
// os.Root-confined read-only tools and hardened HTTP wire clients.
package direct

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/mikomiel/review-guard/internal/contract"
)

const (
	maxToolOutputBytes  = 32 << 10
	maxGrepFileBytes    = 2 << 20
	maxGrepPatternBytes = 512
	maxGrepSnippetBytes = 300
	maxBinaryProbeBytes = 8192
	defaultReadLines    = 200
	maxReadLines        = 500
	maxReadLineBytes    = 64 << 10
	defaultGrepResults  = 50
	maxGrepResults      = 100
	defaultFindResults  = 100
	maxFindResults      = 200
	defaultLSEntries    = 100
	maxLSEntries        = 200

	readTruncMarker    = "[output truncated]\n"
	resultsTruncMarker = "[results truncated]\n"
	entriesTruncMarker = "[entries truncated]\n"
)

// ToolSpec describes one read-only tool schema advertised to the model.
type ToolSpec struct {
	Name        string
	Description string
	Schema      map[string]any
}

// Toolbox exposes read-only read, grep, find, and ls tools confined to a
// canonicalized snapshot directory via os.Root.
type Toolbox struct {
	root  *os.Root
	specs []ToolSpec

	mu        sync.Mutex
	filesRead []contract.FileRead
	// readRanges holds only what the read tool returned. filesRead also holds
	// grep hits, which do not count as reading a file.
	readRanges []contract.FileRead
}

// NewToolbox canonicalizes snapshotDir and opens it with os.Root.
func NewToolbox(snapshotDir string) (*Toolbox, error) {
	if strings.TrimSpace(snapshotDir) == "" {
		return nil, errors.New("snapshot directory is required")
	}
	absDir, err := filepath.Abs(snapshotDir)
	if err != nil {
		return nil, fmt.Errorf("resolve snapshot directory: %w", err)
	}
	canonicalDir, err := filepath.EvalSymlinks(absDir)
	if err != nil {
		return nil, fmt.Errorf("canonicalize snapshot directory: %w", err)
	}
	info, err := os.Stat(canonicalDir)
	if err != nil {
		return nil, fmt.Errorf("stat snapshot directory: %w", err)
	}
	if !info.IsDir() {
		return nil, errors.New("snapshot path is not a directory")
	}
	root, err := os.OpenRoot(canonicalDir)
	if err != nil {
		return nil, fmt.Errorf("open snapshot root: %w", err)
	}

	specs := []ToolSpec{
		{
			Name:        "read",
			Description: "Read a bounded UTF-8 text line range from a file inside the snapshot.",
			Schema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"path":       map[string]any{"type": "string", "description": "Snapshot-relative file path using forward slashes."},
					"start_line": map[string]any{"type": "integer", "minimum": 1, "description": "1-based start line (default 1)."},
					"end_line":   map[string]any{"type": "integer", "minimum": 1, "description": "1-based end line (default start_line+199, max 500 lines)."},
				},
				"required":             []string{"path"},
				"additionalProperties": false,
			},
		},
		{
			Name:        "grep",
			Description: "Search text files inside the snapshot using a Go RE2 regular expression.",
			Schema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"pattern":     map[string]any{"type": "string", "description": "Go RE2 regex pattern (max 512 bytes)."},
					"path":        map[string]any{"type": "string", "description": "Snapshot-relative directory or file (default '.')."},
					"glob":        map[string]any{"type": "string", "description": "Optional basename glob filter."},
					"max_results": map[string]any{"type": "integer", "minimum": 1, "maximum": maxGrepResults, "description": "Maximum matches (default 50)."},
				},
				"required":             []string{"pattern"},
				"additionalProperties": false,
			},
		},
		{
			Name:        "find",
			Description: "List files and directories under a snapshot path matching an optional glob or substring.",
			Schema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"path":        map[string]any{"type": "string", "description": "Snapshot-relative directory (default '.')."},
					"pattern":     map[string]any{"type": "string", "description": "Optional glob or case-insensitive substring."},
					"max_results": map[string]any{"type": "integer", "minimum": 1, "maximum": maxFindResults, "description": "Maximum entries (default 100)."},
				},
				"additionalProperties": false,
			},
		},
		{
			Name:        "ls",
			Description: "List direct entries of a directory inside the snapshot.",
			Schema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"path":        map[string]any{"type": "string", "description": "Snapshot-relative directory (default '.')."},
					"max_entries": map[string]any{"type": "integer", "minimum": 1, "maximum": maxLSEntries, "description": "Maximum entries (default 100)."},
				},
				"additionalProperties": false,
			},
		},
	}

	return &Toolbox{
		root:      root,
		specs:     specs,
		filesRead: make([]contract.FileRead, 0),
	}, nil
}

// Close releases the underlying os.Root handle.
func (t *Toolbox) Close() error {
	if t == nil || t.root == nil {
		return nil
	}
	return t.root.Close()
}

// Specs returns a copy of the read-only tool definitions.
func (t *Toolbox) Specs() []ToolSpec {
	return slices.Clone(t.specs)
}

// FilesRead returns the deterministic, sorted, deduplicated list of files and
// line ranges actually inspected through this toolbox. It never returns nil.
func (t *Toolbox) FilesRead() []contract.FileRead {
	t.mu.Lock()
	defer t.mu.Unlock()

	if len(t.filesRead) == 0 {
		return []contract.FileRead{}
	}

	sorted := slices.Clone(t.filesRead)
	slices.SortFunc(sorted, func(a, b contract.FileRead) int {
		if c := cmp.Compare(a.Path, b.Path); c != 0 {
			return c
		}
		if c := cmp.Compare(a.StartLine, b.StartLine); c != 0 {
			return c
		}
		return cmp.Compare(a.EndLine, b.EndLine)
	})

	out := make([]contract.FileRead, 0, len(sorted))
	hasRanged := make(map[string]bool)
	for _, fr := range sorted {
		if fr.StartLine > 0 && fr.EndLine >= fr.StartLine {
			hasRanged[fr.Path] = true
		}
	}

	for _, fr := range sorted {
		if fr.StartLine == 0 && fr.EndLine == 0 && hasRanged[fr.Path] {
			continue
		}
		if len(out) == 0 {
			out = append(out, fr)
			continue
		}
		prev := &out[len(out)-1]
		if prev.Path == fr.Path {
			if prev.StartLine == fr.StartLine && prev.EndLine == fr.EndLine {
				continue
			}
			if prev.StartLine > 0 && fr.StartLine > 0 && fr.StartLine <= prev.EndLine+1 {
				if fr.EndLine > prev.EndLine {
					prev.EndLine = fr.EndLine
				}
				continue
			}
		}
		out = append(out, fr)
	}
	return out
}

func (t *Toolbox) recordFileRead(fr contract.FileRead) {
	t.mu.Lock()
	t.filesRead = append(t.filesRead, fr)
	t.mu.Unlock()
}

// unreadLines returns the line ranges of the snapshot file rel that no read
// call returned, for example "1, 201-450". It returns "" when reads cover the
// whole file.
//
// A line that read cut ("[line truncated]") counts as read. No tool can return
// the rest of such a line, so to require it would make every change with one
// very long line, such as a generated file, impossible to approve.
func (t *Toolbox) unreadLines(rel string) (string, error) {
	total, err := t.countLines(rel)
	if err != nil {
		return "", err
	}

	t.mu.Lock()
	reads := slices.Clone(t.readRanges)
	t.mu.Unlock()
	slices.SortFunc(reads, func(a, b contract.FileRead) int {
		return cmp.Compare(a.StartLine, b.StartLine)
	})

	var gaps []string
	next := 1 // first line not yet covered
	addGap := func(last int) {
		switch {
		case last == next:
			gaps = append(gaps, strconv.Itoa(next))
		case last > next:
			gaps = append(gaps, fmt.Sprintf("%d-%d", next, last))
		}
	}
	for _, fr := range reads {
		if fr.Path != rel || fr.StartLine == 0 {
			continue
		}
		addGap(fr.StartLine - 1)
		next = max(next, fr.EndLine+1)
	}
	addGap(total)
	return strings.Join(gaps, ", "), nil
}

// countLines counts the lines of rel the same way read numbers them.
func (t *Toolbox) countLines(rel string) (int, error) {
	f, err := t.openRegular(rel)
	if err != nil {
		return 0, err
	}
	defer func() { _ = f.Close() }()

	buf := make([]byte, 32<<10)
	lines := 0
	last := byte('\n')
	for {
		n, err := f.Read(buf)
		if n > 0 {
			lines += bytes.Count(buf[:n], []byte{'\n'})
			last = buf[n-1]
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return 0, fmt.Errorf("read %q: %w", rel, err)
		}
	}
	if last != '\n' {
		lines++
	}
	return lines, nil
}

// openRegular opens a regular, non-symlink file inside the snapshot root.
func (t *Toolbox) openRegular(rel string) (*os.File, error) {
	linfo, err := t.root.Lstat(rel)
	if err != nil {
		return nil, fmt.Errorf("stat %q: %w", rel, err)
	}
	if linfo.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("symlinks are not permitted: %q", rel)
	}
	if linfo.IsDir() {
		return nil, fmt.Errorf("%q is a directory", rel)
	}
	if !linfo.Mode().IsRegular() {
		return nil, fmt.Errorf("%q is not a regular file", rel)
	}

	f, err := t.root.Open(rel)
	if err != nil {
		return nil, fmt.Errorf("open %q: %w", rel, err)
	}
	finfo, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("stat open %q: %w", rel, err)
	}
	if !finfo.Mode().IsRegular() {
		_ = f.Close()
		return nil, fmt.Errorf("%q is not a regular file", rel)
	}
	return f, nil
}

// Execute runs one read-only tool confined to the snapshot root.
func (t *Toolbox) Execute(ctx context.Context, name string, rawArgs []byte) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	rawArgs = bytes.TrimSpace(rawArgs)
	if len(rawArgs) == 0 || bytes.Equal(rawArgs, []byte("null")) {
		rawArgs = []byte("{}")
	}

	switch name {
	case "read":
		return t.execRead(ctx, rawArgs)
	case "grep":
		return t.execGrep(ctx, rawArgs)
	case "find":
		return t.execFind(ctx, rawArgs)
	case "ls":
		return t.execLS(ctx, rawArgs)
	default:
		return "", fmt.Errorf("unknown tool %q", name)
	}
}

func (t *Toolbox) execRead(ctx context.Context, raw []byte) (string, error) {
	var args struct {
		Path      string `json:"path"`
		StartLine int    `json:"start_line"`
		EndLine   int    `json:"end_line"`
	}
	if err := jsonv2.Unmarshal(raw, &args, jsonv2.RejectUnknownMembers(true)); err != nil {
		return "", fmt.Errorf("invalid read arguments: %w", err)
	}
	rel, err := cleanRelPath(args.Path, false)
	if err != nil {
		return "", err
	}
	if err := t.rejectSymlinkComponents(rel); err != nil {
		return "", err
	}
	startLine := args.StartLine
	if startLine == 0 {
		startLine = 1
	}
	if startLine < 1 {
		return "", errors.New("start_line must be >= 1")
	}
	endLine := args.EndLine
	if endLine == 0 {
		endLine = startLine + defaultReadLines - 1
	}
	if endLine < startLine {
		return "", errors.New("end_line must be >= start_line")
	}
	if endLine-startLine+1 > maxReadLines {
		endLine = startLine + maxReadLines - 1
	}

	f, err := t.openRegular(rel)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()

	probe, err := readProbe(f)
	if err != nil {
		return "", fmt.Errorf("read %q: %w", rel, err)
	}
	if bytes.IndexByte(probe, 0) >= 0 {
		return "", fmt.Errorf("%q appears to be a binary file", rel)
	}

	reader := bufio.NewReaderSize(io.MultiReader(bytes.NewReader(probe), f), 8192)
	var out strings.Builder
	truncated := false
	firstEmitted := 0
	lastEmitted := 0
	for lineNo := 1; lineNo <= endLine; lineNo++ {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		line, lineTrunc, readErr := readBoundedLine(ctx, reader, maxReadLineBytes)
		if readErr != nil && readErr != io.EOF {
			return "", fmt.Errorf("read %q: %w", rel, readErr)
		}
		if readErr == io.EOF && len(line) == 0 {
			break
		}
		if lineNo >= startLine {
			clean := sanitizeUTF8(strings.TrimSuffix(line, "\r"))
			if lineTrunc {
				clean += " [line truncated]"
			}
			entry := fmt.Sprintf("%d: %s\n", lineNo, clean)
			if out.Len()+len(entry)+len(readTruncMarker) > maxToolOutputBytes {
				if out.Len() == 0 {
					prefix := fmt.Sprintf("%d: ", lineNo)
					lineTruncSuffix := " [line truncated]\n"
					budget := maxToolOutputBytes - len(prefix) - len(lineTruncSuffix) - len(readTruncMarker)
					if budget > 0 {
						clipped := capToolUTF8(sanitizeUTF8(strings.TrimSuffix(line, "\r")), budget)
						out.WriteString(prefix)
						out.WriteString(clipped)
						out.WriteString(lineTruncSuffix)
						firstEmitted = lineNo
						lastEmitted = lineNo
					}
				}
				truncated = true
				break
			}
			out.WriteString(entry)
			if firstEmitted == 0 {
				firstEmitted = lineNo
			}
			lastEmitted = lineNo
		}
		if readErr == io.EOF {
			break
		}
	}
	if truncated {
		out.WriteString(readTruncMarker)
	}
	fr := contract.FileRead{
		Path:      rel,
		StartLine: firstEmitted,
		EndLine:   lastEmitted,
	}
	t.recordFileRead(fr)
	t.mu.Lock()
	t.readRanges = append(t.readRanges, fr)
	t.mu.Unlock()
	return capToolUTF8(out.String(), maxToolOutputBytes), nil
}

func (t *Toolbox) execGrep(ctx context.Context, raw []byte) (string, error) {
	var args struct {
		Pattern    string `json:"pattern"`
		Path       string `json:"path"`
		Glob       string `json:"glob"`
		MaxResults int    `json:"max_results"`
	}
	if err := jsonv2.Unmarshal(raw, &args, jsonv2.RejectUnknownMembers(true)); err != nil {
		return "", fmt.Errorf("invalid grep arguments: %w", err)
	}
	if args.Pattern == "" {
		return "", errors.New("pattern is required")
	}
	if len(args.Pattern) > maxGrepPatternBytes {
		return "", fmt.Errorf("pattern exceeds %d bytes", maxGrepPatternBytes)
	}
	re, err := regexp.Compile(args.Pattern)
	if err != nil {
		return "", fmt.Errorf("invalid regex pattern: %w", err)
	}
	if args.Glob != "" {
		if _, merr := path.Match(args.Glob, "example.go"); merr != nil {
			return "", fmt.Errorf("invalid glob %q: %w", args.Glob, merr)
		}
	}
	rel, err := cleanRelPath(args.Path, true)
	if err != nil {
		return "", err
	}
	if err := t.rejectSymlinkComponents(rel); err != nil {
		return "", err
	}
	maxRes := args.MaxResults
	if maxRes == 0 {
		maxRes = defaultGrepResults
	}
	if maxRes < 1 || maxRes > maxGrepResults {
		return "", fmt.Errorf("max_results must be between 1 and %d", maxGrepResults)
	}

	var out strings.Builder
	var matchedReads []contract.FileRead
	matches := 0
	stoppedEarly := false
	errStop := errors.New("stop walk")

	walkErr := fs.WalkDir(t.root.FS(), rel, func(p string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return nil
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if d.Type()&fs.ModeSymlink != 0 {
			return nil
		}
		if d.IsDir() {
			if p != "." && isGitComponent(d.Name()) {
				return fs.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		if isGitPath(p) {
			return nil
		}
		if args.Glob != "" {
			ok, _ := path.Match(args.Glob, path.Base(p))
			if !ok {
				return nil
			}
		}

		fileMatches, stop, ferr := t.grepOneFile(ctx, p, re, maxRes-matches, &out, &matchedReads)
		matches += fileMatches
		if ferr != nil {
			return ferr
		}
		if stop {
			stoppedEarly = true
			return errStop
		}
		return nil
	})
	if walkErr != nil && !errors.Is(walkErr, errStop) {
		return "", walkErr
	}
	for _, fr := range matchedReads {
		t.recordFileRead(fr)
	}
	if matches == 0 {
		return "no matches\n", nil
	}
	if stoppedEarly && out.Len()+len(resultsTruncMarker) <= maxToolOutputBytes {
		out.WriteString(resultsTruncMarker)
	}
	return capToolUTF8(out.String(), maxToolOutputBytes), nil
}

func (t *Toolbox) grepOneFile(
	ctx context.Context,
	p string,
	re *regexp.Regexp,
	remaining int,
	out *strings.Builder,
	matchedReads *[]contract.FileRead,
) (int, bool, error) {
	linfo, err := t.root.Lstat(p)
	if err != nil || linfo.Mode()&os.ModeSymlink != 0 || !linfo.Mode().IsRegular() {
		return 0, false, nil
	}
	if linfo.Size() > maxGrepFileBytes {
		return 0, false, nil
	}

	f, err := t.root.Open(p)
	if err != nil {
		return 0, false, nil
	}
	defer func() { _ = f.Close() }()

	finfo, err := f.Stat()
	if err != nil || !finfo.Mode().IsRegular() || finfo.Size() > maxGrepFileBytes {
		return 0, false, nil
	}

	limited := io.LimitReader(f, maxGrepFileBytes+1)
	probe, err := readProbe(limited)
	if err != nil || bytes.IndexByte(probe, 0) >= 0 {
		return 0, false, nil
	}

	reader := bufio.NewReaderSize(io.MultiReader(bytes.NewReader(probe), limited), 8192)
	bytesSeen := int64(0)
	matches := 0
	for lineNo := 1; ; lineNo++ {
		if err := ctx.Err(); err != nil {
			return matches, false, err
		}
		line, lineTrunc, rerr := readBoundedLine(ctx, reader, maxGrepFileBytes)
		bytesSeen += int64(len(line))
		if lineTrunc || bytesSeen > maxGrepFileBytes {
			return matches, false, nil
		}
		if rerr != nil && rerr != io.EOF {
			if err := ctx.Err(); err != nil {
				return matches, false, err
			}
			return matches, false, nil
		}
		if rerr == io.EOF && len(line) == 0 {
			break
		}
		trimmed := strings.TrimSuffix(line, "\r")
		if re.MatchString(trimmed) {
			snippet := capToolUTF8(sanitizeUTF8(trimmed), maxGrepSnippetBytes)
			entry := fmt.Sprintf("%s:%d: %s\n", p, lineNo, snippet)
			if out.Len()+len(entry)+len(resultsTruncMarker) > maxToolOutputBytes {
				return matches, true, nil
			}
			out.WriteString(entry)
			*matchedReads = append(*matchedReads, contract.FileRead{
				Path:      p,
				StartLine: lineNo,
				EndLine:   lineNo,
			})
			matches++
			if matches >= remaining {
				return matches, true, nil
			}
		}
		if rerr == io.EOF {
			break
		}
	}
	return matches, false, nil
}

func (t *Toolbox) execFind(ctx context.Context, raw []byte) (string, error) {
	var args struct {
		Path       string `json:"path"`
		Pattern    string `json:"pattern"`
		MaxResults int    `json:"max_results"`
	}
	if err := jsonv2.Unmarshal(raw, &args, jsonv2.RejectUnknownMembers(true)); err != nil {
		return "", fmt.Errorf("invalid find arguments: %w", err)
	}
	rel, err := cleanRelPath(args.Path, true)
	if err != nil {
		return "", err
	}
	if err := t.rejectSymlinkComponents(rel); err != nil {
		return "", err
	}
	maxRes := args.MaxResults
	if maxRes == 0 {
		maxRes = defaultFindResults
	}
	if maxRes < 1 || maxRes > maxFindResults {
		return "", fmt.Errorf("max_results must be between 1 and %d", maxFindResults)
	}
	hasGlobMeta := strings.ContainsAny(args.Pattern, "*?[")
	if hasGlobMeta {
		if _, merr := path.Match(args.Pattern, "example.go"); merr != nil {
			return "", fmt.Errorf("invalid pattern %q: %w", args.Pattern, merr)
		}
	}
	lowerSub := strings.ToLower(args.Pattern)

	entries := make([]string, 0)
	truncated := false
	errStop := errors.New("stop walk")
	walkErr := fs.WalkDir(t.root.FS(), rel, func(p string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return nil
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if p == "." {
			return nil
		}
		if d.Type()&fs.ModeSymlink != 0 {
			return nil
		}
		if d.IsDir() && isGitComponent(d.Name()) {
			return fs.SkipDir
		}
		if isGitPath(p) {
			return nil
		}
		if args.Pattern != "" {
			if hasGlobMeta {
				okBase, _ := path.Match(args.Pattern, d.Name())
				okFull, _ := path.Match(args.Pattern, p)
				if !okBase && !okFull {
					return nil
				}
			} else if !strings.Contains(strings.ToLower(p), lowerSub) {
				return nil
			}
		}
		if len(entries) >= maxRes {
			truncated = true
			return errStop
		}
		label := p
		if d.IsDir() {
			label += "/"
		}
		entries = append(entries, sanitizeUTF8(label))
		return nil
	})
	if walkErr != nil && !errors.Is(walkErr, errStop) {
		return "", walkErr
	}
	if len(entries) == 0 {
		return "no entries\n", nil
	}
	slices.Sort(entries)

	var out strings.Builder
	for _, entry := range entries {
		line := entry + "\n"
		if out.Len()+len(line)+len(resultsTruncMarker) > maxToolOutputBytes {
			truncated = true
			break
		}
		out.WriteString(line)
	}
	if truncated && out.Len()+len(resultsTruncMarker) <= maxToolOutputBytes {
		out.WriteString(resultsTruncMarker)
	}
	return capToolUTF8(out.String(), maxToolOutputBytes), nil
}

func (t *Toolbox) execLS(ctx context.Context, raw []byte) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	var args struct {
		Path       string `json:"path"`
		MaxEntries int    `json:"max_entries"`
	}
	if err := jsonv2.Unmarshal(raw, &args, jsonv2.RejectUnknownMembers(true)); err != nil {
		return "", fmt.Errorf("invalid ls arguments: %w", err)
	}
	rel, err := cleanRelPath(args.Path, true)
	if err != nil {
		return "", err
	}
	if err := t.rejectSymlinkComponents(rel); err != nil {
		return "", err
	}
	maxEnt := args.MaxEntries
	if maxEnt == 0 {
		maxEnt = defaultLSEntries
	}
	if maxEnt < 1 || maxEnt > maxLSEntries {
		return "", fmt.Errorf("max_entries must be between 1 and %d", maxLSEntries)
	}

	entries, err := fs.ReadDir(t.root.FS(), rel)
	if err != nil {
		return "", fmt.Errorf("readdir %q: %w", rel, err)
	}
	filtered := make([]fs.DirEntry, 0, len(entries))
	for _, e := range entries {
		if isGitComponent(e.Name()) {
			continue
		}
		filtered = append(filtered, e)
	}
	slices.SortFunc(filtered, func(a, b fs.DirEntry) int {
		return strings.Compare(a.Name(), b.Name())
	})

	var out strings.Builder
	truncated := false
	if len(filtered) > maxEnt {
		filtered = filtered[:maxEnt]
		truncated = true
	}
	for _, e := range filtered {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		kind := "file"
		size := int64(0)
		switch {
		case e.Type()&fs.ModeSymlink != 0:
			kind = "symlink"
		case e.IsDir():
			kind = "dir"
		default:
			if info, ierr := e.Info(); ierr == nil {
				size = info.Size()
			}
		}
		line := fmt.Sprintf("%s\t%d\t%s\n", kind, size, sanitizeUTF8(e.Name()))
		if out.Len()+len(line)+len(entriesTruncMarker) > maxToolOutputBytes {
			truncated = true
			break
		}
		out.WriteString(line)
	}
	if truncated && out.Len()+len(entriesTruncMarker) <= maxToolOutputBytes {
		out.WriteString(entriesTruncMarker)
	}
	return capToolUTF8(out.String(), maxToolOutputBytes), nil
}

func cleanRelPath(raw string, allowDot bool) (string, error) {
	if strings.ContainsRune(raw, '\x00') {
		return "", errors.New("path must not contain NUL bytes")
	}
	if raw == "" {
		if allowDot {
			return ".", nil
		}
		return "", errors.New("path is required")
	}
	if strings.ContainsRune(raw, '\\') {
		return "", errors.New("path must not contain backslashes")
	}
	if strings.HasPrefix(raw, "/") {
		return "", errors.New("path must be relative to snapshot")
	}
	if isWindowsDrivePath(raw) {
		return "", errors.New("path must not include a drive letter")
	}
	if hasParentSegment(raw) {
		return "", errors.New("path escapes snapshot")
	}
	if isGitPath(raw) {
		return "", errors.New("access to .git metadata is forbidden")
	}
	cleaned := path.Clean(raw)
	if cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return "", errors.New("path escapes snapshot")
	}
	if isGitPath(cleaned) {
		return "", errors.New("access to .git metadata is forbidden")
	}
	if cleaned == "." && !allowDot {
		return "", errors.New("file path must not be '.'")
	}
	if !allowDot && strings.HasSuffix(raw, "/") {
		return "", errors.New("file path must not end with '/'")
	}
	if !fs.ValidPath(cleaned) {
		return "", fmt.Errorf("invalid snapshot path %q", raw)
	}
	return cleaned, nil
}

func isWindowsDrivePath(raw string) bool {
	if len(raw) < 2 {
		return false
	}
	c := raw[0]
	isAlpha := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
	return isAlpha && raw[1] == ':'
}

func hasParentSegment(p string) bool {
	for seg := range strings.SplitSeq(p, "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}

func (t *Toolbox) rejectSymlinkComponents(rel string) error {
	if rel == "." {
		return nil
	}
	cur := ""
	for part := range strings.SplitSeq(rel, "/") {
		if part == "" || part == "." {
			continue
		}
		if cur == "" {
			cur = part
		} else {
			cur = path.Join(cur, part)
		}
		info, err := t.root.Lstat(cur)
		if err != nil {
			return fmt.Errorf("stat %q: %w", rel, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("symlinks are not permitted: %q", cur)
		}
	}
	return nil
}

func isGitComponent(name string) bool {
	return strings.EqualFold(strings.TrimRight(name, ". "), ".git")
}

func isGitPath(p string) bool {
	for seg := range strings.SplitSeq(p, "/") {
		if isGitComponent(seg) {
			return true
		}
	}
	return false
}

func readProbe(r io.Reader) ([]byte, error) {
	buf := make([]byte, maxBinaryProbeBytes)
	n, err := io.ReadFull(r, buf)
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return buf[:n], nil
	}
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

func readBoundedLine(ctx context.Context, r *bufio.Reader, limit int) (string, bool, error) {
	var buf []byte
	truncated := false
	for {
		if err := ctx.Err(); err != nil {
			return "", truncated, err
		}
		chunk, err := r.ReadSlice('\n')
		if len(chunk) > 0 {
			end := len(chunk)
			hasNL := chunk[end-1] == '\n'
			if hasNL {
				end--
			}
			if !truncated {
				rem := limit - len(buf)
				if rem <= 0 {
					truncated = true
				} else if end > rem {
					buf = append(buf, chunk[:rem]...)
					truncated = true
				} else {
					buf = append(buf, chunk[:end]...)
				}
			}
			if hasNL {
				return string(buf), truncated, nil
			}
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		return string(buf), truncated, err
	}
}

func sanitizeUTF8(s string) string {
	return strings.ToValidUTF8(s, "\uFFFD")
}

func capToolUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s
	}
	end := maxBytes
	for end > 0 && !utf8.RuneStart(s[end]) {
		end--
	}
	return s[:end]
}
