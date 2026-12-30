package snapshot

import (
	"bytes"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/mikomiel/review-guard/internal/contract"
)

// DiffHeaderPaths extracts unique, sorted repository-relative paths from Git
// unified diff headers (diff --git, rename/copy from/to, and ---/+++).
// It tracks unified hunk line counts so body lines starting with "--- " or
// "+++ " inside hunks are never mistaken for file headers, and decodes
// Git C-quoted UTF-8 paths including octal byte escapes.
func DiffHeaderPaths(diff []byte) ([]string, error) {
	if len(diff) == 0 {
		return nil, nil
	}

	seen := make(map[string]struct{})
	addPath := func(p string) {
		if p != "" {
			seen[p] = struct{}{}
		}
	}

	var (
		inHunk       bool
		oldRem       int
		newRem       int
		sectionSeen  bool
		sectionAuth  bool // true when rename/copy or ---/+++ supplied paths for this section
		sectionDraft []string
	)

	flushSection := func() {
		if sectionSeen && !sectionAuth {
			for _, p := range sectionDraft {
				addPath(p)
			}
		}
		sectionSeen = false
		sectionAuth = false
		sectionDraft = sectionDraft[:0]
	}

	pos := 0
	for pos < len(diff) {
		nl := bytes.IndexByte(diff[pos:], '\n')
		var rawLine []byte
		if nl < 0 {
			rawLine = diff[pos:]
			pos = len(diff)
		} else {
			rawLine = diff[pos : pos+nl]
			pos += nl + 1
		}
		rawLine = bytes.TrimSuffix(rawLine, []byte{'\r'})
		line := string(rawLine)

		// A new file section resets hunk tracking even for truncated hunks.
		if strings.HasPrefix(line, "diff --git ") {
			inHunk = false
			oldRem = 0
			newRem = 0
			flushSection()

			draft, err := parseDiffGitHeader(strings.TrimPrefix(line, "diff --git "))
			if err != nil {
				return nil, contract.WrapRefusal(contract.RefusalArgumentInvalid, "invalid diff --git header", err)
			}
			sectionSeen = true
			sectionDraft = append(sectionDraft, draft...)
			continue
		}

		if inHunk {
			if len(line) == 0 {
				continue
			}
			switch line[0] {
			case ' ':
				if oldRem > 0 {
					oldRem--
				}
				if newRem > 0 {
					newRem--
				}
			case '-':
				if oldRem > 0 {
					oldRem--
				}
			case '+':
				if newRem > 0 {
					newRem--
				}
			case '\\':
				// "\ No newline at end of file" does not consume hunk lines.
			}
			if oldRem == 0 && newRem == 0 {
				inHunk = false
			}
			continue
		}

		if strings.HasPrefix(line, "@@ ") {
			oc, nc, ok := parseHunkHeader(line)
			if ok {
				oldRem = oc
				newRem = nc
				inHunk = oldRem > 0 || newRem > 0
			}
			continue
		}

		switch {
		case strings.HasPrefix(line, "rename from "):
			p, err := parsePlainOrQuotedPath(strings.TrimPrefix(line, "rename from "))
			if err != nil {
				return nil, contract.WrapRefusal(contract.RefusalArgumentInvalid, "invalid rename from header", err)
			}
			addPath(p)
			sectionAuth = true
		case strings.HasPrefix(line, "rename to "):
			p, err := parsePlainOrQuotedPath(strings.TrimPrefix(line, "rename to "))
			if err != nil {
				return nil, contract.WrapRefusal(contract.RefusalArgumentInvalid, "invalid rename to header", err)
			}
			addPath(p)
			sectionAuth = true
		case strings.HasPrefix(line, "copy from "):
			p, err := parsePlainOrQuotedPath(strings.TrimPrefix(line, "copy from "))
			if err != nil {
				return nil, contract.WrapRefusal(contract.RefusalArgumentInvalid, "invalid copy from header", err)
			}
			addPath(p)
			sectionAuth = true
		case strings.HasPrefix(line, "copy to "):
			p, err := parsePlainOrQuotedPath(strings.TrimPrefix(line, "copy to "))
			if err != nil {
				return nil, contract.WrapRefusal(contract.RefusalArgumentInvalid, "invalid copy to header", err)
			}
			addPath(p)
			sectionAuth = true
		case strings.HasPrefix(line, "--- "):
			p, err := parseUnifiedFileHeader(strings.TrimPrefix(line, "--- "), "a/")
			if err != nil {
				return nil, contract.WrapRefusal(contract.RefusalArgumentInvalid, "invalid --- diff header", err)
			}
			if p != "" {
				addPath(p)
				sectionAuth = true
			}
		case strings.HasPrefix(line, "+++ "):
			p, err := parseUnifiedFileHeader(strings.TrimPrefix(line, "+++ "), "b/")
			if err != nil {
				return nil, contract.WrapRefusal(contract.RefusalArgumentInvalid, "invalid +++ diff header", err)
			}
			if p != "" {
				addPath(p)
				sectionAuth = true
			}
		}
	}
	flushSection()

	if len(seen) == 0 {
		return nil, nil
	}
	paths := make([]string, 0, len(seen))
	for p := range seen {
		paths = append(paths, p)
	}
	slices.Sort(paths)
	return paths, nil
}

func parseDiffGitHeader(rest string) ([]string, error) {
	if rest == "" {
		return nil, fmt.Errorf("empty header")
	}

	// Case 1: first path is C-quoted.
	if strings.HasPrefix(rest, `"`) {
		p1, tail, err := unquoteLeadingGitPath(rest)
		if err != nil {
			return nil, err
		}
		if len(tail) < 2 || tail[0] != ' ' {
			return nil, fmt.Errorf("missing second path in quoted header")
		}
		tail = tail[1:]
		var p2 string
		if strings.HasPrefix(tail, `"`) {
			p2, err = unquoteGitPath(tail)
			if err != nil {
				return nil, err
			}
		} else {
			p2 = tail
		}
		return normalizeDiffGitPair(p1, p2)
	}

	// Case 2: first path is unquoted, second path is C-quoted.
	if strings.HasSuffix(rest, `"`) {
		if idx := findQuotedSecondPath(rest); idx >= 0 {
			p1 := rest[:idx]
			p2, err := unquoteGitPath(rest[idx+1:])
			if err != nil {
				return nil, err
			}
			return normalizeDiffGitPair(p1, p2)
		}
		return nil, fmt.Errorf("malformed quoted second path")
	}

	// Case 3: both paths are unquoted. Handle spaced paths safely.
	if !strings.HasPrefix(rest, "a/") {
		return nil, fmt.Errorf("expected a/ prefix")
	}
	var splits []int
	searchFrom := 2
	for searchFrom < len(rest) {
		rel := strings.Index(rest[searchFrom:], " b/")
		if rel < 0 {
			break
		}
		splits = append(splits, searchFrom+rel)
		searchFrom += rel + 1
	}
	if len(splits) == 0 {
		return nil, fmt.Errorf("expected b/ separator")
	}
	// Prefer exact-match split for identical spaced paths (a/foo bar b/foo bar).
	for _, idx := range splits {
		left := rest[2:idx]
		right := rest[idx+3:]
		if left == right {
			return normalizeDiffGitPair(rest[:idx], rest[idx+1:])
		}
	}
	// Unique " b/" boundary handles unquoted spaced renames cleanly.
	if len(splits) == 1 {
		idx := splits[0]
		return normalizeDiffGitPair(rest[:idx], rest[idx+1:])
	}
	// Multiple ambiguous " b/" boundaries: defer to rename/copy/---/+++ lines.
	return nil, nil
}

func findQuotedSecondPath(rest string) int {
	for i := 0; i < len(rest); i++ {
		if rest[i] == ' ' && strings.HasPrefix(rest[i+1:], `"b/`) {
			return i
		}
	}
	for i := 0; i < len(rest); i++ {
		if rest[i] == ' ' && strings.HasPrefix(rest[i+1:], `"`) {
			return i
		}
	}
	return -1
}

func normalizeDiffGitPair(aPath, bPath string) ([]string, error) {
	aPath = strings.TrimPrefix(aPath, "a/")
	bPath = strings.TrimPrefix(bPath, "b/")
	if err := validateDiffRelPath(aPath); err != nil {
		return nil, err
	}
	if err := validateDiffRelPath(bPath); err != nil {
		return nil, err
	}
	if aPath == "" && bPath == "" {
		return nil, fmt.Errorf("empty diff paths")
	}
	if aPath == bPath {
		return []string{aPath}, nil
	}
	var out []string
	if aPath != "" {
		out = append(out, aPath)
	}
	if bPath != "" {
		out = append(out, bPath)
	}
	return out, nil
}

func parseUnifiedFileHeader(rest, prefix string) (string, error) {
	if rest == "" {
		return "", fmt.Errorf("empty unified header")
	}
	if strings.HasPrefix(rest, `"`) {
		p, tail, err := unquoteLeadingGitPath(rest)
		if err != nil {
			return "", err
		}
		if tail != "" && tail[0] != '\t' {
			return "", fmt.Errorf("unexpected trailing data after quoted path")
		}
		if p == "/dev/null" {
			return "", nil
		}
		p = strings.TrimPrefix(p, prefix)
		if err := validateDiffRelPath(p); err != nil {
			return "", err
		}
		return p, nil
	}
	if tab := strings.IndexByte(rest, '\t'); tab >= 0 {
		rest = rest[:tab]
	}
	if rest == "/dev/null" {
		return "", nil
	}
	rest = strings.TrimPrefix(rest, prefix)
	if err := validateDiffRelPath(rest); err != nil {
		return "", err
	}
	return rest, nil
}

func parsePlainOrQuotedPath(rest string) (string, error) {
	if rest == "" {
		return "", fmt.Errorf("empty path")
	}
	var p string
	if strings.HasPrefix(rest, `"`) {
		var err error
		p, err = unquoteGitPath(rest)
		if err != nil {
			return "", err
		}
	} else {
		p = rest
	}
	if err := validateDiffRelPath(p); err != nil {
		return "", err
	}
	return p, nil
}

func validateDiffRelPath(p string) error {
	if p == "" {
		return nil
	}
	if strings.IndexByte(p, 0) >= 0 {
		return fmt.Errorf("NUL byte in diff path")
	}
	if strings.IndexByte(p, '\\') >= 0 {
		return fmt.Errorf("backslash in diff path")
	}
	if strings.HasPrefix(p, "/") {
		return fmt.Errorf("absolute path in diff header")
	}
	if hasWindowsDrivePrefix(p) {
		return fmt.Errorf("Windows drive prefix in diff header")
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return fmt.Errorf("parent directory traversal in diff header")
		}
	}
	return nil
}

func unquoteGitPath(s string) (string, error) {
	p, tail, err := unquoteLeadingGitPath(s)
	if err != nil {
		return "", err
	}
	if tail != "" {
		return "", fmt.Errorf("trailing bytes after closing quote")
	}
	return p, nil
}

func unquoteLeadingGitPath(s string) (string, string, error) {
	if len(s) == 0 || s[0] != '"' {
		return "", "", fmt.Errorf("expected opening quote")
	}
	buf := make([]byte, 0, len(s))
	for i := 1; i < len(s); i++ {
		c := s[i]
		if c == '"' {
			if bytes.IndexByte(buf, 0) >= 0 {
				return "", "", fmt.Errorf("NUL byte in quoted path")
			}
			return string(buf), s[i+1:], nil
		}
		if c != '\\' {
			buf = append(buf, c)
			continue
		}
		i++
		if i >= len(s) {
			return "", "", fmt.Errorf("unterminated escape sequence")
		}
		switch s[i] {
		case 'a':
			buf = append(buf, '\a')
		case 'b':
			buf = append(buf, '\b')
		case 'f':
			buf = append(buf, '\f')
		case 'n':
			buf = append(buf, '\n')
		case 'r':
			buf = append(buf, '\r')
		case 't':
			buf = append(buf, '\t')
		case 'v':
			buf = append(buf, '\v')
		case '\\':
			buf = append(buf, '\\')
		case '"':
			buf = append(buf, '"')
		case '0', '1', '2', '3', '4', '5', '6', '7':
			if i+2 >= len(s) {
				return "", "", fmt.Errorf("truncated octal escape")
			}
			d1, d2, d3 := s[i], s[i+1], s[i+2]
			if !isOctalDigit(d2) || !isOctalDigit(d3) {
				return "", "", fmt.Errorf("invalid octal escape")
			}
			val := int(d1-'0')*64 + int(d2-'0')*8 + int(d3-'0')
			if val > 255 {
				return "", "", fmt.Errorf("octal escape out of range")
			}
			buf = append(buf, byte(val))
			i += 2
		default:
			return "", "", fmt.Errorf("unknown escape sequence \\%c", s[i])
		}
	}
	return "", "", fmt.Errorf("unterminated quoted path")
}

func isOctalDigit(b byte) bool {
	return b >= '0' && b <= '7'
}

func parseHunkHeader(line string) (oldCount, newCount int, ok bool) {
	// Format: @@ -oldStart[,oldCount] +newStart[,newCount] @@...
	rest := strings.TrimPrefix(line, "@@ ")
	end := strings.Index(rest, " @@")
	if end < 0 {
		return 0, 0, false
	}
	fields := strings.SplitN(rest[:end], " ", 2)
	if len(fields) != 2 {
		return 0, 0, false
	}
	oc, ok1 := parseHunkRange(fields[0], '-')
	nc, ok2 := parseHunkRange(fields[1], '+')
	if !ok1 || !ok2 {
		return 0, 0, false
	}
	return oc, nc, true
}

func parseHunkRange(field string, prefix byte) (int, bool) {
	if len(field) < 2 || field[0] != prefix {
		return 0, false
	}
	body := field[1:]
	if _, countStr, hasComma := strings.Cut(body, ","); hasComma {
		n, err := strconv.Atoi(countStr)
		if err != nil || n < 0 {
			return 0, false
		}
		return n, true
	}
	if _, err := strconv.Atoi(body); err != nil {
		return 0, false
	}
	return 1, true
}
