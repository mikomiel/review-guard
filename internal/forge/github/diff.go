package github

import (
	"bytes"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
)

const githubCompareFilesCap = 300

// parseDiffChangedPaths extracts sorted unique repository-relative paths from
// unified git diff headers while skipping hunk body lines.
func parseDiffChangedPaths(diff []byte) ([]string, error) {
	if len(diff) == 0 {
		return nil, nil
	}

	paths := make(map[string]struct{})
	inHunk := false
	oldRemaining := 0
	newRemaining := 0

	lines := bytes.Split(diff, []byte("\n"))
	for _, rawLine := range lines {
		line := strings.TrimSuffix(string(rawLine), "\r")

		if inHunk {
			switch {
			case line == `\ No newline at end of file`:
				continue
			case oldRemaining == 0 && newRemaining == 0:
				inHunk = false
			case strings.HasPrefix(line, " "):
				if oldRemaining > 0 {
					oldRemaining--
				}
				if newRemaining > 0 {
					newRemaining--
				}
				if oldRemaining == 0 && newRemaining == 0 {
					inHunk = false
				}
				continue
			case strings.HasPrefix(line, "-"):
				if oldRemaining > 0 {
					oldRemaining--
				}
				if oldRemaining == 0 && newRemaining == 0 {
					inHunk = false
				}
				continue
			case strings.HasPrefix(line, "+"):
				if newRemaining > 0 {
					newRemaining--
				}
				if oldRemaining == 0 && newRemaining == 0 {
					inHunk = false
				}
				continue
			default:
				inHunk = false
			}
		}

		if strings.HasPrefix(line, "@@ ") {
			oldCount, newCount, ok := parseHunkCounts(line)
			if ok {
				oldRemaining = oldCount
				newRemaining = newCount
				inHunk = oldRemaining > 0 || newRemaining > 0
				continue
			}
		}

		switch {
		case strings.HasPrefix(line, "diff --git "):
			aPath, bPath, err := parseDiffGitHeader(strings.TrimPrefix(line, "diff --git "))
			if err != nil {
				return nil, err
			}
			if aPath != "" {
				paths[aPath] = struct{}{}
			}
			if bPath != "" {
				paths[bPath] = struct{}{}
			}
		case strings.HasPrefix(line, "rename from "):
			p, err := parseDiffPath(strings.TrimPrefix(line, "rename from "), "")
			if err != nil {
				return nil, err
			}
			if p != "" {
				paths[p] = struct{}{}
			}
		case strings.HasPrefix(line, "rename to "):
			p, err := parseDiffPath(strings.TrimPrefix(line, "rename to "), "")
			if err != nil {
				return nil, err
			}
			if p != "" {
				paths[p] = struct{}{}
			}
		case strings.HasPrefix(line, "copy from "):
			p, err := parseDiffPath(strings.TrimPrefix(line, "copy from "), "")
			if err != nil {
				return nil, err
			}
			if p != "" {
				paths[p] = struct{}{}
			}
		case strings.HasPrefix(line, "copy to "):
			p, err := parseDiffPath(strings.TrimPrefix(line, "copy to "), "")
			if err != nil {
				return nil, err
			}
			if p != "" {
				paths[p] = struct{}{}
			}
		case strings.HasPrefix(line, "--- "):
			p, err := parseDiffPath(strings.TrimPrefix(line, "--- "), "a/")
			if err != nil {
				return nil, err
			}
			if p != "" {
				paths[p] = struct{}{}
			}
		case strings.HasPrefix(line, "+++ "):
			p, err := parseDiffPath(strings.TrimPrefix(line, "+++ "), "b/")
			if err != nil {
				return nil, err
			}
			if p != "" {
				paths[p] = struct{}{}
			}
		}
	}

	return slices.Sorted(maps.Keys(paths)), nil
}

func parseHunkCounts(line string) (int, int, bool) {
	rest, ok := strings.CutPrefix(line, "@@ ")
	if !ok {
		return 0, 0, false
	}
	header, _, ok := strings.Cut(rest, " @@")
	if !ok {
		return 0, 0, false
	}
	fields := strings.Fields(header)
	if len(fields) != 2 || !strings.HasPrefix(fields[0], "-") || !strings.HasPrefix(fields[1], "+") {
		return 0, 0, false
	}
	oldCount, ok := parseRangeCount(fields[0][1:])
	if !ok {
		return 0, 0, false
	}
	newCount, ok := parseRangeCount(fields[1][1:])
	if !ok {
		return 0, 0, false
	}
	return oldCount, newCount, true
}

func parseRangeCount(spec string) (int, bool) {
	_, countStr, hasComma := strings.Cut(spec, ",")
	if !hasComma {
		return 1, true
	}
	n, err := strconv.Atoi(countStr)
	if err != nil || n < 0 {
		return 0, false
	}
	return n, true
}

func parseDiffGitHeader(rest string) (string, string, error) {
	if strings.HasPrefix(rest, `"`) {
		rawA, after, err := readQuotedToken(rest)
		if err != nil {
			return "", "", err
		}
		after = strings.TrimLeft(after, " ")
		if after == "" {
			return "", "", fmt.Errorf("diff --git header missing destination path")
		}
		var rawB string
		if strings.HasPrefix(after, `"`) {
			rawB, _, err = readQuotedToken(after)
			if err != nil {
				return "", "", err
			}
		} else {
			rawB = after
		}
		return stripDiffPrefix(rawA, "a/"), stripDiffPrefix(rawB, "b/"), nil
	}

	if idx := strings.Index(rest, ` "`); idx >= 0 {
		rawA := rest[:idx]
		rawB, _, err := readQuotedToken(rest[idx+1:])
		if err != nil {
			return "", "", err
		}
		return stripDiffPrefix(rawA, "a/"), stripDiffPrefix(rawB, "b/"), nil
	}

	// Fast path for identical unquoted paths (handles spaces cleanly).
	if strings.HasPrefix(rest, "a/") {
		noA := rest[2:]
		if len(noA)%2 == 1 {
			half := (len(noA) - 3) / 2
			if half > 0 && strings.HasPrefix(noA[half:], " b/") && noA[:half] == noA[half+3:] {
				p := noA[:half]
				return p, p, nil
			}
		}
	}

	// Standard unquoted header without spaces; ambiguous spaced renames fall
	// back to rename from/to and ---/+++ headers.
	parts := strings.Split(rest, " ")
	if len(parts) == 2 {
		return stripDiffPrefix(parts[0], "a/"), stripDiffPrefix(parts[1], "b/"), nil
	}
	return "", "", nil
}

func parseDiffPath(raw, prefix string) (string, error) {
	raw = strings.TrimRight(raw, "\t ")
	if raw == "" || raw == "/dev/null" {
		return "", nil
	}
	var decoded string
	if strings.HasPrefix(raw, `"`) {
		val, _, err := readQuotedToken(raw)
		if err != nil {
			return "", err
		}
		decoded = val
	} else {
		// Git appends a tab after unquoted ---/+++ paths in some contexts.
		decoded, _, _ = strings.Cut(raw, "\t")
	}
	if decoded == "/dev/null" {
		return "", nil
	}
	return stripDiffPrefix(decoded, prefix), nil
}

func stripDiffPrefix(p, prefix string) string {
	if prefix != "" {
		p = strings.TrimPrefix(p, prefix)
	}
	return p
}

func readQuotedToken(s string) (string, string, error) {
	if !strings.HasPrefix(s, `"`) {
		return "", "", fmt.Errorf("expected quoted diff path")
	}
	var buf []byte
	for i := 1; i < len(s); i++ {
		ch := s[i]
		if ch == '"' {
			return string(buf), s[i+1:], nil
		}
		if ch != '\\' {
			buf = append(buf, ch)
			continue
		}
		if i+1 >= len(s) {
			return "", "", fmt.Errorf("unterminated escape in diff path")
		}
		i++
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
				return "", "", fmt.Errorf("truncated octal escape in diff path")
			}
			val, err := strconv.ParseUint(s[i:i+3], 8, 8)
			if err != nil {
				return "", "", fmt.Errorf("invalid octal escape in diff path: %w", err)
			}
			buf = append(buf, byte(val))
			i += 2
		default:
			return "", "", fmt.Errorf("unsupported escape \\%c in diff path", s[i])
		}
	}
	return "", "", fmt.Errorf("unterminated quoted diff path")
}
