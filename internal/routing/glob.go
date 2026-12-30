// Package routing implements path classification, fork confinement,
// progress/idle/step watchdogs, single-provider warnings, fallback chains,
// and two-stage protected-tier review orchestration.
package routing

import (
	"strings"
	"unicode/utf8"
)

// MatchGlob matches a slash-separated repository-relative path against a
// deterministic glob pattern supporting '*', '?', and '**' directory segments
// (including zero-segment '**/foo' and 'dir/**'). Leading './' prefixes are
// normalized away before matching.
func MatchGlob(pattern, target string) bool {
	trimmed := strings.TrimSpace(pattern)
	if strings.HasSuffix(trimmed, "/") {
		pattern = trimmed + "**"
	}
	patSegs := splitCleanSegments(pattern)
	tgtSegs := splitCleanSegments(target)
	if len(patSegs) == 0 || len(tgtSegs) == 0 {
		return false
	}

	pLen := len(patSegs)
	tLen := len(tgtSegs)
	dp := make([][]bool, pLen+1)
	for i := range dp {
		dp[i] = make([]bool, tLen+1)
	}
	dp[pLen][tLen] = true
	for i := pLen - 1; i >= 0; i-- {
		if patSegs[i] == "**" {
			dp[i][tLen] = dp[i+1][tLen]
		}
	}
	for i := pLen - 1; i >= 0; i-- {
		for j := tLen - 1; j >= 0; j-- {
			if patSegs[i] == "**" {
				dp[i][j] = dp[i+1][j] || dp[i][j+1]
				continue
			}
			if matchSegment(patSegs[i], tgtSegs[j]) {
				dp[i][j] = dp[i+1][j+1]
			}
		}
	}
	return dp[0][0]
}

func splitCleanSegments(p string) []string {
	p = strings.TrimSpace(p)
	for strings.HasPrefix(p, "./") {
		p = strings.TrimPrefix(p, "./")
	}
	raw := strings.Split(p, "/")
	out := make([]string, 0, len(raw))
	for _, seg := range raw {
		if seg == "" || seg == "." {
			continue
		}
		out = append(out, seg)
	}
	return out
}

func matchSegment(pat, seg string) bool {
	pr := []rune(pat)
	sr := []rune(seg)
	pLen := len(pr)
	sLen := len(sr)

	dp := make([][]bool, pLen+1)
	for i := range dp {
		dp[i] = make([]bool, sLen+1)
	}
	dp[pLen][sLen] = true
	for i := pLen - 1; i >= 0; i-- {
		if pr[i] == '*' {
			dp[i][sLen] = dp[i+1][sLen]
		}
	}
	for i := pLen - 1; i >= 0; i-- {
		for j := sLen - 1; j >= 0; j-- {
			switch pr[i] {
			case '*':
				dp[i][j] = dp[i+1][j] || dp[i][j+1]
			case '?':
				dp[i][j] = dp[i+1][j+1]
			default:
				if pr[i] == sr[j] {
					dp[i][j] = dp[i+1][j+1]
				}
			}
		}
	}
	return dp[0][0]
}

func capUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s
	}
	end := maxBytes
	for end > 0 && !utf8.RuneStart(s[end]) {
		end--
	}
	return s[:end]
}
