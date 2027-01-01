// Package classifier builds bounded, non-prose state payloads for optional
// external tier and severity classification.
package classifier

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

const (
	// DefaultTierMaxChars bounds serialized S3_no_prose_stat_hunks tier state.
	DefaultTierMaxChars = 1600
	// DefaultSeverityMaxChars bounds serialized severity advisory state.
	DefaultSeverityMaxChars = 4096

	maxTierChangedPaths = 30
	maxTierSectionRunes = 450
)

// TierInput holds non-prose pull-request metadata and diff structure for
// S3_no_prose_stat_hunks tier classification. It intentionally omits branch
// names (BaseRef/HeadRef), PR titles, descriptions, labels, and comments.
type TierInput struct {
	Repository   string
	PullRequest  int
	IsFork       bool
	DiffBytes    int64
	CountedFiles int
	Commits      int
	DiffStat     string
	ChangedPaths []string
	DiffText     string
}

// BuildTierState serializes in using the S3_no_prose_stat_hunks format:
// metadata, Diff stat (capped at 450 runes), Changed paths (up to 30 entries,
// capped at 450 runes), and only "diff --git " / "@@ ... @@" hunk range headers
// (trailing context after the closing "@@" stripped; malformed "@@ " lines
// omitted) from DiffText filling the remaining budget up to maxChars (default 1600).
func BuildTierState(in TierInput, maxChars int) string {
	if maxChars <= 0 {
		maxChars = DefaultTierMaxChars
	}
	var b strings.Builder
	b.WriteString("Format: S3_no_prose_stat_hunks\n")
	if repo := collapseWhitespace(in.Repository); repo != "" {
		fmt.Fprintf(&b, "Repository: %s\n", repo)
	}
	if in.PullRequest > 0 {
		fmt.Fprintf(&b, "PullRequest: %d\n", in.PullRequest)
	}
	fmt.Fprintf(&b, "IsFork: %t\n", in.IsFork)
	fmt.Fprintf(&b, "DiffBytes: %d\n", in.DiffBytes)
	fmt.Fprintf(&b, "CountedFiles: %d\n", in.CountedFiles)
	fmt.Fprintf(&b, "Commits: %d\n", in.Commits)

	if stat := strings.TrimSpace(in.DiffStat); stat != "" {
		b.WriteString("\nDiff stat:\n")
		b.WriteString(truncateLinesRunes(stat, maxTierSectionRunes))
		b.WriteByte('\n')
	}

	if len(in.ChangedPaths) > 0 {
		var pb strings.Builder
		limit, shown := min(len(in.ChangedPaths), maxTierChangedPaths), 0
		for _, raw := range in.ChangedPaths[:limit] {
			p := collapseWhitespace(raw)
			if p == "" {
				continue
			}
			line := p
			if pb.Len() > 0 {
				line = "\n" + p
			}
			if pb.Len() > 0 && utf8.RuneCountInString(pb.String())+utf8.RuneCountInString(line) > maxTierSectionRunes {
				break
			}
			pb.WriteString(line)
			shown++
		}
		if shown > 0 {
			pathsText := truncateLinesRunes(pb.String(), maxTierSectionRunes)
			if omitted := len(in.ChangedPaths) - shown; omitted > 0 {
				if suffix := fmt.Sprintf("\n... (+%d more)", omitted); utf8.RuneCountInString(pathsText)+utf8.RuneCountInString(suffix) <= maxTierSectionRunes {
					pathsText += suffix
				}
			}
			b.WriteString("\nChanged paths:\n" + pathsText + "\n")
		}
	}

	var hb strings.Builder
	for line := range strings.SplitSeq(in.DiffText, "\n") {
		line = strings.TrimSuffix(line, "\r")
		if strings.HasPrefix(line, "@@ ") {
			line = stripHunkContext(line)
			if line == "" {
				continue
			}
		} else if !strings.HasPrefix(line, "diff --git ") {
			continue
		}
		if hb.Len() > 0 {
			hb.WriteByte('\n')
		}
		hb.WriteString(line)
	}
	if hb.Len() > 0 {
		const header = "\nHunk headers:\n"
		rem := maxChars - utf8.RuneCountInString(b.String()) - utf8.RuneCountInString(header)
		if rem > 0 {
			b.WriteString(header)
			b.WriteString(truncateLinesRunes(hb.String(), rem))
		}
	}

	return truncateRunes(strings.TrimSuffix(b.String(), "\n"), maxChars)
}

// SeverityInput holds a single finding and code excerpt for opt-in severity
// advisory classification.
type SeverityInput struct {
	Repository   string
	FindingPath  string
	FindingLine  int
	Severity     string
	Summary      string
	Detail       string
	CodeFragment string
}

// BuildSeverityState serializes in for the optional severity advisory task,
// capped UTF-8 rune-safely at maxChars (default 4096).
func BuildSeverityState(in SeverityInput, maxChars int) string {
	if maxChars <= 0 {
		maxChars = DefaultSeverityMaxChars
	}
	var b strings.Builder
	if repo := collapseWhitespace(in.Repository); repo != "" {
		fmt.Fprintf(&b, "Repository: %s\n", repo)
	}
	if path := collapseWhitespace(in.FindingPath); path != "" {
		fmt.Fprintf(&b, "Path: %s\n", path)
	}
	if in.FindingLine > 0 {
		fmt.Fprintf(&b, "Line: %d\n", in.FindingLine)
	}
	if sev := collapseWhitespace(in.Severity); sev != "" {
		fmt.Fprintf(&b, "Severity: %s\n", sev)
	}
	if summary := strings.TrimSpace(in.Summary); summary != "" {
		fmt.Fprintf(&b, "\nSummary:\n%s\n", summary)
	}
	if detail := strings.TrimSpace(in.Detail); detail != "" {
		fmt.Fprintf(&b, "\nDetail:\n%s\n", detail)
	}
	if code := strings.TrimSpace(in.CodeFragment); code != "" {
		fmt.Fprintf(&b, "\nCode:\n%s\n", code)
	}
	return truncateRunes(strings.TrimSuffix(b.String(), "\n"), maxChars)
}

func stripHunkContext(line string) string {
	if !strings.HasPrefix(line, "@@ ") {
		return ""
	}
	idx := strings.Index(line[3:], "@@")
	if idx < 0 {
		return ""
	}
	return line[:3+idx+2]
}

func collapseWhitespace(s string) string { return strings.Join(strings.Fields(s), " ") }

func truncateLinesRunes(s string, maxRunes int) string {
	if maxRunes <= 0 {
		return ""
	}
	if utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	var b strings.Builder
	used := 0
	for line := range strings.SplitSeq(s, "\n") {
		lr, sep := utf8.RuneCountInString(line), 0
		if b.Len() > 0 {
			sep = 1
		}
		if used+sep+lr > maxRunes {
			if b.Len() == 0 {
				return truncateRunes(line, maxRunes)
			}
			break
		}
		if sep == 1 {
			b.WriteByte('\n')
		}
		b.WriteString(line)
		used += sep + lr
	}
	return b.String()
}

func truncateRunes(s string, maxRunes int) string {
	if maxRunes <= 0 {
		return ""
	}
	if utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	count := 0
	for i := range s {
		if count == maxRunes {
			return s[:i]
		}
		count++
	}
	return s
}
