package verdict

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/mikomiel/vethead/internal/contract"
)

// Default marker prefixes for framed review bodies.
const (
	DefaultMarkerPrefix           = "<!-- vethead:"
	DefaultBaseMarkerPrefix       = "<!-- vethead-base:"
	DefaultEvidenceMarker         = "<!-- vethead-evidence:read_proof_v1 -->"
	DefaultLegacyMarkerPrefix     = "<!-- github-review:"
	FormerMarkerPrefix            = "<!-- review-guard:"                           // the marker of this program before its rename
	FormerEvidenceMarker          = "<!-- review-guard-evidence:read_proof_v1 -->" // the evidence marker of this program before its rename
	DefaultLegacyBaseMarkerPrefix = "<!-- github-review-base:"
	MaxExcerptBytes               = 60_000

	reviewerOutputPrefix   = "(reviewer output) "
	reviewedHeadLinePrefix = "Reviewed-Head: "
	truncationNotice       = "\n\n[excerpt truncated]"
)

var reviewedHeadLineRe = regexp.MustCompile(`(?im)^[ \t]*reviewed-head`)

// FrameOptions configures FrameReviewBody.
type FrameOptions struct {
	Base                 string
	Head                 string
	Verdict              *contract.Verdict
	Demoted              []contract.Finding // findings that the stop rule demoted
	Omitted              int                // findings that were cut off before
	ReviewerText         string
	MarkerPrefix         string
	BaseMarkerPrefix     string
	MaxExcerptBytes      int
	PreserveFindingOrder bool
	ReadProofVerified    bool
}

// RefreshFrameOptions configures FrameRefreshBody.
type RefreshFrameOptions struct {
	Base              string
	Head              string
	ReviewedBase      string
	ReviewedHead      string
	ReviewID          string
	Note              string
	MarkerPrefix      string
	BaseMarkerPrefix  string
	MaxExcerptBytes   int
	ReadProofVerified bool
}

// FrameReviewBody renders a Markdown review body with Line 1 head marker,
// Line 2 base marker, neutralized and UTF-8-safely capped reviewer output,
// and an authoritative final Reviewed-Head line. When not all findings fit, whole
// findings are left out, the blocking ones last, and the body gives their number.
// The text after the findings is cut first.
func FrameReviewBody(opts FrameOptions) string {
	markerPrefix := opts.MarkerPrefix
	if markerPrefix == "" {
		markerPrefix = DefaultMarkerPrefix
	}
	baseMarkerPrefix := opts.BaseMarkerPrefix
	if baseMarkerPrefix == "" {
		baseMarkerPrefix = DefaultBaseMarkerPrefix
	}
	maxBytes := opts.MaxExcerptBytes
	if maxBytes <= 0 {
		maxBytes = MaxExcerptBytes
	}

	head := sanitizeMarkerValue(opts.Head)
	base := sanitizeMarkerValue(opts.Base)

	excerpt := neutralize(renderReview(opts))
	if len(excerpt) > maxBytes && opts.Verdict != nil && len(opts.Verdict.Findings) > 0 {
		v, omitted := *opts.Verdict, opts.Omitted
		sorted := contract.BlockingFirst(v.Findings)
		opts.Verdict = &v
		fits := func(drop int) bool {
			v.Findings, opts.Omitted = sorted[:len(sorted)-drop], omitted+drop
			var b strings.Builder
			renderFindings(&b, opts)
			return len(neutralize(b.String())) <= maxBytes
		}
		// At least one finding stays, even when it must be cut.
		fits(sort.Search(len(sorted)-1, fits))
		excerpt = neutralize(renderReview(opts))
	}
	excerpt = capExcerpt(excerpt, maxBytes)

	return formatFrame(markerPrefix, baseMarkerPrefix, base, head, excerpt, opts.ReadProofVerified)
}

// FrameRefreshBody renders a Markdown body for a clean-refresh approval with
// Line 1 head marker, Line 2 base marker, neutralized and capped note, and
// an authoritative final Reviewed-Head line.
func FrameRefreshBody(opts RefreshFrameOptions) string {
	markerPrefix := opts.MarkerPrefix
	if markerPrefix == "" {
		markerPrefix = DefaultMarkerPrefix
	}
	baseMarkerPrefix := opts.BaseMarkerPrefix
	if baseMarkerPrefix == "" {
		baseMarkerPrefix = DefaultBaseMarkerPrefix
	}
	maxBytes := opts.MaxExcerptBytes
	if maxBytes <= 0 {
		maxBytes = MaxExcerptBytes
	}

	head := sanitizeMarkerValue(opts.Head)
	base := sanitizeMarkerValue(opts.Base)
	reviewedBase := sanitizeMarkerValue(opts.ReviewedBase)
	reviewedHead := sanitizeMarkerValue(opts.ReviewedHead)
	reviewID := sanitizeMarkerValue(opts.ReviewID)

	var content strings.Builder
	content.WriteString("Clean refresh verified; effective diff is unchanged.\n")
	if reviewedBase != "" && reviewedHead != "" {
		fmt.Fprintf(&content, "- Prior reviewed range: `%s`..`%s`\n", reviewedBase, reviewedHead)
	}
	if reviewID != "" {
		fmt.Fprintf(&content, "- Prior review ID: `%s`\n", reviewID)
	}
	if strings.TrimSpace(opts.Note) != "" {
		content.WriteByte('\n')
		content.WriteString(opts.Note)
	}

	excerpt := capExcerpt(neutralize(content.String()), maxBytes)

	return formatFrame(markerPrefix, baseMarkerPrefix, base, head, excerpt, opts.ReadProofVerified)
}

func renderReview(opts FrameOptions) string {
	var content strings.Builder
	if opts.Verdict != nil {
		renderVerdictMarkdown(&content, opts)
	}
	if opts.ReviewerText != "" {
		if content.Len() > 0 {
			content.WriteString("\n\n")
		}
		content.WriteString(opts.ReviewerText)
	}
	return content.String()
}

func formatFrame(markerPrefix, baseMarkerPrefix, base, head, excerpt string, readProofVerified bool) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s%s -->\n", markerPrefix, head)
	if base != "" {
		fmt.Fprintf(&b, "%s%s -->\n", baseMarkerPrefix, base)
	}
	if readProofVerified {
		b.WriteString(DefaultEvidenceMarker + "\n")
	}
	if excerpt != "" {
		b.WriteByte('\n')
		b.WriteString(strings.TrimRight(excerpt, "\n"))
		b.WriteString("\n\n")
	} else {
		b.WriteByte('\n')
	}
	b.WriteString(reviewedHeadLinePrefix)
	b.WriteString(head)
	return b.String()
}

// HasReadProofEvidence reports whether body carries the read-proof evidence
// marker matching its leading header marker family before the first blank line.
func HasReadProofEvidence(body string) bool {
	lines := strings.Split(normalizeLineEndings(body), "\n")
	if len(lines) == 0 {
		return false
	}
	var want string
	switch {
	case strings.HasPrefix(lines[0], DefaultMarkerPrefix):
		want = DefaultEvidenceMarker
	case strings.HasPrefix(lines[0], FormerMarkerPrefix):
		want = FormerEvidenceMarker
	default:
		return false
	}
	for _, line := range lines[1:] {
		trimmed := strings.TrimRight(line, " \t")
		if trimmed == "" {
			return false
		}
		if trimmed == want {
			return true
		}
	}
	return false
}

// neutralize prefixes every line matching (?im)^[ \t]*reviewed-head. It must run
// before capExcerpt.
func neutralize(raw string) string {
	return reviewedHeadLineRe.ReplaceAllStringFunc(normalizeLineEndings(raw), func(m string) string {
		return reviewerOutputPrefix + m
	})
}

func capExcerpt(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	return truncateUTF8(s, maxBytes) + truncationNotice
}

func truncateUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	end := maxBytes
	for end > 0 && !utf8.RuneStart(s[end]) {
		end--
	}
	return s[:end]
}

func normalizeLineEndings(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	return s
}

// SameBody reports whether two framed bodies have the same text. It ignores what
// a forge may change when it stores a body: line endings and white space at the
// end of a line or around the body.
func SameBody(a, b string) bool {
	return normalizeStored(a) == normalizeStored(b)
}

func normalizeStored(s string) string {
	lines := strings.Split(normalizeLineEndings(s), "\n")
	for i, line := range lines {
		lines[i] = strings.TrimRight(line, " \t")
	}
	return strings.TrimSpace(strings.Join(lines, "\n"))
}

func sanitizeMarkerValue(s string) string {
	s = strings.ReplaceAll(s, "\r", "")
	s = strings.ReplaceAll(s, "\n", "")
	s = strings.ReplaceAll(s, "-->", "")
	s = strings.ReplaceAll(s, "<!--", "")
	return strings.TrimSpace(s)
}

func renderVerdictMarkdown(b *strings.Builder, opts FrameOptions) {
	v := opts.Verdict
	renderFindings(b, opts)
	if len(opts.Demoted) > 0 {
		b.WriteString("\n\n### Demoted by the stop rule\n")
		for _, f := range opts.Demoted {
			fmt.Fprintf(b, "- `%s`: %s\n", findingLocation(f), f.Summary)
		}
	}
	if v.VerdictBasis != "" {
		b.WriteString("\n\n### Basis\n")
		b.WriteString(v.VerdictBasis)
	}
	if len(v.EarlierFindings) > 0 {
		b.WriteString("\n\n### Earlier findings\n")
		for _, ef := range v.EarlierFindings {
			fmt.Fprintf(b, "- `%s` (%s)", ef.Status, ef.Reference)
			if ef.Summary != "" {
				fmt.Fprintf(b, ": %s", ef.Summary)
			}
			b.WriteByte('\n')
		}
	}
	if len(v.FilesNotReviewed) > 0 {
		b.WriteString("\n\n### Files not reviewed\n")
		for _, p := range v.FilesNotReviewed {
			fmt.Fprintf(b, "- `%s`\n", p)
		}
	}
}

// renderFindings writes what the size cap must not hide: the decision, the
// notices and the findings. Everything else comes after it.
func renderFindings(b *strings.Builder, opts FrameOptions) {
	fmt.Fprintf(b, "**Verdict:** `%s`", opts.Verdict.Verdict)
	if opts.Omitted > 0 {
		fmt.Fprintf(b, "\n\n**Findings cut off:** %d more finding(s) are not in this text, because the review was too large.", opts.Omitted)
	}
	if len(opts.Demoted) > 0 {
		fmt.Fprintf(b, "\n\n**Demoted by the stop rule:** Earlier heads of this pull request were rejected repeatedly. "+
			"%d finding(s) were reported as `%s` and now count as `%s`.",
			len(opts.Demoted), contract.SeverityImportant, contract.SeverityOptional)
	}
	if len(opts.Verdict.Findings) == 0 {
		return
	}
	b.WriteString("\n\n### Findings\n")
	findings := opts.Verdict.Findings
	if !opts.PreserveFindingOrder {
		findings = blockingFirstOnce(findings)
	}
	for _, f := range findings {
		fmt.Fprintf(b, "- **%s**", f.Severity)
		if f.Path != "" {
			fmt.Fprintf(b, " `%s`", findingLocation(f))
		}
		fmt.Fprintf(b, ": %s\n", f.Summary)
		if f.Detail != "" {
			fmt.Fprintf(b, "  %s\n", f.Detail)
		}
		if f.Suggestion != "" {
			fmt.Fprintf(b, "  Suggestion: %s\n", f.Suggestion)
		}
	}
}

func blockingFirstOnce(findings []contract.Finding) []contract.Finding {
	seenNonBlocking := false
	for _, f := range findings {
		if f.Severity == contract.SeverityBlocker || f.Severity == contract.SeverityImportant {
			if seenNonBlocking {
				return contract.BlockingFirst(findings)
			}
			continue
		}
		seenNonBlocking = true
	}
	return findings
}

func findingLocation(f contract.Finding) string {
	if f.Line > 0 {
		return fmt.Sprintf("%s:%d", f.Path, f.Line)
	}
	return f.Path
}

// ExtractRecordedChange extracts the recorded base and head from a framed
// review body's leading marker lines. It accepts DefaultMarkerPrefix and any
// caller-supplied legacyPrefixes (deriving "<prefix>-base:" for each), and
// fails closed if the final Reviewed-Head line contradicts Line 1.
func ExtractRecordedChange(body string, legacyPrefixes ...string) (base, head string, ok bool) {
	lines := strings.Split(normalizeLineEndings(body), "\n")
	if len(lines) < 2 {
		return "", "", false
	}

	prefixes := markerPairs(legacyPrefixes)
	for _, pair := range prefixes {
		h, okHead := parseMarkerLine(lines[0], pair.head)
		if !okHead {
			continue
		}
		b, okBase := parseMarkerLine(lines[1], pair.base)
		if !okBase {
			return "", "", false
		}
		if fh, hasFooter := extractFooterHead(lines); hasFooter && fh != h {
			return "", "", false
		}
		return b, h, true
	}
	return "", "", false
}

// NamesHead reports whether body records head either in the leading marker on
// Line 1 (matching DefaultMarkerPrefix or any caller-supplied legacyPrefixes)
// or on the exact final non-blank line "Reviewed-Head: <head>". It never
// matches reviewer output in the middle of the body.
func NamesHead(body, head string, legacyPrefixes ...string) bool {
	if !isValidRecordedValue(head) {
		return false
	}
	lines := strings.Split(normalizeLineEndings(body), "\n")
	if len(lines) == 0 {
		return false
	}

	prefixes := markerPairs(legacyPrefixes)
	for _, pair := range prefixes {
		mh, ok := parseMarkerLine(lines[0], pair.head)
		if !ok {
			continue
		}
		if mh != head {
			return false
		}
		if fh, hasFooter := extractFooterHead(lines); hasFooter && fh != head {
			return false
		}
		return true
	}

	final := lastNonBlankLine(lines)
	if final == "" {
		return false
	}
	val, ok := strings.CutPrefix(final, reviewedHeadLinePrefix)
	if !ok {
		return false
	}
	val = strings.TrimRight(val, " \t")
	return val == head
}

type markerPair struct {
	head string
	base string
}

func markerPairs(legacyPrefixes []string) []markerPair {
	pairs := make([]markerPair, 0, 1+len(legacyPrefixes))
	pairs = append(pairs, markerPair{
		head: DefaultMarkerPrefix,
		base: DefaultBaseMarkerPrefix,
	})
	for _, p := range append([]string{FormerMarkerPrefix}, legacyPrefixes...) {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		head := strings.TrimRight(p, ":") + ":"
		base := strings.TrimSuffix(head, ":") + "-base:"
		pairs = append(pairs, markerPair{head: head, base: base})
	}
	return pairs
}

func parseMarkerLine(line, prefix string) (string, bool) {
	line = strings.TrimRight(line, " \t")
	rest, ok := strings.CutPrefix(line, prefix)
	if !ok {
		return "", false
	}
	inner, ok := strings.CutSuffix(rest, "-->")
	if !ok {
		return "", false
	}
	val := strings.TrimSpace(inner)
	if !isValidRecordedValue(val) {
		return "", false
	}
	return val, true
}

func extractFooterHead(lines []string) (string, bool) {
	final := strings.TrimLeft(lastNonBlankLine(lines), " \t")
	if final == "" {
		return "", false
	}
	if len(final) < len("reviewed-head:") || !strings.EqualFold(final[:len("reviewed-head:")], "reviewed-head:") {
		return "", false
	}
	val := strings.TrimSpace(final[len("reviewed-head:"):])
	return val, true
}

func lastNonBlankLine(lines []string) string {
	for i := len(lines) - 1; i >= 0; i-- {
		if strings.Trim(lines[i], " \t") != "" {
			return lines[i]
		}
	}
	return ""
}

func isValidRecordedValue(val string) bool {
	if val == "" {
		return false
	}
	if strings.Contains(val, "-->") || strings.Contains(val, "<!--") {
		return false
	}
	for i := 0; i < len(val); i++ {
		c := val[i]
		if c <= ' ' || c == 0x7f {
			return false
		}
	}
	return true
}
