// Package verdict parses and strictly validates structured review verdicts and
// frames Markdown review bodies with injection-resistant head markers.
package verdict

import (
	"bytes"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"strings"

	"github.com/mikomiel/review-guard/internal/contract"
)

// MaxVerdictBytes bounds raw reviewer verdict JSON input (1 MiB).
const MaxVerdictBytes = 1 << 20

// ParseAndValidate strictly decodes and validates a structured review verdict
// using encoding/json/v2 with unknown, duplicate, case-mismatched, and
// trailing tokens rejected. Multiline verdict_basis content is preserved intact.
func ParseAndValidate(raw []byte) (*contract.Verdict, error) {
	if len(raw) > MaxVerdictBytes {
		return nil, contract.NewRefusal(
			contract.RefusalVerdictInvalid,
			fmt.Sprintf("verdict is %d bytes, limit is %d", len(raw), MaxVerdictBytes),
		)
	}

	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, contract.NewRefusal(contract.RefusalVerdictMissing, "verdict input is empty")
	}
	if bytes.HasPrefix(trimmed, []byte("```")) {
		return nil, contract.NewRefusal(contract.RefusalVerdictFenced, "verdict JSON must not be wrapped in markdown fences")
	}
	if trimmed[0] != '{' {
		return nil, contract.NewRefusal(contract.RefusalVerdictInvalid, "verdict must be a JSON object")
	}

	var v contract.Verdict
	if err := json.Unmarshal(
		trimmed,
		&v,
		json.RejectUnknownMembers(true),
		json.MatchCaseInsensitiveNames(false),
		jsontext.AllowDuplicateNames(false),
		jsontext.AllowInvalidUTF8(false),
	); err != nil {
		return nil, contract.WrapRefusal(contract.RefusalVerdictInvalid, "invalid verdict JSON", err)
	}

	if v.Verdict == "" {
		return nil, contract.NewRefusal(contract.RefusalVerdictMissing, "verdict field is missing or empty")
	}
	if !contract.IsValidVerdictDecision(v.Verdict) {
		return nil, contract.NewRefusal(
			contract.RefusalVerdictInvalid,
			fmt.Sprintf("invalid verdict decision %q", v.Verdict),
		)
	}

	hasBlocking := false
	for i, f := range v.Findings {
		if !contract.IsValidSeverity(f.Severity) {
			return nil, contract.NewRefusal(
				contract.RefusalVerdictInvalid,
				fmt.Sprintf("findings[%d] has invalid severity %q", i, f.Severity),
			)
		}
		if strings.TrimSpace(f.Summary) == "" {
			return nil, contract.NewRefusal(
				contract.RefusalVerdictInvalid,
				fmt.Sprintf("findings[%d] is missing summary", i),
			)
		}
		if f.Line < 0 {
			return nil, contract.NewRefusal(
				contract.RefusalVerdictInvalid,
				fmt.Sprintf("findings[%d] has negative line %d", i, f.Line),
			)
		}
		if f.Severity == contract.SeverityBlocker || f.Severity == contract.SeverityImportant {
			hasBlocking = true
		}
	}

	for i, ef := range v.EarlierFindings {
		if !contract.IsValidEarlierFindingStatus(ef.Status) {
			return nil, contract.NewRefusal(
				contract.RefusalVerdictInvalid,
				fmt.Sprintf("earlier_findings[%d] has invalid status %q", i, ef.Status),
			)
		}
		if strings.TrimSpace(ef.Reference) == "" {
			return nil, contract.NewRefusal(
				contract.RefusalVerdictInvalid,
				fmt.Sprintf("earlier_findings[%d] is missing reference", i),
			)
		}
		if ef.Status == contract.EarlierStillPresent {
			hasBlocking = true
		}
	}

	for i, fr := range v.FilesRead {
		if strings.TrimSpace(fr.Path) == "" {
			return nil, contract.NewRefusal(
				contract.RefusalVerdictInvalid,
				fmt.Sprintf("files_read[%d] is missing path", i),
			)
		}
		if fr.StartLine < 0 || fr.EndLine < 0 {
			return nil, contract.NewRefusal(
				contract.RefusalVerdictInvalid,
				fmt.Sprintf("files_read[%d] has negative line number", i),
			)
		}
		if fr.EndLine > 0 && fr.StartLine > fr.EndLine {
			return nil, contract.NewRefusal(
				contract.RefusalVerdictInvalid,
				fmt.Sprintf("files_read[%d] has start_line %d > end_line %d", i, fr.StartLine, fr.EndLine),
			)
		}
	}

	switch v.Verdict {
	case contract.VerdictApprove:
		// First, because an incomplete answer can be replaced by the next reviewer.
		if hasBlocking {
			return nil, contract.NewRefusal(
				contract.RefusalVerdictInconsistent,
				"APPROVE verdict includes blocking or still_present findings",
			)
		}
		if len(v.FilesNotReviewed) > 0 {
			return nil, contract.NewRefusal(
				contract.RefusalVerdictIncomplete,
				"APPROVE verdict includes unreviewed files",
			)
		}
	case contract.VerdictIncomplete:
		if hasBlocking {
			return nil, contract.NewRefusal(
				contract.RefusalVerdictInconsistent,
				"REVIEW_INCOMPLETE verdict includes blocking or still_present findings",
			)
		}
	case contract.VerdictRequestChanges:
		if !hasBlocking {
			return nil, contract.NewRefusal(
				contract.RefusalVerdictInconsistent,
				"REQUEST_CHANGES verdict has no BLOCKER, IMPORTANT, or still_present findings",
			)
		}
	}

	return &v, nil
}

// IsRejection reports whether text is a complete, valid REQUEST_CHANGES verdict.
func IsRejection(text string) bool {
	v, err := ParseAndValidate([]byte(text))
	return err == nil && v.Verdict == contract.VerdictRequestChanges
}
