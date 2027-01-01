// Package contract defines exit codes, closed refusal codes, structured
// review result types, and deterministic JSON encoding for review-guard.
package contract

import (
	"context"
	"encoding/json/v2"
	"errors"
	"slices"
	"strings"
)

// Exit codes returned by the review-guard CLI.
const (
	ExitOK         = 0
	ExitUnexpected = 1
	ExitRefusal    = 2
)

// SchemaVersion identifies the structured ReviewResult JSON schema.
const SchemaVersion = "review-guard.v1"

// RefusalCode is a closed enum describing a structured refusal.
type RefusalCode string

const (
	RefusalArgumentInvalid        RefusalCode = "ARGUMENT_INVALID"
	RefusalConfigInvalid          RefusalCode = "CONFIG_INVALID"
	RefusalAppConfigMissing       RefusalCode = "APP_CONFIG_MISSING"
	RefusalAppConfigUnsafe        RefusalCode = "APP_CONFIG_UNSAFE"
	RefusalAppKeyInvalid          RefusalCode = "APP_KEY_INVALID"
	RefusalAppKeyMissing          RefusalCode = "APP_KEY_MISSING"
	RefusalAppIdentityMismatch    RefusalCode = "APP_IDENTITY_MISMATCH"
	RefusalAppIdentityInvalid     RefusalCode = "APP_IDENTITY_INVALID"
	RefusalAppIdentityUnavailable RefusalCode = "APP_IDENTITY_UNAVAILABLE"
	RefusalAppPermissionMissing   RefusalCode = "APP_PERMISSION_MISSING"
	RefusalAppTokenOverscoped     RefusalCode = "APP_TOKEN_OVERSCOPED"
	RefusalAppTokenRefused        RefusalCode = "APP_TOKEN_REFUSED"
	RefusalAppTokenInvalid        RefusalCode = "APP_TOKEN_INVALID"
	RefusalAppTokenUnavailable    RefusalCode = "APP_TOKEN_UNAVAILABLE"
	RefusalRefInvalid             RefusalCode = "REF_INVALID"
	RefusalBaseMismatch           RefusalCode = "BASE_MISMATCH"
	RefusalHeadMismatch           RefusalCode = "HEAD_MISMATCH"
	RefusalHeadMoved              RefusalCode = "HEAD_MOVED"
	RefusalMergeConflict          RefusalCode = "MERGE_CONFLICT"
	RefusalIdentityIsAuthor       RefusalCode = "IDENTITY_IS_AUTHOR"
	RefusalForkHead               RefusalCode = "FORK_HEAD"
	RefusalForkReviewerRefused    RefusalCode = "FORK_REVIEWER_REFUSED"
	RefusalReviewExists           RefusalCode = "REVIEW_EXISTS"
	RefusalReceiptBusy            RefusalCode = "RECEIPT_BUSY"
	RefusalReceiptBlocked         RefusalCode = "RECEIPT_BLOCKED"
	RefusalPublicationUncertain   RefusalCode = "PUBLICATION_UNCERTAIN"
	RefusalHistoryUnreadable      RefusalCode = "HISTORY_UNREADABLE"
	RefusalDiffTooLarge           RefusalCode = "DIFF_TOO_LARGE"
	RefusalLockUnsafe             RefusalCode = "LOCK_UNSAFE"
	RefusalForgeError             RefusalCode = "FORGE_ERROR"
	RefusalForgeTimeout           RefusalCode = "FORGE_TIMEOUT"
	RefusalForgeInvalidJSON       RefusalCode = "FORGE_INVALID_JSON"
	RefusalForgeRateLimited       RefusalCode = "FORGE_RATE_LIMITED"
	RefusalNotACleanRefresh       RefusalCode = "NOT_A_CLEAN_REFRESH"
	RefusalReviewerError          RefusalCode = "REVIEWER_ERROR"
	RefusalReviewerUnavailable    RefusalCode = "REVIEWER_UNAVAILABLE"
	RefusalReviewerStalled        RefusalCode = "REVIEWER_STALLED"
	RefusalReviewerNotStarted     RefusalCode = "REVIEWER_NOT_STARTED"
	RefusalReviewerTimeout        RefusalCode = "REVIEWER_TIMEOUT"
	RefusalReviewerMalformed      RefusalCode = "REVIEWER_MALFORMED"
	RefusalReviewerOutputOverflow RefusalCode = "REVIEWER_OUTPUT_OVERFLOW"
	RefusalReviewerTruncated      RefusalCode = "REVIEWER_TRUNCATED"
	RefusalVerdictMissing         RefusalCode = "VERDICT_MISSING"
	RefusalVerdictAmbiguous       RefusalCode = "VERDICT_AMBIGUOUS"
	RefusalVerdictNotTerminal     RefusalCode = "VERDICT_NOT_TERMINAL"
	RefusalVerdictFenced          RefusalCode = "VERDICT_FENCED"
	RefusalVerdictIncomplete      RefusalCode = "VERDICT_INCOMPLETE"
	RefusalVerdictInconsistent    RefusalCode = "VERDICT_INCONSISTENT"
	RefusalVerdictInvalid         RefusalCode = "VERDICT_INVALID"
	RefusalSecretScanFailed       RefusalCode = "SECRET_SCAN_FAILED"
	RefusalCancelled              RefusalCode = "CANCELLED"
)

// IsValidRefusalCode reports whether code is in the closed RefusalCode enum.
func IsValidRefusalCode(code RefusalCode) bool {
	switch code {
	case RefusalArgumentInvalid,
		RefusalConfigInvalid,
		RefusalAppConfigMissing,
		RefusalAppConfigUnsafe,
		RefusalAppKeyInvalid,
		RefusalAppKeyMissing,
		RefusalAppIdentityMismatch,
		RefusalAppIdentityInvalid,
		RefusalAppIdentityUnavailable,
		RefusalAppPermissionMissing,
		RefusalAppTokenOverscoped,
		RefusalAppTokenRefused,
		RefusalAppTokenInvalid,
		RefusalAppTokenUnavailable,
		RefusalRefInvalid,
		RefusalBaseMismatch,
		RefusalHeadMismatch,
		RefusalHeadMoved,
		RefusalMergeConflict,
		RefusalIdentityIsAuthor,
		RefusalForkHead,
		RefusalForkReviewerRefused,
		RefusalReviewExists,
		RefusalReceiptBusy,
		RefusalReceiptBlocked,
		RefusalPublicationUncertain,
		RefusalHistoryUnreadable,
		RefusalDiffTooLarge,
		RefusalLockUnsafe,
		RefusalForgeError,
		RefusalForgeTimeout,
		RefusalForgeInvalidJSON,
		RefusalForgeRateLimited,
		RefusalNotACleanRefresh,
		RefusalReviewerError,
		RefusalReviewerUnavailable,
		RefusalReviewerStalled,
		RefusalReviewerNotStarted,
		RefusalReviewerTimeout,
		RefusalReviewerMalformed,
		RefusalReviewerOutputOverflow,
		RefusalReviewerTruncated,
		RefusalVerdictMissing,
		RefusalVerdictAmbiguous,
		RefusalVerdictNotTerminal,
		RefusalVerdictFenced,
		RefusalVerdictIncomplete,
		RefusalVerdictInconsistent,
		RefusalVerdictInvalid,
		RefusalSecretScanFailed,
		RefusalCancelled:
		return true
	default:
		return false
	}
}

// IsRetryableReviewerRefusal reports whether a reviewer refusal is eligible
// for fallback to a secondary reviewer.
func IsRetryableReviewerRefusal(code RefusalCode) bool {
	switch code {
	case RefusalReviewerError,
		RefusalReviewerUnavailable,
		RefusalReviewerStalled,
		RefusalReviewerNotStarted,
		RefusalReviewerTruncated:
		return true
	default:
		return false
	}
}

// RefusalError represents a structured, deterministic refusal mapped to ExitRefusal.
type RefusalError struct {
	Code   RefusalCode
	Detail string
	Err    error
}

// NewRefusal constructs a RefusalError without an underlying cause.
func NewRefusal(code RefusalCode, detail string) *RefusalError {
	return &RefusalError{Code: code, Detail: detail}
}

// WrapRefusal constructs a RefusalError wrapping an underlying cause.
func WrapRefusal(code RefusalCode, detail string, err error) *RefusalError {
	return &RefusalError{Code: code, Detail: detail, Err: err}
}

// Error formats the refusal code, detail, and wrapped error if present.
func (e *RefusalError) Error() string {
	if e == nil {
		return "<nil>"
	}
	var b strings.Builder
	b.WriteString(string(e.Code))
	if e.Detail != "" {
		b.WriteString(": ")
		b.WriteString(e.Detail)
	}
	if e.Err != nil {
		b.WriteString(": ")
		b.WriteString(e.Err.Error())
	}
	return b.String()
}

// Unwrap returns the wrapped error, if any.
func (e *RefusalError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// ExitCode always returns ExitRefusal for a RefusalError.
func (e *RefusalError) ExitCode() int {
	return ExitRefusal
}

// ExitCodeFor maps an error to its CLI exit code: 0 for nil, 2 for a
// RefusalError anywhere in the error chain, and 1 otherwise.
func ExitCodeFor(err error) int {
	if err == nil {
		return ExitOK
	}
	if _, ok := errors.AsType[*RefusalError](err); ok {
		return ExitRefusal
	}
	return ExitUnexpected
}

// Outcome is a closed high-level outcome vocabulary for downstream tools.
type Outcome string

const (
	OutcomeOK             Outcome = "ok"
	OutcomeInvalidRequest Outcome = "invalid_request"
	OutcomeRefused        Outcome = "refused"
	OutcomeCanceled       Outcome = "canceled"
	OutcomeUncertain      Outcome = "uncertain"
)

// IsValidOutcome reports whether o is in the closed Outcome enum.
func IsValidOutcome(o Outcome) bool {
	switch o {
	case OutcomeOK, OutcomeInvalidRequest, OutcomeRefused, OutcomeCanceled, OutcomeUncertain:
		return true
	default:
		return false
	}
}

// OutcomeFor maps a ReviewResult and error to a closed Outcome, failing closed
// to OutcomeUncertain for unexpected errors or unknown refusal codes.
func OutcomeFor(res *ReviewResult, err error) Outcome {
	if err != nil {
		if ref, ok := errors.AsType[*RefusalError](err); ok {
			return outcomeForRefusal(ref.Code)
		}
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return OutcomeCanceled
		}
		return OutcomeUncertain
	}
	if res == nil {
		return OutcomeUncertain
	}
	if res.OK {
		return OutcomeOK
	}
	if res.RefusalCode != "" {
		return outcomeForRefusal(res.RefusalCode)
	}
	return OutcomeRefused
}

func outcomeForRefusal(code RefusalCode) Outcome {
	switch code {
	case RefusalPublicationUncertain:
		return OutcomeUncertain
	case RefusalCancelled:
		return OutcomeCanceled
	case RefusalArgumentInvalid, RefusalRefInvalid, RefusalConfigInvalid:
		return OutcomeInvalidRequest
	default:
		if IsValidRefusalCode(code) {
			return OutcomeRefused
		}
		return OutcomeUncertain
	}
}

// VerdictDecision is a closed enum of allowed review verdicts.
type VerdictDecision string

const (
	VerdictApprove        VerdictDecision = "APPROVE"
	VerdictRequestChanges VerdictDecision = "REQUEST_CHANGES"
	VerdictIncomplete     VerdictDecision = "REVIEW_INCOMPLETE"
)

// IsValidVerdictDecision reports whether d is in the closed VerdictDecision enum.
func IsValidVerdictDecision(d VerdictDecision) bool {
	switch d {
	case VerdictApprove, VerdictRequestChanges, VerdictIncomplete:
		return true
	default:
		return false
	}
}

// Severity is a closed enum of finding severity classifications.
type Severity string

const (
	SeverityBlocker        Severity = "BLOCKER"
	SeverityImportant      Severity = "IMPORTANT"
	SeverityOptional       Severity = "OPTIONAL"
	SeverityPreExisting    Severity = "PRE_EXISTING"
	SeverityRuntimeOnlyGap Severity = "RUNTIME_ONLY_GAP"
)

// IsValidSeverity reports whether s is in the closed Severity enum.
func IsValidSeverity(s Severity) bool {
	switch s {
	case SeverityBlocker,
		SeverityImportant,
		SeverityOptional,
		SeverityPreExisting,
		SeverityRuntimeOnlyGap:
		return true
	default:
		return false
	}
}

// EarlierFindingStatus is a closed enum describing disposition of a prior finding.
type EarlierFindingStatus string

const (
	EarlierResolved     EarlierFindingStatus = "resolved"
	EarlierStillPresent EarlierFindingStatus = "still_present"
	EarlierSuperseded   EarlierFindingStatus = "superseded"
	EarlierWrong        EarlierFindingStatus = "wrong"
)

// IsValidEarlierFindingStatus reports whether s is in the closed EarlierFindingStatus enum.
func IsValidEarlierFindingStatus(s EarlierFindingStatus) bool {
	switch s {
	case EarlierResolved, EarlierStillPresent, EarlierSuperseded, EarlierWrong:
		return true
	default:
		return false
	}
}

// Finding describes a single code review finding.
type Finding struct {
	Severity   Severity `json:"severity"`
	Path       string   `json:"path,omitzero"`
	Line       int      `json:"line,omitzero"`
	Summary    string   `json:"summary"`
	Detail     string   `json:"detail,omitzero"`
	Suggestion string   `json:"suggestion,omitzero"`
}

// EarlierFinding records how a finding from an earlier review was resolved.
type EarlierFinding struct {
	Status    EarlierFindingStatus `json:"status"`
	Reference string               `json:"reference"`
	Summary   string               `json:"summary,omitzero"`
}

// FileRead records a file or line range inspected during review.
type FileRead struct {
	Path      string `json:"path"`
	StartLine int    `json:"start_line,omitzero"`
	EndLine   int    `json:"end_line,omitzero"`
}

// Verdict represents the structured review verdict produced by a reviewer.
type Verdict struct {
	Verdict          VerdictDecision  `json:"verdict"`
	VerdictBasis     string           `json:"verdict_basis,omitzero"`
	EarlierFindings  []EarlierFinding `json:"earlier_findings,omitzero"`
	Findings         []Finding        `json:"findings,omitzero"`
	FilesNotReviewed []string         `json:"files_not_reviewed,omitzero"`
	FilesRead        []FileRead       `json:"files_read,omitzero"`
}

// BlockingFirst returns a copy with the BLOCKER and IMPORTANT findings before
// the others. The order is otherwise kept.
func BlockingFirst(findings []Finding) []Finding {
	blocking := func(f Finding) bool { return f.Severity == SeverityBlocker || f.Severity == SeverityImportant }
	return append(
		slices.DeleteFunc(slices.Clone(findings), func(f Finding) bool { return !blocking(f) }),
		slices.DeleteFunc(slices.Clone(findings), blocking)...)
}

// Usage captures token, tool-call, and latency metrics for a review run.
// InputTokens does not include the cached tokens, for any backend.
type Usage struct {
	InputTokens      int64 `json:"input_tokens,omitzero"`
	OutputTokens     int64 `json:"output_tokens,omitzero"`
	CacheReadTokens  int64 `json:"cache_read_tokens,omitzero"`
	CacheWriteTokens int64 `json:"cache_write_tokens,omitzero"`
	ToolCalls        int   `json:"tool_calls,omitzero"`
	LatencyMS        int64 `json:"latency_ms,omitzero"`
}

// CleanRefreshResult describes whether a previous exact review can be refreshed without re-review.
type CleanRefreshResult struct {
	Approved     bool   `json:"approved"`
	Reason       string `json:"reason,omitzero"`
	ReviewID     string `json:"review_id,omitzero"`
	ReviewedBase string `json:"reviewed_base,omitzero"`
	ReviewedHead string `json:"reviewed_head,omitzero"`
}

// PostedReview records a review or comment posted to the forge.
type PostedReview struct {
	Kind  string `json:"kind"`
	ID    string `json:"id,omitzero"`
	URL   string `json:"url,omitzero"`
	Event string `json:"event,omitzero"`
}

// FallbackAttempt records a failed reviewer attempt prior to fallback.
type FallbackAttempt struct {
	Reviewer string      `json:"reviewer"`
	Code     RefusalCode `json:"code"`
	Detail   string      `json:"detail,omitzero"`
}

// PromptInfo identifies the prompt texts behind a result.
type PromptInfo struct {
	Profile string   `json:"profile"`
	Digest  string   `json:"digest"`
	Addons  []string `json:"addons,omitzero"` // names of the addons in the prompt
}

// ReviewResult is the top-level structured output for a review-guard run.
type ReviewResult struct {
	Schema           string              `json:"schema"`
	OK               bool                `json:"ok"`
	Outcome          Outcome             `json:"outcome,omitzero"`
	RefusalCode      RefusalCode         `json:"refusal_code,omitzero"`
	RefusalDetail    string              `json:"refusal_detail,omitzero"`
	Repository       string              `json:"repository,omitzero"`
	PullRequest      int                 `json:"pull_request,omitzero"`
	Base             string              `json:"base,omitzero"`
	Head             string              `json:"head,omitzero"`
	Author           string              `json:"author,omitzero"`
	ReviewerIdentity string              `json:"reviewer_identity,omitzero"`
	Tier             string              `json:"tier,omitzero"`
	TierReason       string              `json:"tier_reason,omitzero"`
	Stage            string              `json:"stage,omitzero"`
	Stage1Reviewer   string              `json:"stage1_reviewer,omitzero"`
	Stage1Model      string              `json:"stage1_model,omitzero"`
	Stage1Verdict    string              `json:"stage1_verdict,omitzero"`
	ReviewerUsed     string              `json:"reviewer_used,omitzero"`
	ReviewerModel    string              `json:"reviewer_model,omitzero"`
	PrimaryReviewer  string              `json:"primary_reviewer,omitzero"`
	PrimaryRefusal   RefusalCode         `json:"primary_refusal,omitzero"`
	FallbackAttempts []FallbackAttempt   `json:"fallback_attempts,omitzero"`
	CleanRefresh     *CleanRefreshResult `json:"clean_refresh,omitzero"`
	InterdiffStatus  string              `json:"interdiff_status,omitzero"`
	DiffSHA256       string              `json:"diff_sha256,omitzero"`
	DiffBytes        int64               `json:"diff_bytes,omitzero"`
	ChangedPaths     []string            `json:"changed_paths,omitzero"`
	Verdict          *Verdict            `json:"verdict,omitzero"`
	DemotedFindings  []Finding           `json:"demoted_findings,omitzero"`
	FindingsOmitted  int                 `json:"findings_omitted,omitzero"` // cut off for storage
	Usage            *Usage              `json:"usage,omitzero"`
	Posted           *PostedReview       `json:"posted,omitzero"`
	Prompt           *PromptInfo         `json:"prompt,omitzero"`
	Seconds          float64             `json:"seconds,omitzero"`
}

// MarshalDeterministicJSON encodes v using encoding/json/v2 with deterministic
// key ordering enabled.
func MarshalDeterministicJSON(v any) ([]byte, error) {
	return json.Marshal(v, json.Deterministic(true))
}
