package contract

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"testing"
)

func TestExitCodes(t *testing.T) {
	t.Parallel()

	if ExitOK != 0 {
		t.Fatalf("ExitOK = %d, want 0", ExitOK)
	}
	if ExitUnexpected != 1 {
		t.Fatalf("ExitUnexpected = %d, want 1", ExitUnexpected)
	}
	if ExitRefusal != 2 {
		t.Fatalf("ExitRefusal = %d, want 2", ExitRefusal)
	}
}

func TestRefusalErrorAndExitCodeFor(t *testing.T) {
	t.Parallel()

	sentinel := errors.New("boom")
	ref := NewRefusal(RefusalConfigInvalid, "bad field")
	wrappedRef := WrapRefusal(RefusalForgeTimeout, "request timed out", sentinel)
	outer := fmt.Errorf("outer context: %w", wrappedRef)

	tests := []struct {
		name     string
		err      error
		wantCode int
	}{
		{name: "nil error", err: nil, wantCode: ExitOK},
		{name: "plain error", err: sentinel, wantCode: ExitUnexpected},
		{name: "direct refusal", err: ref, wantCode: ExitRefusal},
		{name: "wrapped refusal", err: wrappedRef, wantCode: ExitRefusal},
		{name: "nested wrapped refusal", err: outer, wantCode: ExitRefusal},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := ExitCodeFor(tc.err); got != tc.wantCode {
				t.Fatalf("ExitCodeFor(%v) = %d, want %d", tc.err, got, tc.wantCode)
			}
		})
	}

	if got := ref.ExitCode(); got != ExitRefusal {
		t.Fatalf("ExitCode() = %d, want %d", got, ExitRefusal)
	}
	if got := ref.Error(); got != "CONFIG_INVALID: bad field" {
		t.Fatalf("ref.Error() = %q, want %q", got, "CONFIG_INVALID: bad field")
	}
	if got := wrappedRef.Error(); got != "FORGE_TIMEOUT: request timed out: boom" {
		t.Fatalf("wrappedRef.Error() = %q, want %q", got, "FORGE_TIMEOUT: request timed out: boom")
	}
	if got := NewRefusal(RefusalCancelled, "").Error(); got != "CANCELLED" {
		t.Fatalf("empty-detail Error() = %q, want %q", got, "CANCELLED")
	}
	if !errors.Is(outer, sentinel) {
		t.Fatalf("errors.Is(outer, sentinel) = false, want true")
	}
	gotRef, ok := errors.AsType[*RefusalError](outer)
	if !ok {
		t.Fatalf("errors.AsType[*RefusalError](outer) = false, want true")
	}
	if gotRef.Code != RefusalForgeTimeout {
		t.Fatalf("gotRef.Code = %q, want %q", gotRef.Code, RefusalForgeTimeout)
	}

	var nilRef *RefusalError
	if got := nilRef.Error(); got != "<nil>" {
		t.Fatalf("nilRef.Error() = %q, want %q", got, "<nil>")
	}
	if got := nilRef.Unwrap(); got != nil {
		t.Fatalf("nilRef.Unwrap() = %v, want nil", got)
	}
}

func TestIsValidRefusalCode(t *testing.T) {
	t.Parallel()

	allCodes := []RefusalCode{
		RefusalArgumentInvalid,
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
		RefusalCancelled,
	}

	if len(allCodes) != 51 {
		t.Fatalf("len(allCodes) = %d, want 51", len(allCodes))
	}

	seen := make(map[RefusalCode]bool, len(allCodes))
	for _, code := range allCodes {
		if seen[code] {
			t.Fatalf("duplicate refusal code %q", code)
		}
		seen[code] = true
		if !IsValidRefusalCode(code) {
			t.Fatalf("IsValidRefusalCode(%q) = false, want true", code)
		}
	}

	invalid := []RefusalCode{"", "UNKNOWN", "config_invalid", "REVIEWER_UNKNOWN"}
	for _, code := range invalid {
		if IsValidRefusalCode(code) {
			t.Fatalf("IsValidRefusalCode(%q) = true, want false", code)
		}
	}

	// A count of the refusal codes in the docs must match the enum.
	docs, err := filepath.Glob("../../docs/*.md")
	if err != nil {
		t.Fatal(err)
	}
	count := regexp.MustCompile(`(?i)(\d+) refusal codes|refusal codes \((\d+)\)`)
	found := 0
	for _, path := range docs {
		text, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, match := range count.FindAllStringSubmatch(string(text), -1) {
			found++
			if match[1]+match[2] != strconv.Itoa(len(allCodes)) {
				t.Errorf("%s says %q, want %d", path, match[0], len(allCodes))
			}
		}
	}
	if found == 0 {
		t.Error("no refusal code count found in docs")
	}
}

func TestIsRetryableReviewerRefusal(t *testing.T) {
	t.Parallel()

	tests := []struct {
		code RefusalCode
		want bool
	}{
		{code: RefusalReviewerError, want: true},
		{code: RefusalReviewerUnavailable, want: true},
		{code: RefusalReviewerStalled, want: true},
		{code: RefusalReviewerNotStarted, want: true},
		{code: RefusalReviewerTruncated, want: true},
		{code: RefusalReviewerTimeout, want: false},
		{code: RefusalReviewerMalformed, want: false},
		{code: RefusalReviewerOutputOverflow, want: false},
		{code: RefusalForgeError, want: false},
		{code: RefusalMergeConflict, want: false},
		{code: RefusalConfigInvalid, want: false},
		{code: RefusalCancelled, want: false},
		{code: RefusalCode("UNKNOWN"), want: false},
	}

	for _, tc := range tests {
		t.Run(string(tc.code), func(t *testing.T) {
			t.Parallel()
			if got := IsRetryableReviewerRefusal(tc.code); got != tc.want {
				t.Fatalf("IsRetryableReviewerRefusal(%q) = %v, want %v", tc.code, got, tc.want)
			}
		})
	}
}

func TestClosedEnums(t *testing.T) {
	t.Parallel()

	verdictTests := []struct {
		v    VerdictDecision
		want bool
	}{
		{v: VerdictApprove, want: true},
		{v: VerdictRequestChanges, want: true},
		{v: VerdictIncomplete, want: true},
		{v: VerdictDecision("approve"), want: false},
		{v: VerdictDecision(""), want: false},
	}
	for _, tc := range verdictTests {
		if got := IsValidVerdictDecision(tc.v); got != tc.want {
			t.Fatalf("IsValidVerdictDecision(%q) = %v, want %v", tc.v, got, tc.want)
		}
	}

	severityTests := []struct {
		s    Severity
		want bool
	}{
		{s: SeverityBlocker, want: true},
		{s: SeverityImportant, want: true},
		{s: SeverityOptional, want: true},
		{s: SeverityPreExisting, want: true},
		{s: SeverityRuntimeOnlyGap, want: true},
		{s: Severity("LOW"), want: false},
		{s: Severity(""), want: false},
	}
	for _, tc := range severityTests {
		if got := IsValidSeverity(tc.s); got != tc.want {
			t.Fatalf("IsValidSeverity(%q) = %v, want %v", tc.s, got, tc.want)
		}
	}

	earlierTests := []struct {
		s    EarlierFindingStatus
		want bool
	}{
		{s: EarlierResolved, want: true},
		{s: EarlierStillPresent, want: true},
		{s: EarlierSuperseded, want: true},
		{s: EarlierWrong, want: true},
		{s: EarlierFindingStatus("RESOLVED"), want: false},
		{s: EarlierFindingStatus(""), want: false},
	}
	for _, tc := range earlierTests {
		if got := IsValidEarlierFindingStatus(tc.s); got != tc.want {
			t.Fatalf("IsValidEarlierFindingStatus(%q) = %v, want %v", tc.s, got, tc.want)
		}
	}
}

func TestMarshalDeterministicJSON(t *testing.T) {
	t.Parallel()

	m := map[string]int{
		"zebra": 3,
		"alpha": 1,
		"mid":   2,
	}
	wantMap := `{"alpha":1,"mid":2,"zebra":3}`
	first, err := MarshalDeterministicJSON(m)
	if err != nil {
		t.Fatalf("MarshalDeterministicJSON(map) error = %v", err)
	}
	if string(first) != wantMap {
		t.Fatalf("got %s, want %s", first, wantMap)
	}
	for range 20 {
		again, err := MarshalDeterministicJSON(m)
		if err != nil {
			t.Fatalf("MarshalDeterministicJSON(map) repeat error = %v", err)
		}
		if !bytes.Equal(first, again) {
			t.Fatalf("non-deterministic output: %s != %s", first, again)
		}
	}

	minimal := ReviewResult{
		Schema:      SchemaVersion,
		OK:          false,
		RefusalCode: RefusalConfigInvalid,
	}
	gotMinimal, err := MarshalDeterministicJSON(minimal)
	if err != nil {
		t.Fatalf("MarshalDeterministicJSON(minimal) error = %v", err)
	}
	wantMinimal := `{"schema":"review-guard.v1","ok":false,"refusal_code":"CONFIG_INVALID"}`
	if string(gotMinimal) != wantMinimal {
		t.Fatalf("minimal json = %s, want %s", gotMinimal, wantMinimal)
	}

	full := ReviewResult{
		Schema:           SchemaVersion,
		OK:               true,
		Repository:       "example-org/example-repo",
		PullRequest:      42,
		Base:             "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		Head:             "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		Author:           "octocat",
		ReviewerIdentity: "my-reviewer[bot]",
		Tier:             "ordinary",
		Stage:            "stage2",
		Stage1Reviewer:   "fast",
		Stage1Model:      "model-s1",
		Stage1Verdict:    string(VerdictRequestChanges),
		ReviewerUsed:     "primary",
		Verdict: &Verdict{
			Verdict:      VerdictApprove,
			VerdictBasis: "diff reviewed",
			Findings: []Finding{
				{Severity: SeverityOptional, Path: "a.go", Line: 10, Summary: "nit"},
			},
			EarlierFindings: []EarlierFinding{
				{Status: EarlierResolved, Reference: "r1#f1", Summary: "fixed"},
			},
			FilesRead: []FileRead{
				{Path: "a.go", StartLine: 1, EndLine: 20},
			},
			FilesNotReviewed: []string{"generated.go"},
		},
		Usage: &Usage{
			InputTokens:  100,
			OutputTokens: 25,
			ToolCalls:    2,
			LatencyMS:    450,
		},
		CleanRefresh: &CleanRefreshResult{
			Approved:     true,
			ReviewedBase: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			ReviewedHead: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		},
		Posted: &PostedReview{
			Kind:  "review",
			ID:    "123",
			URL:   "https://example.test/pr/42#pullrequestreview-123",
			Event: "APPROVE",
		},
		FallbackAttempts: []FallbackAttempt{
			{Reviewer: "primary", Code: RefusalReviewerStalled, Detail: "no output"},
		},
	}

	data, err := MarshalDeterministicJSON(full)
	if err != nil {
		t.Fatalf("MarshalDeterministicJSON(full) error = %v", err)
	}
	var roundTrip ReviewResult
	if err := json.Unmarshal(data, &roundTrip); err != nil {
		t.Fatalf("json.Unmarshal error = %v", err)
	}
	if roundTrip.Schema != SchemaVersion {
		t.Fatalf("roundTrip.Schema = %q, want %q", roundTrip.Schema, SchemaVersion)
	}
	if !roundTrip.OK || roundTrip.PullRequest != 42 {
		t.Fatalf("roundTrip unexpected core fields: %+v", roundTrip)
	}
	if roundTrip.Verdict == nil || roundTrip.Verdict.Verdict != VerdictApprove {
		t.Fatalf("roundTrip.Verdict = %+v, want APPROVE", roundTrip.Verdict)
	}
	if roundTrip.Stage1Reviewer != "fast" || roundTrip.Stage1Model != "model-s1" || roundTrip.Stage1Verdict != string(VerdictRequestChanges) {
		t.Fatalf("roundTrip stage1 fields mismatch: %+v", roundTrip)
	}
	if len(roundTrip.FallbackAttempts) != 1 || roundTrip.FallbackAttempts[0].Code != RefusalReviewerStalled {
		t.Fatalf("roundTrip.FallbackAttempts = %+v", roundTrip.FallbackAttempts)
	}
	withOutcome := ReviewResult{Schema: SchemaVersion, OK: true, Outcome: OutcomeOK}
	gotOutcome, err := MarshalDeterministicJSON(withOutcome)
	if err != nil {
		t.Fatalf("MarshalDeterministicJSON(withOutcome) error = %v", err)
	}
	if string(gotOutcome) != `{"schema":"review-guard.v1","ok":true,"outcome":"ok"}` {
		t.Fatalf("withOutcome json = %s", gotOutcome)
	}
}

func TestOutcomeAndOutcomeFor(t *testing.T) {
	t.Parallel()

	for _, o := range []Outcome{OutcomeOK, OutcomeInvalidRequest, OutcomeRefused, OutcomeCanceled, OutcomeUncertain} {
		if !IsValidOutcome(o) {
			t.Fatalf("IsValidOutcome(%q) = false, want true", o)
		}
	}
	for _, o := range []Outcome{"", "OK", "failed"} {
		if IsValidOutcome(o) {
			t.Fatalf("IsValidOutcome(%q) = true, want false", o)
		}
	}

	tests := []struct {
		name string
		res  *ReviewResult
		err  error
		want Outcome
	}{
		{name: "nil both", want: OutcomeUncertain},
		{name: "ok result", res: &ReviewResult{OK: true}, want: OutcomeOK},
		{name: "non-ok without code", res: &ReviewResult{OK: false}, want: OutcomeRefused},
		{name: "non-ok invalid request", res: &ReviewResult{OK: false, RefusalCode: RefusalArgumentInvalid}, want: OutcomeInvalidRequest},
		{name: "non-ok uncertain", res: &ReviewResult{OK: false, RefusalCode: RefusalPublicationUncertain}, want: OutcomeUncertain},
		{name: "non-ok canceled", res: &ReviewResult{OK: false, RefusalCode: RefusalCancelled}, want: OutcomeCanceled},
		{name: "non-ok merge conflict", res: &ReviewResult{OK: false, RefusalCode: RefusalMergeConflict}, want: OutcomeRefused},
		{name: "non-ok unknown code", res: &ReviewResult{OK: false, RefusalCode: RefusalCode("UNKNOWN")}, want: OutcomeUncertain},
		{name: "err arg invalid", err: NewRefusal(RefusalArgumentInvalid, "bad"), want: OutcomeInvalidRequest},
		{name: "err ref invalid", err: NewRefusal(RefusalRefInvalid, "bad"), want: OutcomeInvalidRequest},
		{name: "err config invalid", err: NewRefusal(RefusalConfigInvalid, "bad"), want: OutcomeInvalidRequest},
		{name: "err pub uncertain", err: NewRefusal(RefusalPublicationUncertain, "maybe"), want: OutcomeUncertain},
		{name: "err cancelled", err: NewRefusal(RefusalCancelled, "stop"), want: OutcomeCanceled},
		{name: "err secret scan failed", err: NewRefusal(RefusalSecretScanFailed, "scan"), want: OutcomeRefused},
		{name: "err wrapped refusal", err: fmt.Errorf("wrap: %w", NewRefusal(RefusalHeadMismatch, "moved")), want: OutcomeRefused},
		{name: "err raw canceled", err: fmt.Errorf("wrap: %w", context.Canceled), want: OutcomeCanceled},
		{name: "err raw deadline", err: context.DeadlineExceeded, want: OutcomeCanceled},
		{name: "err unexpected", err: errors.New("boom"), want: OutcomeUncertain},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := OutcomeFor(tc.res, tc.err); got != tc.want {
				t.Fatalf("OutcomeFor(%+v, %v) = %q, want %q", tc.res, tc.err, got, tc.want)
			}
		})
	}
}
