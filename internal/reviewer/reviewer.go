// Package reviewer defines the common interface and result types shared by
// review-guard reviewer backends.
package reviewer

import (
	"context"
	"regexp"
	"time"

	"github.com/mikomiel/review-guard/internal/contract"
)

// Reviewer runs one confined code review and returns a validated verdict.
type Reviewer interface {
	Review(ctx context.Context, req Request) (Result, error)
}

// Request supplies the immutable inputs for a single review run.
type Request struct {
	SnapshotDir  string
	SystemPrompt string
	UserPrompt   string
	MaxTurns     int
	MaxTokens    int
	Timeout      time.Duration
	Effort       string
	OnTurnStart  func()
	OnProgress   func()
}

// Result contains the structured verdict, raw final output, resolved model,
// usage totals, and files actually inspected during the review.
type Result struct {
	Verdict   contract.Verdict
	RawOutput string
	Model     string
	Usage     contract.Usage
	FilesRead []contract.FileRead
	// NoModelCall is set only together with an error, and only when the backend
	// can prove that no model was called.
	NoModelCall bool
	// NamesRejection is set together with an error when the answer was refused,
	// but NamesRejection holds for its text. The text itself is not returned,
	// because it can hold content that was never checked.
	NamesRejection bool
}

var rejectionRe = regexp.MustCompile(`(?i)request(?:ed|ing|s)?[-_\s]+changes|changes[-_\s]+request|still[-_\s]+present|["\[](?:blocker|important)["\]]`)

// NamesRejection reports whether the text of an unusable answer asks for changes,
// names a blocking finding, or keeps an earlier finding open. It prefers a false
// alarm to a missed rejection.
func NamesRejection(text string) bool { return rejectionRe.MatchString(text) }
