// Package reviewer defines the common interface and result types shared by
// review-guard reviewer backends.
package reviewer

import (
	"context"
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
	// Answered reports, also next to an error, that the model wrote answer text
	// or, at any point, a complete rejection.
	// That text can be a rejection, so no other reviewer may replace it.
	Answered bool
	// Rejected reports, also next to an error, that the model wrote a complete
	// rejection at any point. So an incomplete answer after it is not harmless.
	Rejected bool
	// DiffRead reports that the backend proved that read calls returned every
	// line of candidate.diff. False means no proof.
	DiffRead bool
}
