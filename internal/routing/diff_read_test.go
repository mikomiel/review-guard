package routing

import (
	"context"
	"testing"

	"github.com/mikomiel/review-guard/internal/config"
	"github.com/mikomiel/review-guard/internal/contract"
	"github.com/mikomiel/review-guard/internal/reviewer"
)

// The proof that the whole diff was read belongs to the reviewer that gave the
// final verdict. No other reviewer may lend it.
func TestDiffReadComesFromTheFinalReviewer(t *testing.T) {
	t.Parallel()
	type run struct {
		verdict  contract.VerdictDecision
		diffRead bool
	}
	const (
		approve    = contract.VerdictApprove
		changes    = contract.VerdictRequestChanges
		incomplete = contract.VerdictIncomplete
	)
	for name, tc := range map[string]struct {
		path       string
		rejection  string // stage1_rejection
		chain      []string
		runs       map[string]run
		final      string
		unfinished bool // no reviewer gives a verdict
		want       bool
	}{
		"single with proof": {path: "a.go", chain: []string{"one"},
			runs: map[string]run{"one": {changes, true}}, final: "one", want: true},
		"single without proof": {path: "a.go", chain: []string{"one"},
			runs: map[string]run{"one": {changes, false}}, final: "one"},
		"fallback without proof": {path: "a.go", chain: []string{"one", "two"},
			runs: map[string]run{"one": {incomplete, true}, "two": {changes, false}}, final: "two"},
		"fallback with proof": {path: "a.go", chain: []string{"one", "two"},
			runs: map[string]run{"one": {incomplete, false}, "two": {changes, true}}, final: "two", want: true},
		"fallback unavailable": {path: "a.go", chain: []string{"one", "absent"},
			runs: map[string]run{"one": {incomplete, true}}, unfinished: true},
		"stage 2 without proof": {path: "secure/a.go", chain: []string{"one"},
			runs: map[string]run{"one": {approve, true}, "stage2": {changes, false}}, final: "stage2"},
		"stage 2 with proof": {path: "secure/a.go", chain: []string{"one"}, rejection: "confirm",
			runs: map[string]run{"one": {changes, false}, "stage2": {changes, true}}, final: "stage2", want: true},
		"stage 1 is final": {path: "secure/a.go", chain: []string{"one"},
			runs: map[string]run{"one": {changes, true}}, final: "one", want: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			cfg := &config.Config{Reviewers: map[string]config.ReviewerConfig{}}
			for _, n := range []string{"one", "two", "absent", "stage2"} {
				cfg.Reviewers[n] = config.ReviewerConfig{Kind: "direct", Model: "m-" + n}
			}
			cfg.Routing.DefaultReviewer = "one"
			cfg.Routing.TierOrdinaryChain = tc.chain
			cfg.Routing.TierProtectedStage1Chain = tc.chain
			cfg.Routing.TierProtectedStage2Chain = []string{"stage2"}
			cfg.Policy.ProtectedPaths = []string{"secure/**"}
			cfg.Policy.Stage1Rejection = tc.rejection
			r, err := NewRouter(cfg, func(n string) (reviewer.Reviewer, error) {
				s, ok := tc.runs[n]
				if !ok {
					return nil, contract.NewRefusal(contract.RefusalReviewerUnavailable, "synthetic")
				}
				return funcReviewer(func(context.Context, reviewer.Request) (reviewer.Result, error) {
					v := contract.Verdict{Verdict: s.verdict, VerdictBasis: "synthetic"}
					if s.verdict == changes {
						v.Findings = []contract.Finding{{Severity: contract.SeverityImportant, Path: tc.path, Line: 1, Summary: "synthetic"}}
					}
					res := makeVerdictResult(v, "m-"+n, contract.Usage{}, nil)
					res.DiffRead = s.diffRead
					return res, nil
				}), nil
			})
			if err != nil {
				t.Fatal(err)
			}
			res, err := r.Run(context.Background(), RunRequest{ChangedPaths: []string{tc.path}, DiffBytes: 10})
			if (err != nil) != tc.unfinished {
				t.Fatalf("Run: %v", err)
			}
			if res.ReviewerUsed != tc.final || res.DiffRead != tc.want {
				t.Fatalf("reviewer = %q, DiffRead = %v, want %q and %v", res.ReviewerUsed, res.DiffRead, tc.final, tc.want)
			}
		})
	}
}
