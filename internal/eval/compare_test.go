package eval

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/mikomiel/review-guard/internal/contract"
)

// testReport has one reviewer "r" with n defect cases d0.. and n clean cases
// c0... outcome returns the outcome of one run.
func testReport(n, runs int, outcome func(id string, run int) string) *Report {
	r := &Report{Schema: ReportSchema, CorpusSHA256: "corpus", ConfigSHA256: "config", Complete: true, Runs: runs}
	rr := ReviewerReport{Name: "r"}
	for _, kind := range []string{KindDefect, KindClean} {
		for i := range n {
			id := fmt.Sprintf("%c%d", kind[0], i)
			r.Cases = append(r.Cases, id)
			for run := 1; run <= runs; run++ {
				o := outcome(id, run)
				if o == "" {
					o = map[string]string{KindDefect: OutcomeMissed, KindClean: OutcomeAccepted}[kind]
				}
				rr.Results = append(rr.Results, Result{Case: id, Kind: kind, Run: run, Outcome: o})
			}
		}
	}
	r.Reviewers = []ReviewerReport{rr}
	return r
}

func save(t *testing.T, r *Report) string {
	t.Helper()
	data, err := contract.MarshalDeterministicJSON(r)
	path := filepath.Join(t.TempDir(), "report.json")
	if err = errors.Join(err, os.WriteFile(path, data, 0o600)); err != nil {
		t.Fatal(err)
	}
	return path
}

func compare(t *testing.T, a, b *Report) *Comparison {
	t.Helper()
	c, err := Compare(save(t, a), save(t, b))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func values(r Row) string {
	s := ""
	for _, v := range []*float64{r.A, r.B, r.Difference} {
		if v != nil {
			s += fmt.Sprint(*v, " ")
		}
	}
	return s + fmt.Sprintf("%d%v %v", r.Cases, r.Up, r.Down)
}

// pair returns reports where B blocks more defects and rejects fewer clean
// cases than A.
func pair(n, runs int) (*Report, *Report) {
	a := testReport(n, runs, func(id string, _ int) string {
		return map[string]string{"d8": OutcomeFound, "c0": OutcomeRejected, "c1": OutcomeRejected}[id]
	})
	b := testReport(n, runs, func(id string, run int) string {
		switch {
		case slices.Contains([]string{"d0", "d1", "d2", "d3"}, id), id == "d4" && run%2 == 1:
			return OutcomeBlocked
		case id == "c0" && run%2 == 1:
			return OutcomeRejected
		}
		return ""
	})
	return a, b
}

func TestCompareNumbers(t *testing.T) {
	t.Parallel()
	a, b := pair(10, 2)
	got, swapped := compare(t, a, b), compare(t, b, a)
	for name, tc := range map[string]struct {
		row  Row
		want string
	}{
		"blocked": {got.DefectsBlocked, "0 0.45 0.45 10[d0 d1 d2 d3 d4] []"},
		"found":   {got.DefectsFound, "0.1 0.45 0.35 10[d0 d1 d2 d3 d4] [d8]"},
		"clean":   {got.CleanRejected, "0.2 0.05 -0.15 10[] [c0 c1]"},
		"score":   {got.Score, "-0.08 0.25 0.33 20[] []"},
		"swapped": {swapped.Score, "0.25 -0.08 -0.33 20[] []"},
	} {
		if v := values(tc.row); v != tc.want {
			t.Errorf("%s = %s, want %s", name, v, tc.want)
		}
	}
	s, w := got.Score, swapped.Score
	if s.Low == nil || *s.Low <= 0 || *s.High <= *s.Low || *w.Low != -*s.High || *w.High != -*s.Low {
		t.Fatalf("score = %+v, swapped = %+v", s, w)
	}
	if got.Conclusion != BBetter || swapped.Conclusion != BWorse || len(got.Changed) != 0 {
		t.Errorf("conclusions = %s, %s, changed = %v", got.Conclusion, swapped.Conclusion, got.Changed)
	}

	// d4 and c0 differ between odd and even runs, so compare 2 runs with 6.
	a6, b6 := pair(10, 6)
	if more := compare(t, a6, b6).Score; *more.Low != *s.Low || *more.High != *s.High {
		t.Errorf("more runs changed the interval: %v to %v, was %v to %v", *more.Low, *more.High, *s.Low, *s.High)
	}

	first, err1 := contract.MarshalDeterministicJSON(got)
	second, err2 := contract.MarshalDeterministicJSON(compare(t, a, b))
	if err1 != nil || err2 != nil || !bytes.Equal(first, second) {
		t.Errorf("not deterministic:\n%s\n%s", first, second)
	}
}

func TestCompareWithoutInterval(t *testing.T) {
	t.Parallel()
	a9, b9 := pair(9, 2)
	a, _ := pair(10, 2)
	for name, tc := range map[string]struct {
		a, b   *Report
		reason string
	}{
		"9 cases":         {a9, b9, "fewer than 10"},
		"no changed case": {a, a, "no case differs"},
	} {
		c := compare(t, tc.a, tc.b)
		for _, row := range []Row{c.DefectsBlocked, c.CleanRejected, c.Score} {
			if row.Difference == nil || row.Low != nil || row.High != nil || !strings.Contains(row.Reason, tc.reason) {
				t.Errorf("%s: row = %+v", name, row)
			}
		}
		if c.Conclusion != NoDifferenceShown {
			t.Errorf("%s: conclusion = %s", name, c.Conclusion)
		}
	}
	noClean := testReport(1, 1, func(string, int) string { return "" })
	noClean.Cases, noClean.Reviewers[0].Results = noClean.Cases[:1], noClean.Reviewers[0].Results[:1]
	if s := compare(t, noClean, noClean).Score; s.Difference != nil || s.Reason == "" {
		t.Errorf("score without clean cases = %+v", s)
	}
}

func TestCompareUnusableAndChanged(t *testing.T) {
	t.Parallel()
	a := testReport(10, 2, func(id string, _ int) string {
		return map[string]string{"d0": OutcomeBlocked}[id]
	})
	b := testReport(10, 2, func(id string, run int) string {
		switch {
		case id == "d0" && run == 1:
			return OutcomeBlocked
		case id == "d0", id == "c2" && run == 1, id == "c3":
			return OutcomeUnusable
		case id == "c2":
			return OutcomeRejected
		}
		return ""
	})
	b.Version, b.Reviewers[0].Effort, b.Reviewers[0].Results[0].Model = "v2", "high", "m"
	c := compare(t, a, b)
	if v := values(c.DefectsBlocked); v != "0.1 0.05 -0.05 10[] [d0]" {
		t.Errorf("an unusable defect run is not a miss: %s", v)
	}
	// c2 counts only its usable run; c3 is dropped.
	if r := c.CleanRejected; r.Cases != 9 || *r.B != 0.111111111 || !slices.Equal(c.DroppedCases, []string{"c3"}) {
		t.Errorf("clean = %s, dropped = %v", values(r), c.DroppedCases)
	}
	if c.Unusable != (CountPair{A: Count{0, 40}, B: Count{4, 40}}) {
		t.Errorf("unusable = %+v", c.Unusable)
	}
	want := []Change{{"version", "", "v2"}, {"effort", "", "high"}, {"model", "", "m"}}
	var text strings.Builder
	c.WriteSummary(&text)
	if !slices.Equal(c.Changed, want) || !strings.Contains(text.String(), "no single cause") {
		t.Errorf("changed = %v, text:\n%s", c.Changed, text.String())
	}

	// A new model changes the config digest too. That is one cause.
	b.Version, b.ConfigSHA256 = "", "other"
	text.Reset()
	compare(t, a, b).WriteSummary(&text)
	if !strings.Contains(text.String(), "changed config") || strings.Contains(text.String(), "no single cause") {
		t.Errorf("text for a new model:\n%s", text.String())
	}
}

func TestCompareRefusals(t *testing.T) {
	t.Parallel()
	results := func(r *Report) *[]Result { return &r.Reviewers[0].Results }
	for name, tc := range map[string]struct {
		change func(*Report)
		suffix string
		want   string
	}{
		"schema":    {change: func(r *Report) { r.Schema = "other" }, want: "schema must be"},
		"corpus":    {change: func(r *Report) { r.CorpusSHA256 = "other" }, want: "differ in corpus_sha256"},
		"globs":     {change: func(r *Report) { r.PrivateGlobsSHA256 = "other" }, want: "differ in private_globs_sha256"},
		"case list": {change: func(r *Report) { slices.Reverse(r.Cases) }, want: "differ in corpus_sha256"},
		"runs": {change: func(r *Report) {
			r.Runs, *results(r) = 2, testReport(1, 2, func(string, int) string { return "" }).Reviewers[0].Results
		}, want: "differ in corpus_sha256"},
		"incomplete":       {change: func(r *Report) { r.Complete = false }, want: "not complete"},
		"old report":       {change: func(r *Report) { r.ConfigSHA256 = "" }, want: "config_sha256 is missing"},
		"no reviewer part": {change: func(r *Report) { r.Reviewers = append(r.Reviewers, ReviewerReport{Name: "s"}) }, want: "add #reviewer"},
		"unknown reviewer": {change: func(*Report) {}, suffix: "#s", want: "add #reviewer"},
		"double reviewer":  {change: func(r *Report) { r.Reviewers = append(r.Reviewers, r.Reviewers[0]) }, suffix: "#r", want: "add #reviewer"},
		"missing result":   {change: func(r *Report) { *results(r) = (*results(r))[1:] }, want: "missing or double"},
		"double result":    {change: func(r *Report) { (*results(r))[1] = (*results(r))[0] }, want: "missing or double"},
		"bad outcome":      {change: func(r *Report) { (*results(r))[0].Outcome = OutcomeAccepted }, want: "invalid kind or outcome"},
		"other kind":       {change: func(r *Report) { (*results(r))[0].Kind, (*results(r))[0].Outcome = KindClean, OutcomeAccepted }, want: "two kinds"},
	} {
		empty := func(string, int) string { return "" }
		good, bad := testReport(1, 1, empty), testReport(1, 1, empty)
		tc.change(bad)
		_, err := Compare(save(t, good), save(t, bad)+tc.suffix)
		if ref, ok := errors.AsType[*contract.RefusalError](err); !ok || ref.Code != contract.RefusalArgumentInvalid || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want %q", name, err, tc.want)
		}
	}
	path := save(t, testReport(1, 1, func(string, int) string { return "" }))
	if err := os.WriteFile(path, []byte(`{"schema":"review-guard.eval.v1","hint":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{path: "invalid JSON", filepath.Dir(path): "regular file"} {
		if _, err := Compare(name, name); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("err = %v, want %q", err, want)
		}
	}
}
