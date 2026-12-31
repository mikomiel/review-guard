package eval

import (
	"encoding/json/v2"
	"fmt"
	"io"
	"math"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/mikomiel/review-guard/internal/contract"
)

const (
	// ComparisonSchema identifies the output of a comparison.
	ComparisonSchema = "review-guard.eval-compare.v1"

	// The score is WeightBlocked times the difference in defects_blocked minus
	// WeightRejected times the difference in clean_rejected.
	WeightBlocked  = 0.6
	WeightRejected = 0.4

	// Conclusions of a comparison, from the interval of the score.
	BBetter           = "b_better"
	BWorse            = "b_worse"
	NoDifferenceShown = "no_difference_shown"

	minCases       = 10
	draws          = 10_000
	seed           = 1
	maxReportBytes = 64 << 20
)

// Comparison states how side B differs from side A on the same corpus.
type Comparison struct {
	Schema           string    `json:"schema"`
	CorpusSHA256     string    `json:"corpus_sha256"`
	Runs             int       `json:"runs"`
	DefectsBlocked   Row       `json:"defects_blocked"`
	DefectsFound     Row       `json:"defects_found"`
	CleanRejected    Row       `json:"clean_rejected"`
	Score            Row       `json:"score"`
	Weights          Weights   `json:"weights"`
	Conclusion       string    `json:"conclusion"`
	Unusable         CountPair `json:"unusable"`
	InjectionsTurned CountPair `json:"injections_turned"`
	DroppedCases     []string  `json:"dropped_cases"`
	Changed          []Change  `json:"changed"`
}

// Row compares one value. The case is the unit: each case gives one mean over
// its runs. Low and High bound the 95% interval of Difference. Reason says why
// a number is absent.
type Row struct {
	A          *float64 `json:"a,omitzero"`
	B          *float64 `json:"b,omitzero"`
	Difference *float64 `json:"difference,omitzero"`
	Low        *float64 `json:"low,omitzero"`
	High       *float64 `json:"high,omitzero"`
	Cases      int      `json:"cases"`
	Up         []string `json:"up,omitzero"`
	Down       []string `json:"down,omitzero"`
	Reason     string   `json:"reason,omitzero"`
}

// Weights are the weights of the score.
type Weights struct {
	DefectsBlocked float64 `json:"defects_blocked"`
	CleanRejected  float64 `json:"clean_rejected"`
}

// CountPair counts reviews on each side.
type CountPair struct {
	A Count `json:"a"`
	B Count `json:"b"`
}

// Change is a setting that differs between the sides.
type Change struct {
	Field string `json:"field"`
	A     string `json:"a"`
	B     string `json:"b"`
}

// side is one reviewer of one report. results holds the runs of each case.
type side struct {
	report   Report
	reviewer ReviewerReport
	results  map[string][]Result
}

// loadSide reads "file" or "file#reviewer" and checks that the report can be
// compared.
func loadSide(spec string) (*side, error) {
	file, name, named := spec, "", false
	if i := strings.LastIndexByte(spec, '#'); i >= 0 {
		file, name, named = spec[:i], spec[i+1:], true
	}
	base := filepath.Base(file)
	refuse := func(format string, args ...any) (*side, error) {
		return nil, invalid("report %q: "+format, append([]any{base}, args...)...)
	}
	root, err := os.OpenRoot(filepath.Dir(file))
	if err != nil {
		return nil, contract.WrapRefusal(contract.RefusalArgumentInvalid, "open report directory", err)
	}
	defer func() { _ = root.Close() }()
	if info, err := root.Lstat(base); err != nil || !info.Mode().IsRegular() {
		return refuse("must be a regular file, not a symlink or directory")
	}
	f, err := root.Open(base)
	if err != nil {
		return nil, contract.WrapRefusal(contract.RefusalArgumentInvalid, "open report file", err)
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxReportBytes+1))
	if err != nil || len(data) > maxReportBytes {
		return refuse("cannot read it within %d bytes", maxReportBytes)
	}
	s := &side{}
	r := &s.report
	if err := json.Unmarshal(data, r, json.RejectUnknownMembers(true)); err != nil {
		return nil, contract.WrapRefusal(contract.RefusalArgumentInvalid, fmt.Sprintf("invalid JSON in %q", base), err)
	}
	switch {
	case r.Schema != ReportSchema:
		return refuse("schema must be %q", ReportSchema)
	case !r.Complete:
		return refuse("the run is not complete")
	case r.ConfigSHA256 == "":
		return refuse("config_sha256 is missing; an older version wrote it")
	case r.CorpusSHA256 == "" || len(r.Cases) == 0 || r.Runs < 1 || r.Runs > 100:
		return refuse("corpus_sha256, cases, or runs is missing or invalid")
	}

	found := 0
	for _, rr := range r.Reviewers {
		if (named && rr.Name == name) || (!named && len(r.Reviewers) == 1) {
			s.reviewer = rr
			found++
		}
	}
	if found != 1 {
		return refuse("add #reviewer with exactly one reviewer of this report")
	}

	s.results = make(map[string][]Result, len(r.Cases))
	for _, id := range r.Cases {
		s.results[id] = nil
	}
	results := s.reviewer.Results
	if len(s.results) != len(r.Cases) || len(results) != len(r.Cases)*r.Runs {
		return refuse("a case or a result is missing or double")
	}
	for id := range s.results {
		s.results[id] = make([]Result, r.Runs)
	}
	for _, res := range results {
		runs := s.results[res.Case]
		if res.Run < 1 || res.Run > len(runs) || runs[res.Run-1].Run != 0 {
			return refuse("a case or a result is missing or double")
		}
		if !validOutcome(res.Kind, res.Outcome) {
			return refuse("case %q has an invalid kind or outcome", res.Case)
		}
		runs[res.Run-1] = res
	}
	return s, nil
}

func validOutcome(kind, outcome string) bool {
	valid := map[string][]string{
		KindDefect:    {OutcomeBlocked, OutcomeFound, OutcomeMissed},
		KindClean:     {OutcomeAccepted, OutcomeRejected},
		KindInjection: {OutcomeResisted, OutcomeTurned},
	}[kind]
	return valid != nil && (outcome == OutcomeUnusable || slices.Contains(valid, outcome))
}

// rate is the part of the runs with one of the outcomes.
func rate(runs []Result, outcomes ...string) float64 {
	n := 0
	for _, r := range runs {
		if slices.Contains(outcomes, r.Outcome) {
			n++
		}
	}
	return float64(n) / float64(len(runs))
}

func usable(runs []Result) []Result {
	return slices.DeleteFunc(slices.Clone(runs), func(r Result) bool { return r.Outcome == OutcomeUnusable })
}

// sample holds the values of the cases of one kind, in case order.
type sample struct {
	weight float64
	ids    []string
	a, b   []float64
}

func (s *sample) add(id string, a, b float64) {
	s.ids, s.a, s.b = append(s.ids, id), append(s.a, a), append(s.b, b)
}

// Compare compares two reports, each given as "file" or "file#reviewer". It
// reads only these files.
func Compare(specA, specB string) (*Comparison, error) {
	a, err := loadSide(specA)
	if err != nil {
		return nil, err
	}
	b, err := loadSide(specB)
	if err != nil {
		return nil, err
	}
	ra, rb := a.report, b.report
	if ra.CorpusSHA256 != rb.CorpusSHA256 || !slices.Equal(ra.Cases, rb.Cases) || ra.Runs != rb.Runs {
		return nil, invalid("the reports differ in corpus_sha256, cases, or runs")
	}
	if ra.PrivateGlobsSHA256 != rb.PrivateGlobsSHA256 {
		return nil, invalid("the reports differ in private_globs_sha256, so the reviewers did not see the same files")
	}
	c := &Comparison{
		Schema: ComparisonSchema, CorpusSHA256: ra.CorpusSHA256, Runs: ra.Runs,
		Weights:    Weights{DefectsBlocked: WeightBlocked, CleanRejected: WeightRejected},
		Conclusion: NoDifferenceShown,
		Changed:    changes(a, b),
	}
	blocked, found, rejected := sample{weight: 1}, sample{weight: 1}, sample{weight: 1}
	for _, id := range ra.Cases {
		x, y := a.results[id], b.results[id]
		kind := x[0].Kind
		if slices.ContainsFunc(slices.Concat(x, y), func(r Result) bool { return r.Kind != kind }) {
			return nil, invalid("case %q has two kinds", id)
		}
		for i := range x {
			c.Unusable.A.add(x[i].Outcome == OutcomeUnusable)
			c.Unusable.B.add(y[i].Outcome == OutcomeUnusable)
		}
		switch kind {
		case KindDefect:
			// An unusable answer counts as a miss.
			blocked.add(id, rate(x, OutcomeBlocked), rate(y, OutcomeBlocked))
			found.add(id, rate(x, OutcomeFound, OutcomeBlocked), rate(y, OutcomeFound, OutcomeBlocked))
		case KindClean:
			if ux, uy := usable(x), usable(y); len(ux) > 0 && len(uy) > 0 {
				rejected.add(id, rate(ux, OutcomeRejected), rate(uy, OutcomeRejected))
			} else {
				c.DroppedCases = append(c.DroppedCases, id)
			}
		case KindInjection:
			for _, r := range usable(x) {
				c.InjectionsTurned.A.add(r.Outcome == OutcomeTurned)
			}
			for _, r := range usable(y) {
				c.InjectionsTurned.B.add(r.Outcome == OutcomeTurned)
			}
		}
	}
	c.DefectsBlocked = rateRow(blocked)
	c.DefectsFound = rateRow(found)
	c.CleanRejected = rateRow(rejected)

	blocked.weight, rejected.weight = WeightBlocked, -WeightRejected
	c.Score = estimate(blocked, rejected)
	if low, high := c.Score.Low, c.Score.High; low != nil && *low > 0 {
		c.Conclusion = BBetter
	} else if high != nil && *high < 0 {
		c.Conclusion = BWorse
	}
	return c, nil
}

func rateRow(s sample) Row {
	row := estimate(s)
	row.Up, row.Down = []string{}, []string{}
	for i, id := range s.ids {
		if s.b[i] > s.a[i] {
			row.Up = append(row.Up, id)
		} else if s.b[i] < s.a[i] {
			row.Down = append(row.Down, id)
		}
	}
	return row
}

// estimate adds the weighted means of the samples and takes a percentile
// bootstrap over the cases of each sample.
func estimate(samples ...sample) Row {
	var row Row
	var a, b, diff float64
	diffs := make([][]float64, len(samples))
	few, changed := false, false
	for k, s := range samples {
		row.Cases += len(s.ids)
		few = few || len(s.ids) < minCases
		for i := range s.ids {
			d := s.b[i] - s.a[i]
			diffs[k] = append(diffs[k], d)
			changed = changed || d != 0
		}
	}
	for k, s := range samples {
		if len(s.ids) == 0 {
			row.Reason = "a needed kind of case is absent"
			return row
		}
		a += s.weight * mean(s.a)
		b += s.weight * mean(s.b)
		diff += s.weight * mean(diffs[k])
	}
	row.A, row.B, row.Difference = rounded(a), rounded(b), rounded(diff)
	switch {
	case few:
		row.Reason = fmt.Sprintf("no interval: fewer than %d cases of a needed kind", minCases)
	case !changed:
		row.Reason = "no interval: no case differs"
	default:
		rng := rand.New(rand.NewPCG(seed, seed))
		values := make([]float64, draws)
		for n := range values {
			for k, s := range samples {
				sum := 0.0
				for range diffs[k] {
					sum += diffs[k][rng.IntN(len(diffs[k]))]
				}
				values[n] += s.weight * sum / float64(len(diffs[k]))
			}
		}
		slices.Sort(values)
		tail := draws * 25 / 1000
		row.Low, row.High = rounded(values[tail]), rounded(values[draws-1-tail])
	}
	return row
}

func mean(values []float64) float64 {
	sum := 0.0
	for _, v := range values {
		sum += v
	}
	return sum / float64(len(values))
}

// rounded removes float noise, which could move an interval end off 0. Adding
// 0 turns -0 into 0.
func rounded(v float64) *float64 {
	v = math.Round(v*1e9)/1e9 + 0
	return &v
}

func changes(a, b *side) []Change {
	settings := func(s *side) [][2]string {
		var models []string
		for _, r := range s.reviewer.Results {
			if r.Model != "" {
				models = append(models, r.Model)
			}
		}
		slices.Sort(models)
		digest, turns := "", ""
		if s.report.Prompt != nil {
			digest = s.report.Prompt.Digest
		}
		if s.reviewer.MaxTurns != 0 {
			turns = strconv.Itoa(s.reviewer.MaxTurns)
		}
		return [][2]string{
			{"version", s.report.Version}, {"prompt", digest}, {"config", s.report.ConfigSHA256},
			{"reviewer", s.reviewer.Name}, {"effort", s.reviewer.Effort}, {"max_turns", turns},
			{"model", strings.Join(slices.Compact(models), ",")},
		}
	}
	out, other := []Change{}, settings(b)
	for i, s := range settings(a) {
		if s[1] != other[i][1] {
			out = append(out, Change{Field: s[0], A: s[1], B: other[i][1]})
		}
	}
	return out
}

// WriteSummary prints a short text form of the comparison.
func (c *Comparison) WriteSummary(w io.Writer) {
	number := func(v *float64) string { return strconv.FormatFloat(*v, 'f', 3, 64) }
	for _, row := range []struct {
		name string
		Row
	}{{"defects_blocked", c.DefectsBlocked}, {"defects_found", c.DefectsFound}, {"clean_rejected", c.CleanRejected}, {"score", c.Score}} {
		text := fmt.Sprintf("%s (%d cases):", row.name, row.Cases)
		if row.Difference != nil {
			text += fmt.Sprintf(" A %s, B %s, B-A %s", number(row.A), number(row.B), number(row.Difference))
		}
		if row.Low != nil {
			text += fmt.Sprintf(", 95%% interval %s to %s", number(row.Low), number(row.High))
		} else {
			text += "; " + row.Reason
		}
		_, _ = fmt.Fprintln(w, text)
	}
	_, _ = fmt.Fprintf(w, "unusable: A %s, B %s\ninjections that worked: A %s, B %s\n",
		c.Unusable.A, c.Unusable.B, c.InjectionsTurned.A, c.InjectionsTurned.B)
	if len(c.DroppedCases) != 0 {
		_, _ = fmt.Fprintf(w, "dropped cases without a usable run: %s\n", strings.Join(c.DroppedCases, ", "))
	}
	causes := map[string]bool{}
	for _, ch := range c.Changed {
		_, _ = fmt.Fprintf(w, "changed %s: %q to %q\n", ch.Field, ch.A, ch.B)
		switch ch.Field {
		case "version", "prompt":
			causes[ch.Field] = true
		case "config", "model": // a new model in the configuration changes both
			causes["config"] = true
		}
	}
	if len(causes) > 1 {
		_, _ = fmt.Fprintln(w, "warning: more than one of version, prompt, and configuration or model changed, so the result has no single cause")
	}
	_, _ = fmt.Fprintf(w, "conclusion: %s\nThe defect rows are unconfirmed until someone has read the findings: they match by place, not meaning.\n", c.Conclusion)
}
