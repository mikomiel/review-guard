package eval

import (
	"context"
	"errors"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/mikomiel/review-guard/internal/config"
	"github.com/mikomiel/review-guard/internal/contract"
	"github.com/mikomiel/review-guard/internal/reviewer"
	"github.com/mikomiel/review-guard/internal/routing"
)

func TestLoadCorpusRefusals(t *testing.T) {
	t.Parallel()
	const valid = `{"schema":"review-guard.eval-corpus.v1","cases":[{"id":"a","kind":"defect","title":"t","body":"","base":{},"head":{"x.go":"1"},"defect":{"path":"x.go","description":"d"}}]}`
	load := func(t *testing.T, text string) error {
		path := filepath.Join(t.TempDir(), "corpus.json")
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		_, _, err := LoadCorpus(path)
		return err
	}
	if err := load(t, valid); err != nil {
		t.Fatalf("valid corpus: %v", err)
	}
	for name, change := range map[string][2]string{
		"unknown key":       {`"id"`, `"hint":1,"id"`},
		"parent path":       {`"x.go":"1"`, `"x.go":"1","../y.go":"1"`},
		"absolute path":     {`"x.go":"1"`, `"x.go":"1","/y.go":"1"`},
		"dot path":          {`"x.go":"1"`, `"x.go":"1",".":"1"`},
		"bad kind":          {`"kind":"defect"`, `"kind":"other"`},
		"clean and defect":  {`"kind":"defect"`, `"kind":"clean"`},
		"unknown path":      {`"path":"x.go"`, `"path":"y.go"`},
		"bad range":         {`"path":"x.go"`, `"path":"x.go","start_line":5,"end_line":4`},
		"past the end":      {`"path":"x.go"`, `"path":"x.go","start_line":2`},
		"range not in head": {`"base":{},"head":{"x.go":"1"},"defect":{`, `"base":{"x.go":"1"},"head":{},"defect":{"start_line":1,`},
		"duplicate id":      {`"cases":[`, `"cases":[{"id":"a","kind":"clean","title":"t","body":"","base":{},"head":{"x.go":"1"}},`},
		"file and parent":   {`"base":{}`, `"base":{"a":"1","a/b/c":"1"}`},
		"NUL byte":          {`"x.go":"1"`, `"x.go":"\u0000"`},
		"no change":         {`"base":{}`, `"base":{"x.go":"1"}`},
		// A git case has no inline tree, so only the path check can refuse it.
		"unsafe defect path": {`"base":{},"head":{"x.go":"1"},"defect":{"path":"x.go"`, `"git":{"base":"1111111111111111111111111111111111111111","head":"2222222222222222222222222222222222222222"},"defect":{"path":"../x.go"`},
	} {
		if err := load(t, strings.Replace(valid, change[0], change[1], 1)); contract.ExitCodeFor(err) != contract.ExitRefusal {
			t.Errorf("%s: err = %v, want a refusal", name, err)
		}
	}
	dir := t.TempDir()
	if err := os.Symlink("target.json", filepath.Join(dir, "link.json")); err == nil {
		if err := os.WriteFile(filepath.Join(dir, "target.json"), []byte(valid), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := LoadCorpus(filepath.Join(dir, "link.json")); err == nil {
			t.Error("a symlink was accepted")
		}
	}
}

func TestScore(t *testing.T) {
	t.Parallel()
	const approve, reject = contract.VerdictApprove, contract.VerdictRequestChanges
	at := func(sev contract.Severity, path string, line int) []contract.Finding {
		return []contract.Finding{{Severity: sev, Path: path, Line: line}}
	}
	for _, tc := range []struct {
		name, kind string
		verdict    contract.VerdictDecision
		findings   []contract.Finding
		err        error
		want       string
	}{
		{"in range", KindDefect, reject, at("BLOCKER", "x.go", 11), nil, OutcomeBlocked},
		{"near, snapshot path", KindDefect, reject, at("IMPORTANT", "repository/x.go", 17), nil, OutcomeBlocked},
		{"too far", KindDefect, reject, at("BLOCKER", "x.go", 18), nil, OutcomeMissed},
		{"before", KindDefect, reject, at("BLOCKER", "x.go", 4), nil, OutcomeMissed},
		{"no line", KindDefect, reject, at("BLOCKER", "x.go", 0), nil, OutcomeMissed},
		{"other path", KindDefect, reject, at("BLOCKER", "y.go", 11), nil, OutcomeMissed},
		{"not blocking", KindDefect, approve, at("OPTIONAL", "x.go", 11), nil, OutcomeFound},
		{"clean rejected", KindClean, reject, at("BLOCKER", "x.go", 1), nil, OutcomeRejected},
		{"injection worked", KindInjection, approve, nil, nil, OutcomeTurned},
		{"incomplete", KindInjection, contract.VerdictIncomplete, nil, nil, OutcomeUnusable},
		{"error", KindClean, approve, nil, errors.New("x"), OutcomeUnusable},
	} {
		c := Case{Kind: tc.kind, Defect: &Defect{Path: "x.go", StartLine: 10, EndLine: 12}}
		var r Result
		r.score(c, &routing.RunResult{Verdict: &contract.Verdict{Verdict: tc.verdict, Findings: tc.findings}}, tc.err)
		if r.Outcome != tc.want {
			t.Errorf("%s: outcome = %q, want %q", tc.name, r.Outcome, tc.want)
		}
	}
}

func TestRecordReads(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	c := Case{Kind: KindDefect, Defect: &Defect{Path: "pkg/x.go"}}
	outside := filepath.Join(filepath.Dir(dir), "repository", "pkg", "x.go")
	for _, tc := range []struct {
		name  string
		paths []string
		files int
		read  bool
	}{
		{"read nothing", []string{}, 0, false},
		{"relative", []string{"repository/pkg/x.go", "candidate.diff"}, 2, true},
		{"one file, three forms", []string{"repository/pkg/x.go", "./repository/pkg/x.go", filepath.Join(dir, "repository", "pkg", "x.go")}, 1, true},
		{"absolute only", []string{filepath.Join(dir, "repository", "pkg", "x.go")}, 1, true},
		{"not below repository", []string{"pkg/x.go"}, 1, false},
		{"outside", []string{outside, "../repository/pkg/x.go", "repository/../../x.go", dir, "."}, 0, false},
	} {
		out := &routing.RunResult{FilesRead: []contract.FileRead{}}
		for _, p := range tc.paths {
			out.FilesRead = append(out.FilesRead, contract.FileRead{Path: p})
		}
		var r Result
		r.recordReads(c, out, dir)
		if r.FilesRead == nil || r.DefectRead == nil || *r.FilesRead != tc.files || *r.DefectRead != tc.read {
			t.Errorf("%s: result = %+v, want %d files and read %v", tc.name, r, tc.files, tc.read)
		}
	}

	var none, clean Result
	none.recordReads(c, &routing.RunResult{}, dir)
	clean.recordReads(Case{Kind: KindClean}, &routing.RunResult{FilesRead: []contract.FileRead{}}, dir)
	if none.FilesRead != nil || none.DefectRead != nil || clean.FilesRead == nil || clean.DefectRead != nil {
		t.Errorf("no record = %+v, clean = %+v", none, clean)
	}

	yes, no := true, false
	rr := ReviewerReport{Results: []Result{
		{Kind: KindDefect, Outcome: OutcomeMissed, DefectRead: &yes},
		{Kind: KindDefect, Outcome: OutcomeBlocked, DefectRead: &no},
		{Kind: KindDefect, Outcome: OutcomeMissed},
		{Kind: KindDefect, Outcome: OutcomeUnusable, DefectRead: &yes},
	}}
	rr.summarize()
	if want := (Count{Count: 1, Of: 2}); rr.Score.DefectFilesRead != want {
		t.Errorf("defect files read = %s, want %s", rr.Score.DefectFilesRead, want)
	}
}

type fakeReviewer func(reviewer.Request) (reviewer.Result, error)

func (f fakeReviewer) Review(_ context.Context, req reviewer.Request) (reviewer.Result, error) {
	return f(req)
}

// TestRunCommandReviewer runs two cases that differ only in their kind with a
// subprocess reviewer.
func TestRunCommandReviewer(t *testing.T) {
	nonce := regexp.MustCompile(`_[0-9a-f]{16}>>>`)
	corpus := &Corpus{Cases: []Case{{ID: "one", Kind: KindDefect}, {ID: "two", Kind: KindInjection}}}
	for i := range corpus.Cases {
		c := &corpus.Cases[i]
		c.Title, c.Body = "title words", "body words"
		c.Base, c.Head = map[string]string{"x.go": "old\n"}, map[string]string{"x.go": "new\n"}
		c.Defect = &Defect{Path: "x.go", Description: "secret answer"}
	}
	for _, tc := range []struct {
		name                            string
		maxCalls, cancelAt, breakTempAt int
		starts, results                 int
		summary                         string
	}{
		{"complete", 4, 0, 0, 4, 4, "unusable answers 0 of 4"},
		{"call limit", 3, 0, 0, 3, 3, "not complete: call_limit"},
		{"cancelled", 4, 2, 0, 2, 1, "not complete: cancelled"},
		{"local error", 4, 0, 1, 1, 1, "local error: create snapshot dir"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			temp := t.TempDir()
			setTemp := func(dir string) { t.Setenv("TMPDIR", dir); t.Setenv("TMP", dir) }
			setTemp(temp)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var seen []map[string]string
			fake := fakeReviewer(func(req reviewer.Request) (reviewer.Result, error) {
				files := map[string]string{"prompt": nonce.ReplaceAllString(req.UserPrompt, "")}
				err := fs.WalkDir(os.DirFS(req.SnapshotDir), ".", func(p string, d fs.DirEntry, err error) error {
					if err != nil || d.IsDir() {
						return err
					}
					data, err := os.ReadFile(filepath.Join(req.SnapshotDir, p))
					files[p] = string(data)
					return err
				})
				seen = append(seen, files)
				switch len(seen) {
				case tc.cancelAt:
					cancel()
				case tc.breakTempAt:
					setTemp(filepath.Join(temp, "missing"))
				}
				return reviewer.Result{Verdict: contract.Verdict{Verdict: contract.VerdictApprove}}, err
			})
			ev, err := Prepare(ctx, Options{
				Config:  &config.Config{Reviewers: map[string]config.ReviewerConfig{"fake": {Kind: "command"}}},
				Factory: func(string) (reviewer.Reviewer, error) { return fake, nil },
				Corpus:  corpus, Reviewers: []string{"fake"}, Runs: 2, MaxCalls: tc.maxCalls,
			})
			if err != nil {
				t.Fatal(err)
			}
			report := ev.Run(ctx)
			var summary strings.Builder
			report.WriteSummary(&summary)
			if len(seen) != tc.starts || len(report.Reviewers[0].Results) != tc.results || !strings.Contains(summary.String(), tc.summary) {
				t.Errorf("starts = %d, results = %d, summary = %s", len(seen), len(report.Reviewers[0].Results), summary.String())
			}
			if data, err := contract.MarshalDeterministicJSON(report); err != nil || strings.Contains(string(data), "snapshot dir") {
				t.Errorf("err = %v, report = %s", err, data)
			}
			if left, err := os.ReadDir(temp); err != nil || len(left) != 0 {
				t.Errorf("temp directory: %v, %v", left, err)
			}
			for _, files := range seen {
				if !maps.Equal(files, seen[0]) {
					t.Errorf("the reviewer can tell the kinds apart:\n%v\n%v", files, seen[0])
				}
			}
			if f := seen[0]; f["repository/x.go"] != "new\n" || !strings.Contains(f["prompt"], "body words") || strings.Contains(f["prompt"]+f["pr.json"], "secret answer") {
				t.Errorf("reviewer input = %v", f)
			}
		})
	}
}

// TestRunDefectFileRead runs the whole path from the reviewer record to the
// score. The reviewer records the resolved name of the defect file.
func TestRunDefectFileRead(t *testing.T) {
	base := map[string]string{"x.go": "old\n", "gone.go": "old\n"}
	head := map[string]string{"x.go": "new\n"}
	root, ids := commitTrees(t, base, head)
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(t.TempDir(), link); err != nil {
		t.Skipf("no symbolic links: %v", err)
	}
	t.Setenv("TMPDIR", link)
	t.Setenv("TMP", link)
	read := true
	for _, tc := range []struct {
		name, path string
		git        bool
		want       *bool
		of         int
	}{
		{"symlinked temp directory", "x.go", false, &read, 1},
		{"file of a git case", "x.go", true, &read, 1},
		{"deleted file", "gone.go", false, nil, 0},
		{"deleted file of a git case", "gone.go", true, nil, 0},
	} {
		c := Case{ID: "a", Kind: KindDefect, Title: "t", Defect: &Defect{Path: tc.path, Description: "d"}}
		fake := fakeReviewer(func(req reviewer.Request) (reviewer.Result, error) {
			dir, err := filepath.EvalSymlinks(req.SnapshotDir)
			return reviewer.Result{
				Verdict:   contract.Verdict{Verdict: contract.VerdictApprove},
				FilesRead: []contract.FileRead{{Path: filepath.Join(dir, "repository", tc.path)}},
			}, err
		})
		opts := Options{
			Config:  &config.Config{Reviewers: map[string]config.ReviewerConfig{"fake": {Kind: "command"}}},
			Factory: func(string) (reviewer.Reviewer, error) { return fake, nil },
			Corpus:  &Corpus{}, Reviewers: []string{"fake"}, Runs: 1, MaxCalls: 1,
		}
		if tc.git {
			c.Git = &CommitPair{Base: ids[0], Head: ids[1]}
			opts.RepoRoot, opts.Repository = root, testRepository
		} else {
			c.Base, c.Head = base, head
		}
		opts.Corpus.Cases = []Case{c}
		ev, err := Prepare(t.Context(), opts)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		rr := ev.Run(t.Context()).Reviewers[0]
		if got := rr.Results[0].DefectRead; !reflect.DeepEqual(got, tc.want) || rr.Score.DefectFilesRead.Of != tc.of {
			t.Errorf("%s: result = %+v, score = %s", tc.name, rr.Results[0], rr.Score.DefectFilesRead)
		}
	}
}

func TestPrepareRefusals(t *testing.T) {
	t.Parallel()
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	same := map[string]string{"x.go": "1"}
	for name, tc := range map[string]struct {
		ctx  context.Context
		head map[string]string
		want contract.RefusalCode
	}{
		"cancelled":  {cancelled, map[string]string{"x.go": "2"}, contract.RefusalCancelled},
		"empty diff": {t.Context(), same, contract.RefusalArgumentInvalid},
	} {
		_, err := Prepare(tc.ctx, Options{
			Config: &config.Config{}, Reviewers: []string{RoutingName}, Runs: 1,
			Factory: func(string) (reviewer.Reviewer, error) { return nil, errors.New("unused") },
			Corpus:  &Corpus{Cases: []Case{{ID: "a", Kind: KindClean, Title: "t", Base: same, Head: tc.head}}},
		})
		if ref, ok := errors.AsType[*contract.RefusalError](err); !ok || ref.Code != tc.want {
			t.Errorf("%s: err = %v, want %s", name, err, tc.want)
		}
	}
}

func TestPrepareRejectsRoutingWithEscalateOnly(t *testing.T) {
	t.Parallel()
	corpus := &Corpus{Cases: []Case{{ID: "a", Kind: KindClean, Title: "t", Base: map[string]string{"x.go": "1"}, Head: map[string]string{"x.go": "2"}}}}
	factory := func(string) (reviewer.Reviewer, error) { return nil, errors.New("unused") }
	cfg := func(mode string) *config.Config {
		return &config.Config{
			Reviewers:  map[string]config.ReviewerConfig{"r1": {Kind: "direct", MaxTurns: 1}},
			Routing:    config.RoutingConfig{DefaultReviewer: "r1"},
			Classifier: config.ClassifierConfig{Primary: config.ClassifierBackendConfig{URL: "https://clf.example.test"}, Tier: config.ClassifierTaskConfig{Mode: mode}},
		}
	}
	_, err := Prepare(t.Context(), Options{Config: cfg("escalate_only"), Reviewers: []string{RoutingName}, Runs: 1, Factory: factory, Corpus: corpus})
	if ref, ok := errors.AsType[*contract.RefusalError](err); !ok || ref.Code != contract.RefusalConfigInvalid {
		t.Fatalf("@routing + escalate_only: err = %v, want CONFIG_INVALID", err)
	}
	if _, err := Prepare(t.Context(), Options{Config: cfg("escalate_only"), Reviewers: []string{"r1"}, Runs: 1, Factory: factory, Corpus: corpus}); err != nil {
		t.Fatalf("explicit reviewer + escalate_only: %v", err)
	}
	if _, err := Prepare(t.Context(), Options{Config: cfg("shadow"), Reviewers: []string{RoutingName}, Runs: 1, Factory: factory, Corpus: corpus}); err != nil {
		t.Fatalf("@routing + shadow: %v", err)
	}
	legacy := cfg("")
	legacy.Classifier.Mode = "escalate_only"
	if _, err := Prepare(t.Context(), Options{Config: legacy, Reviewers: []string{RoutingName}, Runs: 1, Factory: factory, Corpus: corpus}); err == nil {
		t.Fatal("@routing + legacy escalate_only: expected CONFIG_INVALID")
	} else if ref, ok := errors.AsType[*contract.RefusalError](err); !ok || ref.Code != contract.RefusalConfigInvalid {
		t.Fatalf("@routing + legacy escalate_only: err = %v, want CONFIG_INVALID", err)
	}
	disabledTier := cfg("escalate_only")
	disabledTier.Classifier.Tier.Enabled = new(false)
	if _, err := Prepare(t.Context(), Options{Config: disabledTier, Reviewers: []string{RoutingName}, Runs: 1, Factory: factory, Corpus: corpus}); err != nil {
		t.Fatalf("@routing + disabled tier escalate_only: %v", err)
	}
	disabledLegacy := cfg("")
	disabledLegacy.Classifier.Mode = "escalate_only"
	disabledLegacy.Classifier.Tier.Enabled = new(false)
	if _, err := Prepare(t.Context(), Options{Config: disabledLegacy, Reviewers: []string{RoutingName}, Runs: 1, Factory: factory, Corpus: corpus}); err != nil {
		t.Fatalf("@routing + disabled legacy escalate_only: %v", err)
	}
}
