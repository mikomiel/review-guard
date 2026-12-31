package eval

import (
	"fmt"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/mikomiel/review-guard/internal/config"
	"github.com/mikomiel/review-guard/internal/contract"
	"github.com/mikomiel/review-guard/internal/reviewer"
)

const testRepository = "example-org/example-repo"

// commitTrees writes one commit for each tree, each on top of the one before,
// to a new bare repository. It returns the repository root and the commit ids.
func commitTrees(t *testing.T, trees ...map[string]string) (string, []string) {
	t.Helper()
	root := t.TempDir()
	git := func(stdin string, args ...string) string {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", root}, args...)...)
		cmd.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL="+os.DevNull)
		cmd.Stdin = strings.NewReader(stdin)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
		return string(out)
	}
	var stream strings.Builder
	for _, tree := range trees {
		stream.WriteString("commit refs/heads/main\ncommitter Test <test@example.test> 0 +0000\ndata 0\ndeleteall\n")
		for _, name := range slices.Sorted(maps.Keys(tree)) {
			fmt.Fprintf(&stream, "M 100644 inline %s\ndata %d\n%s\n", name, len(tree[name]), tree[name])
		}
	}
	repo := "--git-dir=" + testRepository + ".git"
	git("", "init", "--quiet", "--bare", "--object-format=sha1", testRepository+".git")
	git(stream.String(), repo, "fast-import", "--quiet")
	return root, strings.Fields(git("", repo, "rev-list", "--reverse", "refs/heads/main"))
}

var (
	oldTree = map[string]string{"lib/sum.go": "one\ntwo\nthree\n", "caller.go": "calls sum\n", "gone.go": "old\n", "hidden/plan.txt": "filtered old\n"}
	newTree = map[string]string{"lib/sum.go": "one\n2\nthree", "caller.go": "calls sum\n", "a/b/new.go": "new\n", "hidden/plan.txt": "filtered new\n"}
)

// evalCase runs one case once. It returns the evaluation, the report, and
// every file that the reviewer can read, with the prompt.
func evalCase(t *testing.T, tc Case, root string, globs ...string) (*Evaluation, *Report, map[string]string) {
	t.Helper()
	files := map[string]string{}
	fake := fakeReviewer(func(req reviewer.Request) (reviewer.Result, error) {
		files["prompt"] = regexp.MustCompile(`_[0-9a-f]{16}>>>`).ReplaceAllString(req.UserPrompt, "")
		dir := os.DirFS(req.SnapshotDir)
		err := fs.WalkDir(dir, ".", func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			data, err := fs.ReadFile(dir, p)
			files[p] = string(data)
			return err
		})
		return reviewer.Result{Verdict: contract.Verdict{Verdict: contract.VerdictApprove}}, err
	})
	cfg := &config.Config{Reviewers: map[string]config.ReviewerConfig{"fake": {Kind: "command"}}}
	cfg.Forge.Forgejo.PrivatePathGlobs = globs
	opts := Options{
		Config: cfg, Factory: func(string) (reviewer.Reviewer, error) { return fake, nil },
		Corpus: &Corpus{Cases: []Case{tc}}, Reviewers: []string{"fake"}, Runs: 1, MaxCalls: 1,
	}
	if tc.Git != nil {
		opts.RepoRoot, opts.Repository = root, testRepository
	}
	ev, err := Prepare(t.Context(), opts)
	if err != nil {
		t.Fatal(err)
	}
	report := ev.Run(t.Context())
	if !report.Complete {
		t.Fatalf("report = %+v", report)
	}
	return ev, report, files
}

func TestGitCaseEqualsInlineCase(t *testing.T) {
	t.Parallel()
	root, ids := commitTrees(t, oldTree, newTree)
	inline := Case{ID: "a", Kind: KindDefect, Title: "t", Body: "b", Defect: &Defect{Path: "caller.go", StartLine: 1, Description: "d"}}
	byID := inline
	inline.Base, inline.Head = oldTree, newTree
	byID.Git = &CommitPair{Base: ids[0], Head: ids[1]}

	_, _, want := evalCase(t, inline, "")
	ev, report, got := evalCase(t, byID, root)
	for name := range maps.Keys(want) {
		if got[name] != want[name] {
			t.Errorf("%s: git case:\n%s\ninline case:\n%s", name, got[name], want[name])
		}
	}
	if len(got) != len(want) || got["repository/caller.go"] == "" || !strings.Contains(got["candidate.diff"], "+++ b/a/b/new.go") || !strings.Contains(got["pr.json"], "gone.go") {
		t.Errorf("reviewer input = %v, want %v", got, want)
	}
	if ev.cases[0].diff != nil || ev.cases[0].tarball != nil {
		t.Error("a git case keeps its content in memory")
	}
	if !slices.Equal(ev.Plan().OutsideDiff, []string{"a"}) || report.PrivateGlobsSHA256 != "" {
		t.Errorf("plan = %+v, globs digest = %q", ev.Plan(), report.PrivateGlobsSHA256)
	}
}

func TestGitCasePrivateGlobs(t *testing.T) {
	t.Parallel()
	root, ids := commitTrees(t, oldTree, newTree)
	tc := Case{ID: "a", Kind: KindDefect, Title: "t", Git: &CommitPair{Base: ids[0], Head: ids[1]},
		Defect: &Defect{Path: "lib/sum.go", StartLine: 3, Description: "d"}}
	for _, globs := range [][]string{nil, {"hidden/**"}} {
		ev, report, files := evalCase(t, tc, root, globs...)
		for name, inTree := range map[string]bool{"candidate.diff": false, "pr.json": false, "repository/hidden/plan.txt": true} {
			visible := strings.Contains(files[name], "hidden/plan.txt")
			if inTree {
				_, visible = files[name]
			}
			if visible != (globs == nil) {
				t.Errorf("globs %v: the private file is visible in %s: %v", globs, name, visible)
			}
		}
		if (report.PrivateGlobsSHA256 == "") != (globs == nil) {
			t.Errorf("globs %v: digest = %q", globs, report.PrivateGlobsSHA256)
		}
		if ev.Plan().OutsideDiff != nil {
			t.Errorf("outside_diff = %v for a changed file", ev.Plan().OutsideDiff)
		}
	}
}

func TestLoadCorpusGit(t *testing.T) {
	t.Parallel()
	a, b := strings.Repeat("a", 40), strings.Repeat("b", 40)
	pair := `"git":{"base":"` + a + `","head":"` + b + `"}`
	for name, tc := range map[string]struct{ trees, want string }{
		"valid":      {pair, ""},
		"both forms": {pair + `,"base":{},"head":{"x.go":"1"}`, "either git"},
		"empty base": {pair + `,"base":{}`, "either git"},
		"neither":    {`"git":null`, "are required"},
		"short id":   {strings.Replace(pair, a, a[:12], 1), "40 lowercase hex"},
		"branch":     {strings.Replace(pair, b, "main", 1), "40 lowercase hex"},
		"same id":    {strings.Replace(pair, a, b, 1), "are equal"},
	} {
		path := filepath.Join(t.TempDir(), "corpus.json")
		text := `{"schema":"review-guard.eval-corpus.v1","cases":[{"id":"a","kind":"clean","title":"t","body":"",` + tc.trees + `}]}`
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		_, _, err := LoadCorpus(path)
		checkRefusal(t, name, err, tc.want)
	}

	// Older reports hold this digest, so a new field must not change it.
	const want = "4911bc20b29ebd9087798a5540c891d945fe9dbc1bfe09f3c33b5fca66b1de89"
	if _, digest, err := LoadCorpus("../../examples/eval-corpus.json"); err != nil || digest != want {
		t.Errorf("digest = %s, err = %v, want %s", digest, err, want)
	}
}

// checkRefusal wants no error when want is empty.
func checkRefusal(t *testing.T, name string, err error, want string) {
	t.Helper()
	if want == "" {
		if err != nil {
			t.Errorf("%s: %v", name, err)
		}
		return
	}
	if contract.ExitCodeFor(err) != contract.ExitRefusal || !strings.Contains(err.Error(), want) {
		t.Errorf("%s: err = %v, want a refusal with %q", name, err, want)
	}
}

func TestPrepareGitRefusals(t *testing.T) {
	t.Parallel()
	root, ids := commitTrees(t, oldTree, newTree, newTree)
	missing := strings.Repeat("a", 40)
	for name, tc := range map[string]struct {
		base, head string
		defect     Defect
		change     func(*Options)
		want       string
	}{
		"valid":                {ids[0], ids[1], Defect{Path: "lib/sum.go", StartLine: 2, EndLine: 3}, nil, ""},
		"deleted file":         {ids[0], ids[1], Defect{Path: "gone.go"}, nil, ""},
		"missing base":         {missing, ids[1], Defect{Path: "caller.go"}, nil, "base commit object not found"},
		"missing head":         {ids[0], missing, Defect{Path: "caller.go"}, nil, "commit object not found"},
		"base not an ancestor": {ids[1], ids[0], Defect{Path: "caller.go"}, nil, "is not an ancestor"},
		"equal trees":          {ids[1], ids[2], Defect{Path: "caller.go"}, nil, "empty diff"},
		"line outside":         {ids[0], ids[1], Defect{Path: "lib/sum.go", StartLine: 4}, nil, "outside the head file"},
		"line in deleted file": {ids[0], ids[1], Defect{Path: "gone.go", StartLine: 1}, nil, "outside the head file"},
		"unknown path":         {ids[0], ids[1], Defect{Path: "other.go"}, nil, "in neither tree"},
		"filtered path": {ids[0], ids[1], Defect{Path: "hidden/plan.txt"},
			func(o *Options) { o.Config.Forge.Forgejo.PrivatePathGlobs = []string{"hidden/**"} }, "in neither tree"},
		"diff over the limit": {ids[0], ids[1], Defect{Path: "caller.go"},
			func(o *Options) { o.Config.Policy.MaxDiffBytes = new(int64(10)) }, "DIFF_TOO_LARGE"},
		"no root":       {ids[0], ids[1], Defect{Path: "caller.go"}, func(o *Options) { o.RepoRoot = "" }, "are required"},
		"no repository": {ids[0], ids[1], Defect{Path: "caller.go"}, func(o *Options) { o.Repository = "" }, "are required"},
		"no git case": {ids[0], ids[1], Defect{Path: "x.go"}, func(o *Options) {
			c := &o.Corpus.Cases[0]
			c.Git, c.Base, c.Head = nil, map[string]string{}, map[string]string{"x.go": "1"}
		}, "are refused"},
	} {
		opts := Options{
			Config:  &config.Config{Reviewers: map[string]config.ReviewerConfig{"fake": {Kind: "command"}}},
			Factory: func(string) (reviewer.Reviewer, error) { return fakeReviewer(nil), nil },
			Corpus: &Corpus{Cases: []Case{{ID: "a", Kind: KindDefect, Title: "t",
				Git: &CommitPair{Base: tc.base, Head: tc.head}, Defect: &tc.defect}}},
			Reviewers: []string{"fake"}, Runs: 1, RepoRoot: root, Repository: testRepository,
		}
		if tc.change != nil {
			tc.change(&opts)
		}
		_, err := Prepare(t.Context(), opts)
		checkRefusal(t, name, err, tc.want)
	}
}

// TestBuildSnapshotStopsReader hangs when an early build error does not release
// the goroutine that streams the tree.
func TestBuildSnapshotStopsReader(t *testing.T) {
	root, ids := commitTrees(t, oldTree, newTree)
	ev, _, _ := evalCase(t, Case{ID: "a", Kind: KindClean, Title: "t", Git: &CommitPair{Base: ids[0], Head: ids[1]}}, root)
	missing := filepath.Join(t.TempDir(), "missing")
	t.Setenv("TMPDIR", missing)
	t.Setenv("TMP", missing)
	if _, err := ev.buildSnapshot(t.Context(), ev.cases[0]); err == nil || !strings.Contains(err.Error(), "create snapshot dir") {
		t.Errorf("err = %v", err)
	}
}
