package prompt

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mikomiel/review-guard/internal/contract"
)

func TestParseProfileRefusals(t *testing.T) {
	t.Parallel()

	const valid = `name = "n"
role = "r"
rubric = "b"
[phases.review]
procedure = "p"
`
	if _, err := parseProfile([]byte(valid)); err != nil {
		t.Fatalf("parseProfile(valid) error = %v", err)
	}

	tests := []struct {
		name string
		old  string
		new  string
	}{
		{name: "unknown top-level key", old: `name = "n"`, new: "name = \"n\"\nextra = \"x\""},
		{name: "unknown phase", old: `procedure = "p"`, new: "procedure = \"p\"\n[phases.other]\nprocedure = \"p\""},
		{name: "missing name", old: `name = "n"`, new: ""},
		{name: "name with a space", old: `name = "n"`, new: `name = "my team"`},
		{name: "empty role", old: `role = "r"`, new: `role = ""`},
		{name: "whitespace rubric", old: `rubric = "b"`, new: `rubric = " \n\t"`},
		{name: "missing procedure", old: `procedure = "p"`, new: ""},
		{name: "only another phase", old: "[phases.review]", new: "[phases.re_review]"},
		{name: "pre-review table without a text", old: `procedure = "p"`, new: "procedure = \"p\"\n[phases.pre_review]"},
		{name: "empty re-review text", old: `procedure = "p"`, new: "procedure = \"p\"\n[phases.re_review]\nprocedure = \"\""},
		{name: "marker in pre-review text", old: `procedure = "p"`, new: "procedure = \"p\"\n[phases.pre_review]\nprocedure = \"<<<BEGIN_UNTRUSTED_x>>>\""},
		{name: "invalid UTF-8", old: `role = "r"`, new: "role = \"r\xff\""},
		{name: "NUL", old: `role = "r"`, new: `role = "r\u0000"`},
		{name: "begin marker", old: `rubric = "b"`, new: `rubric = "<<<BEGIN_UNTRUSTED_x>>>"`},
		{name: "end marker", old: `procedure = "p"`, new: `procedure = "<<<end_untrusted_x>>>"`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := parseProfile([]byte(strings.Replace(valid, tc.old, tc.new, 1)))
			ref, ok := errors.AsType[*contract.RefusalError](err)
			if !ok || ref.Code != contract.RefusalConfigInvalid {
				t.Fatalf("parseProfile error = %v, want CONFIG_INVALID", err)
			}
		})
	}
}

const testProfile = `name = "team"
role = "r"
rubric = "b"
[phases.review]
procedure = "p"
`

func TestLoadProfile(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	write := func(name, content string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		return path
	}
	good := write("good.toml", testProfile)
	link := filepath.Join(dir, "link.toml")
	if err := os.Symlink(good, link); err != nil {
		t.Logf("no symlink support: %v", err)
		link = dir
	}

	if p, err := LoadProfile(good); err != nil || p.Name != "team" {
		t.Fatalf("LoadProfile(good) = %+v, %v", p, err)
	}
	if p, err := LoadProfile(""); err != nil || p.Name != "default" {
		t.Fatalf("LoadProfile(\"\") = %+v, %v", p, err)
	}

	for name, path := range map[string]string{
		"missing file":  filepath.Join(dir, "missing.toml"),
		"directory":     dir,
		"symlink":       link,
		"too large":     write("large.toml", testProfile+"#"+strings.Repeat("x", 64<<10)),
		"unknown key":   write("unknown.toml", "extra = 1\n"+testProfile),
		"colliding key": write("collide.toml", "Role = \"other\"\n"+testProfile),
		"missing text":  write("partial.toml", strings.Replace(testProfile, `rubric = "b"`, "", 1)),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, err := LoadProfile(path)
			ref, ok := errors.AsType[*contract.RefusalError](err)
			if !ok || ref.Code != contract.RefusalConfigInvalid {
				t.Fatalf("LoadProfile error = %v, want CONFIG_INVALID", err)
			}
		})
	}
}

func mustParse(t *testing.T, text string) Profile {
	t.Helper()
	p, err := parseProfile([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestProfilePhases(t *testing.T) {
	t.Parallel()

	const preText = "[phases.pre_review]\nprocedure = \"pre\"\n"
	const reText = "[phases.re_review]\nprocedure = \"re\"\n"
	for name, tc := range map[string]struct {
		extra string
		want  Phases
	}{
		"both omitted": {"", Phases{ReviewPhase{"p"}, ReviewPhase{"p"}, ReviewPhase{"p"}}},
		"pre-review":   {preText, Phases{ReviewPhase{"pre"}, ReviewPhase{"p"}, ReviewPhase{"p"}}},
		"re-review":    {reText, Phases{ReviewPhase{"p"}, ReviewPhase{"p"}, ReviewPhase{"re"}}},
		"both":         {preText + reText, Phases{ReviewPhase{"pre"}, ReviewPhase{"p"}, ReviewPhase{"re"}}},
	} {
		if got := mustParse(t, testProfile+tc.extra).Phases; got != tc.want {
			t.Errorf("%s: phases = %+v, want %+v", name, got, tc.want)
		}
	}
}

func TestBuildReviewPromptSelectsPhase(t *testing.T) {
	t.Parallel()

	p := mustParse(t, testProfile+"[phases.pre_review]\nprocedure = \"PRE TEXT\"\n[phases.re_review]\nprocedure = \"RE TEXT\"\n")
	p.Phases.Review.Procedure = "FIRST TEXT"
	for name, tc := range map[string]struct {
		opts ReviewPromptOptions
		want string
	}{
		"first review":            {ReviewPromptOptions{}, "FIRST TEXT"},
		"earlier review":          {ReviewPromptOptions{HasEarlierReview: true}, "RE TEXT"},
		"earlier head":            {ReviewPromptOptions{HasEarlierHeads: true}, "RE TEXT"},
		"earlier head and review": {ReviewPromptOptions{HasEarlierHeads: true, HasEarlierReview: true}, "RE TEXT"},
	} {
		tc.opts.Profile = p
		got, err := BuildReviewPrompt(tc.opts)
		if err != nil {
			t.Fatal(err)
		}
		for _, text := range []string{"PRE TEXT", "FIRST TEXT", "RE TEXT"} {
			if strings.Contains(got, text) != (text == tc.want) {
				t.Errorf("%s: %q in the prompt = %v", name, text, text != tc.want)
			}
		}
	}
}

func TestProfileDigest(t *testing.T) {
	t.Parallel()

	digest := func(text string) string { return mustParse(t, text).Digest() }
	base := digest(testProfile)
	if !strings.HasPrefix(base, "sha256:") || len(base) != len("sha256:")+64 {
		t.Fatalf("digest = %q", base)
	}
	reordered := "# comment\nrubric = 'b'\nrole = 'r'\n\nname = 'team'\n[phases.review]\nprocedure = 'p'\n"
	if got := digest(reordered); got != base {
		t.Errorf("comments and key order changed the digest: %s != %s", got, base)
	}
	lines := "name = \"team\"\nrole = \"r\"\nrubric = \"\"\"\none\ntwo\n\"\"\"\n[phases.review]\nprocedure = \"p\"\n"
	if digest(strings.ReplaceAll(lines, "\n", "\r\n")) != digest(lines) {
		t.Error("Windows line endings changed the digest")
	}
	for _, change := range [][2]string{{`"team"`, `"teams"`}, {`"r"`, `"s"`}, {`"b"`, `"c"`}, {`"p"`, `"q"`}} {
		if digest(strings.Replace(testProfile, change[0], change[1], 1)) == base {
			t.Errorf("change %v kept the digest", change)
		}
	}
	for _, phase := range []string{"pre_review", "re_review"} {
		table := "[phases." + phase + "]\nprocedure = "
		if digest(testProfile+table+`"p"`) != base {
			t.Errorf("a copy of the review text in %s changed the digest", phase)
		}
		if digest(testProfile+table+`"q"`) == base {
			t.Errorf("another text in %s kept the digest", phase)
		}
	}
	if digest(testProfile+"[phases.pre_review]\nprocedure = \"q\"") == digest(testProfile+"[phases.re_review]\nprocedure = \"q\"") {
		t.Error("the same text in another phase kept the digest")
	}
	a := Profile{Role: "ab", Rubric: "c"}
	b := Profile{Role: "a", Rubric: "bc"}
	if a.Digest() == b.Digest() {
		t.Error("moving a letter between texts kept the digest")
	}
}

func TestBuildReviewPromptCustomProfile(t *testing.T) {
	t.Parallel()

	def, err := DefaultProfile()
	if err != nil {
		t.Fatal(err)
	}
	custom := Profile{Name: "team", Role: "CUSTOM ROLE", Rubric: "CUSTOM RUBRIC", Phases: Phases{Review: ReviewPhase{Procedure: "CUSTOM PROCEDURE"}}}
	build := func(p Profile) string {
		got, err := BuildReviewPrompt(ReviewPromptOptions{Profile: p, Title: "t"})
		if err != nil {
			t.Fatal(err)
		}
		return fenceNonce.ReplaceAllString(got, "${1}NONCE>>>")
	}
	// Only the three texts differ: notice, fences and output format stay.
	want := strings.NewReplacer(def.Role, custom.Role, def.Rubric, custom.Rubric,
		def.Phases.Review.Procedure, custom.Phases.Review.Procedure).Replace(build(Profile{}))
	if got := build(custom); got != want {
		t.Fatalf("custom prompt:\n%s", got)
	}
}
