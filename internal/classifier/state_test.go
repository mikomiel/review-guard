package classifier

import (
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestBuildTierStateNoProseAndSectionCaps(t *testing.T) {
	t.Parallel()
	in := TierInput{
		Repository: "  example-org/\n\texample-repo  ", PullRequest: 12, IsFork: true,
		DiffBytes: 512, CountedFiles: 2, Commits: 1, DiffStat: "a.go | 2 +-\n",
		ChangedPaths: []string{"pkg/\n  a.go", "pkg/b.go"},
		DiffText:     "diff --git a/pkg/a.go b/pkg/a.go\r\n--- a/pkg/a.go\n+++ b/pkg/a.go\n@@ -1,2 +1,2 @@\n-SECRET_REMOVED_LINE\n+SECRET_ADDED_LINE\n CONTEXT_LINE\n",
	}
	got := BuildTierState(in, 0)
	for _, want := range []string{"Format: S3_no_prose_stat_hunks", "Repository: example-org/ example-repo", "PullRequest: 12", "IsFork: true", "Diff stat:\na.go | 2 +-", "Changed paths:\npkg/ a.go\npkg/b.go", "Hunk headers:\ndiff --git a/pkg/a.go b/pkg/a.go\n@@ -1,2 +1,2 @@"} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %q in:\n%s", want, got)
		}
	}
	for _, bad := range []string{"SECRET_REMOVED_LINE", "SECRET_ADDED_LINE", "CONTEXT_LINE", "--- a/", "+++ b/", "BaseRef:", "HeadRef:", "pkg/\n  a.go"} {
		if strings.Contains(got, bad) {
			t.Fatalf("tier state leaked %q:\n%s", bad, got)
		}
	}

	// Huge DiffStat is capped at 450 runes so Changed paths and Hunk headers survive.
	var statLines []string
	for i := range 60 {
		statLines = append(statLines, fmt.Sprintf("long/path/file_%02d.go | 12 ++++++------", i))
	}
	large := BuildTierState(TierInput{Repository: "example-org/example-repo", DiffStat: strings.Join(statLines, "\n"), ChangedPaths: []string{"kept/path.go"}, DiffText: "diff --git a/kept/path.go b/kept/path.go\n@@ -10,4 +10,6 @@\n+body\n"}, 0)
	_, afterStat, ok := strings.Cut(large, "Diff stat:\n")
	if !ok {
		t.Fatalf("missing Diff stat:\n%s", large)
	}
	statBody, _, ok := strings.Cut(afterStat, "\n\nChanged paths:\n")
	if !ok || utf8.RuneCountInString(statBody) > maxTierSectionRunes {
		t.Fatalf("bad stat section ok=%v runes=%d:\n%s", ok, utf8.RuneCountInString(statBody), large)
	}
	for _, want := range []string{"kept/path.go", "Hunk headers:", "diff --git a/kept/path.go b/kept/path.go", "@@ -10,4 +10,6 @@"} {
		if !strings.Contains(large, want) {
			t.Fatalf("large DiffStat dropped %q:\n%s", want, large)
		}
	}
	if strings.Contains(large, "+body") {
		t.Fatalf("large DiffStat leaked diff body:\n%s", large)
	}
}

func TestBuildTierStatePathCapAndUTF8Truncation(t *testing.T) {
	t.Parallel()

	paths := make([]string, 35)
	for i := range paths {
		paths[i] = fmt.Sprintf("p%02d.go", i)
	}
	got := BuildTierState(TierInput{Repository: "example-org/repo", ChangedPaths: paths}, 0)
	if !strings.Contains(got, "... (+5 more)") {
		t.Fatalf("expected (+5 more) suffix:\n%s", got)
	}
	if strings.Contains(got, "p30.go") {
		t.Fatalf("expected p30.go to be omitted:\n%s", got)
	}

	capped := BuildTierState(TierInput{
		Repository: "example-org/" + strings.Repeat("é", 40),
		DiffText:   "diff --git a/x b/x\n@@ -1 +1 @@\n",
	}, 60)
	if !utf8.ValidString(capped) || utf8.RuneCountInString(capped) > 60 {
		t.Fatalf("invalid UTF-8 or rune count=%d", utf8.RuneCountInString(capped))
	}
}

func TestBuildSeverityStateFormattingAndRuneCap(t *testing.T) {
	t.Parallel()

	got := BuildSeverityState(SeverityInput{
		Repository:   "example-org/\nexample-repo",
		FindingPath:  "internal/a.go",
		FindingLine:  42,
		Severity:     "IMPORTANT",
		Summary:      "  missing check  ",
		Detail:       "details here",
		CodeFragment: "if err != nil { return err }",
	}, 0)
	for _, want := range []string{"Repository: example-org/ example-repo", "Path: internal/a.go", "Line: 42", "Severity: IMPORTANT", "Summary:\nmissing check", "Detail:\ndetails here", "Code:\nif err != nil { return err }"} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %q in:\n%s", want, got)
		}
	}

	capped := BuildSeverityState(SeverityInput{Summary: strings.Repeat("ż", 50)}, 25)
	if !utf8.ValidString(capped) || utf8.RuneCountInString(capped) > 25 {
		t.Fatalf("invalid severity UTF-8 or rune count=%d", utf8.RuneCountInString(capped))
	}
}

func TestStripHunkContext(t *testing.T) {
	t.Parallel()

	diff := strings.Join([]string{
		"diff --git a/pkg/auth.go b/pkg/auth.go",
		"@@ -10,4 +10,5 @@ func secretCheck(tok string)",
		"@@ -20,3 +20,4 @@ ## PrivateHeading",
		`@@ -30,2 +30,3 @@ const marker = "a @@ b"`,
		"@@ -40,2 +40,3 func malformedNoClose()",
		"@@ ",
		"+added",
	}, "\n")
	got := BuildTierState(TierInput{Repository: "example-org/example-repo", DiffText: diff}, 0)
	for _, want := range []string{"@@ -10,4 +10,5 @@", "@@ -20,3 +20,4 @@", "@@ -30,2 +30,3 @@"} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %q in:\n%s", want, got)
		}
	}
	for _, bad := range []string{"secretCheck", "tok string", "PrivateHeading", "const marker", "a @@ b", "malformedNoClose", "@@ -40,2 +40,3", "+added"} {
		if strings.Contains(got, bad) {
			t.Fatalf("hunk header leaked %q:\n%s", bad, got)
		}
	}
	if stripHunkContext("@@ -1 +1 @@ trailing") != "@@ -1 +1 @@" || stripHunkContext("@@ -1 +1") != "" || stripHunkContext("@@ ") != "" {
		t.Fatal("stripHunkContext returned unexpected result")
	}
}
