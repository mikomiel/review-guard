package prompt

import (
	"flag"
	"os"
	"path/filepath"
	"regexp"
	"testing"
)

var update = flag.Bool("update", false, "rewrite the golden prompt files")

var fenceNonce = regexp.MustCompile(`(<<<(?:BEGIN|END)_UNTRUSTED_[A-Za-z0-9_.-]+_)[0-9a-f]{16}>>>`)

func TestBuildReviewPromptGolden(t *testing.T) {
	t.Parallel()

	base := ReviewPromptOptions{
		Repository:       "example-org/example-repo",
		PullRequest:      7,
		Base:             "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		Head:             "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		PRAuthor:         "dev-author",
		ReviewerIdentity: "my-reviewer[bot]",
		Title:            "Fix parser",
		Body:             "Handle empty input.\n",
		ChangedPaths:     []string{"internal/parser.go", "internal/parser_test.go"},
		HasRepositoryDir: true,
	}

	tests := []struct {
		name string
		edit func(*ReviewPromptOptions)
	}{
		{name: "first_review", edit: func(*ReviewPromptOptions) {}},
		{name: "earlier_review_interdiff", edit: func(o *ReviewPromptOptions) {
			o.HasEarlierHeads = true
			o.HasEarlierReview = true
			o.HasSinceHeadDiff = true
			o.EarlierReview = "Old blocker: missing nil check"
			o.InterdiffStatus = "included"
		}},
		{name: "focus", edit: func(o *ReviewPromptOptions) {
			o.Focus = "Check boundary validation"
			o.Tier = "tier_protected"
			o.Stage = "1"
		}},
		{name: "interdiff_status_only", edit: func(o *ReviewPromptOptions) {
			o.HasEarlierHeads = true
			o.InterdiffStatus = "empty"
		}},
		{name: "no_repository_dir", edit: func(o *ReviewPromptOptions) {
			o.HasRepositoryDir = false
			o.HasEarlierReview = true
		}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			opts := base
			tc.edit(&opts)
			got, err := BuildReviewPrompt(opts)
			if err != nil {
				t.Fatalf("BuildReviewPrompt error = %v", err)
			}
			checkGolden(t, tc.name, got)
		})
	}
}

// checkGolden compares the prompt with testdata/NAME.golden without the random
// nonces.
func checkGolden(t *testing.T, name, got string) {
	t.Helper()
	got = fenceNonce.ReplaceAllString(got, "${1}NONCE>>>")
	path := filepath.Join("testdata", name+".golden")
	if *update {
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got != string(want) {
		t.Fatalf("prompt differs from %s:\n%s", path, got)
	}
}
