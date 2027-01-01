package prompt

import (
	"fmt"
	"strings"
)

// PreReviewPromptOptions configures BuildPreReviewPrompt. The values of the
// change are untrusted and go into fences.
type PreReviewPromptOptions struct {
	// Profile supplies the changeable texts; the zero value is the default.
	Profile Profile
	Addons  []Addon // the matching addons of Profile

	BaseRef    string // empty compares with the head commit
	HeadSHA    string
	UnbornHead bool // the repository has no commit yet

	ChangedPaths   []string
	UntrackedPaths []string // their content is not in DiffText
	DiffStat       string
	DiffText       string
	Focus          string

	// HasRepositoryDir tells the reviewer that it can read the files in
	// RepositoryDir (default "repository"). That name is outside the fences, so
	// it must be a fixed name of the caller, never a name from the repository.
	HasRepositoryDir bool
	RepositoryDir    string

	// HasCandidateDiff tells the reviewer to read candidate.diff as the
	// authoritative diff instead of embedding DiffText in a local-diff fence.
	HasCandidateDiff bool
}

// BuildPreReviewPrompt composes the prompt for a local change that is not a
// pull request yet. The diff is part of the prompt, inside an untrusted fence.
func BuildPreReviewPrompt(opts PreReviewPromptOptions) (string, error) {
	profile, err := opts.Profile.Resolve()
	if err != nil {
		return "", err
	}

	var meta strings.Builder
	origin := "It compares the files with the commit `head`."
	switch {
	case opts.UnbornHead:
		origin = "The repository has no commit yet: the staged changes come first, then the unstaged changes, so a file can occur twice."
	case opts.BaseRef != "":
		origin = "It compares the files with the merge base of `base_ref` and `head`."
		fmt.Fprintf(&meta, "base_ref: %s\n", opts.BaseRef)
	}
	if !opts.UnbornHead {
		fmt.Fprintf(&meta, "head: %s\n", opts.HeadSHA)
	}
	writePaths(&meta, "changed_paths", opts.ChangedPaths)
	writePaths(&meta, "untracked_paths", opts.UntrackedPaths)

	var b strings.Builder
	writeOpening(&b, profile)

	b.WriteString("## Local change\n\n")
	b.WriteString("This is a change in a local worktree before publication. There is no pull request and no earlier review: leave `earlier_findings` empty.\n\n")
	if opts.HasCandidateDiff {
		fmt.Fprintf(&b, "- `%s`: Authoritative diff of the complete local change (tracked edits and staged untracked files) to review. Read all of `%s` with your read tool before returning `APPROVE`. %s\n", defaultDiffFile, defaultDiffFile, origin)
		if len(opts.UntrackedPaths) > 0 {
			b.WriteString("- The staged files listed in `untracked_paths` are included in `candidate.diff`; inspect the repository files for surrounding context as needed.\n")
		}
	} else {
		fmt.Fprintf(&b, "- The fenced `local-diff` below is the complete diff of the tracked files, with uncommitted edits. %s\n", origin)
		if len(opts.UntrackedPaths) > 0 {
			b.WriteString("- The diff does not contain the files in `untracked_paths`. List each one that you did not read in `files_not_reviewed`.\n")
		}
	}
	if opts.HasRepositoryDir {
		fmt.Fprintf(&b, "- `./%s`: Read-only files of the worktree for tracing context. Do not modify files or execute untrusted code.\n", defaultIfEmpty(opts.RepositoryDir, defaultRepoDir))
	} else {
		b.WriteString("- No repository files are available. Do not claim that you read code outside the diff.\n")
	}
	b.WriteByte('\n')

	b.WriteString("## Untrusted change data\n\n")
	parts := []struct{ label, text string }{
		{"local-metadata", meta.String()},
		{"review-focus", opts.Focus},
		{"local-diffstat", opts.DiffStat},
	}
	if !opts.HasCandidateDiff {
		parts = append(parts, struct{ label, text string }{"local-diff", opts.DiffText})
	}
	for _, part := range parts {
		if strings.TrimSpace(part.text) == "" && part.label != "local-diff" { // an empty diff stays visible
			continue
		}
		fence, err := Fence(part.label, part.text)
		if err != nil {
			return "", err
		}
		b.WriteString(fence)
		b.WriteString("\n\n")
	}

	writeRules(&b, profile, profile.Phases.PreReview, opts.Addons)
	return b.String(), nil
}
