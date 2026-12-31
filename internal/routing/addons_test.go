package routing

import (
	"slices"
	"testing"

	"github.com/mikomiel/review-guard/internal/prompt"
)

func TestSelectAddons(t *testing.T) {
	t.Parallel()
	p := prompt.Profile{Name: "n", MaxAddons: 2, Addons: []prompt.Addon{
		{Name: "go", Paths: []string{"go.mod", "**/*.go"}},
		{Name: "own-docs", Paths: []string{"docs/**"}, Repositories: []string{"example-org/*"}},
		{Name: "one-repo", Repositories: []string{"Example-Org/API"}},
	}}
	for name, tc := range map[string]struct {
		repository string
		paths      []string
		want       []string
	}{
		"one path matches":       {"other/x", []string{"README.md", "internal/a.go"}, []string{"go"}},
		"no path matches":        {"other/x", []string{"README.md"}, nil},
		"both conditions":        {"example-org/x", []string{"docs/a.md"}, []string{"own-docs"}},
		"only one condition":     {"other/x", []string{"docs/a.md"}, nil},
		"repository in any case": {"example-org/api", []string{"README.md"}, []string{"one-repo"}},
		"limit in file order":    {"example-org/api", []string{"docs/a.md", "a.go"}, []string{"go", "own-docs"}},
		"no changed paths":       {"example-org/x", nil, nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := prompt.AddonNames(SelectAddons(p, tc.repository, tc.paths)); !slices.Equal(got, tc.want) {
				t.Errorf("SelectAddons = %v, want %v", got, tc.want)
			}
		})
	}
}
