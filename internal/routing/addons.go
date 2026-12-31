package routing

import (
	"slices"
	"strings"

	"github.com/mikomiel/review-guard/internal/prompt"
)

// SelectAddons returns the addons of p that apply to a change, in the order of
// the file and at most p.MaxAddons. The author of a pull request controls its
// text, so only the repository and the changed paths count. Repository names are
// compared without case, as the forges do.
func SelectAddons(p prompt.Profile, repository string, changedPaths []string) []prompt.Addon {
	var out []prompt.Addon
	for _, a := range p.Addons {
		if len(out) == p.MaxAddons {
			break
		}
		repoOK := len(a.Repositories) == 0 || slices.ContainsFunc(a.Repositories, func(glob string) bool {
			return MatchGlob(strings.ToLower(glob), strings.ToLower(repository))
		})
		pathOK := len(a.Paths) == 0 || slices.ContainsFunc(a.Paths, func(glob string) bool {
			return slices.ContainsFunc(changedPaths, func(path string) bool { return MatchGlob(glob, path) })
		})
		if repoOK && pathOK {
			out = append(out, a)
		}
	}
	return out
}
