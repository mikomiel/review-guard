package gitproof

import (
	"bytes"
	"context"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
)

// DiffTrees returns the unified git diff between two in-memory file trees that
// map a slash-separated path to its content. The trees are written only as Git
// objects in a temporary bare repository and never checked out, so files such
// as .gitattributes have no effect.
func DiffTrees(ctx context.Context, base, head map[string]string) ([]byte, error) {
	dir, err := os.MkdirTemp("", "review-guard-treediff-*")
	if err != nil {
		return nil, fmt.Errorf("create temp bare repo directory: %w", err)
	}
	defer func() { _ = os.RemoveAll(dir) }()

	var stream bytes.Buffer
	for _, tree := range []struct {
		ref   string
		files map[string]string
	}{{"refs/tree/base", base}, {"refs/tree/head", head}} {
		fmt.Fprintf(&stream, "commit %s\ncommitter review-guard <review-guard@example.test> 0 +0000\ndata 0\n", tree.ref)
		for _, name := range slices.Sorted(maps.Keys(tree.files)) {
			if name == "" || strings.ContainsAny(name, "\\\"\n\r\x00") {
				return nil, fmt.Errorf("unsupported tree path %q", name)
			}
			content := tree.files[name]
			fmt.Fprintf(&stream, "M 100644 inline \"%s\"\ndata %d\n%s\n", name, len(content), content)
		}
	}

	var res gitResult
	for _, spec := range []gitCommandSpec{
		{args: []string{"init", "--quiet", "--bare", "--template=", "--object-format=sha1"}},
		{args: []string{"fast-import", "--quiet"}, stdin: &stream},
		{args: []string{"diff", "--no-color", "--no-ext-diff", "--no-textconv", "refs/tree/base", "refs/tree/head", "--"}},
	} {
		spec.repoDir = dir
		if res = runGit(ctx, spec); res.err != nil {
			return nil, formatGitFailure("git "+spec.args[0]+" failed", res)
		}
	}
	return res.stdout, nil
}
