package gitproof

import (
	"strings"
	"testing"
)

func TestDiffTrees(t *testing.T) {
	t.Parallel()
	base := map[string]string{"a b.txt": "one\ntwo\n", "gone.txt": "x\n", ".gitattributes": "* -diff\n"}
	head := map[string]string{"a b.txt": "one\n2\n", "new/n.txt": "no newline", ".gitattributes": "* -diff\n"}
	diff, err := DiffTrees(t.Context(), base, head)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"diff --git a/a b.txt b/a b.txt\n", "-two\n+2\n", "+++ /dev/null\n", "+++ b/new/n.txt\n", "\\ No newline at end of file\n"} {
		if !strings.Contains(string(diff), want) {
			t.Errorf("diff has no %q:\n%s", want, diff)
		}
	}
	if _, err := DiffTrees(t.Context(), nil, map[string]string{"a\nb": ""}); err == nil {
		t.Error("a path with a newline was accepted")
	}
}
