package prompt

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/mikomiel/review-guard/internal/contract"
)

const goAddon = `
[[addons]]
name = "go"
paths = ["**/*.go"]
text = "check\r\nerrors\n"
`

func TestParseAddonRefusals(t *testing.T) {
	t.Parallel()
	for name, extra := range map[string]string{
		"no condition":        strings.Replace(goAddon, `paths = ["**/*.go"]`, "", 1),
		"no text":             strings.Replace(goAddon, `text = "check\r\nerrors\n"`, "", 1),
		"marker in the text":  strings.Replace(goAddon, "check", "<<<BEGIN_UNTRUSTED_x>>>", 1),
		"line in the name":    strings.Replace(goAddon, `"go"`, `"go\n## x"`, 1),
		"empty glob":          strings.Replace(goAddon, "**/*.go", "", 1),
		"space around a glob": strings.Replace(goAddon, "**/*.go", " *.go", 1),
		"unknown key":         goAddon + "title = \"x\"\n",
		"one name twice":      goAddon + goAddon,
		"max_addons 0":        "max_addons = 0\n",
		"max_addons 11":       "max_addons = 11\n",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			// A top-level key must come before the first table.
			text := testProfile + extra
			if strings.HasPrefix(extra, "max_addons") {
				text = extra + testProfile
			}
			_, err := parseProfile([]byte(text))
			ref, ok := errors.AsType[*contract.RefusalError](err)
			if !ok || ref.Code != contract.RefusalConfigInvalid {
				t.Fatalf("parseProfile error = %v, want CONFIG_INVALID", err)
			}
		})
	}
}

func TestProfileAddons(t *testing.T) {
	t.Parallel()
	parse := func(text string) Profile {
		t.Helper()
		p, err := parseProfile([]byte(text))
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	plain := parse(testProfile)
	if plain.Addons != nil || plain.MaxAddons != 3 {
		t.Errorf("profile without addons = %v, %d", plain.Addons, plain.MaxAddons)
	}
	want := []Addon{{Name: "go", Paths: []string{"**/*.go"}, Text: "check\nerrors"}}
	if got := parse(testProfile + goAddon).Addons; !reflect.DeepEqual(got, want) {
		t.Errorf("addons = %+v, want %+v", got, want)
	}

	seen := map[string]string{plain.Digest(): "no addon"}
	for name, text := range map[string]string{
		"addon":      testProfile + goAddon,
		"name":       testProfile + strings.Replace(goAddon, `"go"`, `"golang"`, 1),
		"text":       testProfile + strings.Replace(goAddon, "check", "read", 1),
		"path":       testProfile + strings.Replace(goAddon, "**/*.go", "*.go", 1),
		"repository": testProfile + strings.Replace(goAddon, "paths", "repositories", 1),
		"limit":      "max_addons = 1\n" + testProfile + goAddon,
	} {
		digest := parse(text).Digest()
		if other, ok := seen[digest]; ok {
			t.Errorf("%q and %q have the same digest", name, other)
		}
		seen[digest] = name
	}
}

func TestPromptsHoldAddons(t *testing.T) {
	t.Parallel()
	addons := []Addon{{Name: "go", Text: "FIRST TEXT"}, {Name: "ci", Text: "SECOND TEXT"}}
	review, err := BuildReviewPrompt(ReviewPromptOptions{Addons: addons})
	if err != nil {
		t.Fatal(err)
	}
	pre, err := BuildPreReviewPrompt(PreReviewPromptOptions{Addons: addons})
	if err != nil {
		t.Fatal(err)
	}
	const want = "\n\n## Additional checks for this change\n\n### go\n\nFIRST TEXT\n\n### ci\n\nSECOND TEXT\n\n## Output format\n"
	for name, got := range map[string]string{"review": review, "pre-review": pre} {
		if !strings.Contains(got, want) {
			t.Errorf("%s prompt has no addon section:\n%s", name, got)
		}
	}
}
