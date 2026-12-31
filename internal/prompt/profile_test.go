package prompt

import (
	"errors"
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
		{name: "empty role", old: `role = "r"`, new: `role = ""`},
		{name: "whitespace rubric", old: `rubric = "b"`, new: `rubric = " \n\t"`},
		{name: "missing procedure", old: `procedure = "p"`, new: ""},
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
