package verdict

import (
	"strings"
	"testing"
)

// Reviews that this program posted under its former name stay on the forge.
func TestFormerNameMarker(t *testing.T) {
	t.Parallel()

	base, head := strings.Repeat("a", 40), strings.Repeat("b", 40)
	old := "<!-- review-guard:" + head + " -->\n<!-- review-guard-base:" + base + " -->\n\nx"
	gotBase, gotHead, ok := ExtractRecordedChange(old)
	if !ok || gotBase != base || gotHead != head {
		t.Errorf("ExtractRecordedChange(old) = (%q, %q, %v)", gotBase, gotHead, ok)
	}
	if !NamesHead(old, head) || NamesHead(old, base) {
		t.Error("NamesHead(old) does not follow the old marker")
	}
	mixed := strings.Replace(old, "<!-- review-guard:", DefaultMarkerPrefix, 1)
	if _, _, ok := ExtractRecordedChange(mixed); ok {
		t.Error("a body with two different names was accepted")
	}
	if body := FrameReviewBody(FrameOptions{Base: base, Head: head}); strings.Contains(body, "review-guard") {
		t.Errorf("a new review has the old name: %q", body)
	}
}
