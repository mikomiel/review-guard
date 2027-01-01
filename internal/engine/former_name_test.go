package engine

import (
	"testing"

	"github.com/mikomiel/vethead/internal/verdict"
)

// A cut comment has no base marker and no footer. It still stops a clean refresh.
func TestFormerNameCommentStopsRefresh(t *testing.T) {
	t.Parallel()

	if !commentRecordsReviewHead(verdict.FormerMarkerPrefix+"cut", nil) {
		t.Error("a comment with only the old head marker was not recognized")
	}
}
