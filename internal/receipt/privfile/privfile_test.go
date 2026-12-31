package privfile_test

import (
	"testing"

	"github.com/mikomiel/review-guard/internal/receipt/privfile"
)

func TestKeyKeepsPartBoundaries(t *testing.T) {
	if privfile.Key("ab", "c") == privfile.Key("a", "bc") {
		t.Fatal("different parts have the same key")
	}
}
