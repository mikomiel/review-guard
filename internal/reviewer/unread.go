package reviewer

import (
	"cmp"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/mikomiel/review-guard/internal/contract"
)

// CanApprove tells if a reviewer of this kind can prove that it read the whole
// diff. An APPROVE of any other kind never counts.
func CanApprove(kind string) bool {
	return slices.Contains([]string{"direct", "claude", "pi", "vibe"}, kind)
}

// UnreadLines returns the line ranges of a file with total lines that no read
// covers, for example "1, 201-450". It returns "" when reads cover the whole
// file. A read with StartLine 0 covers nothing.
func UnreadLines(reads []contract.FileRead, total int) string {
	var gaps []string
	next := 1 // first line not yet covered
	addGap := func(last int) {
		switch {
		case last == next:
			gaps = append(gaps, strconv.Itoa(next))
		case last > next:
			gaps = append(gaps, fmt.Sprintf("%d-%d", next, last))
		}
	}
	for _, fr := range slices.SortedFunc(slices.Values(reads), func(a, b contract.FileRead) int {
		return cmp.Compare(a.StartLine, b.StartLine)
	}) {
		if fr.StartLine == 0 {
			continue
		}
		addGap(fr.StartLine - 1)
		next = max(next, fr.EndLine+1)
	}
	addGap(total)
	return strings.Join(gaps, ", ")
}
