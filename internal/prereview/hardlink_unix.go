//go:build unix

package prereview

import (
	"fmt"
	"io/fs"
	"os"
	"syscall"

	"github.com/mikomiel/review-guard/internal/contract"
)

func rejectMultipleHardLinks(_ *os.File, info fs.FileInfo, rel string) error {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st == nil || st.Nlink > 1 {
		return contract.NewRefusal(contract.RefusalArgumentInvalid, fmt.Sprintf("refusing multiply-linked or unverifiable file %q", rel))
	}
	return nil
}
