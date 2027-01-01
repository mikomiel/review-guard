//go:build !unix && !windows

package prereview

import (
	"io/fs"
	"os"

	"github.com/mikomiel/vethead/internal/contract"
)

func rejectMultipleHardLinks(_ *os.File, _ fs.FileInfo, _ string) error {
	return contract.NewRefusal(contract.RefusalArgumentInvalid, "cannot verify hard-link count on this platform")
}
