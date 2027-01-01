//go:build windows

package prereview

import (
	"fmt"
	"io/fs"
	"os"
	"runtime"
	"syscall"

	"github.com/mikomiel/review-guard/internal/contract"
)

func rejectMultipleHardLinks(f *os.File, _ fs.FileInfo, rel string) error {
	var info syscall.ByHandleFileInformation
	err := syscall.GetFileInformationByHandle(syscall.Handle(f.Fd()), &info)
	runtime.KeepAlive(f)
	if err != nil || info.NumberOfLinks > 1 {
		return contract.NewRefusal(contract.RefusalArgumentInvalid, fmt.Sprintf("refusing multiply-linked or unverifiable file %q", rel))
	}
	return nil
}
