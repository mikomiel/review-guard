//go:build !unix

package prereview

import (
	"os/exec"
	"time"
)

func configureProc(cmd *exec.Cmd) {
	cmd.WaitDelay = 2 * time.Second
}
