//go:build !unix

package forgejo

import (
	"os/exec"
	"time"
)

func configureGitCmd(cmd *exec.Cmd) {
	cmd.WaitDelay = 3 * time.Second
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		return cmd.Process.Kill()
	}
}
