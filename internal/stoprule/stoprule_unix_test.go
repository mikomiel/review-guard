//go:build unix

package stoprule_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/mikomiel/review-guard/internal/contract"
	"github.com/mikomiel/review-guard/internal/stoprule"
)

func TestUnsafeStreakFailsClosed(t *testing.T) {
	for name, breakIt := range map[string]func(path string) error{
		"mode": func(p string) error { return os.Chmod(p, 0o644) },
		"symlink": func(p string) error {
			return errors.Join(os.Rename(p, p+".real"), os.Symlink(filepath.Base(p)+".real", p))
		},
		"directory":      func(p string) error { return errors.Join(os.Remove(p), os.Mkdir(p, 0o700)) },
		"directory mode": func(p string) error { return os.Chmod(filepath.Dir(p), 0o750) },
	} {
		t.Run(name, func(t *testing.T) {
			dir := rejectedTimes(t, 3)
			good := decide(t, dir, rejection(4, finding(contract.SeverityBlocker, "pkg/a.go"))).Transition
			files, err := filepath.Glob(filepath.Join(dir, "*.json"))
			must(t, err)
			must(t, breakIt(files[0]))
			d, err := stoprule.Decide(enabled, dir, rejection(4))
			wantErr(t, err, contract.RefusalLockUnsafe, nil)
			if d.Verdict.Verdict != contract.VerdictRequestChanges {
				t.Fatalf("verdict = %s", d.Verdict.Verdict)
			}
			wantErr(t, stoprule.Commit(dir, good), contract.RefusalLockUnsafe, nil)
		})
	}
}
