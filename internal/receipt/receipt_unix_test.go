//go:build unix

package receipt_test

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/mikomiel/review-guard/internal/contract"
	"github.com/mikomiel/review-guard/internal/receipt"
)

const (
	helperDirEnv   = "RECEIPT_TEST_HELPER_DIR"
	helperStateEnv = "RECEIPT_TEST_HELPER_STATE"
)

// TestHelperProcess is the body of the child process of killInState.
func TestHelperProcess(t *testing.T) {
	dir := os.Getenv(helperDirEnv)
	if dir == "" {
		t.Skip("only runs as a child process")
	}
	block := func() {
		fmt.Println("ready")
		_, _ = io.Copy(io.Discard, os.Stdin)
	}
	a, err := receipt.Acquire(dir, testIdentity())
	must(t, err)
	if s, err := a.Status(); err != nil || s.Action == receipt.ActionRetry {
		must(t, errors.Join(err, a.Start()))
		block()
	}
	state := receipt.State(os.Getenv(helperStateEnv))
	if state == receipt.StatePublicationUncertain {
		must(t, errors.Join(a.Start(), a.Complete(testResult())))
		_ = a.Publish(func() (*contract.PostedReview, error) { block(); return nil, nil })
		return
	}
	if step := stateSteps[state]; step != nil {
		must(t, step(a))
	}
	block()
}

// killInState runs a child that holds the lock in state and kills it there.
func killInState(t *testing.T, dir string, state receipt.State) {
	t.Helper()
	exe, err := os.Executable()
	must(t, err)
	cmd := exec.Command(exe, "-test.run=^TestHelperProcess$")
	cmd.Env = append(os.Environ(), helperDirEnv+"="+dir, helperStateEnv+"="+string(state))
	stdin, err := cmd.StdinPipe()
	must(t, err)
	defer stdin.Close()
	stdout, err := cmd.StdoutPipe()
	must(t, err)
	must(t, cmd.Start())
	line, readErr := bufio.NewReader(stdout).ReadString('\n')
	if line == "ready\n" {
		s, err := receipt.ReadStatus(dir, testIdentity())
		if err != nil || !s.LockHeld || s.Action != receipt.ActionWait || s.State != state {
			t.Errorf("status with a live child = %+v, %v", s, err)
		}
		_, err = receipt.Acquire(dir, testIdentity())
		if !errors.Is(err, receipt.ErrBusy) {
			t.Errorf("Acquire with a live child = %v, want ErrBusy", err)
		}
	} else {
		t.Errorf("child said %q: %v", line, readErr)
	}
	must(t, cmd.Process.Kill())
	_ = cmd.Wait()
}

func TestKilledProcessRecovery(t *testing.T) {
	for state, action := range map[receipt.State]receipt.Action{
		receipt.StateNone:                 receipt.ActionNone,
		receipt.StateLive:                 receipt.ActionRetry,
		receipt.StateFailed:               receipt.ActionRetry,
		receipt.StateCompleted:            receipt.ActionResume,
		receipt.StatePublicationUncertain: receipt.ActionOperator,
		receipt.StatePublished:            receipt.ActionNone,
	} {
		t.Run(string(state), func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "state")
			killInState(t, dir, state)
			wantStatus(t, dir, state, action)
		})
	}
}

func TestSecondInterruptionNeedsOperator(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	killInState(t, dir, receipt.StateLive)
	killInState(t, dir, receipt.StateLive)
	if r := wantStatus(t, dir, receipt.StateLive, receipt.ActionOperator); r.Attempts != 2 {
		t.Fatalf("attempts = %d, want 2", r.Attempts)
	}
	a := acquire(t, dir)
	wantErr(t, a.Start(), contract.RefusalLockUnsafe, receipt.ErrConflict)
}

// TestRunnerAfterKill drives the recovery actions as a caller does and counts
// model calls and POSTs.
func TestRunnerAfterKill(t *testing.T) {
	for state, want := range map[receipt.State]struct{ models, posts int }{
		receipt.StateLive:                 {1, 1},
		receipt.StateCompleted:            {0, 1},
		receipt.StatePublicationUncertain: {0, 0},
		receipt.StatePublished:            {0, 0},
	} {
		t.Run(string(state), func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "state")
			killInState(t, dir, state)
			models, posts := 0, 0
			for range 2 {
				a := acquire(t, dir)
				s, err := a.Status()
				must(t, err)
				if s.State == receipt.StateNone || s.Action == receipt.ActionRetry {
					must(t, a.Start())
					models++
					must(t, a.Complete(testResult()))
				}
				err = a.Publish(func() (*contract.PostedReview, error) { posts++; return posted() })
				if err != nil && !errors.Is(err, receipt.ErrConflict) {
					t.Fatal(err)
				}
				a.Close()
			}
			if models != want.models || posts != want.posts {
				t.Fatalf("model calls = %d, posts = %d, want %+v", models, posts, want)
			}
		})
	}
}

func TestUnsafeFilesFailClosed(t *testing.T) {
	lockOf := func(path string) string { return strings.TrimSuffix(path, ".json") + ".lock" }
	toLink := func(path string) error {
		return errors.Join(os.Rename(path, path+".real"), os.Symlink(filepath.Base(path)+".real", path))
	}
	toDir := func(path string) error { return errors.Join(os.Remove(path), os.Mkdir(path, 0o700)) }
	for name, breakIt := range map[string]func(dir, path string) error{
		"receipt symlink":   func(_, p string) error { return toLink(p) },
		"receipt mode":      func(_, p string) error { return os.Chmod(p, 0o640) },
		"receipt directory": func(_, p string) error { return toDir(p) },
		"lock symlink":      func(_, p string) error { return toLink(lockOf(p)) },
		"lock mode":         func(_, p string) error { return os.Chmod(lockOf(p), 0o666) },
		"lock directory":    func(_, p string) error { return toDir(lockOf(p)) },
		"directory mode":    func(d, _ string) error { return os.Chmod(d, 0o755) },
		"directory symlink": func(d, _ string) error {
			return errors.Join(os.Rename(d, d+".real"), os.Symlink(d+".real", d))
		},
		"directory is a file": func(d, _ string) error {
			return errors.Join(os.RemoveAll(d), os.WriteFile(d, nil, 0o600))
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "state")
			a := acquire(t, dir)
			must(t, stateSteps[receipt.StateCompleted](a))
			a.Close()
			must(t, breakIt(dir, receiptFile(t, dir)))
			_, err := receipt.ReadStatus(dir, testIdentity())
			wantErr(t, err, contract.RefusalLockUnsafe, nil)
			_, err = receipt.Acquire(dir, testIdentity())
			wantErr(t, err, contract.RefusalLockUnsafe, nil)
			if errors.Is(err, receipt.ErrBusy) {
				t.Fatalf("unsafe path was reported as busy: %v", err)
			}
		})
	}
}

func TestStoredModes(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "parent", "state")
	a := acquire(t, dir)
	must(t, a.Start())
	entries, err := os.ReadDir(dir)
	must(t, err)
	if len(entries) != 2 {
		t.Fatalf("entries = %v, want a receipt and a lock", entries)
	}
	for _, e := range entries {
		info, err := e.Info()
		must(t, err)
		if info.Mode() != 0o600 {
			t.Errorf("%s has mode %v", e.Name(), info.Mode())
		}
	}
	info, err := os.Stat(dir)
	must(t, err)
	if info.Mode().Perm() != 0o700 {
		t.Errorf("directory has mode %v", info.Mode())
	}
}

func TestReplacedLockOrDirectoryMakesHandleStale(t *testing.T) {
	for name, replace := range map[string]func(dir, lock string) error{
		"lock":      func(_, l string) error { return errors.Join(os.Remove(l), os.WriteFile(l, nil, 0o600)) },
		"directory": func(d, _ string) error { return errors.Join(os.Rename(d, d+".old"), os.Mkdir(d, 0o700)) },
	} {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "state")
			a := acquire(t, dir)
			must(t, errors.Join(a.Start(), a.Complete(testResult())))
			must(t, replace(dir, strings.TrimSuffix(receiptFile(t, dir), ".json")+".lock"))
			called := false
			err := a.Publish(func() (*contract.PostedReview, error) { called = true; return posted() })
			wantErr(t, err, contract.RefusalLockUnsafe, receipt.ErrConflict)
			if called {
				t.Fatal("a stale handle ran the POST")
			}
		})
	}
}

func TestForeignOwnerFailsClosed(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("changing an owner needs uid 0")
	}
	for name, target := range map[string]func(dir, path string) string{
		"directory": func(d, _ string) string { return d },
		"receipt":   func(_, p string) string { return p },
		"lock":      func(_, p string) string { return strings.TrimSuffix(p, ".json") + ".lock" },
	} {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "state")
			a := acquire(t, dir)
			must(t, a.Start())
			a.Close()
			must(t, os.Chown(target(dir, receiptFile(t, dir)), 1, -1))
			_, err := receipt.ReadStatus(dir, testIdentity())
			wantErr(t, err, contract.RefusalLockUnsafe, nil)
			_, err = receipt.Acquire(dir, testIdentity())
			wantErr(t, err, contract.RefusalLockUnsafe, nil)
		})
	}
}

func TestFIFOAsDirectoryFailsClosed(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	must(t, syscall.Mkfifo(dir, 0o700))
	done := make(chan error, 2)
	go func() {
		_, err := receipt.ReadStatus(dir, testIdentity())
		done <- err
		_, err = receipt.Acquire(dir, testIdentity())
		done <- err
	}()
	for range 2 {
		select {
		case err := <-done:
			wantErr(t, err, contract.RefusalLockUnsafe, nil)
		case <-time.After(5 * time.Second):
			t.Fatal("a FIFO in place of the directory blocked the call")
		}
	}
}

// A reader has no exclusive lock, so a writer can replace the receipt at any
// point of the read.
func TestReadDuringReplacement(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	a := acquire(t, dir)
	must(t, stateSteps[receipt.StateCompleted](a))
	a.Close()
	path := receiptFile(t, dir)
	data, err := os.ReadFile(path)
	must(t, err)
	stop, stopped := make(chan struct{}), make(chan error)
	go func() {
		var err error
		for err == nil {
			select {
			case <-stop:
				stopped <- nil
				return
			default:
				err = errors.Join(os.WriteFile(path+".new", data, 0o600), os.Rename(path+".new", path))
			}
		}
		stopped <- err
	}()
	failed := 0
	for range 5000 {
		if _, err = receipt.ReadStatus(dir, testIdentity()); err != nil {
			failed++
			t.Logf("read failed: %v", err)
		}
	}
	close(stop)
	must(t, <-stopped)
	if failed != 0 {
		t.Fatalf("%d reads failed", failed)
	}
}

func TestAcquireWaitsForStatusReader(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	a := acquire(t, dir)
	must(t, a.Start())
	a.Close()
	// The shared lock of a ReadStatus call, held a little longer.
	f, err := os.Open(strings.TrimSuffix(receiptFile(t, dir), ".json") + ".lock")
	must(t, err)
	must(t, syscall.Flock(int(f.Fd()), syscall.LOCK_SH|syscall.LOCK_NB))
	go func() {
		time.Sleep(10 * time.Millisecond)
		_ = f.Close() // releases the lock
	}()
	acquire(t, dir)
}

func TestPruneRemovesOldDocumentsWithTheirLock(t *testing.T) {
	for state, step := range stateSteps {
		for _, tc := range []struct {
			name          string
			age           time.Duration
			held, damaged bool
			removed       bool
		}{
			{name: "old", age: receipt.Retention + time.Hour, removed: state != receipt.StatePublicationUncertain},
			{name: "recent", age: receipt.Retention - time.Hour},
			{name: "old and locked", age: receipt.Retention + time.Hour, held: true},
			{name: "old and damaged", age: receipt.Retention + time.Hour, damaged: true, removed: true},
		} {
			t.Run(string(state)+"/"+tc.name, func(t *testing.T) {
				dir := filepath.Join(t.TempDir(), "state")
				a := acquire(t, dir)
				must(t, step(a))
				if !tc.held {
					a.Close()
				}
				path := receiptFile(t, dir)
				if tc.damaged {
					data, err := os.ReadFile(path)
					must(t, err)
					must(t, os.WriteFile(path, data[1:], 0o600))
				}
				last := time.Now().Add(-tc.age)
				must(t, os.Chtimes(path, last, last))
				must(t, receipt.Prune(dir))
				for _, name := range []string{path, strings.TrimSuffix(path, ".json") + ".lock"} {
					if _, err := os.Stat(name); errors.Is(err, os.ErrNotExist) != tc.removed {
						t.Errorf("stat of %s after Prune = %v, want removed = %v", filepath.Ext(name), err, tc.removed)
					}
				}
			})
		}
	}
}

// A clean refresh leaves only a lock file, and a crash in the first write leaves
// a temporary file too.
func TestPruneRemovesOldLockWithoutDocument(t *testing.T) {
	for name, tc := range map[string]struct {
		age  time.Duration
		left int
	}{
		"old":    {receipt.Retention + time.Hour, 0},
		"recent": {receipt.Retention - time.Hour, 2},
	} {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "state")
			acquire(t, dir).Close()
			base := filepath.Join(dir, strings.TrimSuffix(testIdentity().FileName(), ".json"))
			must(t, os.WriteFile(base+".tmp", nil, 0o600))
			last := time.Now().Add(-tc.age)
			must(t, os.Chtimes(base+".lock", last, last))
			must(t, receipt.Prune(dir))
			entries, err := os.ReadDir(dir)
			must(t, err)
			if len(entries) != tc.left {
				t.Fatalf("entries after Prune = %v, want %d", entries, tc.left)
			}
		})
	}
}
