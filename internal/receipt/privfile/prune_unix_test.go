//go:build unix

package privfile_test

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mikomiel/review-guard/internal/receipt/privfile"
)

const pruneHelperEnv = "PRIVFILE_TEST_PRUNE_ROOT"

// ledger records, outside the state directory, who owns the key and what its
// document must hold. An empty value means that no document may exist.
type ledger struct{ root string }

// own runs f as the only owner. The exclusive creation of the marker fails when
// any goroutine of any process is inside f at the same time.
func (l ledger) own(f func() error) error {
	marker := filepath.Join(l.root, "owner")
	m, err := os.OpenFile(marker, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("two owners at once: %w", err)
	}
	return errors.Join(m.Close(), f(), os.Remove(marker))
}

func (l ledger) want() (string, error) {
	data, err := os.ReadFile(filepath.Join(l.root, "value"))
	if errors.Is(err, fs.ErrNotExist) {
		err = nil
	}
	return string(data), err
}

func (l ledger) set(value string) error {
	return os.WriteFile(filepath.Join(l.root, "value"), []byte(value), 0o600)
}

// churn writes, prunes with a zero age, and reads one key from many goroutines.
func churn(t *testing.T, root string) {
	const writers, pruners, readers, rounds = 4, 2, 2, 15
	l := ledger{root}
	dir, key := filepath.Join(root, "state"), privfile.Key("one")

	write := func(id string) error {
		// The wait must be longer than a stall of the disk: each owner syncs its
		// write, and on a loaded host the last writer waited more than 30 seconds.
		doc, err := privfile.Open(dir, key, 1024, 5*time.Minute)
		if err != nil {
			return err
		}
		defer doc.Close()
		return l.own(func() error {
			want, err := l.want()
			if err != nil {
				return err
			}
			if got := string(doc.Data()); got != want {
				return fmt.Errorf("document holds %q, last write was %q", got, want)
			}
			return errors.Join(doc.Write([]byte(id)), l.set(id))
		})
	}
	prune := func() error {
		var inner error
		err := privfile.Prune(dir, 1024, time.Now().Add(time.Hour), func(data []byte) bool {
			inner = l.own(func() error {
				want, err := l.want()
				if err != nil || string(data) != want {
					return errors.Join(err, fmt.Errorf("prune sees %q, last write was %q", data, want))
				}
				f, err := os.OpenFile(filepath.Join(root, "removals"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
				if err != nil {
					return err
				}
				_, err = f.WriteString(".")
				return errors.Join(err, f.Close(), l.set(""))
			})
			return false
		})
		return errors.Join(inner, err)
	}
	read := func() error {
		data, _, _, err := privfile.Peek(dir, key, 1024)
		if err == nil && data != nil && len(data) < len("0/0/0") {
			err = fmt.Errorf("reader sees %q", data)
		}
		return err
	}

	var writing, others sync.WaitGroup
	var done atomic.Bool
	for g := range writers {
		writing.Go(func() {
			for i := range rounds {
				if err := write(fmt.Sprintf("%d/%d/%d", os.Getpid(), g, i)); err != nil {
					t.Error(err)
					return
				}
			}
		})
	}
	for g := range pruners + readers {
		step := prune
		if g >= pruners {
			step = read
		}
		others.Go(func() {
			for !done.Load() {
				if err := step(); err != nil {
					t.Error(err)
					return
				}
			}
		})
	}
	writing.Wait()
	done.Store(true)
	others.Wait()
}

func TestPruneHelperProcess(t *testing.T) {
	root := os.Getenv(pruneHelperEnv)
	if root == "" {
		t.Skip("only runs as a child process")
	}
	churn(t, root)
}

// A removed lock file must never give the key two owners or lose a write.
func TestPruneKeepsOneOwner(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "state"), 0o700); err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for range 2 {
		wg.Go(func() {
			cmd := exec.Command(exe, "-test.run=^TestPruneHelperProcess$")
			cmd.Env = append(os.Environ(), pruneHelperEnv+"="+root)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Errorf("child: %v\n%s", err, out)
			}
		})
	}
	churn(t, root)
	wg.Wait()
	removals, err := os.ReadFile(filepath.Join(root, "removals"))
	if err != nil || len(removals) < 20 {
		t.Fatalf("%d removals, %v; the test proves nothing", len(removals), err)
	}
	t.Logf("%d removals", len(removals))
}

// More files than one batch, so that the removal runs across batches.
func TestPruneReadsAllBatches(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	for i := range 300 {
		doc, err := privfile.Open(dir, privfile.Key(strconv.Itoa(i)), 1024, 0)
		if err != nil {
			t.Fatal(err)
		}
		err = doc.Write([]byte("x"))
		doc.Close()
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := privfile.Prune(dir, 1024, time.Now().Add(-time.Hour), nil); err != nil {
		t.Fatal(err)
	}
	if err := privfile.Prune(dir, 1024, time.Now().Add(time.Hour), func([]byte) bool { return false }); err != nil {
		t.Fatal(err)
	}
	if left, err := os.ReadDir(dir); err != nil || len(left) != 0 {
		t.Fatalf("%d files are left, %v", len(left), err)
	}
}
