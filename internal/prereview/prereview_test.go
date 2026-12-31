package prereview

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mikomiel/review-guard/internal/contract"
)

func gitRaw(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-c", "user.name=test", "-c", "user.email=test@example.test", "-c", "core.hooksPath=" + os.DevNull, "-c", "commit.gpgsign=false"}, args...)...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v: %s", args, err, out)
	}
	return string(out)
}

func writeF(t *testing.T, dir, rel, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, rel), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func requireRefusal(t *testing.T, err error, want contract.RefusalCode) {
	t.Helper()
	if ref, ok := errors.AsType[*contract.RefusalError](err); !ok || ref.Code != want {
		t.Fatalf("got %v, want %s", err, want)
	}
}

func TestInspectWorktree(t *testing.T) {
	dir := t.TempDir()
	gitRaw(t, dir, "init", "--quiet", "--initial-branch=main")
	commitFile := func(name, body, msg string) {
		writeF(t, dir, name, body)
		gitRaw(t, dir, "add", name)
		gitRaw(t, dir, "commit", "--quiet", "-m", msg)
	}
	commitFile("a.txt", "base\n", "init")
	base := strings.TrimSpace(gitRaw(t, dir, "rev-parse", "HEAD"))
	gitRaw(t, dir, "checkout", "--quiet", "-b", "topic")
	commitFile("committed.txt", "unpushed\n", "topic")
	writeF(t, dir, "staged.txt", "staged\n")
	gitRaw(t, dir, "add", "staged.txt")
	writeF(t, dir, "a.txt", "modified\n")
	writeF(t, dir, "untracked.txt", "new\n")
	statusBefore, headBefore := gitRaw(t, dir, "status", "--porcelain"), strings.TrimSpace(gitRaw(t, dir, "rev-parse", "HEAD"))
	rep, err := InspectWorktree(context.Background(), InspectOptions{Dir: dir, BaseRef: base})
	if err != nil || rep.HeadSHA != headBefore || rep.UnbornHead || !slices.Equal(rep.ChangedPaths, []string{"a.txt", "committed.txt", "staged.txt"}) || !slices.Equal(rep.UntrackedPaths, []string{"untracked.txt"}) {
		t.Fatalf("InspectWorktree(base): rep=%+v err=%v", rep, err)
	}
	for _, want := range []string{"+unpushed", "+staged", "+modified"} {
		if !strings.Contains(rep.DiffText, want) {
			t.Errorf("diff missing %q", want)
		}
	}
	if gitRaw(t, dir, "status", "--porcelain") != statusBefore || strings.TrimSpace(gitRaw(t, dir, "rev-parse", "HEAD")) != headBefore {
		t.Fatal("InspectWorktree mutated repository state")
	}
	if rHead, err := InspectWorktree(context.Background(), InspectOptions{Dir: dir}); err != nil || !slices.Equal(rHead.ChangedPaths, []string{"a.txt", "staged.txt"}) {
		t.Fatalf("InspectWorktree(HEAD): rep=%+v err=%v", rHead, err)
	}
	writeF(t, dir, "big.txt", strings.Repeat("x", 1024))
	gitRaw(t, dir, "add", "big.txt")
	_, err = InspectWorktree(context.Background(), InspectOptions{Dir: dir, MaxDiffBytes: 128})
	requireRefusal(t, err, contract.RefusalDiffTooLarge)
	for _, opts := range []InspectOptions{{Dir: t.TempDir()}, {Dir: dir, BaseRef: "--evil"}, {Dir: dir, BaseRef: "bad ref"}, {Dir: dir, BaseRef: "missing-ref"}} {
		_, err = InspectWorktree(context.Background(), opts)
		requireRefusal(t, err, contract.RefusalArgumentInvalid)
	}
	unborn := t.TempDir()
	gitRaw(t, unborn, "init", "--quiet", "--initial-branch=main")
	writeF(t, unborn, "u.txt", "hello\n")
	gitRaw(t, unborn, "add", "u.txt")
	if urep, err := InspectWorktree(context.Background(), InspectOptions{Dir: unborn}); err != nil || !urep.UnbornHead || !slices.Equal(urep.ChangedPaths, []string{"u.txt"}) {
		t.Fatalf("unborn inspect: rep=%+v err=%v", urep, err)
	}
	_, err = InspectWorktree(context.Background(), InspectOptions{Dir: unborn, BaseRef: "main"})
	requireRefusal(t, err, contract.RefusalArgumentInvalid)
}

func TestRunSecretScan(t *testing.T) {
	dir := t.TempDir()
	if res, err := RunSecretScan(context.Background(), SecretScanOptions{Dir: dir}); err != nil || res.Ran || !res.Passed {
		t.Fatalf("empty cmd: res=%+v err=%v", res, err)
	}
	if _, err := RunSecretScan(context.Background(), SecretScanOptions{Dir: dir, Command: []string{"bad cmd"}}); err == nil {
		t.Fatal("expected invalid executable refusal")
	}
	if runtime.GOOS == "windows" {
		t.Skip("shell fixture tests require Unix /bin/sh")
	}
	t.Setenv("SECRET_TOKEN", "should-not-leak")
	if res, err := RunSecretScan(context.Background(), SecretScanOptions{Dir: dir, Command: []string{"/bin/sh", "-c", "test -z \"$SECRET_TOKEN\""}}); err != nil || !res.Ran || !res.Passed {
		t.Fatalf("env isolation failed: res=%+v err=%v", res, err)
	}
	if res, err := RunSecretScan(context.Background(), SecretScanOptions{Dir: dir, Command: []string{"/bin/sh", "-c", "echo leaked-val; exit 7"}}); err != nil || !res.Ran || res.Passed || res.ExitCode != 7 || strings.Contains(res.Summary, "leaked-val") {
		t.Fatalf("fail scan: res=%+v err=%v", res, err)
	}
	if res, err := RunSecretScan(context.Background(), SecretScanOptions{Dir: dir, Command: []string{"/bin/sh", "-c", "sleep 5"}, Timeout: 50 * time.Millisecond}); err != nil || !res.Ran || res.Passed || !res.TimedOut {
		t.Fatalf("timeout scan: res=%+v err=%v", res, err)
	}
}
