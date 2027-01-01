package prereview

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/mikomiel/review-guard/internal/config"
	"github.com/mikomiel/review-guard/internal/contract"
	"github.com/mikomiel/review-guard/internal/prompt"
	"github.com/mikomiel/review-guard/internal/reviewer"
	"github.com/mikomiel/review-guard/internal/routing"
)

type captureReviewer struct {
	calls int
	res   reviewer.Result
	err   error
	seen  func(reviewer.Request)
}

func (c *captureReviewer) Review(_ context.Context, req reviewer.Request) (reviewer.Result, error) {
	c.calls++
	if c.seen != nil {
		c.seen(req)
	}
	return c.res, c.err
}

func approveVerdictResult() reviewer.Result {
	v := contract.Verdict{Verdict: contract.VerdictApprove, VerdictBasis: "ok"}
	raw, _ := contract.MarshalDeterministicJSON(v)
	return reviewer.Result{Verdict: v, RawOutput: string(raw), Model: "model-a"}
}

func TestCheckAllowedRoot(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "root")
	sibling := filepath.Join(base, "root2")
	inside := filepath.Join(root, "repo")
	outside := filepath.Join(base, "outside")
	for _, d := range []string{inside, sibling, outside} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := CheckAllowedRoot(inside, nil); err == nil {
		t.Fatal("empty allowed_roots must fail closed")
	} else {
		requireRefusal(t, err, contract.RefusalArgumentInvalid)
	}
	if got, err := CheckAllowedRoot(inside, []string{root}); err != nil || !strings.HasSuffix(got, filepath.Join("root", "repo")) {
		t.Fatalf("valid root: got=%q err=%v", got, err)
	}
	if _, err := CheckAllowedRoot(sibling, []string{root}); err == nil {
		t.Fatal("sibling prefix trap must fail closed")
	} else {
		requireRefusal(t, err, contract.RefusalArgumentInvalid)
	}
	if runtime.GOOS != "windows" {
		link := filepath.Join(root, "escape")
		if err := os.Symlink(outside, link); err != nil {
			t.Fatal(err)
		}
		if _, err := CheckAllowedRoot(link, []string{root}); err == nil {
			t.Fatal("symlink escape must fail closed")
		} else {
			requireRefusal(t, err, contract.RefusalArgumentInvalid)
		}
	}
}

func TestRunLinkedWorktreeStagingAndGuards(t *testing.T) {
	repo := t.TempDir()
	gitRaw(t, repo, "init", "--quiet", "--initial-branch=main")
	writeF(t, repo, "keep.go", "package p\n")
	writeF(t, repo, "gone.txt", "bye\n")
	gitRaw(t, repo, "add", "keep.go", "gone.txt")
	gitRaw(t, repo, "commit", "--quiet", "-m", "init")
	wt := filepath.Join(t.TempDir(), "wt")
	gitRaw(t, repo, "worktree", "add", "--quiet", "--detach", wt, "HEAD")

	// Empty worktree fails closed with zero reviewer calls.
	emptyRev := &captureReviewer{res: approveVerdictResult()}
	if _, err := Run(context.Background(), RunOptions{Dir: wt, ReviewerBackend: emptyRev}); err == nil || emptyRev.calls != 0 {
		t.Fatalf("empty worktree: err=%v calls=%d", err, emptyRev.calls)
	} else {
		requireRefusal(t, err, contract.RefusalArgumentInvalid)
	}

	writeF(t, wt, "keep.go", "package p // changed\n")
	if err := os.Remove(filepath.Join(wt, "gone.txt")); err != nil {
		t.Fatal(err)
	}
	writeF(t, wt, "extra.go", "package p\n")
	if runtime.GOOS != "windows" {
		if err := os.Symlink("/etc/hosts", filepath.Join(wt, "sym.txt")); err != nil {
			t.Fatal(err)
		}
	}
	statusBefore, headBefore := gitRaw(t, wt, "status", "--porcelain"), strings.TrimSpace(gitRaw(t, wt, "rev-parse", "HEAD"))

	prof, err := prompt.DefaultProfile()
	if err != nil {
		t.Fatal(err)
	}
	prof.Addons = []prompt.Addon{{Name: "go-addon", Paths: []string{"*.go"}, Text: "check errors"}}

	var sawRepo, sawNoGit, sawNoSym, sawPromptDir bool
	rev := &captureReviewer{
		res: approveVerdictResult(),
		seen: func(req reviewer.Request) {
			sawPromptDir = strings.Contains(req.UserPrompt, "./repository")
			_, err := os.Stat(filepath.Join(req.SnapshotDir, "repository", "keep.go"))
			sawRepo = err == nil
			_, err = os.Stat(filepath.Join(req.SnapshotDir, "repository", ".git"))
			sawNoGit = os.IsNotExist(err)
			_, err = os.Stat(filepath.Join(req.SnapshotDir, "repository", "sym.txt"))
			sawNoSym = os.IsNotExist(err)
		},
	}
	res, err := Run(context.Background(), RunOptions{
		Dir: wt, Repository: "example-org/example-repo", Profile: prof, ReviewerBackend: rev,
	})
	if err != nil || rev.calls != 1 || !sawRepo || !sawNoGit || !sawNoSym || !sawPromptDir {
		t.Fatalf("linked worktree Run: err=%v calls=%d repo=%v noGit=%v noSym=%v promptDir=%v", err, rev.calls, sawRepo, sawNoGit, sawNoSym, sawPromptDir)
	}
	if res.Prompt == nil || !slices.Equal(res.Prompt.Addons, []string{"go-addon"}) || res.Verdict == nil || res.Verdict.Verdict != contract.VerdictApprove {
		t.Fatalf("unexpected Run result: %+v", res)
	}
	if gitRaw(t, wt, "status", "--porcelain") != statusBefore || strings.TrimSpace(gitRaw(t, wt, "rev-parse", "HEAD")) != headBefore {
		t.Fatal("Run mutated linked worktree")
	}

	// REVIEW_INCOMPLETE is refused cleanly.
	inc := contract.Verdict{Verdict: contract.VerdictIncomplete, VerdictBasis: "partial"}
	incRaw, _ := contract.MarshalDeterministicJSON(inc)
	incRev := &captureReviewer{res: reviewer.Result{Verdict: inc, RawOutput: string(incRaw)}}
	if _, err := Run(context.Background(), RunOptions{Dir: wt, ReviewerBackend: incRev}); err == nil {
		t.Fatal("expected REVIEW_INCOMPLETE refusal")
	} else {
		requireRefusal(t, err, contract.RefusalVerdictIncomplete)
	}

	// Secret scan failure aborts before reviewer call without leaking output.
	if runtime.GOOS != "windows" {
		scanRev := &captureReviewer{res: approveVerdictResult()}
		sres, err := Run(context.Background(), RunOptions{
			Dir: wt, ReviewerBackend: scanRev,
			SecretScanCmd: []string{"/bin/sh", "-c", "echo top-secret-val; exit 9"},
		})
		requireRefusal(t, err, contract.RefusalSecretScanFailed)
		if scanRev.calls != 0 || sres == nil || sres.SecretScan == nil || sres.SecretScan.Passed || strings.Contains(err.Error(), "top-secret-val") || strings.Contains(sres.SecretScan.Summary, "top-secret-val") {
			t.Fatalf("secret scan fail: res=%+v err=%v calls=%d", sres, err, scanRev.calls)
		}
	}

	// Pre-review followed by protected-tier Router.Run still runs Stage 1 + Stage 2.
	cfg := &config.Config{
		Reviewers: map[string]config.ReviewerConfig{
			"s1": {Kind: "direct", Model: "m1"},
			"s2": {Kind: "direct", Model: "m2"},
		},
		Routing: config.RoutingConfig{
			TierProtectedStage1Chain: []string{"s1"},
			TierProtectedStage2Chain: []string{"s2"},
		},
		Policy: config.PolicyConfig{ProtectedPaths: []string{"auth/**"}},
	}
	r1, r2 := &captureReviewer{res: approveVerdictResult()}, &captureReviewer{res: approveVerdictResult()}
	router, err := routing.NewRouter(cfg, func(name string) (reviewer.Reviewer, error) {
		if name == "s1" {
			return r1, nil
		}
		return r2, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Run(context.Background(), RunOptions{Dir: wt, ReviewerBackend: &captureReviewer{res: approveVerdictResult()}}); err != nil {
		t.Fatal(err)
	}
	rr, err := router.Run(context.Background(), routing.RunRequest{
		UserPrompt: "review", ChangedPaths: []string{"auth/login.go"}, DiffBytes: 10,
	})
	if err != nil || rr.Tier != routing.TierProtected || r1.calls != 1 || r2.calls != 1 {
		t.Fatalf("protected tier after pre-review: rr=%+v err=%v s1=%d s2=%d", rr, err, r1.calls, r2.calls)
	}

	// Subdirectory inside an outer Git repo whose RepoRoot escapes allowed_roots is refused.
	outer := t.TempDir()
	allowed := filepath.Join(outer, "allowed")
	if err := os.MkdirAll(allowed, 0o755); err != nil {
		t.Fatal(err)
	}
	gitRaw(t, outer, "init", "--quiet", "--initial-branch=main")
	writeF(t, allowed, "ok.txt", "v1\n")
	gitRaw(t, outer, "add", "allowed/ok.txt")
	gitRaw(t, outer, "commit", "--quiet", "-m", "outer")
	writeF(t, allowed, "ok.txt", "v2\n")
	escRev := &captureReviewer{res: approveVerdictResult()}
	if _, err := Run(context.Background(), RunOptions{Dir: allowed, AllowedRoots: []string{allowed}, ReviewerBackend: escRev}); err == nil || escRev.calls != 0 {
		t.Fatalf("outer RepoRoot escape: err=%v calls=%d", err, escRev.calls)
	} else {
		requireRefusal(t, err, contract.RefusalArgumentInvalid)
	}

	// Symlinked directory replacing a tracked parent directory is skipped cleanly.
	if runtime.GOOS != "windows" {
		srepo, extDir := t.TempDir(), t.TempDir()
		gitRaw(t, srepo, "init", "--quiet", "--initial-branch=main")
		if err := os.MkdirAll(filepath.Join(srepo, "dirlink"), 0o755); err != nil {
			t.Fatal(err)
		}
		writeF(t, srepo, "dirlink/inside.txt", "orig\n")
		writeF(t, srepo, "main.go", "package p\n")
		gitRaw(t, srepo, "add", "dirlink/inside.txt", "main.go")
		gitRaw(t, srepo, "commit", "--quiet", "-m", "init")
		writeF(t, extDir, "inside.txt", "LEAKED_DIRLINK\n")
		if err := os.RemoveAll(filepath.Join(srepo, "dirlink")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(extDir, filepath.Join(srepo, "dirlink")); err != nil {
			t.Fatal(err)
		}
		writeF(t, srepo, "main.go", "package p // mod\n")
		var sawMain, sawNoDirLink bool
		dRev := &captureReviewer{
			res: approveVerdictResult(),
			seen: func(req reviewer.Request) {
				_, err := os.Stat(filepath.Join(req.SnapshotDir, "repository", "main.go"))
				sawMain = err == nil
				_, err = os.Stat(filepath.Join(req.SnapshotDir, "repository", "dirlink"))
				sawNoDirLink = os.IsNotExist(err)
			},
		}
		if _, err := Run(context.Background(), RunOptions{Dir: srepo, ReviewerBackend: dRev}); err != nil || !sawMain || !sawNoDirLink {
			t.Fatalf("symlinked dir staging: err=%v main=%v noDirLink=%v", err, sawMain, sawNoDirLink)
		}
	}
}
