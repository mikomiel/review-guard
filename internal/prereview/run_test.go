package prereview

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/mikomiel/review-guard/internal/config"
	"github.com/mikomiel/review-guard/internal/contract"
	"github.com/mikomiel/review-guard/internal/prompt"
	"github.com/mikomiel/review-guard/internal/reviewer"
	"github.com/mikomiel/review-guard/internal/reviewer/direct"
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
	if runtime.GOOS != "windows" {
		if err := os.Symlink("/etc/hosts", filepath.Join(repo, "sym.txt")); err != nil {
			t.Fatal(err)
		}
		gitRaw(t, repo, "add", "sym.txt")
	}
	gitRaw(t, repo, "commit", "--quiet", "-m", "init")
	wt := filepath.Join(t.TempDir(), "wt")
	gitRaw(t, repo, "worktree", "add", "--quiet", "--detach", wt, "HEAD")

	// Empty worktree fails closed with zero reviewer calls.
	emptyRev := &captureReviewer{res: approveVerdictResult()}
	if _, err := Run(context.Background(), RunOptions{Dir: wt, AllowedRoots: []string{wt}, ReviewerBackend: emptyRev}); err == nil || emptyRev.calls != 0 {
		t.Fatalf("empty worktree: err=%v calls=%d", err, emptyRev.calls)
	} else {
		requireRefusal(t, err, contract.RefusalArgumentInvalid)
	}

	writeF(t, wt, "keep.go", "package p // changed\n")
	if err := os.Remove(filepath.Join(wt, "gone.txt")); err != nil {
		t.Fatal(err)
	}
	writeF(t, wt, "extra.go", "package p\n")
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
		Dir: wt, AllowedRoots: []string{wt}, Repository: "example-org/example-repo", Profile: prof, ReviewerBackend: rev,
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

	// Empty AllowedRoots fails closed before secret scanning or reviewer calls.
	noRootRev := &captureReviewer{res: approveVerdictResult()}
	var noRootScanCmd []string
	noRootMarker := filepath.Join(t.TempDir(), "scan-ran")
	if runtime.GOOS != "windows" {
		noRootScanCmd = []string{"/bin/sh", "-c", "touch " + noRootMarker}
	}
	if _, err := Run(context.Background(), RunOptions{Dir: wt, SecretScanCmd: noRootScanCmd, ReviewerBackend: noRootRev}); err == nil || noRootRev.calls != 0 {
		t.Fatalf("empty AllowedRoots: err=%v calls=%d", err, noRootRev.calls)
	} else {
		requireRefusal(t, err, contract.RefusalArgumentInvalid)
	}
	if _, err := os.Stat(noRootMarker); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("secret scan ran despite empty AllowedRoots (stat err=%v)", err)
	}

	// REVIEW_INCOMPLETE is refused cleanly.
	inc := contract.Verdict{Verdict: contract.VerdictIncomplete, VerdictBasis: "partial"}
	incRaw, _ := contract.MarshalDeterministicJSON(inc)
	incRev := &captureReviewer{res: reviewer.Result{Verdict: inc, RawOutput: string(incRaw)}}
	if _, err := Run(context.Background(), RunOptions{Dir: wt, AllowedRoots: []string{wt}, ReviewerBackend: incRev}); err == nil {
		t.Fatal("expected REVIEW_INCOMPLETE refusal")
	} else {
		requireRefusal(t, err, contract.RefusalVerdictIncomplete)
	}

	// Secret scan failure and missing binary both map to SECRET_SCAN_FAILED with 0 reviewer calls.
	missRev := &captureReviewer{res: approveVerdictResult()}
	if mres, err := Run(context.Background(), RunOptions{
		Dir: wt, AllowedRoots: []string{wt}, ReviewerBackend: missRev,
		SecretScanCmd: []string{filepath.Join(t.TempDir(), "missing-scanner")},
	}); missRev.calls != 0 || mres == nil || mres.SecretScan == nil || mres.SecretScan.Passed {
		t.Fatalf("missing scanner: res=%+v err=%v calls=%d", mres, err, missRev.calls)
	} else {
		requireRefusal(t, err, contract.RefusalSecretScanFailed)
	}
	if runtime.GOOS != "windows" {
		scanRev := &captureReviewer{res: approveVerdictResult()}
		sres, err := Run(context.Background(), RunOptions{
			Dir: wt, AllowedRoots: []string{wt}, ReviewerBackend: scanRev,
			SecretScanCmd: []string{"/bin/sh", "-c", "echo top-secret-val; exit 9"},
		})
		requireRefusal(t, err, contract.RefusalSecretScanFailed)
		if scanRev.calls != 0 || sres == nil || sres.SecretScan == nil || sres.SecretScan.Passed || strings.Contains(err.Error(), "top-secret-val") || strings.Contains(sres.SecretScan.Summary, "top-secret-val") {
			t.Fatalf("secret scan fail: res=%+v err=%v calls=%d", sres, err, scanRev.calls)
		}
	}

	// Direct-backend metadata is preserved on both Review error and verdict parse failure.
	errRev := &captureReviewer{
		res: reviewer.Result{Model: "m-err", Usage: contract.Usage{InputTokens: 11, OutputTokens: 2}, FilesRead: []contract.FileRead{{Path: "candidate.diff"}}},
		err: errors.New("boom"),
	}
	if eres, err := Run(context.Background(), RunOptions{Dir: wt, AllowedRoots: []string{wt}, ReviewerBackend: errRev}); err == nil || eres == nil || eres.ReviewerModel != "m-err" || eres.Usage.InputTokens != 11 || len(eres.FilesRead) != 1 {
		t.Fatalf("metadata lost on Review error: res=%+v err=%v", eres, err)
	}
	badRev := &captureReviewer{
		res: reviewer.Result{RawOutput: "not-json", Model: "m-bad", Usage: contract.Usage{InputTokens: 17}, FilesRead: []contract.FileRead{{Path: "keep.go"}}},
	}
	if bres, err := Run(context.Background(), RunOptions{Dir: wt, AllowedRoots: []string{wt}, ReviewerBackend: badRev}); err == nil || bres == nil || bres.ReviewerModel != "m-bad" || bres.Usage.InputTokens != 17 || len(bres.FilesRead) != 1 {
		t.Fatalf("metadata lost on parse error: res=%+v err=%v", bres, err)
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
	if _, err := Run(context.Background(), RunOptions{Dir: wt, AllowedRoots: []string{wt}, ReviewerBackend: &captureReviewer{res: approveVerdictResult()}}); err != nil {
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
		uRev := &captureReviewer{res: approveVerdictResult()}
		if _, err := Run(context.Background(), RunOptions{Dir: srepo, AllowedRoots: []string{srepo}, ReviewerBackend: uRev}); err == nil || uRev.calls != 0 {
			t.Fatalf("untracked symlinked dir: err=%v calls=%d", err, uRev.calls)
		} else {
			requireRefusal(t, err, contract.RefusalArgumentInvalid)
		}
		gitRaw(t, srepo, "rm", "-r", "--cached", "--quiet", "dirlink/inside.txt")
		gitRaw(t, srepo, "add", "dirlink")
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
		if _, err := Run(context.Background(), RunOptions{Dir: srepo, AllowedRoots: []string{srepo}, ReviewerBackend: dRev}); err != nil || !sawMain || !sawNoDirLink {
			t.Fatalf("tracked symlinked dir staging: err=%v main=%v noDirLink=%v", err, sawMain, sawNoDirLink)
		}
	}
}

func TestRunDirectReviewerReadsCandidateDiff(t *testing.T) {
	repo := t.TempDir()
	gitRaw(t, repo, "init", "--quiet", "--initial-branch=main")
	writeF(t, repo, "app.go", "package app\n")
	gitRaw(t, repo, "add", "app.go")
	gitRaw(t, repo, "commit", "--quiet", "-m", "init")
	writeF(t, repo, "app.go", "package app // updated\n")

	var turn atomic.Int32
	var sawReminder bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		switch turn.Add(1) {
		case 1:
			_, _ = w.Write([]byte(`{"choices":[{"finish_reason":"stop","message":{"role":"assistant","content":"{\"verdict\":\"APPROVE\"}"}}]}`))
		case 2:
			sawReminder = strings.Contains(string(body), "Unread lines:")
			_, _ = w.Write([]byte(`{"choices":[{"finish_reason":"tool_calls","message":{"role":"assistant","tool_calls":[{"id":"t1","type":"function","function":{"name":"read","arguments":"{\"path\":\"candidate.diff\"}"}}]}}]}`))
		default:
			_, _ = w.Write([]byte(`{"choices":[{"finish_reason":"stop","message":{"role":"assistant","content":"{\"verdict\":\"APPROVE\",\"verdict_basis\":\"read candidate.diff\"}"}}]}`))
		}
	}))
	defer srv.Close()

	drv, err := direct.New(config.ReviewerConfig{
		Kind: "direct", APIFamily: "openai", BaseURL: srv.URL, Model: "gpt-test",
	}, direct.Options{APIKey: "synthetic-test-key"})
	if err != nil {
		t.Fatal(err)
	}
	res, err := Run(context.Background(), RunOptions{
		Dir: repo, AllowedRoots: []string{repo}, ReviewerBackend: drv,
	})
	if err != nil || !sawReminder || turn.Load() != 3 || res.Verdict == nil || res.Verdict.Verdict != contract.VerdictApprove {
		t.Fatalf("direct Run: err=%v sawReminder=%v turns=%d res=%+v", err, sawReminder, turn.Load(), res)
	}
	foundDiff := false
	for _, fr := range res.FilesRead {
		if fr.Path == "candidate.diff" {
			foundDiff = true
		}
	}
	if !foundDiff {
		t.Fatalf("expected candidate.diff in FilesRead, got %+v", res.FilesRead)
	}
}

func TestRunHardLinkRefusedAndUntrackedCandidateDiff(t *testing.T) {
	t.Run("hardlink-outside-root-refused", func(t *testing.T) {
		outside := t.TempDir()
		secretFile := filepath.Join(outside, "secret.txt")
		if err := os.WriteFile(secretFile, []byte("HARDLINK_SECRET_SENTINEL\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		repo := t.TempDir()
		gitRaw(t, repo, "init", "--quiet", "--initial-branch=main")
		writeF(t, repo, "a.go", "package a\n")
		gitRaw(t, repo, "add", "a.go")
		gitRaw(t, repo, "commit", "--quiet", "-m", "init")
		if err := os.Link(secretFile, filepath.Join(repo, "linked.txt")); err != nil {
			t.Skipf("os.Link unsupported: %v", err)
		}
		rev := &captureReviewer{res: approveVerdictResult()}
		_, err := Run(context.Background(), RunOptions{Dir: repo, AllowedRoots: []string{repo}, ReviewerBackend: rev})
		requireRefusal(t, err, contract.RefusalArgumentInvalid)
		if rev.calls != 0 || strings.Contains(err.Error(), "HARDLINK_SECRET_SENTINEL") {
			t.Fatalf("hardlink escape: calls=%d err=%v", rev.calls, err)
		}
	})

	t.Run("untracked-only-direct-reads-and-refuses-unread", func(t *testing.T) {
		repo := t.TempDir()
		gitRaw(t, repo, "init", "--quiet", "--initial-branch=main")
		writeF(t, repo, "base.go", "package base\n")
		gitRaw(t, repo, "add", "base.go")
		gitRaw(t, repo, "commit", "--quiet", "-m", "init")
		writeF(t, repo, "fresh.go", "package fresh\n// UNTRACKED_BODY_MARKER\n")

		var turn atomic.Int32
		var sawReminder, sawMarker bool
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			w.Header().Set("Content-Type", "application/json")
			switch turn.Add(1) {
			case 1:
				_, _ = w.Write([]byte(`{"choices":[{"finish_reason":"stop","message":{"role":"assistant","content":"{\"verdict\":\"APPROVE\"}"}}]}`))
			case 2:
				sawReminder = strings.Contains(string(body), "Unread lines:")
				_, _ = w.Write([]byte(`{"choices":[{"finish_reason":"tool_calls","message":{"role":"assistant","tool_calls":[{"id":"t1","type":"function","function":{"name":"read","arguments":"{\"path\":\"candidate.diff\"}"}}]}}]}`))
			default:
				sawMarker = strings.Contains(string(body), "UNTRACKED_BODY_MARKER")
				_, _ = w.Write([]byte(`{"choices":[{"finish_reason":"stop","message":{"role":"assistant","content":"{\"verdict\":\"APPROVE\",\"verdict_basis\":\"read untracked diff\"}"}}]}`))
			}
		}))
		defer srv.Close()

		drv, err := direct.New(config.ReviewerConfig{
			Kind: "direct", APIFamily: "openai", BaseURL: srv.URL, Model: "gpt-test",
		}, direct.Options{APIKey: "synthetic-test-key"})
		if err != nil {
			t.Fatal(err)
		}
		res, err := Run(context.Background(), RunOptions{Dir: repo, AllowedRoots: []string{repo}, ReviewerBackend: drv})
		if err != nil || !sawReminder || !sawMarker || res.Verdict == nil || res.Verdict.Verdict != contract.VerdictApprove {
			t.Fatalf("untracked direct Run: err=%v reminder=%v marker=%v res=%+v", err, sawReminder, sawMarker, res)
		}
		hasDiff := false
		for _, fr := range res.FilesRead {
			if fr.Path == "candidate.diff" {
				hasDiff = true
			}
		}
		if !hasDiff {
			t.Fatalf("expected candidate.diff in FilesRead, got %+v", res.FilesRead)
		}

		refuseSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"choices":[{"finish_reason":"stop","message":{"role":"assistant","content":"{\"verdict\":\"APPROVE\"}"}}]}`))
		}))
		defer refuseSrv.Close()
		drv2, err := direct.New(config.ReviewerConfig{
			Kind: "direct", APIFamily: "openai", BaseURL: refuseSrv.URL, Model: "gpt-test",
		}, direct.Options{APIKey: "synthetic-test-key"})
		if err != nil {
			t.Fatal(err)
		}
		_, err = Run(context.Background(), RunOptions{Dir: repo, AllowedRoots: []string{repo}, ReviewerBackend: drv2})
		requireRefusal(t, err, contract.RefusalVerdictIncomplete)
	})

	t.Run("mixed-tracked-and-untracked-candidate-diff", func(t *testing.T) {
		repo := t.TempDir()
		gitRaw(t, repo, "init", "--quiet", "--initial-branch=main")
		writeF(t, repo, "t.go", "package p\n")
		gitRaw(t, repo, "add", "t.go")
		gitRaw(t, repo, "commit", "--quiet", "-m", "init")
		writeF(t, repo, "t.go", "package p // mixed\n")
		writeF(t, repo, "u.txt", "untracked-line\n")
		var gotDiff string
		rev := &captureReviewer{
			res: approveVerdictResult(),
			seen: func(req reviewer.Request) {
				b, err := os.ReadFile(filepath.Join(req.SnapshotDir, "candidate.diff"))
				if err != nil {
					t.Errorf("read candidate.diff: %v", err)
					return
				}
				gotDiff = string(b)
			},
		}
		if _, err := Run(context.Background(), RunOptions{Dir: repo, AllowedRoots: []string{repo}, ReviewerBackend: rev}); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(gotDiff, "+package p // mixed") || !strings.Contains(gotDiff, "+untracked-line") {
			t.Fatalf("candidate.diff missing tracked or untracked content:\n%s", gotDiff)
		}
	})
}

func TestRunUntrackedSafetyModesAndRouting(t *testing.T) {
	newInit := func(t *testing.T) string {
		t.Helper()
		repo := t.TempDir()
		gitRaw(t, repo, "init", "--quiet", "--initial-branch=main")
		writeF(t, repo, "base.go", "package p\n")
		gitRaw(t, repo, "add", "base.go")
		gitRaw(t, repo, "commit", "--quiet", "-m", "init")
		return repo
	}

	if runtime.GOOS != "windows" {
		t.Run("untracked-only-symlink-refused", func(t *testing.T) {
			repo := newInit(t)
			if err := os.Symlink("/etc/hosts", filepath.Join(repo, "sym.txt")); err != nil {
				t.Fatal(err)
			}
			rev := &captureReviewer{res: approveVerdictResult()}
			_, err := Run(context.Background(), RunOptions{Dir: repo, AllowedRoots: []string{repo}, ReviewerBackend: rev})
			requireRefusal(t, err, contract.RefusalArgumentInvalid)
			if rev.calls != 0 {
				t.Fatalf("calls = %d, want 0", rev.calls)
			}
		})

		t.Run("mixed-tracked-and-untracked-symlink-refused", func(t *testing.T) {
			repo := newInit(t)
			writeF(t, repo, "base.go", "package p // mod\n")
			if err := os.Symlink("/etc/hosts", filepath.Join(repo, "sym.txt")); err != nil {
				t.Fatal(err)
			}
			rev := &captureReviewer{res: approveVerdictResult()}
			_, err := Run(context.Background(), RunOptions{Dir: repo, AllowedRoots: []string{repo}, ReviewerBackend: rev})
			requireRefusal(t, err, contract.RefusalArgumentInvalid)
			if rev.calls != 0 {
				t.Fatalf("calls = %d, want 0", rev.calls)
			}
		})

		t.Run("executable-untracked-mode-100755", func(t *testing.T) {
			repo := newInit(t)
			script := filepath.Join(repo, "run.sh")
			if err := os.WriteFile(script, []byte("#!/bin/sh\necho ok\n"), 0o755); err != nil {
				t.Fatal(err)
			}
			var gotDiff string
			rev := &captureReviewer{
				res: approveVerdictResult(),
				seen: func(req reviewer.Request) {
					b, err := os.ReadFile(filepath.Join(req.SnapshotDir, "candidate.diff"))
					if err != nil {
						t.Errorf("read candidate.diff: %v", err)
						return
					}
					gotDiff = string(b)
				},
			}
			if _, err := Run(context.Background(), RunOptions{Dir: repo, AllowedRoots: []string{repo}, ReviewerBackend: rev}); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(gotDiff, "new file mode 100755\n") {
				t.Fatalf("expected 100755 mode in candidate.diff:\n%s", gotDiff)
			}
		})
	}

	t.Run("untracked-oversized-routes-to-protected-tier", func(t *testing.T) {
		repo := newInit(t)
		writeF(t, repo, "big.txt", strings.Repeat("x", 2048)+"\n")
		ordMax := int64(1024)
		cfg := &config.Config{
			Reviewers: map[string]config.ReviewerConfig{
				"ord": {Kind: "direct", Model: "m0"},
				"s1":  {Kind: "direct", Model: "m1"},
				"s2":  {Kind: "direct", Model: "m2"},
			},
			Routing: config.RoutingConfig{
				TierOrdinaryChain:        []string{"ord"},
				TierProtectedStage1Chain: []string{"s1"},
				TierProtectedStage2Chain: []string{"s2"},
			},
			Policy: config.PolicyConfig{OrdinaryMaxDiffBytes: &ordMax},
		}
		ord, s1, s2 := &captureReviewer{res: approveVerdictResult()}, &captureReviewer{res: approveVerdictResult()}, &captureReviewer{res: approveVerdictResult()}
		router, err := routing.NewRouter(cfg, func(name string) (reviewer.Reviewer, error) {
			switch name {
			case "ord":
				return ord, nil
			case "s1":
				return s1, nil
			default:
				return s2, nil
			}
		})
		if err != nil {
			t.Fatal(err)
		}
		res, err := Run(context.Background(), RunOptions{Dir: repo, AllowedRoots: []string{repo}, Router: router})
		if err != nil {
			t.Fatal(err)
		}
		if res.Tier != string(routing.TierProtected) || res.TierReason != "oversized_diff" || ord.calls != 0 || s1.calls != 1 || s2.calls != 1 {
			t.Fatalf("oversized untracked routing: tier=%q reason=%q ord=%d s1=%d s2=%d", res.Tier, res.TierReason, ord.calls, s1.calls, s2.calls)
		}
		if res.Report.DiffBytes <= ordMax {
			t.Fatalf("expected Report.DiffBytes > %d, got %d", ordMax, res.Report.DiffBytes)
		}
	})
}

func TestFormatDiffPath(t *testing.T) {
	cases := []struct {
		prefix, rel, want string
	}{
		{"a/", "dir/file.go", "a/dir/file.go"},
		{"b/", "my dir/my file.txt", "b/my dir/my file.txt"},
		{"b/", "a\nb\rc\td", `"b/a\nb\rc\td"`},
		{"a/", "q\"s\\e", `"a/q\"s\\e"`},
		{"b/", "ctl\x01end", `"b/ctl\001end"`},
		{"b/", "caf\u00e9.txt", `"b/caf\303\251.txt"`},
	}
	for _, tc := range cases {
		if got := formatDiffPath(tc.prefix, tc.rel); got != tc.want {
			t.Errorf("formatDiffPath(%q, %q) = %q, want %q", tc.prefix, tc.rel, got, tc.want)
		}
	}
}

func TestRunUntrackedQuotedAndNoTrailingNewline(t *testing.T) {
	newInit := func(t *testing.T) string {
		t.Helper()
		repo := t.TempDir()
		gitRaw(t, repo, "init", "--quiet", "--initial-branch=main")
		writeF(t, repo, "base.go", "package p\n")
		gitRaw(t, repo, "add", "base.go")
		gitRaw(t, repo, "commit", "--quiet", "-m", "init")
		return repo
	}

	if runtime.GOOS != "windows" {
		t.Run("quoted-header-prevents-injection", func(t *testing.T) {
			repo := newInit(t)
			name := "evil\t\"q\"\ndiff --git fake.txt"
			writeF(t, repo, name, "hello\n")
			var gotDiff string
			rev := &captureReviewer{
				res: approveVerdictResult(),
				seen: func(req reviewer.Request) {
					b, err := os.ReadFile(filepath.Join(req.SnapshotDir, "candidate.diff"))
					if err != nil {
						t.Errorf("read candidate.diff: %v", err)
						return
					}
					gotDiff = string(b)
				},
			}
			if _, err := Run(context.Background(), RunOptions{Dir: repo, AllowedRoots: []string{repo}, ReviewerBackend: rev}); err != nil {
				t.Fatal(err)
			}
			wantHeader := "diff --git " + formatDiffPath("a/", name) + " " + formatDiffPath("b/", name) + "\n"
			if !strings.Contains(gotDiff, wantHeader) || !strings.Contains(gotDiff, "+++ "+formatDiffPath("b/", name)+"\n") {
				t.Fatalf("expected C-quoted header %q in:\n%s", wantHeader, gotDiff)
			}
			var diffHeaders, plusHeaders int
			for line := range strings.SplitSeq(gotDiff, "\n") {
				if strings.HasPrefix(line, "diff --git ") {
					diffHeaders++
				}
				if strings.HasPrefix(line, "+++ ") {
					plusHeaders++
				}
			}
			if diffHeaders != 1 || plusHeaders != 1 {
				t.Fatalf("unexpected header counts (diff=%d plus=%d):\n%s", diffHeaders, plusHeaders, gotDiff)
			}
		})
	}

	t.Run("no-trailing-newline-marker-and-budget", func(t *testing.T) {
		repo := newInit(t)
		writeF(t, repo, "notrail.txt", "line1\nline2")
		var gotDiff string
		rev := &captureReviewer{
			res: approveVerdictResult(),
			seen: func(req reviewer.Request) {
				b, err := os.ReadFile(filepath.Join(req.SnapshotDir, "candidate.diff"))
				if err != nil {
					t.Errorf("read candidate.diff: %v", err)
					return
				}
				gotDiff = string(b)
			},
		}
		res, err := Run(context.Background(), RunOptions{Dir: repo, AllowedRoots: []string{repo}, ReviewerBackend: rev})
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(gotDiff, "+line1\n+line2\n\\ No newline at end of file\n") {
			t.Fatalf("missing no-newline marker in:\n%s", gotDiff)
		}
		if res.Report.DiffBytes != int64(len(gotDiff)) {
			t.Fatalf("Report.DiffBytes = %d, want %d", res.Report.DiffBytes, len(gotDiff))
		}
		tightRev := &captureReviewer{res: approveVerdictResult()}
		_, err = Run(context.Background(), RunOptions{
			Dir: repo, AllowedRoots: []string{repo}, MaxDiffBytes: int64(len(gotDiff)) - 1, ReviewerBackend: tightRev,
		})
		requireRefusal(t, err, contract.RefusalDiffTooLarge)
		if tightRev.calls != 0 {
			t.Fatalf("tight maxDiffBytes calls = %d, want 0", tightRev.calls)
		}
	})
}

func TestRunRenameFromProtectedPathEscalates(t *testing.T) {
	repo := t.TempDir()
	gitRaw(t, repo, "init", "--quiet", "--initial-branch=main")
	for _, d := range []string{"auth", "docs"} {
		if err := os.MkdirAll(filepath.Join(repo, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	writeF(t, repo, "auth/login.go", "package auth\nfunc Login() {}\n")
	gitRaw(t, repo, "add", "auth/login.go")
	gitRaw(t, repo, "commit", "--quiet", "-m", "init")
	gitRaw(t, repo, "mv", "auth/login.go", "docs/login.md")

	prof, err := prompt.DefaultProfile()
	if err != nil {
		t.Fatal(err)
	}
	prof.Addons = []prompt.Addon{{Name: "auth-addon", Paths: []string{"auth/**"}, Text: "check auth invariants"}}

	cfg := &config.Config{
		Reviewers: map[string]config.ReviewerConfig{
			"docs": {Kind: "direct", Model: "m0"},
			"s1":   {Kind: "direct", Model: "m1"},
			"s2":   {Kind: "direct", Model: "m2"},
		},
		Routing: config.RoutingConfig{
			TierDocsChain:            []string{"docs"},
			TierProtectedStage1Chain: []string{"s1"},
			TierProtectedStage2Chain: []string{"s2"},
		},
		Policy: config.PolicyConfig{
			ProtectedPaths: []string{"auth/**"},
			DocsPaths:      []string{"docs/**"},
		},
	}
	docsRev, s1, s2 := &captureReviewer{res: approveVerdictResult()}, &captureReviewer{res: approveVerdictResult()}, &captureReviewer{res: approveVerdictResult()}
	router, err := routing.NewRouter(cfg, func(name string) (reviewer.Reviewer, error) {
		switch name {
		case "docs":
			return docsRev, nil
		case "s1":
			return s1, nil
		default:
			return s2, nil
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	res, err := Run(context.Background(), RunOptions{
		Dir: repo, AllowedRoots: []string{repo}, Profile: prof, Router: router,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(res.Report.ChangedPaths, []string{"auth/login.go", "docs/login.md"}) {
		t.Fatalf("ChangedPaths = %v, want [auth/login.go docs/login.md]", res.Report.ChangedPaths)
	}
	if res.Prompt == nil || !slices.Equal(res.Prompt.Addons, []string{"auth-addon"}) {
		t.Fatalf("Prompt = %+v, want addon [auth-addon]", res.Prompt)
	}
	if res.Tier != string(routing.TierProtected) || docsRev.calls != 0 || s1.calls != 1 || s2.calls != 1 {
		t.Fatalf("rename routing: tier=%q docs=%d s1=%d s2=%d", res.Tier, docsRev.calls, s1.calls, s2.calls)
	}
}

func TestRunDirectMaxTurnsTwoReadsCandidateDiff(t *testing.T) {
	repo := t.TempDir()
	gitRaw(t, repo, "init", "--quiet", "--initial-branch=main")
	writeF(t, repo, "app.go", "package app\n")
	gitRaw(t, repo, "add", "app.go")
	gitRaw(t, repo, "commit", "--quiet", "-m", "init")
	writeF(t, repo, "app.go", "package app // TRACKED_MAXTURNS_MARKER\n")

	var turn atomic.Int32
	var sawPromptOK, sawEdit bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		if turn.Add(1) == 1 {
			s := string(body)
			sawPromptOK = strings.Contains(s, "candidate.diff") && !strings.Contains(s, "`local-diff`") && !strings.Contains(s, "BEGIN_UNTRUSTED_local-diff_")
			_, _ = w.Write([]byte(`{"choices":[{"finish_reason":"tool_calls","message":{"role":"assistant","tool_calls":[{"id":"t1","type":"function","function":{"name":"read","arguments":"{\"path\":\"candidate.diff\"}"}}]}}]}`))
			return
		}
		sawEdit = strings.Contains(string(body), "TRACKED_MAXTURNS_MARKER")
		_, _ = w.Write([]byte(`{"choices":[{"finish_reason":"stop","message":{"role":"assistant","content":"{\"verdict\":\"APPROVE\",\"verdict_basis\":\"read candidate.diff\"}"}}]}`))
	}))
	defer srv.Close()

	drv, err := direct.New(config.ReviewerConfig{
		Kind: "direct", APIFamily: "openai", BaseURL: srv.URL, Model: "gpt-test",
	}, direct.Options{APIKey: "synthetic-test-key"})
	if err != nil {
		t.Fatal(err)
	}
	res, err := Run(context.Background(), RunOptions{
		Dir: repo, AllowedRoots: []string{repo}, MaxTurns: 2, ReviewerBackend: drv,
	})
	if err != nil || turn.Load() != 2 || !sawPromptOK || !sawEdit || res.Verdict == nil || res.Verdict.Verdict != contract.VerdictApprove {
		t.Fatalf("max-turns=2 Run: err=%v turns=%d promptOK=%v sawEdit=%v res=%+v", err, turn.Load(), sawPromptOK, sawEdit, res)
	}
	foundDiff := false
	for _, fr := range res.FilesRead {
		if fr.Path == "candidate.diff" {
			foundDiff = true
		}
	}
	if !foundDiff {
		t.Fatalf("expected candidate.diff in FilesRead, got %+v", res.FilesRead)
	}
}
