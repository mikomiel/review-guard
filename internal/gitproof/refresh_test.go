package gitproof

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type testRepo struct {
	t   *testing.T
	dir string
}

type cleanRefreshFixture struct {
	reviewedBase string
	reviewedHead string
	base         string
	head         string
}

func newTestRepo(t *testing.T) *testRepo {
	t.Helper()
	r := &testRepo{t: t, dir: t.TempDir()}
	r.mustGit("init", "--quiet", "--initial-branch=main", "--object-format=sha1")
	return r
}

func (r *testRepo) git(args ...string) (string, int) {
	r.t.Helper()
	full := append([]string{
		"-C", r.dir,
		"-c", "user.name=test-author",
		"-c", "user.email=test@example.test",
		"-c", "core.hooksPath=" + os.DevNull,
		"-c", "commit.gpgsign=false",
	}, args...)
	cmd := exec.Command("git", full...)
	cmd.Env = buildGitEnv(os.Environ(), "file", nil)
	var stdout, stderr strings.Builder
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			return strings.TrimSpace(stdout.String() + "\n" + stderr.String()), exitErr.ExitCode()
		}
		r.t.Fatalf("git %v failed to execute: %v", args, err)
	}
	return strings.TrimSpace(stdout.String()), 0
}

func (r *testRepo) mustGit(args ...string) string {
	r.t.Helper()
	out, code := r.git(args...)
	if code != 0 {
		r.t.Fatalf("git %v exited %d: %s", args, code, out)
	}
	return out
}

func (r *testRepo) writeFile(rel string, content []byte, perm os.FileMode) {
	r.t.Helper()
	full := filepath.Join(r.dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		r.t.Fatalf("mkdir %s: %v", full, err)
	}
	if err := os.WriteFile(full, content, perm); err != nil {
		r.t.Fatalf("write %s: %v", full, err)
	}
}

func (r *testRepo) commitFile(rel string, content []byte, perm os.FileMode, msg string) string {
	r.t.Helper()
	r.writeFile(rel, content, perm)
	r.mustGit("add", "--", rel)
	r.mustGit("commit", "--quiet", "-m", msg)
	return r.head()
}

func (r *testRepo) head() string {
	r.t.Helper()
	return r.mustGit("rev-parse", "HEAD")
}

func mustRunStrictGit(t *testing.T, repoDir string, args ...string) string {
	t.Helper()
	res := runGit(context.Background(), gitCommandSpec{
		repoDir: repoDir,
		args:    args,
		timeout: 30 * time.Second,
	})
	if res.err != nil {
		t.Fatalf("strict git %v failed: %v (stderr=%q)", args, res.err, res.stderr)
	}
	return strings.TrimSpace(string(res.stdout))
}

func buildCleanRefreshFixture(t *testing.T, r *testRepo) cleanRefreshFixture {
	t.Helper()
	reviewedBase := r.commitFile("base.txt", []byte("line 1\n"), 0o644, "initial base")
	r.mustGit("checkout", "--quiet", "-b", "feature", reviewedBase)
	reviewedHead := r.commitFile("feature.txt", []byte("feature change\n"), 0o644, "feature work")
	r.mustGit("checkout", "--quiet", "main")
	base := r.commitFile("other.txt", []byte("base advance\n"), 0o644, "advance base")
	r.mustGit("checkout", "--quiet", "feature")
	r.mustGit("merge", "--quiet", "--no-ff", "-m", "merge base into feature", base)
	head := r.head()
	return cleanRefreshFixture{
		reviewedBase: reviewedBase,
		reviewedHead: reviewedHead,
		base:         base,
		head:         head,
	}
}

func TestIsCleanRefreshScenarios(t *testing.T) {
	t.Run("clean base merge", func(t *testing.T) {
		r := newTestRepo(t)
		f := buildCleanRefreshFixture(t, r)
		got := IsCleanRefresh(context.Background(), r.dir, f.reviewedBase, f.reviewedHead, f.base, f.head)
		if !got.Approved {
			t.Fatalf("expected approved, got %+v", got)
		}
		if got.ReviewedBase != f.reviewedBase || got.ReviewedHead != f.reviewedHead {
			t.Errorf("reviewed refs mismatch: got (%q, %q), want (%q, %q)", got.ReviewedBase, got.ReviewedHead, f.reviewedBase, f.reviewedHead)
		}
	})

	t.Run("multi-commit refresh", func(t *testing.T) {
		r := newTestRepo(t)
		reviewedBase := r.commitFile("base.txt", []byte("v1\n"), 0o644, "init")
		r.mustGit("checkout", "--quiet", "-b", "feature", reviewedBase)
		reviewedHead := r.commitFile("feature.txt", []byte("feat\n"), 0o644, "feat")

		currentBase := reviewedBase
		for i := range 3 {
			r.mustGit("checkout", "--quiet", "main")
			currentBase = r.commitFile("base.txt", []byte("v"+string(rune('2'+i))+"\n"), 0o644, "base update")
			r.mustGit("checkout", "--quiet", "feature")
			r.mustGit("merge", "--quiet", "--no-ff", "-m", "merge base", currentBase)
		}
		head := r.head()

		got := IsCleanRefresh(context.Background(), r.dir, reviewedBase, reviewedHead, currentBase, head)
		if !got.Approved {
			t.Fatalf("expected multi-commit refresh approved, got %+v", got)
		}
	})

	t.Run("conflict resolution altering a hunk", func(t *testing.T) {
		r := newTestRepo(t)
		reviewedBase := r.commitFile("shared.txt", []byte("alpha\nbeta\ngamma\n"), 0o644, "init")
		r.mustGit("checkout", "--quiet", "-b", "feature", reviewedBase)
		reviewedHead := r.commitFile("shared.txt", []byte("alpha\nfeature\ngamma\n"), 0o644, "feature edit")

		r.mustGit("checkout", "--quiet", "main")
		base := r.commitFile("shared.txt", []byte("alpha\nbase\ngamma\n"), 0o644, "base edit")

		r.mustGit("checkout", "--quiet", "feature")
		_, code := r.git("merge", "--no-commit", "--no-ff", base)
		if code == 0 {
			t.Fatal("expected merge conflict")
		}
		r.writeFile("shared.txt", []byte("alpha\ncombined\ngamma\n"), 0o644)
		r.mustGit("add", "--", "shared.txt")
		r.mustGit("commit", "--quiet", "-m", "resolve conflict")
		head := r.head()

		got := IsCleanRefresh(context.Background(), r.dir, reviewedBase, reviewedHead, base, head)
		if got.Approved {
			t.Fatalf("expected conflict-altered merge refused, got %+v", got)
		}
		if got.Reason == "" {
			t.Error("expected explicit refusal reason")
		}
	})

	t.Run("renamed file clean and altered", func(t *testing.T) {
		r := newTestRepo(t)
		reviewedBase := r.commitFile("old.txt", []byte("hello world\n"), 0o644, "init")
		r.mustGit("checkout", "--quiet", "-b", "feature", reviewedBase)
		r.mustGit("mv", "old.txt", "new.txt")
		r.mustGit("commit", "--quiet", "-m", "rename file")
		reviewedHead := r.head()

		r.mustGit("checkout", "--quiet", "main")
		base := r.commitFile("unrelated.txt", []byte("ok\n"), 0o644, "base commit")

		r.mustGit("checkout", "--quiet", "feature")
		r.mustGit("merge", "--quiet", "--no-ff", "-m", "clean merge", base)
		cleanHead := r.head()

		gotClean := IsCleanRefresh(context.Background(), r.dir, reviewedBase, reviewedHead, base, cleanHead)
		if !gotClean.Approved {
			t.Fatalf("expected clean rename refresh approved, got %+v", gotClean)
		}

		// Now produce a merge that alters the renamed file contents.
		r.mustGit("checkout", "--quiet", "-b", "dirty", reviewedHead)
		r.mustGit("merge", "--quiet", "--no-commit", "--no-ff", base)
		r.writeFile("new.txt", []byte("tampered\n"), 0o644)
		r.mustGit("add", "--", "new.txt")
		r.mustGit("commit", "--quiet", "-m", "dirty merge")
		dirtyHead := r.head()

		gotDirty := IsCleanRefresh(context.Background(), r.dir, reviewedBase, reviewedHead, base, dirtyHead)
		if gotDirty.Approved || gotDirty.Reason == "" {
			t.Fatalf("expected altered rename merge refused with reason, got %+v", gotDirty)
		}
	})

	t.Run("binary file change clean and altered", func(t *testing.T) {
		r := newTestRepo(t)
		reviewedBase := r.commitFile("blob.bin", []byte{0x00, 0x01, 0x02, 0x03}, 0o644, "init bin")
		r.mustGit("checkout", "--quiet", "-b", "feature", reviewedBase)
		reviewedHead := r.commitFile("blob.bin", []byte{0x00, 0x01, 0xff, 0x03}, 0o644, "update bin")

		r.mustGit("checkout", "--quiet", "main")
		base := r.commitFile("note.txt", []byte("note\n"), 0o644, "base note")

		r.mustGit("checkout", "--quiet", "feature")
		r.mustGit("merge", "--quiet", "--no-ff", "-m", "clean merge", base)
		cleanHead := r.head()
		if got := IsCleanRefresh(context.Background(), r.dir, reviewedBase, reviewedHead, base, cleanHead); !got.Approved {
			t.Fatalf("expected clean binary refresh approved, got %+v", got)
		}

		r.mustGit("checkout", "--quiet", "-b", "dirty", reviewedHead)
		r.mustGit("merge", "--quiet", "--no-commit", "--no-ff", base)
		r.writeFile("blob.bin", []byte{0x00, 0x01, 0xee, 0x03}, 0o644)
		r.mustGit("add", "--", "blob.bin")
		r.mustGit("commit", "--quiet", "-m", "dirty binary merge")
		dirtyHead := r.head()
		if got := IsCleanRefresh(context.Background(), r.dir, reviewedBase, reviewedHead, base, dirtyHead); got.Approved || got.Reason == "" {
			t.Fatalf("expected altered binary merge refused with reason, got %+v", got)
		}
	})

	t.Run("mode change clean and altered", func(t *testing.T) {
		r := newTestRepo(t)
		r.mustGit("config", "core.filemode", "false")
		reviewedBase := r.commitFile("script.sh", []byte("#!/bin/sh\necho hi\n"), 0o644, "init script")
		r.mustGit("checkout", "--quiet", "-b", "feature", reviewedBase)
		r.mustGit("update-index", "--chmod=+x", "script.sh")
		r.mustGit("commit", "--quiet", "-m", "make executable")
		reviewedHead := r.head()

		r.mustGit("checkout", "--quiet", "main")
		base := r.commitFile("readme.txt", []byte("hi\n"), 0o644, "base readme")

		r.mustGit("checkout", "--quiet", "feature")
		r.mustGit("merge", "--quiet", "--no-ff", "-m", "clean merge", base)
		cleanHead := r.head()
		if got := IsCleanRefresh(context.Background(), r.dir, reviewedBase, reviewedHead, base, cleanHead); !got.Approved {
			t.Fatalf("expected clean mode-change refresh approved, got %+v", got)
		}

		r.mustGit("checkout", "--quiet", "-b", "dirty", reviewedHead)
		r.mustGit("merge", "--quiet", "--no-commit", "--no-ff", base)
		r.mustGit("update-index", "--chmod=-x", "script.sh")
		r.mustGit("commit", "--quiet", "-m", "revert mode")
		dirtyHead := r.head()
		if got := IsCleanRefresh(context.Background(), r.dir, reviewedBase, reviewedHead, base, dirtyHead); got.Approved || got.Reason == "" {
			t.Fatalf("expected mode-reverted merge refused with reason, got %+v", got)
		}
	})

	t.Run("non-merge commit refused", func(t *testing.T) {
		r := newTestRepo(t)
		f := buildCleanRefreshFixture(t, r)
		newHead := r.commitFile("extra.txt", []byte("unreviewed\n"), 0o644, "extra commit")
		got := IsCleanRefresh(context.Background(), r.dir, f.reviewedBase, f.reviewedHead, f.base, newHead)
		if got.Approved || got.Reason == "" {
			t.Fatalf("expected non-merge commit refused, got %+v", got)
		}
	})

	t.Run("exceeds 64 merge commits refused", func(t *testing.T) {
		r := newTestRepo(t)
		reviewedBase := r.commitFile("base.txt", []byte("0\n"), 0o644, "init")
		r.mustGit("checkout", "--quiet", "-b", "feature", reviewedBase)
		reviewedHead := r.commitFile("feature.txt", []byte("feat\n"), 0o644, "feat")

		currentBase := reviewedBase
		for i := range MaxCleanRefreshMerges + 1 {
			r.mustGit("checkout", "--quiet", "main")
			r.writeFile("base.txt", []byte(strings.Repeat("x", i+1)+"\n"), 0o644)
			r.mustGit("add", "--", "base.txt")
			r.mustGit("commit", "--quiet", "-m", "base step")
			currentBase = r.head()
			r.mustGit("checkout", "--quiet", "feature")
			r.mustGit("merge", "--quiet", "--no-ff", "-m", "merge base", currentBase)
		}
		head := r.head()

		got := IsCleanRefresh(context.Background(), r.dir, reviewedBase, reviewedHead, currentBase, head)
		if got.Approved || !strings.Contains(got.Reason, "64") {
			t.Fatalf("expected >64 merge refusal, got %+v", got)
		}
	})

	t.Run("head equals reviewedHead refused", func(t *testing.T) {
		r := newTestRepo(t)
		f := buildCleanRefreshFixture(t, r)
		got := IsCleanRefresh(context.Background(), r.dir, f.reviewedBase, f.reviewedHead, f.reviewedBase, f.reviewedHead)
		if got.Approved || got.Reason == "" {
			t.Fatalf("expected same-head refusal, got %+v", got)
		}
	})

	t.Run("base not ancestor of head refused", func(t *testing.T) {
		r := newTestRepo(t)
		f := buildCleanRefreshFixture(t, r)
		r.mustGit("checkout", "--quiet", "main")
		newerBase := r.commitFile("later.txt", []byte("later\n"), 0o644, "later base")
		got := IsCleanRefresh(context.Background(), r.dir, f.reviewedBase, f.reviewedHead, newerBase, f.head)
		if got.Approved || got.Reason == "" {
			t.Fatalf("expected non-ancestor base refusal, got %+v", got)
		}
	})

	t.Run("multiple merge bases refused", func(t *testing.T) {
		r := newTestRepo(t)
		initCommit := r.commitFile("a.txt", []byte("init\n"), 0o644, "init")
		r.mustGit("checkout", "--quiet", "-b", "branch-a", initCommit)
		a1 := r.commitFile("a1.txt", []byte("a1\n"), 0o644, "a1")
		r.mustGit("checkout", "--quiet", "-b", "branch-b", initCommit)
		b1 := r.commitFile("b1.txt", []byte("b1\n"), 0o644, "b1")

		// Create criss-cross merge bases between feature and main.
		r.mustGit("checkout", "--quiet", "branch-a")
		r.mustGit("merge", "--quiet", "--no-ff", "-m", "merge b1 into a", b1)
		reviewedHead := r.commitFile("feat.txt", []byte("feat\n"), 0o644, "feat")

		r.mustGit("checkout", "--quiet", "branch-b")
		r.mustGit("merge", "--quiet", "--no-ff", "-m", "merge a1 into b", a1)
		base := r.commitFile("base.txt", []byte("base\n"), 0o644, "base")

		r.mustGit("checkout", "--quiet", "branch-a")
		r.mustGit("merge", "--quiet", "--no-ff", "-m", "refresh", base)
		head := r.head()

		got := IsCleanRefresh(context.Background(), r.dir, a1, reviewedHead, base, head)
		if got.Approved || !strings.Contains(got.Reason, "multiple merge bases") {
			t.Fatalf("expected multiple merge bases refusal, got %+v", got)
		}
	})

	t.Run("shallow clone refused", func(t *testing.T) {
		src := newTestRepo(t)
		f := buildCleanRefreshFixture(t, src)
		shallowDir := filepath.Join(t.TempDir(), "shallow")
		cmd := exec.Command("git", "clone", "--quiet", "--depth=1", "--branch", "feature", fileURL(src.dir), shallowDir)
		cmd.Env = buildGitEnv(os.Environ(), "file", nil)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("shallow clone failed: %v: %s", err, string(out))
		}
		got := IsCleanRefresh(context.Background(), shallowDir, f.reviewedBase, f.reviewedHead, f.base, f.head)
		if got.Approved || !strings.Contains(got.Reason, "shallow") {
			t.Fatalf("expected shallow clone refusal, got %+v", got)
		}
	})

	t.Run("git replace ref immunity", func(t *testing.T) {
		r := newTestRepo(t)
		f := buildCleanRefreshFixture(t, r)
		// Create a dirty merge commit.
		r.mustGit("checkout", "--quiet", "-b", "dirty", f.reviewedHead)
		r.mustGit("merge", "--quiet", "--no-commit", "--no-ff", f.base)
		r.writeFile("feature.txt", []byte("tampered feature change\n"), 0o644)
		r.mustGit("add", "--", "feature.txt")
		r.mustGit("commit", "--quiet", "-m", "dirty merge")
		dirtyHead := r.head()

		// Attempt to disguise dirtyHead as clean f.head via git replace.
		r.mustGit("replace", dirtyHead, f.head)

		gotDirty := IsCleanRefresh(context.Background(), r.dir, f.reviewedBase, f.reviewedHead, f.base, dirtyHead)
		if gotDirty.Approved {
			t.Fatalf("git replace ref fooled IsCleanRefresh into approving dirty merge: %+v", gotDirty)
		}

		// Also ensure replacing clean head with dirtyHead cannot alter verified history.
		r.mustGit("replace", "-f", f.head, dirtyHead)
		gotClean := IsCleanRefresh(context.Background(), r.dir, f.reviewedBase, f.reviewedHead, f.base, f.head)
		if !gotClean.Approved {
			t.Fatalf("git replace ref fooled IsCleanRefresh into rejecting clean merge: %+v", gotClean)
		}
	})

	t.Run("second parent outside base refused", func(t *testing.T) {
		r := newTestRepo(t)
		f := buildCleanRefreshFixture(t, r)
		tree := r.mustGit("rev-parse", f.head+"^{tree}")
		// Second parent is reviewedHead, which is excluded by ^reviewedHead in
		// rev-list but is NOT contained in base.
		head := r.mustGit("commit-tree", tree, "-p", f.head, "-p", f.reviewedHead, "-m", "sneaky second parent")

		got := IsCleanRefresh(context.Background(), r.dir, f.reviewedBase, f.reviewedHead, f.base, head)
		if got.Approved || !strings.Contains(got.Reason, "second parent") {
			t.Fatalf("expected second-parent refusal, got %+v", got)
		}
	})

	t.Run("first parent outside reviewed line refused", func(t *testing.T) {
		r := newTestRepo(t)
		reviewedBase := r.commitFile("base.txt", []byte("init\n"), 0o644, "init")
		r.mustGit("checkout", "--quiet", "-b", "feature", reviewedBase)
		reviewedHead := r.commitFile("feature.txt", []byte("feat\n"), 0o644, "feat")
		r.mustGit("checkout", "--quiet", "main")
		base := r.commitFile("other.txt", []byte("base advance\n"), 0o644, "base advance")
		// Merge reviewedHead into base (swapped parents: first parent is base, not reviewedHead).
		r.mustGit("merge", "--quiet", "--no-ff", "-m", "reversed merge", reviewedHead)
		head := r.head()

		got := IsCleanRefresh(context.Background(), r.dir, reviewedBase, reviewedHead, base, head)
		if got.Approved || !strings.Contains(got.Reason, "first parent") {
			t.Fatalf("expected first-parent refusal, got %+v", got)
		}
	})

	t.Run("invalid SHA inputs refused", func(t *testing.T) {
		r := newTestRepo(t)
		valid := strings.Repeat("a", 40)
		cases := []struct {
			name                             string
			reviewedBase, reviewedHead, b, h string
		}{
			{"uppercase", strings.Repeat("A", 40), valid, valid, valid},
			{"short", "abcd1234", valid, valid, valid},
			{"empty reviewedHead", valid, "", valid, valid},
			{"non-hex base", valid, valid, strings.Repeat("z", 40), valid},
			{"bad head", valid, valid, valid, "HEAD"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				got := IsCleanRefresh(context.Background(), r.dir, tc.reviewedBase, tc.reviewedHead, tc.b, tc.h)
				if got.Approved || got.Reason == "" {
					t.Errorf("expected refusal with reason, got %+v", got)
				}
			})
		}
	})

	t.Run("empty reviewed diff refused", func(t *testing.T) {
		r := newTestRepo(t)
		reviewedBase := r.commitFile("base.txt", []byte("init\n"), 0o644, "init")
		r.mustGit("checkout", "--quiet", "-b", "feature", reviewedBase)
		reviewedHead := r.commitFile("temp.txt", []byte("x\n"), 0o644, "add temp")
		r.mustGit("rm", "--quiet", "temp.txt")
		r.mustGit("commit", "--quiet", "-m", "remove temp")
		reviewedHead = r.head()

		r.mustGit("checkout", "--quiet", "main")
		base := r.commitFile("other.txt", []byte("other\n"), 0o644, "base advance")

		r.mustGit("checkout", "--quiet", "feature")
		r.mustGit("merge", "--quiet", "--no-ff", "-m", "merge base", base)
		head := r.head()

		got := IsCleanRefresh(context.Background(), r.dir, reviewedBase, reviewedHead, base, head)
		if got.Approved || !strings.Contains(got.Reason, "empty") {
			t.Fatalf("expected empty diff-tree refusal, got %+v", got)
		}
	})
}

func TestHasExternalChangeRequest(t *testing.T) {
	const bot = "my-reviewer[bot]"
	cases := []struct {
		name     string
		identity string
		reviews  []ReviewInfo
		wantVeto bool
		wantSub  string
	}{
		{
			name:     "empty reviews",
			identity: bot,
			wantVeto: false,
		},
		{
			name:     "empty reviewer identity fails closed",
			identity: " ",
			reviews:  []ReviewInfo{{ID: 1, Author: bot, State: "APPROVED", SubmittedAt: "2026-01-01T10:00:00Z"}},
			wantVeto: true,
			wantSub:  "empty",
		},
		{
			name:     "own reviews ignored",
			identity: bot,
			reviews: []ReviewInfo{
				{ID: 1, Author: "MY-REVIEWER[BOT]", State: "CHANGES_REQUESTED", SubmittedAt: "2026-01-01T10:00:00Z"},
				{ID: 2, Author: bot, State: "DISMISSED", SubmittedAt: "2026-01-01T11:00:00Z"},
			},
			wantVeto: false,
		},
		{
			name:     "external active change request",
			identity: bot,
			reviews: []ReviewInfo{
				{ID: 10, Author: "alice", State: "CHANGES_REQUESTED", SubmittedAt: "2026-01-01T10:00:00Z"},
			},
			wantVeto: true,
			wantSub:  "CHANGES_REQUESTED",
		},
		{
			name:     "external stale change request followed by comment",
			identity: bot,
			reviews: []ReviewInfo{
				{ID: 10, Author: "alice", State: "CHANGES_REQUESTED", SubmittedAt: "2026-01-01T10:00:00Z"},
				{ID: 11, Author: "alice", State: "COMMENTED", SubmittedAt: "2026-01-02T10:00:00Z"},
			},
			wantVeto: true,
			wantSub:  "CHANGES_REQUESTED",
		},
		{
			name:     "external dismissed review vetoes even after approval",
			identity: bot,
			reviews: []ReviewInfo{
				{ID: 10, Author: "alice", State: "DISMISSED", SubmittedAt: "2026-01-01T10:00:00Z"},
				{ID: 11, Author: "alice", State: "APPROVED", SubmittedAt: "2026-01-02T10:00:00Z"},
			},
			wantVeto: true,
			wantSub:  "DISMISSED",
		},
		{
			name:     "superseded external change request with timezone offsets",
			identity: bot,
			reviews: []ReviewInfo{
				// 12:00+02:00 == 10:00Z (earlier than 10:01Z despite larger hour number).
				{ID: 99, Author: "alice", State: "CHANGES_REQUESTED", SubmittedAt: "2026-01-01T12:00:00+02:00"},
				{ID: 10, Author: "ALICE", State: "APPROVED", SubmittedAt: "2026-01-01T10:01:00Z"},
			},
			wantVeto: false,
		},
		{
			name:     "same instant broken by id favoring change request",
			identity: bot,
			reviews: []ReviewInfo{
				{ID: 10, Author: "alice", State: "APPROVED", SubmittedAt: "2026-01-01T10:00:00Z"},
				{ID: 20, Author: "alice", State: "CHANGES_REQUESTED", SubmittedAt: "2026-01-01T12:00:00+02:00"},
			},
			wantVeto: true,
			wantSub:  "CHANGES_REQUESTED",
		},
		{
			name:     "same instant broken by id favoring approval",
			identity: bot,
			reviews: []ReviewInfo{
				{ID: 10, Author: "alice", State: "CHANGES_REQUESTED", SubmittedAt: "2026-01-01T10:00:00Z"},
				{ID: 20, Author: "alice", State: "APPROVED", SubmittedAt: "2026-01-01T12:00:00+02:00"},
			},
			wantVeto: false,
		},
		{
			name:     "unorderable equal timestamp and equal id fails closed",
			identity: bot,
			reviews: []ReviewInfo{
				{ID: 10, Author: "alice", State: "APPROVED", SubmittedAt: "2026-01-01T10:00:00Z"},
				{ID: 10, Author: "alice", State: "CHANGES_REQUESTED", SubmittedAt: "2026-01-01T12:00:00+02:00"},
			},
			wantVeto: true,
			wantSub:  "unorderable",
		},
		{
			name:     "duplicate id with conflicting timestamps fails closed",
			identity: bot,
			reviews: []ReviewInfo{
				{ID: 10, Author: "alice", State: "CHANGES_REQUESTED", SubmittedAt: "2026-01-01T10:00:00Z"},
				{ID: 20, Author: "alice", State: "APPROVED", SubmittedAt: "2026-01-01T12:00:00Z"},
				{ID: 10, Author: "alice", State: "APPROVED", SubmittedAt: "2026-01-01T11:00:00Z"},
			},
			wantVeto: true,
			wantSub:  "duplicate",
		},
		{
			name:     "naive timestamp fails closed",
			identity: bot,
			reviews: []ReviewInfo{
				{ID: 10, Author: "alice", State: "APPROVED", SubmittedAt: "2026-01-01T10:00:00"},
			},
			wantVeto: true,
			wantSub:  "timezone",
		},
		{
			name:     "missing timestamp fails closed",
			identity: bot,
			reviews: []ReviewInfo{
				{ID: 10, Author: "alice", State: "APPROVED", SubmittedAt: ""},
			},
			wantVeto: true,
			wantSub:  "missing",
		},
		{
			name:     "invalid timestamp fails closed",
			identity: bot,
			reviews: []ReviewInfo{
				{ID: 10, Author: "alice", State: "APPROVED", SubmittedAt: "2026-01-01T10:00:00+25:00"},
			},
			wantVeto: true,
			wantSub:  "RFC3339",
		},
		{
			name:     "non-positive id fails closed",
			identity: bot,
			reviews: []ReviewInfo{
				{ID: 0, Author: "alice", State: "APPROVED", SubmittedAt: "2026-01-01T10:00:00Z"},
			},
			wantVeto: true,
			wantSub:  "non-positive",
		},
		{
			name:     "empty author fails closed",
			identity: bot,
			reviews: []ReviewInfo{
				{ID: 10, Author: "", State: "APPROVED", SubmittedAt: "2026-01-01T10:00:00Z"},
			},
			wantVeto: true,
			wantSub:  "empty author",
		},
		{
			name:     "unknown state fails closed",
			identity: bot,
			reviews: []ReviewInfo{
				{ID: 10, Author: "alice", State: "UNKNOWN", SubmittedAt: "2026-01-01T10:00:00Z"},
			},
			wantVeto: true,
			wantSub:  "unknown state",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotVeto, gotReason := HasExternalChangeRequest(tc.reviews, tc.identity)
			if gotVeto != tc.wantVeto {
				t.Fatalf("vetoed = %v (reason=%q), want %v", gotVeto, gotReason, tc.wantVeto)
			}
			if tc.wantVeto {
				if gotReason == "" {
					t.Error("expected non-empty veto reason")
				}
				if tc.wantSub != "" && !strings.Contains(gotReason, tc.wantSub) {
					t.Errorf("reason %q does not contain %q", gotReason, tc.wantSub)
				}
			}
		})
	}
}

func TestCheckRefreshEligibility(t *testing.T) {
	const (
		bot          = "my-reviewer[bot]"
		reviewedBase = "1111111111111111111111111111111111111111"
		reviewedHead = "2222222222222222222222222222222222222222"
	)

	cases := []struct {
		name         string
		req          EligibilityRequest
		wantApproved bool
		wantReviewID string
		wantSub      string
	}{
		{
			name: "eligible unedited approval",
			req: EligibilityRequest{
				ReviewerIdentity: bot,
				ReviewedBase:     reviewedBase,
				ReviewedHead:     reviewedHead,
				Reviews: []ReviewInfo{
					{ID: 42, Author: bot, State: "APPROVED", SubmittedAt: "2026-01-01T10:00:00Z"},
					{ID: 41, Author: "bob", State: "CHANGES_REQUESTED", SubmittedAt: "2026-01-01T09:00:00Z"},
					{ID: 43, Author: "bob", State: "APPROVED", SubmittedAt: "2026-01-01T11:00:00Z"},
				},
			},
			wantApproved: true,
			wantReviewID: "42",
		},
		{
			name: "own dismissed review declined",
			req: EligibilityRequest{
				ReviewerIdentity: bot,
				ReviewedBase:     reviewedBase,
				ReviewedHead:     reviewedHead,
				Reviews: []ReviewInfo{
					{ID: 10, Author: bot, State: "DISMISSED", SubmittedAt: "2026-01-01T09:00:00Z"},
					{ID: 11, Author: bot, State: "APPROVED", SubmittedAt: "2026-01-01T10:00:00Z"},
				},
			},
			wantApproved: false,
			wantReviewID: "10",
			wantSub:      "DISMISSED",
		},
		{
			name: "own comment-based review declined",
			req: EligibilityRequest{
				ReviewerIdentity: bot,
				ReviewedBase:     reviewedBase,
				ReviewedHead:     reviewedHead,
				Reviews: []ReviewInfo{
					{ID: 12, Author: bot, State: "COMMENTED", SubmittedAt: "2026-01-01T09:00:00Z"},
					{ID: 13, Author: bot, State: "APPROVED", SubmittedAt: "2026-01-01T10:00:00Z"},
				},
			},
			wantApproved: false,
			wantReviewID: "12",
			wantSub:      "comment-based",
		},
		{
			name: "latest decisive own review is changes requested",
			req: EligibilityRequest{
				ReviewerIdentity: bot,
				ReviewedBase:     reviewedBase,
				ReviewedHead:     reviewedHead,
				Reviews: []ReviewInfo{
					{ID: 10, Author: bot, State: "APPROVED", SubmittedAt: "2026-01-01T09:00:00Z"},
					{ID: 11, Author: bot, State: "CHANGES_REQUESTED", SubmittedAt: "2026-01-01T10:00:00Z"},
				},
			},
			wantApproved: false,
			wantReviewID: "11",
			wantSub:      "CHANGES_REQUESTED",
		},
		{
			name: "no decisive own review",
			req: EligibilityRequest{
				ReviewerIdentity: bot,
				ReviewedBase:     reviewedBase,
				ReviewedHead:     reviewedHead,
				Reviews: []ReviewInfo{
					{ID: 20, Author: "alice", State: "APPROVED", SubmittedAt: "2026-01-01T10:00:00Z"},
				},
			},
			wantApproved: false,
			wantSub:      "no decisive review",
		},
		{
			name: "edited approval declined",
			req: EligibilityRequest{
				ReviewerIdentity: bot,
				ReviewedBase:     reviewedBase,
				ReviewedHead:     reviewedHead,
				Reviews: []ReviewInfo{
					{ID: 55, Author: bot, State: "APPROVED", SubmittedAt: "2026-01-01T10:00:00Z", LastEditedAt: "2026-01-01T10:05:00Z"},
				},
			},
			wantApproved: false,
			wantReviewID: "55",
			wantSub:      "edited",
		},
		{
			name: "base branch changed declined",
			req: EligibilityRequest{
				ReviewerIdentity:  bot,
				ReviewedBase:      reviewedBase,
				ReviewedHead:      reviewedHead,
				BaseBranchChanged: true,
				Reviews: []ReviewInfo{
					{ID: 42, Author: bot, State: "APPROVED", SubmittedAt: "2026-01-01T10:00:00Z"},
				},
			},
			wantApproved: false,
			wantSub:      "base branch changed",
		},
		{
			name: "external change request veto declined",
			req: EligibilityRequest{
				ReviewerIdentity: bot,
				ReviewedBase:     reviewedBase,
				ReviewedHead:     reviewedHead,
				Reviews: []ReviewInfo{
					{ID: 42, Author: bot, State: "APPROVED", SubmittedAt: "2026-01-01T10:00:00Z"},
					{ID: 43, Author: "carol", State: "CHANGES_REQUESTED", SubmittedAt: "2026-01-01T09:00:00Z"},
				},
			},
			wantApproved: false,
			wantSub:      "CHANGES_REQUESTED",
		},
		{
			name: "own review naive timestamp declined",
			req: EligibilityRequest{
				ReviewerIdentity: bot,
				ReviewedBase:     reviewedBase,
				ReviewedHead:     reviewedHead,
				Reviews: []ReviewInfo{
					{ID: 42, Author: bot, State: "APPROVED", SubmittedAt: "2026-01-01T10:00:00"},
				},
			},
			wantApproved: false,
			wantReviewID: "42",
			wantSub:      "timezone",
		},
		{
			name: "own review tied timestamp and id declined",
			req: EligibilityRequest{
				ReviewerIdentity: bot,
				ReviewedBase:     reviewedBase,
				ReviewedHead:     reviewedHead,
				Reviews: []ReviewInfo{
					{ID: 42, Author: bot, State: "APPROVED", SubmittedAt: "2026-01-01T10:00:00Z"},
					{ID: 42, Author: bot, State: "APPROVED", SubmittedAt: "2026-01-01T12:00:00+02:00"},
				},
			},
			wantApproved: false,
			wantReviewID: "42",
			wantSub:      "unorderable",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := CheckRefreshEligibility(tc.req)
			if got.Approved != tc.wantApproved {
				t.Fatalf("Approved = %v (reason=%q), want %v", got.Approved, got.Reason, tc.wantApproved)
			}
			if got.Reason == "" {
				t.Error("expected non-empty Reason")
			}
			if got.ReviewedBase != reviewedBase || got.ReviewedHead != reviewedHead {
				t.Errorf("reviewed refs = (%q, %q), want (%q, %q)", got.ReviewedBase, got.ReviewedHead, reviewedBase, reviewedHead)
			}
			if tc.wantReviewID != "" && got.ReviewID != tc.wantReviewID {
				t.Errorf("ReviewID = %q, want %q", got.ReviewID, tc.wantReviewID)
			}
			if tc.wantSub != "" && !strings.Contains(got.Reason, tc.wantSub) {
				t.Errorf("Reason %q does not contain %q", got.Reason, tc.wantSub)
			}
		})
	}
}

func TestThreeReviewTieAllPermutations(t *testing.T) {
	const (
		bot          = "my-reviewer[bot]"
		reviewedBase = "1111111111111111111111111111111111111111"
		reviewedHead = "2222222222222222222222222222222222222222"
	)

	makeTriple := func(author string) []ReviewInfo {
		return []ReviewInfo{
			{ID: 10, Author: author, State: "CHANGES_REQUESTED", SubmittedAt: "2026-01-01T10:00:00Z"},
			{ID: 20, Author: author, State: "APPROVED", SubmittedAt: "2026-01-01T10:00:00Z"},
			{ID: 10, Author: strings.ToUpper(author), State: "APPROVED", SubmittedAt: "2026-01-01T12:00:00+02:00"},
		}
	}

	perms := [][3]int{
		{0, 1, 2},
		{0, 2, 1},
		{1, 0, 2},
		{1, 2, 0},
		{2, 0, 1},
		{2, 1, 0},
	}

	t.Run("external reviewer", func(t *testing.T) {
		base := makeTriple("alice")
		for _, p := range perms {
			reviews := []ReviewInfo{base[p[0]], base[p[1]], base[p[2]]}
			vetoed, reason := HasExternalChangeRequest(reviews, bot)
			if !vetoed || !strings.Contains(reason, "unorderable") {
				t.Errorf("perm %v: got vetoed=%v reason=%q, want vetoed=true containing %q", p, vetoed, reason, "unorderable")
			}
			got := CheckRefreshEligibility(EligibilityRequest{
				ReviewerIdentity: bot,
				ReviewedBase:     reviewedBase,
				ReviewedHead:     reviewedHead,
				Reviews: append([]ReviewInfo{
					{ID: 99, Author: bot, State: "APPROVED", SubmittedAt: "2026-01-01T11:00:00Z"},
				}, reviews...),
			})
			if got.Approved || !strings.Contains(got.Reason, "unorderable") {
				t.Errorf("perm %v eligibility: got %+v, want declined containing %q", p, got, "unorderable")
			}
		}
	})

	t.Run("delegated reviewer", func(t *testing.T) {
		base := makeTriple(bot)
		for _, p := range perms {
			reviews := []ReviewInfo{base[p[0]], base[p[1]], base[p[2]]}
			got := CheckRefreshEligibility(EligibilityRequest{
				ReviewerIdentity: bot,
				ReviewedBase:     reviewedBase,
				ReviewedHead:     reviewedHead,
				Reviews:          reviews,
			})
			if got.Approved || !strings.Contains(got.Reason, "unorderable") {
				t.Errorf("perm %v: got %+v, want declined containing %q", p, got, "unorderable")
			}
		}
	})

	t.Run("delegated reviewer duplicate id conflicting timestamps", func(t *testing.T) {
		reviews := []ReviewInfo{
			{ID: 10, Author: bot, State: "CHANGES_REQUESTED", SubmittedAt: "2026-01-01T10:00:00Z"},
			{ID: 20, Author: bot, State: "APPROVED", SubmittedAt: "2026-01-01T12:00:00Z"},
			{ID: 10, Author: bot, State: "APPROVED", SubmittedAt: "2026-01-01T11:00:00Z"},
		}
		got := CheckRefreshEligibility(EligibilityRequest{
			ReviewerIdentity: bot,
			ReviewedBase:     reviewedBase,
			ReviewedHead:     reviewedHead,
			Reviews:          reviews,
		})
		if got.Approved || !strings.Contains(got.Reason, "duplicate") {
			t.Errorf("got %+v, want declined containing %q", got, "duplicate")
		}
	})
}
