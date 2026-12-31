package forgejo

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mikomiel/review-guard/internal/config"
	"github.com/mikomiel/review-guard/internal/contract"
	"github.com/mikomiel/review-guard/internal/engine"
	"github.com/mikomiel/review-guard/internal/forge"
	"github.com/mikomiel/review-guard/internal/reviewer"
	"github.com/mikomiel/review-guard/internal/snapshot"
	"github.com/mikomiel/review-guard/internal/verdict"
)

func assertRefusal(t *testing.T, err error, want contract.RefusalCode) {
	t.Helper()
	if err == nil {
		t.Fatalf("err = nil, want refusal %s", want)
	}
	ref, ok := errors.AsType[*contract.RefusalError](err)
	if !ok {
		t.Fatalf("err = %T (%v), want *contract.RefusalError(%s)", err, err, want)
	}
	if ref.Code != want {
		t.Fatalf("refusal code = %s, want %s (detail: %s)", ref.Code, want, ref.Detail)
	}
}

func runTestGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	full := append([]string{
		"-C", dir,
		"-c", "user.name=Test Author",
		"-c", "user.email=author@example.test",
		"-c", "commit.gpgsign=false",
	}, args...)
	cmd := exec.Command("git", full...)
	cmd.Env = buildIsolatedGitEnv(os.Environ())
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func writeTestFile(t *testing.T, root, rel, content string) {
	t.Helper()
	full := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatalf("MkdirAll(%s): %v", full, err)
	}
	if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
		t.Fatalf("WriteFile(%s): %v", full, err)
	}
}

type fixtureRepo struct {
	bareRoot     string
	bareDir      string
	workDir      string
	baseSHA      string
	reviewedBase string
	reviewedHead string
	headSHA      string
}

func setupFixtureBareRepo(t *testing.T) fixtureRepo {
	t.Helper()
	tmp := t.TempDir()
	bareRoot := filepath.Join(tmp, "bare-root")
	bareDir := filepath.Join(bareRoot, "example-org", "example-repo.git")
	workDir := filepath.Join(tmp, "work")
	if err := os.MkdirAll(filepath.Dir(bareDir), 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	if err := os.MkdirAll(workDir, 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	runTestGit(t, bareRoot, "init", "--quiet", "--bare", "--initial-branch=main", bareDir)
	runTestGit(t, workDir, "init", "--quiet", "--initial-branch=main")
	runTestGit(t, workDir, "remote", "add", "origin", bareDir)

	// Base commit 1 (reviewedBase).
	writeTestFile(t, workDir, "app.go", "package app\nfunc One() int { return 1 }\n")
	writeTestFile(t, workDir, "private/secret.env", "SYNTHETIC_VAL=base\n")
	runTestGit(t, workDir, "add", "-A")
	runTestGit(t, workDir, "commit", "-q", "-m", "base 1")
	reviewedBase := runTestGit(t, workDir, "rev-parse", "HEAD")

	// Feature branch commit (reviewedHead) modifying public and private files.
	runTestGit(t, workDir, "checkout", "-q", "-b", "feature")
	writeTestFile(t, workDir, "app.go", "package app\nfunc One() int { return 2 }\n")
	writeTestFile(t, workDir, "private/secret.env", "SYNTHETIC_VAL=feature\n")
	writeTestFile(t, workDir, "notes.txt", "public change\n")
	runTestGit(t, workDir, "add", "-A")
	runTestGit(t, workDir, "commit", "-q", "-m", "feature commit")
	reviewedHead := runTestGit(t, workDir, "rev-parse", "HEAD")

	// Advance main cleanly (baseSHA).
	runTestGit(t, workDir, "checkout", "-q", "main")
	writeTestFile(t, workDir, "docs.md", "main advance\n")
	runTestGit(t, workDir, "add", "-A")
	runTestGit(t, workDir, "commit", "-q", "-m", "base 2")
	baseSHA := runTestGit(t, workDir, "rev-parse", "HEAD")

	// Clean merge commit on feature (headSHA).
	runTestGit(t, workDir, "checkout", "-q", "feature")
	runTestGit(t, workDir, "merge", "-q", "--no-ff", "main", "-m", "merge main")
	headSHA := runTestGit(t, workDir, "rev-parse", "HEAD")

	// Push to bare repo (avoiding file:// restrictions in isolated env by setting local push).
	pushCmd := exec.Command("git", "-C", workDir, "push", "-q", "origin", "main", "feature")
	if out, err := pushCmd.CombinedOutput(); err != nil {
		t.Fatalf("git push failed: %v\n%s", err, out)
	}

	return fixtureRepo{
		bareRoot:     bareRoot,
		bareDir:      bareDir,
		workDir:      workDir,
		baseSHA:      baseSHA,
		reviewedBase: reviewedBase,
		reviewedHead: reviewedHead,
		headSHA:      headSHA,
	}
}

func snapshotDirState(t *testing.T, dir string) map[string]string {
	t.Helper()
	state := make(map[string]string)
	if err := filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		state[rel] = info.Mode().String() + ":" + strconv.FormatInt(info.Size(), 10)
		return nil
	}); err != nil {
		t.Fatalf("WalkDir(%s): %v", dir, err)
	}
	return state
}

func TestNewAndTokenLoading(t *testing.T) {
	t.Setenv("TEST_FORGEJO_TOKEN", "val-"+strings.Repeat("a", 12))
	c, err := New(config.ForgejoConfig{
		BaseURL:  "http://127.0.0.1:8080",
		Identity: "my-reviewer",
		TokenEnv: "TEST_FORGEJO_TOKEN",
	})
	if err != nil {
		t.Fatalf("New(token_env) error = %v", err)
	}
	if c.identity != "my-reviewer" {
		t.Fatalf("identity = %q, want my-reviewer", c.identity)
	}

	// Token file tests (0600 private file check on Unix).
	if runtime.GOOS != "windows" {
		tokFile := filepath.Join(t.TempDir(), "token")
		if err := os.WriteFile(tokFile, []byte("file-tok-abcdef123\n"), 0o600); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
		if _, err := New(config.ForgejoConfig{
			BaseURL:   "https://forge.example.test",
			Identity:  "my-reviewer",
			TokenFile: tokFile,
		}); err != nil {
			t.Fatalf("New(token_file 0600) error = %v", err)
		}
		if err := os.Chmod(tokFile, 0o644); err != nil {
			t.Fatalf("Chmod: %v", err)
		}
		if _, err := New(config.ForgejoConfig{
			BaseURL:   "https://forge.example.test",
			Identity:  "my-reviewer",
			TokenFile: tokFile,
		}); err == nil {
			t.Fatalf("expected 0644 token_file to be rejected")
		}
	}

	_, err = New(config.ForgejoConfig{
		BaseURL:  "http://forge.example.test",
		Identity: "my-reviewer",
		TokenEnv: "TEST_FORGEJO_TOKEN",
	})
	assertRefusal(t, err, contract.RefusalConfigInvalid)

	_, err = New(config.ForgejoConfig{
		BaseURL:  "https://forge.example.test",
		Identity: "my-reviewer",
		TokenEnv: "UNSET_FORGEJO_TOKEN_XYZ",
	})
	assertRefusal(t, err, contract.RefusalAppTokenUnavailable)
}

func TestClientAPIOperationsAndReadBack(t *testing.T) {
	const (
		headSHA = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
		baseSHA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	)
	token := "val-" + strings.Repeat("b", 12)

	var (
		mu             sync.Mutex
		postedReviews  []forgejoReview
		readBackMutate func([]forgejoReview) []forgejoReview
		redirectNext   bool
		oversizedNext  bool
		rateLimitNext  bool
		nextID         int64 = 10
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); got != "token "+token {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte("bad token: \x1b[31m" + token + "\x1b[0m"))
			return
		}
		mu.Lock()
		redir := redirectNext
		over := oversizedNext
		rate := rateLimitNext
		redirectNext = false
		oversizedNext = false
		rateLimitNext = false
		mu.Unlock()

		if redir {
			http.Redirect(w, r, "https://other.example.test/evil", http.StatusFound)
			return
		}
		if rate {
			w.Header().Set("X-RateLimit-Remaining", "0")
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if over {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"data":"` + strings.Repeat("a", 128) + `"}`))
			return
		}

		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/user":
			_, _ = w.Write([]byte(`{"login":"my-reviewer"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/repos/example-org/example-repo/pulls/7":
			_, _ = w.Write([]byte(`{"number":7,"user":{"login":"alice"},"base":{"ref":"main","sha":"` + baseSHA + `","repo":{"full_name":"example-org/example-repo"}},"head":{"ref":"feat","sha":"` + headSHA + `","repo":{"full_name":"fork-user/example-repo"}},"state":"open","draft":false,"title":"Test PR","body":"Body","html_url":"https://forge.example.test/pr/7"}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/repos/example-org/example-repo/pulls/7/reviews":
			var req forgejoPostReviewRequest
			if err := json.UnmarshalRead(r.Body, &req); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			mu.Lock()
			id := nextID
			nextID++
			created := forgejoReview{
				ID:          id,
				User:        forgejoUser{Login: "my-reviewer"},
				State:       req.Event,
				Body:        req.Body,
				CommitID:    req.CommitID,
				SubmittedAt: "2026-12-30T12:00:00Z",
				HTMLURL:     "https://forge.example.test/pr/7#review-" + strconv.FormatInt(id, 10),
			}
			postedReviews = append(postedReviews, created)
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
			_ = json.MarshalWrite(w, created)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/repos/example-org/example-repo/pulls/7/reviews":
			mu.Lock()
			snapshot := slices.Clone(postedReviews)
			mut := readBackMutate
			mu.Unlock()
			if mut != nil {
				snapshot = mut(snapshot)
			}
			w.Header().Set("X-Total-Count", strconv.Itoa(len(snapshot)))
			_ = json.MarshalWrite(w, snapshot)
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/repos/example-org/example-repo/issues/7/comments":
			_, _ = w.Write([]byte(`{"id":99,"html_url":"https://forge.example.test/pr/7#comment-99"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/repos/example-org/example-repo/issues/7/comments":
			w.Header().Set("X-Total-Count", "0")
			_, _ = w.Write([]byte(`[]`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)

	t.Setenv("TEST_FORGEJO_API_TOK", token)
	client, err := New(config.ForgejoConfig{
		BaseURL:  srv.URL,
		Identity: "my-reviewer",
		TokenEnv: "TEST_FORGEJO_API_TOK",
	}, WithMaxAPIBodyBytes(64), WithMaxPages(2))
	if err != nil {
		t.Fatalf("New error = %v", err)
	}

	// Oversized JSON response check.
	mu.Lock()
	oversizedNext = true
	mu.Unlock()
	_, err = client.GetIdentity(context.Background())
	assertRefusal(t, err, contract.RefusalForgeError)

	// Raise cap for normal calls.
	client.maxAPIBodyBytes = defaultMaxAPIBodyBytes

	// Identity verification.
	id, err := client.GetIdentity(context.Background())
	if err != nil || id != "my-reviewer" {
		t.Fatalf("GetIdentity = (%q, %v), want (my-reviewer, nil)", id, err)
	}

	// Redirect refusal.
	mu.Lock()
	redirectNext = true
	mu.Unlock()
	_, err = client.GetIdentity(context.Background())
	assertRefusal(t, err, contract.RefusalForgeError)

	// Rate-limit refusal.
	mu.Lock()
	rateLimitNext = true
	mu.Unlock()
	_, err = client.GetIdentity(context.Background())
	assertRefusal(t, err, contract.RefusalForgeRateLimited)

	// Pull request metadata incl. fork detection.
	pr, err := client.GetPullRequest(context.Background(), "example-org/example-repo", 7)
	if err != nil {
		t.Fatalf("GetPullRequest error = %v", err)
	}
	if !pr.IsFork || pr.Author != "alice" || pr.HeadSHA != headSHA {
		t.Fatalf("unexpected PR: %+v", pr)
	}

	// Native APPROVE submission with read-back verification.
	posted, err := client.PostReview(context.Background(), forge.PostReviewRequest{
		Repository:  "example-org/example-repo",
		PullRequest: 7,
		CommitID:    headSHA,
		Event:       "APPROVE",
		Body:        "LGTM",
	})
	if err != nil {
		t.Fatalf("PostReview(APPROVE) error = %v", err)
	}
	if posted.Kind != "review" || posted.Event != "APPROVED" || posted.ID != "10" {
		t.Fatalf("unexpected posted review: %+v", posted)
	}

	// Read-back mismatch refusal: commit_id altered -> RefusalHeadMismatch.
	mu.Lock()
	readBackMutate = func(in []forgejoReview) []forgejoReview {
		out := slices.Clone(in)
		out[len(out)-1].CommitID = baseSHA
		return out
	}
	mu.Unlock()
	_, err = client.PostReview(context.Background(), forge.PostReviewRequest{
		Repository:  "example-org/example-repo",
		PullRequest: 7,
		CommitID:    headSHA,
		Event:       "REQUEST_CHANGES",
		Body:        "Fix bug",
	})
	assertRefusal(t, err, contract.RefusalHeadMismatch)

	// Read-back mismatch refusal: state altered -> RefusalVerdictInconsistent.
	mu.Lock()
	readBackMutate = func(in []forgejoReview) []forgejoReview {
		out := slices.Clone(in)
		out[len(out)-1].State = "COMMENT"
		return out
	}
	mu.Unlock()
	_, err = client.PostReview(context.Background(), forge.PostReviewRequest{
		Repository:  "example-org/example-repo",
		PullRequest: 7,
		CommitID:    headSHA,
		Event:       "APPROVE",
		Body:        "LGTM",
	})
	assertRefusal(t, err, contract.RefusalVerdictInconsistent)

	// Read-back mismatch refusal: author altered -> RefusalAppIdentityMismatch.
	mu.Lock()
	readBackMutate = func(in []forgejoReview) []forgejoReview {
		out := slices.Clone(in)
		out[len(out)-1].User.Login = "someone-else"
		return out
	}
	mu.Unlock()
	_, err = client.PostReview(context.Background(), forge.PostReviewRequest{
		Repository:  "example-org/example-repo",
		PullRequest: 7,
		CommitID:    headSHA,
		Event:       "APPROVE",
		Body:        "LGTM",
	})
	assertRefusal(t, err, contract.RefusalAppIdentityMismatch)

	// Read-back mismatch refusal: review missing from list -> RefusalHistoryUnreadable.
	mu.Lock()
	readBackMutate = func([]forgejoReview) []forgejoReview {
		return nil
	}
	mu.Unlock()
	_, err = client.PostReview(context.Background(), forge.PostReviewRequest{
		Repository:  "example-org/example-repo",
		PullRequest: 7,
		CommitID:    headSHA,
		Event:       "COMMENT",
		Body:        "Note",
	})
	assertRefusal(t, err, contract.RefusalHistoryUnreadable)

	// Read-back clear.
	mu.Lock()
	readBackMutate = nil
	mu.Unlock()

	// Redaction check on 401 containing token + ANSI escapes.
	badClient, err := New(config.ForgejoConfig{
		BaseURL:  srv.URL,
		Identity: "my-reviewer",
		TokenEnv: "TEST_FORGEJO_API_TOK",
	})
	if err != nil {
		t.Fatalf("New(badClient) error = %v", err)
	}
	badClient.token = "wrong-token-value"
	badClient.redactor.add(token)
	_, err = badClient.GetIdentity(context.Background())
	assertRefusal(t, err, contract.RefusalForgeError)
	if strings.Contains(err.Error(), token) || strings.Contains(err.Error(), "\x1b") {
		t.Fatalf("error leaked token or ANSI escape: %q", err.Error())
	}

	// GetReviewEvidence fails closed on Forgejo REST.
	_, err = client.GetReviewEvidence(context.Background(), "node-1")
	assertRefusal(t, err, contract.RefusalForgeError)

	// CompareDiff without local_bare_repo_root fails closed.
	_, err = client.CompareDiff(context.Background(), "example-org/example-repo", baseSHA, headSHA, 0)
	assertRefusal(t, err, contract.RefusalForgeError)
}

func TestListReviewsPaginationCapAndStateNormalization(t *testing.T) {
	token := "val-" + strings.Repeat("c", 12)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		page := r.URL.Query().Get("page")
		switch page {
		case "1":
			_, _ = w.Write([]byte(`[{"id":1,"user":{"login":"alice"},"state":"REQUEST_CHANGES","commit_id":"` + strings.Repeat("a", 40) + `","submitted_at":"2026-12-30T10:00:00Z"},{"id":2,"user":{"login":"bob"},"state":"APPROVED","dismissed":true,"commit_id":"` + strings.Repeat("a", 40) + `","submitted_at":"2026-12-30T11:00:00Z"}]`))
		default:
			_, _ = w.Write([]byte(`[{"id":99,"user":{"login":"carol"},"state":"COMMENT","commit_id":"` + strings.Repeat("a", 40) + `","submitted_at":"2026-12-30T12:00:00Z"}]`))
		}
	}))
	t.Cleanup(srv.Close)

	t.Setenv("TEST_PAGE_TOK", token)
	// Truncated at maxPages=1 with full page (pageSize=2) fails closed.
	capped, err := New(config.ForgejoConfig{
		BaseURL:  srv.URL,
		Identity: "my-reviewer",
		TokenEnv: "TEST_PAGE_TOK",
	}, WithMaxPages(1), WithPageSize(2))
	if err != nil {
		t.Fatalf("New error = %v", err)
	}
	_, err = capped.ListReviews(context.Background(), "example-org/example-repo", 1)
	assertRefusal(t, err, contract.RefusalHistoryUnreadable)

	// Contradictory X-Total-Count on short final page fails closed.
	mismatchSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-Total-Count", "5")
		_, _ = w.Write([]byte(`[{"id":1,"user":{"login":"alice"},"state":"APPROVED","submitted_at":"2026-12-30T10:00:00Z"}]`))
	}))
	t.Cleanup(mismatchSrv.Close)
	mismatchClient, err := New(config.ForgejoConfig{
		BaseURL:  mismatchSrv.URL,
		Identity: "my-reviewer",
		TokenEnv: "TEST_PAGE_TOK",
	}, WithPageSize(5))
	if err != nil {
		t.Fatalf("New error = %v", err)
	}
	_, err = mismatchClient.ListReviews(context.Background(), "example-org/example-repo", 1)
	assertRefusal(t, err, contract.RefusalHistoryUnreadable)

	// Duplicate page stall detection fails closed.
	stallSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`[{"id":1,"user":{"login":"alice"},"state":"REQUEST_CHANGES","commit_id":"` + strings.Repeat("a", 40) + `","submitted_at":"2026-12-30T10:00:00Z"}]`))
	}))
	t.Cleanup(stallSrv.Close)
	stallClient, err := New(config.ForgejoConfig{
		BaseURL:  stallSrv.URL,
		Identity: "my-reviewer",
		TokenEnv: "TEST_PAGE_TOK",
	}, WithMaxPages(3), WithPageSize(1))
	if err != nil {
		t.Fatalf("New error = %v", err)
	}
	_, err = stallClient.ListReviews(context.Background(), "example-org/example-repo", 1)
	assertRefusal(t, err, contract.RefusalHistoryUnreadable)

	// State normalization check (REQUEST_CHANGES -> CHANGES_REQUESTED, dismissed -> DISMISSED, COMMENT -> COMMENTED).
	normSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("page") == "1" {
			w.Header().Set("X-Total-Count", "3")
			_, _ = w.Write([]byte(`[
				{"id":1,"user":{"login":"alice"},"state":"REQUEST_CHANGES","submitted_at":"2026-12-30T10:00:00Z"},
				{"id":2,"user":{"login":"bob"},"state":"APPROVED","dismissed":true,"submitted_at":"2026-12-30T11:00:00Z"},
				{"id":3,"user":{"login":"carol"},"state":"COMMENT","submitted_at":"2026-12-30T12:00:00Z"}
			]`))
			return
		}
		_, _ = w.Write([]byte(`[]`))
	}))
	t.Cleanup(normSrv.Close)
	normClient, err := New(config.ForgejoConfig{
		BaseURL:  normSrv.URL,
		Identity: "my-reviewer",
		TokenEnv: "TEST_PAGE_TOK",
	})
	if err != nil {
		t.Fatalf("New error = %v", err)
	}
	reviews, err := normClient.ListReviews(context.Background(), "example-org/example-repo", 1)
	if err != nil {
		t.Fatalf("ListReviews error = %v", err)
	}
	wantStates := []string{"CHANGES_REQUESTED", "DISMISSED", "COMMENTED"}
	gotStates := []string{reviews[0].State, reviews[1].State, reviews[2].State}
	if !slices.Equal(gotStates, wantStates) {
		t.Fatalf("normalized states = %v, want %v", gotStates, wantStates)
	}

	// Empty page 2 with X-Total-Count mismatch (both echoed and omitted on page 2)
	// must fail closed for reviews, issue comments, and review comments.
	for _, echoPage2Header := range []bool{true, false} {
		label := "page2_omits_header"
		if echoPage2Header {
			label = "page2_echoes_header"
		}
		t.Run("empty_page_total_count_mismatch_"+label, func(t *testing.T) {
			truncSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				page := r.URL.Query().Get("page")
				if page == "1" {
					w.Header().Set("X-Total-Count", "2")
					if strings.HasSuffix(r.URL.Path, "/reviews") {
						_, _ = w.Write([]byte(`[{"id":1,"user":{"login":"alice"},"state":"APPROVED","submitted_at":"2026-12-30T10:00:00Z"}]`))
						return
					}
					_, _ = w.Write([]byte(`[{"id":1,"user":{"login":"alice"},"body":"hi","created_at":"2026-12-30T10:00:00Z"}]`))
					return
				}
				if echoPage2Header {
					w.Header().Set("X-Total-Count", "2")
				}
				_, _ = w.Write([]byte(`[]`))
			}))
			t.Cleanup(truncSrv.Close)

			tc, err := New(config.ForgejoConfig{
				BaseURL:  truncSrv.URL,
				Identity: "my-reviewer",
				TokenEnv: "TEST_PAGE_TOK",
			}, WithPageSize(1), WithMaxPages(3))
			if err != nil {
				t.Fatalf("New error = %v", err)
			}
			_, err = tc.ListReviews(context.Background(), "example-org/example-repo", 1)
			assertRefusal(t, err, contract.RefusalHistoryUnreadable)
			_, err = tc.ListIssueComments(context.Background(), "example-org/example-repo", 1)
			assertRefusal(t, err, contract.RefusalHistoryUnreadable)
			_, err = tc.listComments(context.Background(), "/repos/example-org/example-repo/pulls/1/reviews/1/comments", "review 1 comment history")
			assertRefusal(t, err, contract.RefusalHistoryUnreadable)
		})
	}
}

func TestLocalBareRepoSnapshotPrivacyZeroMutationAndCleanRefresh(t *testing.T) {
	fix := setupFixtureBareRepo(t)
	beforeState := snapshotDirState(t, fix.bareDir)

	t.Setenv("TEST_LOCAL_FORGEJO_TOK", "local-forgejo-tok-123456")
	client, err := New(config.ForgejoConfig{
		BaseURL:           "https://forge.example.test",
		Identity:          "my-reviewer",
		TokenEnv:          "TEST_LOCAL_FORGEJO_TOK",
		LocalBareRepoRoot: fix.bareRoot,
		PrivatePathGlobs:  []string{"private/**", "*.env"},
	})
	if err != nil {
		t.Fatalf("New error = %v", err)
	}

	// Materialize snapshot and verify private files are excluded BEFORE diffing,
	// classifying, or exposing the repository tree.
	snap, err := client.MaterializeSnapshot(context.Background(), SnapshotOptions{
		Repository:  "example-org/example-repo",
		BaseSHA:     fix.baseSHA,
		HeadSHA:     fix.headSHA,
		TempBaseDir: t.TempDir(),
	})
	if err != nil {
		t.Fatalf("MaterializeSnapshot error = %v", err)
	}
	t.Cleanup(func() {
		if err := snap.Cleanup(); err != nil {
			t.Errorf("Cleanup: %v", err)
		}
	})

	if slices.Contains(snap.FilteredChangedPaths, "private/secret.env") {
		t.Fatalf("private file leaked into FilteredChangedPaths: %v", snap.FilteredChangedPaths)
	}
	if !slices.Equal(snap.FilteredChangedPaths, []string{"app.go", "notes.txt"}) {
		t.Fatalf("FilteredChangedPaths = %v, want [app.go notes.txt]", snap.FilteredChangedPaths)
	}
	diffStr := string(snap.Compare.Diff)
	if strings.Contains(diffStr, "SYNTHETIC_VAL") || strings.Contains(diffStr, "private/secret.env") {
		t.Fatalf("private content leaked into filtered diff:\n%s", diffStr)
	}
	if !strings.Contains(diffStr, "app.go") || !strings.Contains(diffStr, "notes.txt") {
		t.Fatalf("expected public files in diff:\n%s", diffStr)
	}
	if _, err := os.Stat(filepath.Join(snap.RepositoryDir, "private", "secret.env")); !os.IsNotExist(err) {
		t.Fatalf("private file materialized into snapshot tree, err = %v", err)
	}
	appBytes, err := os.ReadFile(filepath.Join(snap.RepositoryDir, "app.go"))
	if err != nil || !strings.Contains(string(appBytes), "return 2") {
		t.Fatalf("app.go unexpected: data=%q err=%v", appBytes, err)
	}

	// Subtree ref syntax must be refused so private_path_globs cannot be bypassed.
	var subtreeBuf bytes.Buffer
	_, err = client.DownloadTarball(context.Background(), "example-org/example-repo", fix.headSHA+":private", 1<<20, &subtreeBuf)
	assertRefusal(t, err, contract.RefusalRefInvalid)

	// Valid 40-hex tree OID pointing directly at private/ must also be refused.
	privateTreeOID := runTestGit(t, fix.bareDir, "rev-parse", fix.headSHA+":private")
	var treeOIDBuf bytes.Buffer
	_, err = client.DownloadTarball(context.Background(), "example-org/example-repo", privateTreeOID, 1<<20, &treeOIDBuf)
	assertRefusal(t, err, contract.RefusalRefInvalid)
	if treeOIDBuf.Len() != 0 {
		t.Fatalf("tree OID tarball wrote %d bytes, want 0", treeOIDBuf.Len())
	}
	_, err = client.MaterializeSnapshot(context.Background(), SnapshotOptions{
		Repository:  "example-org/example-repo",
		BaseSHA:     fix.baseSHA,
		HeadSHA:     privateTreeOID,
		TempBaseDir: t.TempDir(),
	})
	assertRefusal(t, err, contract.RefusalRefInvalid)

	// DownloadTarball from local bare repo also excludes private paths.
	var gzBuf bytes.Buffer
	n, err := client.DownloadTarball(context.Background(), "example-org/example-repo", fix.headSHA, 1<<20, &gzBuf)
	if err != nil || n == 0 {
		t.Fatalf("DownloadTarball = (%d, %v)", n, err)
	}
	gzr, err := gzip.NewReader(&gzBuf)
	if err != nil {
		t.Fatalf("gzip.NewReader: %v", err)
	}
	tr := tar.NewReader(gzr)
	var tarNames []string
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("tr.Next: %v", err)
		}
		tarNames = append(tarNames, hdr.Name)
	}
	if err := gzr.Close(); err != nil {
		t.Fatalf("gzr.Close: %v", err)
	}
	if !slices.Contains(tarNames, localTarWrapperDir+"/") {
		t.Fatalf("tarball missing wrapper directory %q: %v", localTarWrapperDir+"/", tarNames)
	}
	if !slices.Contains(tarNames, localTarWrapperDir+"/app.go") {
		t.Fatalf("tarball missing wrapped app.go entry: %v", tarNames)
	}
	if slices.Contains(tarNames, "private/secret.env") || slices.Contains(tarNames, localTarWrapperDir+"/private/secret.env") {
		t.Fatalf("private file leaked into local tarball: %v", tarNames)
	}

	// Clean refresh proof succeeds for clean merge with verified evidence,
	// matching commit_id, and recorded base/head markers.
	standingBody := verdict.FrameReviewBody(verdict.FrameOptions{
		Base:    fix.reviewedBase,
		Head:    fix.reviewedHead,
		Verdict: &contract.Verdict{Verdict: contract.VerdictApprove},
	})
	cleanRes, err := client.CheckCleanRefresh(context.Background(), CleanRefreshRequest{
		Repository:       "example-org/example-repo",
		ReviewedBase:     fix.reviewedBase,
		ReviewedHead:     fix.reviewedHead,
		BaseSHA:          fix.baseSHA,
		HeadSHA:          fix.headSHA,
		EvidenceVerified: true,
		Reviews: []forge.ReviewRecord{
			{
				ID:          5,
				Author:      "my-reviewer",
				State:       "APPROVED",
				SubmittedAt: "2026-12-30T10:00:00Z",
				CommitID:    fix.reviewedHead,
				Body:        standingBody,
			},
		},
	})
	if err != nil {
		t.Fatalf("CheckCleanRefresh error = %v", err)
	}
	if !cleanRes.Approved {
		t.Fatalf("expected clean refresh Approved=true, got false: %s", cleanRes.Reason)
	}

	// Missing evidence verification declines cleanly.
	unverifiedRes, err := client.CheckCleanRefresh(context.Background(), CleanRefreshRequest{
		Repository:       "example-org/example-repo",
		ReviewedBase:     fix.reviewedBase,
		ReviewedHead:     fix.reviewedHead,
		BaseSHA:          fix.baseSHA,
		HeadSHA:          fix.headSHA,
		EvidenceVerified: false,
		Reviews: []forge.ReviewRecord{
			{
				ID:          5,
				Author:      "my-reviewer",
				State:       "APPROVED",
				SubmittedAt: "2026-12-30T10:00:00Z",
				CommitID:    fix.reviewedHead,
				Body:        standingBody,
			},
		},
	})
	if err != nil {
		t.Fatalf("CheckCleanRefresh(unverified) error = %v", err)
	}
	if unverifiedRes.Approved {
		t.Fatalf("expected clean refresh decline when EvidenceVerified=false")
	}

	// Approval commit_id mismatch declines cleanly.
	wrongCommitRes, err := client.CheckCleanRefresh(context.Background(), CleanRefreshRequest{
		Repository:       "example-org/example-repo",
		ReviewedBase:     fix.reviewedBase,
		ReviewedHead:     fix.reviewedHead,
		BaseSHA:          fix.baseSHA,
		HeadSHA:          fix.headSHA,
		EvidenceVerified: true,
		Reviews: []forge.ReviewRecord{
			{
				ID:          5,
				Author:      "my-reviewer",
				State:       "APPROVED",
				SubmittedAt: "2026-12-30T10:00:00Z",
				CommitID:    fix.reviewedBase,
				Body:        standingBody,
			},
		},
	})
	if err != nil {
		t.Fatalf("CheckCleanRefresh(wrongCommit) error = %v", err)
	}
	if wrongCommitRes.Approved {
		t.Fatalf("expected clean refresh decline when commit_id does not match reviewed head")
	}

	// Missing or mismatched body markers decline cleanly.
	for _, tc := range []struct {
		name string
		body string
	}{
		{name: "missing_markers", body: "plain LGTM"},
		{
			name: "mismatched_base_marker",
			body: verdict.FrameReviewBody(verdict.FrameOptions{
				Base:    fix.baseSHA,
				Head:    fix.reviewedHead,
				Verdict: &contract.Verdict{Verdict: contract.VerdictApprove},
			}),
		},
	} {
		badMarkerRes, err := client.CheckCleanRefresh(context.Background(), CleanRefreshRequest{
			Repository:       "example-org/example-repo",
			ReviewedBase:     fix.reviewedBase,
			ReviewedHead:     fix.reviewedHead,
			BaseSHA:          fix.baseSHA,
			HeadSHA:          fix.headSHA,
			EvidenceVerified: true,
			Reviews: []forge.ReviewRecord{
				{
					ID:          5,
					Author:      "my-reviewer",
					State:       "APPROVED",
					SubmittedAt: "2026-12-30T10:00:00Z",
					CommitID:    fix.reviewedHead,
					Body:        tc.body,
				},
			},
		})
		if err != nil {
			t.Fatalf("CheckCleanRefresh(%s) error = %v", tc.name, err)
		}
		if badMarkerRes.Approved {
			t.Fatalf("expected clean refresh decline for %s", tc.name)
		}
	}

	// Non-delegated change-request veto blocks clean refresh even with verified
	// evidence, matching commit_id, and recorded body markers.
	vetoReviews := []forge.ReviewRecord{
		{
			ID:          5,
			Author:      "my-reviewer",
			State:       "APPROVED",
			SubmittedAt: "2026-12-30T10:00:00Z",
			CommitID:    fix.reviewedHead,
			Body:        standingBody,
		},
		{
			ID:          6,
			Author:      "human-reviewer",
			State:       "CHANGES_REQUESTED",
			SubmittedAt: "2026-12-30T11:00:00Z",
		},
	}
	vetoed, reason := HasExternalChangeRequest(vetoReviews, "my-reviewer")
	if !vetoed || reason == "" {
		t.Fatalf("HasExternalChangeRequest = (%v, %q), want (true, non-empty)", vetoed, reason)
	}
	vetoRes, err := client.CheckCleanRefresh(context.Background(), CleanRefreshRequest{
		Repository:       "example-org/example-repo",
		ReviewedBase:     fix.reviewedBase,
		ReviewedHead:     fix.reviewedHead,
		BaseSHA:          fix.baseSHA,
		HeadSHA:          fix.headSHA,
		EvidenceVerified: true,
		Reviews:          vetoReviews,
	})
	if err != nil {
		t.Fatalf("CheckCleanRefresh(veto) error = %v", err)
	}
	if vetoRes.Approved {
		t.Fatalf("expected clean refresh to be vetoed by external CHANGES_REQUESTED")
	}
	if !strings.Contains(vetoRes.Reason, "CHANGES_REQUESTED") || !strings.Contains(vetoRes.Reason, "human-reviewer") {
		t.Fatalf("expected external change-request veto reason, got %q", vetoRes.Reason)
	}

	// Verify ZERO mutation of the source bare repository.
	afterState := snapshotDirState(t, fix.bareDir)
	if len(beforeState) != len(afterState) {
		t.Fatalf("bare repo file count changed: before=%d after=%d", len(beforeState), len(afterState))
	}
	for k, v := range beforeState {
		if afterState[k] != v {
			t.Fatalf("bare repo entry %q changed: before=%q after=%q", k, v, afterState[k])
		}
	}

	// Non-ancestor compare (baseSHA advanced past reviewedHead's merge base) fails closed.
	_, err = client.CompareDiff(context.Background(), "example-org/example-repo", fix.baseSHA, fix.reviewedHead, 0)
	assertRefusal(t, err, contract.RefusalBaseMismatch)
	if !errors.Is(err, forge.ErrCompareNotAncestor) {
		t.Fatalf("expected ErrCompareNotAncestor wrap, got %v", err)
	}

	// Non-bare checkout must be refused.
	nonBareRoot := filepath.Join(t.TempDir(), "nonbare")
	nonBareDest := filepath.Join(nonBareRoot, "example-org", "example-repo.git")
	if err := os.MkdirAll(nonBareDest, 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	runTestGit(t, nonBareDest, "init", "--quiet")
	nonBareClient, err := New(config.ForgejoConfig{
		BaseURL:           "https://forge.example.test",
		Identity:          "my-reviewer",
		TokenEnv:          "TEST_LOCAL_FORGEJO_TOK",
		LocalBareRepoRoot: nonBareRoot,
	})
	if err != nil {
		t.Fatalf("New(nonBare) error = %v", err)
	}
	_, err = nonBareClient.CompareDiff(context.Background(), "example-org/example-repo", fix.baseSHA, fix.headSHA, 0)
	assertRefusal(t, err, contract.RefusalConfigInvalid)
}

// TestLocalReader needs no configuration, token, or forge.
func TestLocalReader(t *testing.T) {
	t.Parallel()
	fixture := setupFixtureBareRepo(t)
	const repo = "example-org/example-repo"
	for _, tc := range []struct {
		globs       []string
		wantPrivate bool
	}{{nil, true}, {[]string{"private/**"}, false}} {
		r, err := NewLocalReader(fixture.bareRoot, tc.globs)
		if err != nil {
			t.Fatal(err)
		}
		if r.c.httpClient != nil || r.c.token != "" || r.c.baseURL != nil {
			t.Error("the local reader has forge access")
		}
		res, err := r.CompareDiff(t.Context(), repo, fixture.reviewedBase, fixture.reviewedHead, 0)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Contains(res.ChangedPaths, "app.go") || strings.Contains(string(res.Diff), "SYNTHETIC_VAL") != tc.wantPrivate {
			t.Errorf("globs %v: paths = %v, diff:\n%s", tc.globs, res.ChangedPaths, res.Diff)
		}
		var buf bytes.Buffer
		if _, err := r.DownloadTarball(t.Context(), repo, fixture.reviewedHead, 0, &buf); err != nil || buf.Len() == 0 {
			t.Errorf("tarball: %d bytes, err = %v", buf.Len(), err)
		}
	}
	for _, root := range []string{"", "relative", fixture.bareRoot + "/../bare-root"} {
		_, err := NewLocalReader(root, nil)
		assertRefusal(t, err, contract.RefusalArgumentInvalid)
	}
	_, err := NewLocalReader(fixture.bareRoot, []string{" "})
	assertRefusal(t, err, contract.RefusalConfigInvalid)
}

func TestDownloadTarballWithPrivateGlobsWithoutLocalRepoRefused(t *testing.T) {
	t.Setenv("TEST_TAR_REFUSE_TOK", "tok-abcdef123456")
	c, err := New(config.ForgejoConfig{
		BaseURL:          "https://forge.example.test",
		Identity:         "my-reviewer",
		TokenEnv:         "TEST_TAR_REFUSE_TOK",
		PrivatePathGlobs: []string{"private/**"},
	})
	if err != nil {
		t.Fatalf("New error = %v", err)
	}
	var buf bytes.Buffer
	_, err = c.DownloadTarball(context.Background(), "example-org/example-repo", strings.Repeat("a", 40), 1024, &buf)
	assertRefusal(t, err, contract.RefusalConfigInvalid)
}

func TestDownloadTarballRemoteRejectsNonSHARef(t *testing.T) {
	t.Setenv("TEST_TAR_SHA_TOK", "val-"+strings.Repeat("d", 12))
	c, err := New(config.ForgejoConfig{
		BaseURL:  "https://forge.example.test",
		Identity: "my-reviewer",
		TokenEnv: "TEST_TAR_SHA_TOK",
	})
	if err != nil {
		t.Fatalf("New error = %v", err)
	}
	for _, badRef := range []string{"main", "refs/heads/main", "v1.0.0", strings.Repeat("a", 40) + ":private"} {
		var buf bytes.Buffer
		_, err = c.DownloadTarball(context.Background(), "example-org/example-repo", badRef, 1024, &buf)
		assertRefusal(t, err, contract.RefusalRefInvalid)
	}
}

func TestRedactorStripsSecretsAndANSI(t *testing.T) {
	t.Parallel()

	r := newRedactor()
	shortSecret := "s3cr"
	r.add(shortSecret)
	r.add("perm-" + strings.Repeat("p", 12))
	for i := range maxEphemeralSecrets + 5 {
		r.addEphemeral("ephem-" + strconv.Itoa(i) + "-" + strings.Repeat("e", 6))
	}
	raw := "\x1b[31merr\x1b[0m " + shortSecret + " perm-" + strings.Repeat("p", 12) + " token custom" + strings.Repeat("x", 9)
	got := r.sanitize(raw)
	if strings.Contains(got, shortSecret) || strings.Contains(got, "perm-"+strings.Repeat("p", 12)) || strings.Contains(got, "custom"+strings.Repeat("x", 9)) || strings.Contains(got, "\x1b") {
		t.Fatalf("sanitize leaked sensitive data: %q", got)
	}
}

func TestIsValidRepoSegmentAllowsEmbeddedDoubleDots(t *testing.T) {
	t.Parallel()

	owner, name, err := splitRepo("example-org/foo..bar")
	if err != nil || owner != "example-org" || name != "foo..bar" {
		t.Fatalf("splitRepo(foo..bar) = (%q, %q, %v)", owner, name, err)
	}
	if _, _, err := splitRepo("example-org/.."); err == nil {
		t.Fatalf("expected exact '..' segment to be rejected")
	}
	if _, _, err := splitRepo("./repo"); err == nil {
		t.Fatalf("expected exact '.' segment to be rejected")
	}
}

func TestConfigureGitCmd(t *testing.T) {
	t.Parallel()

	cmd := exec.CommandContext(context.Background(), "git", "version")
	configureGitCmd(cmd)
	if cmd.WaitDelay != 3*time.Second {
		t.Fatalf("WaitDelay = %v, want 3s", cmd.WaitDelay)
	}
	if cmd.Cancel == nil {
		t.Fatalf("Cancel = nil, want process killer func")
	}
	if err := cmd.Cancel(); err != nil {
		t.Fatalf("Cancel before Start error = %v, want nil", err)
	}
}

func TestLocalTarballSingleTopLevelDirAndAllPrivateTree(t *testing.T) {
	tmp := t.TempDir()
	bareRoot := filepath.Join(tmp, "bare-root")
	bareDir := filepath.Join(bareRoot, "example-org", "single-dir.git")
	workDir := filepath.Join(tmp, "work")
	if err := os.MkdirAll(filepath.Dir(bareDir), 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	if err := os.MkdirAll(workDir, 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	runTestGit(t, bareRoot, "init", "--quiet", "--bare", "--initial-branch=main", bareDir)
	runTestGit(t, workDir, "init", "--quiet", "--initial-branch=main")
	runTestGit(t, workDir, "remote", "add", "origin", bareDir)

	const wantContent = "package main\nfunc main() {}\n"
	writeTestFile(t, workDir, "src/main.go", wantContent)
	runTestGit(t, workDir, "add", "-A")
	runTestGit(t, workDir, "commit", "-q", "-m", "single top-level dir")
	headSHA := runTestGit(t, workDir, "rev-parse", "HEAD")
	pushCmd := exec.Command("git", "-C", workDir, "push", "-q", "origin", "main")
	if out, err := pushCmd.CombinedOutput(); err != nil {
		t.Fatalf("git push failed: %v\n%s", err, out)
	}

	t.Setenv("TEST_WRAP_TOK", "wrap-tok-placeholder")

	t.Run("preserves_single_top_level_src_dir", func(t *testing.T) {
		client, err := New(config.ForgejoConfig{
			BaseURL:           "https://forge.example.test",
			Identity:          "my-reviewer",
			TokenEnv:          "TEST_WRAP_TOK",
			LocalBareRepoRoot: bareRoot,
		})
		if err != nil {
			t.Fatalf("New error = %v", err)
		}
		var gzBuf bytes.Buffer
		if _, err := client.DownloadTarball(context.Background(), "example-org/single-dir", headSHA, 1<<20, &gzBuf); err != nil {
			t.Fatalf("DownloadTarball error = %v", err)
		}
		snap, err := snapshot.Build(context.Background(), snapshot.BuildOptions{
			Repository:   "example-org/single-dir",
			PullRequest:  1,
			TarballBytes: gzBuf.Bytes(),
			TempBaseDir:  t.TempDir(),
		})
		if err != nil {
			t.Fatalf("snapshot.Build error = %v", err)
		}
		t.Cleanup(func() { _ = snap.Cleanup() })

		gotBytes, err := os.ReadFile(filepath.Join(snap.RepositoryDir, "src", "main.go"))
		if err != nil {
			t.Fatalf("expected repository/src/main.go to exist: %v", err)
		}
		if string(gotBytes) != wantContent {
			t.Fatalf("repository/src/main.go = %q, want %q", gotBytes, wantContent)
		}
		if _, err := os.Stat(filepath.Join(snap.RepositoryDir, "main.go")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("repository/main.go should not exist (src/ must not be stripped), err = %v", err)
		}
	})

	t.Run("all_private_tree_extracts_empty_repo_dir", func(t *testing.T) {
		client, err := New(config.ForgejoConfig{
			BaseURL:           "https://forge.example.test",
			Identity:          "my-reviewer",
			TokenEnv:          "TEST_WRAP_TOK",
			LocalBareRepoRoot: bareRoot,
			PrivatePathGlobs:  []string{"src/**"},
		})
		if err != nil {
			t.Fatalf("New error = %v", err)
		}
		var gzBuf bytes.Buffer
		if _, err := client.DownloadTarball(context.Background(), "example-org/single-dir", headSHA, 1<<20, &gzBuf); err != nil {
			t.Fatalf("DownloadTarball error = %v", err)
		}
		snap, err := snapshot.Build(context.Background(), snapshot.BuildOptions{
			Repository:   "example-org/single-dir",
			PullRequest:  2,
			TarballBytes: gzBuf.Bytes(),
			TempBaseDir:  t.TempDir(),
		})
		if err != nil {
			t.Fatalf("snapshot.Build error = %v", err)
		}
		t.Cleanup(func() { _ = snap.Cleanup() })

		entries, err := os.ReadDir(snap.RepositoryDir)
		if err != nil {
			t.Fatalf("ReadDir(repository): %v", err)
		}
		if len(entries) != 0 {
			t.Fatalf("expected empty repository dir for all-private tree, got %d entries", len(entries))
		}
	})
}

func TestCompareDiffFileDirCollisionAndMetacharExclusion(t *testing.T) {
	tmp := t.TempDir()
	bareRoot := filepath.Join(tmp, "bare-root")
	bareDir := filepath.Join(bareRoot, "example-org", "collision.git")
	workDir := filepath.Join(tmp, "work")
	if err := os.MkdirAll(filepath.Dir(bareDir), 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	if err := os.MkdirAll(workDir, 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	runTestGit(t, bareRoot, "init", "--quiet", "--bare", "--initial-branch=main", bareDir)
	runTestGit(t, workDir, "init", "--quiet", "--initial-branch=main")
	runTestGit(t, workDir, "remote", "add", "origin", bareDir)

	// Commit 1: directories containing private and public children (incl. glob metachars).
	writeTestFile(t, workDir, "config/secret.env", "PRIVATE_MARKER=1\n")
	writeTestFile(t, workDir, "config/sub/secret.env", "PRIVATE_MARKER=1\n")
	writeTestFile(t, workDir, "config/public.txt", "public-dir-content\n")
	writeTestFile(t, workDir, "cfg[1]/secret.env", "PRIVATE_MARKER=1\n")
	writeTestFile(t, workDir, "cfg[1]/public.txt", "public-meta-content\n")
	runTestGit(t, workDir, "add", "-A")
	runTestGit(t, workDir, "commit", "-q", "-m", "dirs")
	shaDirs := runTestGit(t, workDir, "rev-parse", "HEAD")

	// Commit 2: replace directories with regular files of the same name.
	if err := os.RemoveAll(filepath.Join(workDir, "config")); err != nil {
		t.Fatalf("RemoveAll config: %v", err)
	}
	if err := os.RemoveAll(filepath.Join(workDir, "cfg[1]")); err != nil {
		t.Fatalf("RemoveAll cfg[1]: %v", err)
	}
	writeTestFile(t, workDir, "config", "public-file-config\n")
	writeTestFile(t, workDir, "cfg[1]", "public-file-meta\n")
	runTestGit(t, workDir, "add", "-A")
	runTestGit(t, workDir, "commit", "-q", "-m", "files")
	shaFiles := runTestGit(t, workDir, "rev-parse", "HEAD")

	// Commit 3: replace regular files back with directories (reverse transition).
	if err := os.Remove(filepath.Join(workDir, "config")); err != nil {
		t.Fatalf("Remove config: %v", err)
	}
	if err := os.Remove(filepath.Join(workDir, "cfg[1]")); err != nil {
		t.Fatalf("Remove cfg[1]: %v", err)
	}
	writeTestFile(t, workDir, "config/secret.env", "PRIVATE_MARKER=1\n")
	writeTestFile(t, workDir, "config/sub/secret.env", "PRIVATE_MARKER=1\n")
	writeTestFile(t, workDir, "config/public.txt", "public-dir-v2\n")
	writeTestFile(t, workDir, "cfg[1]/secret.env", "PRIVATE_MARKER=1\n")
	writeTestFile(t, workDir, "cfg[1]/public.txt", "public-meta-v2\n")
	runTestGit(t, workDir, "add", "-A")
	runTestGit(t, workDir, "commit", "-q", "-m", "dirs again")
	shaDirs2 := runTestGit(t, workDir, "rev-parse", "HEAD")

	pushCmd := exec.Command("git", "-C", workDir, "push", "-q", "origin", "main")
	if out, err := pushCmd.CombinedOutput(); err != nil {
		t.Fatalf("git push failed: %v\n%s", err, out)
	}

	t.Setenv("TEST_COLLIDE_TOK", "collide-tok-placeholder")
	client, err := New(config.ForgejoConfig{
		BaseURL:           "https://forge.example.test",
		Identity:          "my-reviewer",
		TokenEnv:          "TEST_COLLIDE_TOK",
		LocalBareRepoRoot: bareRoot,
		PrivatePathGlobs:  []string{"**/*.env"},
	})
	if err != nil {
		t.Fatalf("New error = %v", err)
	}

	for _, tc := range []struct {
		name string
		base string
		head string
		want int
	}{
		{name: "dir_to_file", base: shaDirs, head: shaFiles, want: 1},
		{name: "file_to_dir", base: shaFiles, head: shaDirs2, want: 1},
		{name: "multi_commit_ahead_count", base: shaDirs, head: shaDirs2, want: 2},
		{name: "identical_zero_count", base: shaDirs, head: shaDirs, want: 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res, err := client.CompareDiff(context.Background(), "example-org/collision", tc.base, tc.head, 0)
			if err != nil {
				t.Fatalf("CompareDiff error = %v", err)
			}
			if res.AheadBy != tc.want || res.TotalCommits != tc.want {
				t.Fatalf("counts = (AheadBy=%d TotalCommits=%d), want %d", res.AheadBy, res.TotalCommits, tc.want)
			}
			diffStr := string(res.Diff)
			if strings.Contains(diffStr, "PRIVATE_MARKER") || strings.Contains(diffStr, "secret.env") {
				t.Fatalf("private path/content leaked into diff:\n%s", diffStr)
			}
			if tc.name == "dir_to_file" || tc.name == "file_to_dir" {
				for _, wantHeader := range []string{
					"diff --git a/config b/config\n",
					"diff --git a/config/public.txt b/config/public.txt\n",
					"diff --git a/cfg[1] b/cfg[1]\n",
					"diff --git a/cfg[1]/public.txt b/cfg[1]/public.txt\n",
				} {
					if cnt := strings.Count(diffStr, wantHeader); cnt != 1 {
						t.Fatalf("diff header %q count = %d, want 1\n%s", wantHeader, cnt, diffStr)
					}
				}
			}
		})
	}
}

func TestCompareMergeBaseErrorsAndGetPullRequestForkDetection(t *testing.T) {
	// Orphan commits -> RefusalBaseMismatch wrapping ErrCompareNotAncestor.
	tmp := t.TempDir()
	bareRoot := filepath.Join(tmp, "bare-root")
	bareDir := filepath.Join(bareRoot, "example-org", "orphan.git")
	workDir := filepath.Join(tmp, "work")
	if err := os.MkdirAll(filepath.Dir(bareDir), 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	if err := os.MkdirAll(workDir, 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	runTestGit(t, bareRoot, "init", "--quiet", "--bare", "--initial-branch=main", bareDir)
	runTestGit(t, workDir, "init", "--quiet", "--initial-branch=main")
	runTestGit(t, workDir, "remote", "add", "origin", bareDir)
	writeTestFile(t, workDir, "a.txt", "a\n")
	runTestGit(t, workDir, "add", "-A")
	runTestGit(t, workDir, "commit", "-q", "-m", "main root")
	shaMain := runTestGit(t, workDir, "rev-parse", "HEAD")
	runTestGit(t, workDir, "checkout", "-q", "--orphan", "other")
	runTestGit(t, workDir, "rm", "-rfq", ".")
	writeTestFile(t, workDir, "b.txt", "b\n")
	runTestGit(t, workDir, "add", "-A")
	runTestGit(t, workDir, "commit", "-q", "-m", "orphan root")
	shaOrphan := runTestGit(t, workDir, "rev-parse", "HEAD")
	pushCmd := exec.Command("git", "-C", workDir, "push", "-q", "origin", "main", "other")
	if out, err := pushCmd.CombinedOutput(); err != nil {
		t.Fatalf("git push failed: %v\n%s", err, out)
	}

	t.Setenv("TEST_FORK_TOK", "fork-tok-placeholder")
	localClient, err := New(config.ForgejoConfig{
		BaseURL:           "https://forge.example.test",
		Identity:          "my-reviewer",
		TokenEnv:          "TEST_FORK_TOK",
		LocalBareRepoRoot: bareRoot,
	})
	if err != nil {
		t.Fatalf("New error = %v", err)
	}
	_, err = localClient.CompareDiff(context.Background(), "example-org/orphan", shaMain, shaOrphan, 0)
	assertRefusal(t, err, contract.RefusalBaseMismatch)
	if !errors.Is(err, forge.ErrCompareNotAncestor) {
		t.Fatalf("expected ErrCompareNotAncestor on orphan commits, got %v", err)
	}

	// Cancelled context -> RefusalCancelled NOT wrapping ErrCompareNotAncestor
	// (tested through both CompareDiff/resolveBareRepo and compareBareRepo directly).
	cancelledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = localClient.CompareDiff(cancelledCtx, "example-org/orphan", shaMain, shaOrphan, 0)
	assertRefusal(t, err, contract.RefusalCancelled)
	if errors.Is(err, forge.ErrCompareNotAncestor) {
		t.Fatalf("cancelled CompareDiff must not wrap ErrCompareNotAncestor: %v", err)
	}
	_, err = localClient.compareBareRepo(cancelledCtx, bareDir, shaMain, shaOrphan, 0, true)
	assertRefusal(t, err, contract.RefusalCancelled)
	if errors.Is(err, forge.ErrCompareNotAncestor) {
		t.Fatalf("cancelled compareBareRepo must not wrap ErrCompareNotAncestor: %v", err)
	}

	// GetPullRequest strict fork detection.
	const headSHA = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	const baseSHA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	cases := []struct {
		name     string
		body     string
		wantFork bool
	}{
		{
			name:     "nil_base_repo_foreign_head",
			body:     `{"number":1,"user":{"login":"alice"},"base":{"ref":"main","sha":"` + baseSHA + `"},"head":{"ref":"feat","sha":"` + headSHA + `","repo":{"full_name":"other/example-repo"}},"state":"open"}`,
			wantFork: true,
		},
		{
			name:     "mismatched_base_repo",
			body:     `{"number":1,"user":{"login":"alice"},"base":{"ref":"main","sha":"` + baseSHA + `","repo":{"full_name":"wrong/example-repo"}},"head":{"ref":"feat","sha":"` + headSHA + `","repo":{"full_name":"wrong/example-repo"}},"state":"open"}`,
			wantFork: true,
		},
		{
			name:     "matching_base_head_and_requested_repo",
			body:     `{"number":1,"user":{"login":"alice"},"base":{"ref":"main","sha":"` + baseSHA + `","repo":{"full_name":"example-org/example-repo"}},"head":{"ref":"feat","sha":"` + headSHA + `","repo":{"full_name":"example-org/example-repo"}},"state":"open"}`,
			wantFork: false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte(tc.body))
			}))
			t.Cleanup(srv.Close)
			c, err := New(config.ForgejoConfig{
				BaseURL:  srv.URL,
				Identity: "my-reviewer",
				TokenEnv: "TEST_FORK_TOK",
			})
			if err != nil {
				t.Fatalf("New error = %v", err)
			}
			pr, err := c.GetPullRequest(context.Background(), "example-org/example-repo", 1)
			if err != nil {
				t.Fatalf("GetPullRequest error = %v", err)
			}
			if pr.IsFork != tc.wantFork {
				t.Fatalf("IsFork = %v, want %v", pr.IsFork, tc.wantFork)
			}
		})
	}

	// math.MaxInt64 overflow guard in readBounded and remote DownloadTarball.
	if _, err := readBounded(strings.NewReader("ok"), math.MaxInt64); err == nil {
		t.Fatalf("expected readBounded(math.MaxInt64) to fail")
	}
	remoteClient, err := New(config.ForgejoConfig{
		BaseURL:  "https://forge.example.test",
		Identity: "my-reviewer",
		TokenEnv: "TEST_FORK_TOK",
	})
	if err != nil {
		t.Fatalf("New(remoteClient) error = %v", err)
	}
	var out bytes.Buffer
	_, err = remoteClient.DownloadTarball(context.Background(), "example-org/example-repo", headSHA, math.MaxInt64, &out)
	assertRefusal(t, err, contract.RefusalConfigInvalid)
}

func TestPaginationTotalCountConsistency(t *testing.T) {
	t.Setenv("TEST_TOTAL_TOK", "total-tok-placeholder")

	cases := []struct {
		name         string
		page2Header  string
		page2IsShort bool
	}{
		{name: "short_final_page_omits_header", page2Header: "", page2IsShort: true},
		{name: "contradictory_header_4_then_3", page2Header: "3", page2IsShort: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				isRev := strings.HasSuffix(r.URL.Path, "/reviews")
				if r.URL.Query().Get("page") == "1" {
					w.Header().Set("X-Total-Count", "4")
					if isRev {
						_, _ = w.Write([]byte(`[{"id":1,"user":{"login":"a"},"state":"APPROVED","submitted_at":"2026-12-30T10:00:00Z"},{"id":2,"user":{"login":"b"},"state":"APPROVED","submitted_at":"2026-12-30T10:00:00Z"}]`))
						return
					}
					_, _ = w.Write([]byte(`[{"id":1,"user":{"login":"a"},"body":"one"},{"id":2,"user":{"login":"b"},"body":"two"}]`))
					return
				}
				if tc.page2Header != "" {
					w.Header().Set("X-Total-Count", tc.page2Header)
				}
				if isRev {
					_, _ = w.Write([]byte(`[{"id":3,"user":{"login":"c"},"state":"APPROVED","submitted_at":"2026-12-30T10:00:00Z"}]`))
					return
				}
				_, _ = w.Write([]byte(`[{"id":3,"user":{"login":"c"},"body":"three"}]`))
			}))
			t.Cleanup(srv.Close)

			c, err := New(config.ForgejoConfig{
				BaseURL:  srv.URL,
				Identity: "my-reviewer",
				TokenEnv: "TEST_TOTAL_TOK",
			}, WithPageSize(2), WithMaxPages(3))
			if err != nil {
				t.Fatalf("New error = %v", err)
			}
			_, err = c.ListReviews(context.Background(), "example-org/example-repo", 1)
			assertRefusal(t, err, contract.RefusalHistoryUnreadable)
			_, err = c.listComments(context.Background(), "/repos/example-org/example-repo/issues/1/comments", "issue comment history")
			assertRefusal(t, err, contract.RefusalHistoryUnreadable)
		})
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type errReadCloser struct{ err error }

func (e errReadCloser) Read([]byte) (int, error) { return 0, e.err }
func (e errReadCloser) Close() error             { return nil }

type timeoutNetError struct{ msg string }

func (e timeoutNetError) Error() string   { return e.msg }
func (e timeoutNetError) Timeout() bool   { return true }
func (e timeoutNetError) Temporary() bool { return true }

func TestPullRequestValidationHistoryIDsHeaderErrorsAndBodyReadErrors(t *testing.T) {
	t.Setenv("TEST_STRICT_TOK", "strict-tok-placeholder")

	const (
		baseSHA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		headSHA = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	)

	// GetPullRequest rejects empty user.login and mismatched PR number.
	for _, tc := range []struct {
		name string
		body string
	}{
		{
			name: "empty_author_login",
			body: `{"number":7,"user":{"login":"  "},"base":{"ref":"main","sha":"` + baseSHA + `","repo":{"full_name":"example-org/example-repo"}},"head":{"ref":"feat","sha":"` + headSHA + `","repo":{"full_name":"example-org/example-repo"}},"state":"open"}`,
		},
		{
			name: "mismatched_pr_number",
			body: `{"number":8,"user":{"login":"alice"},"base":{"ref":"main","sha":"` + baseSHA + `","repo":{"full_name":"example-org/example-repo"}},"head":{"ref":"feat","sha":"` + headSHA + `","repo":{"full_name":"example-org/example-repo"}},"state":"open"}`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte(tc.body))
			}))
			t.Cleanup(srv.Close)
			c, err := New(config.ForgejoConfig{BaseURL: srv.URL, Identity: "my-reviewer", TokenEnv: "TEST_STRICT_TOK"})
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			_, err = c.GetPullRequest(context.Background(), "example-org/example-repo", 7)
			assertRefusal(t, err, contract.RefusalForgeError)
		})
	}

	// Non-positive IDs and conflicting duplicate IDs fail closed; identical overlaps dedupe.
	t.Run("history_id_validation_and_duplicate_checks", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			p1   string
			p2   string
		}{
			{
				name: "non_positive_id",
				p1:   `[{"id":0,"user":{"login":"alice"},"state":"APPROVED","body":"ok","submitted_at":"2026-12-30T10:00:00Z"}]`,
			},
			{
				name: "conflicting_duplicate_id",
				p1:   `[{"id":1,"user":{"login":"alice"},"state":"APPROVED","body":"ok","submitted_at":"2026-12-30T10:00:00Z"}]`,
				p2:   `[{"id":1,"user":{"login":"alice"},"state":"REQUEST_CHANGES","body":"no","submitted_at":"2026-12-30T10:00:00Z"}]`,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.URL.Query().Get("page") == "1" {
						_, _ = w.Write([]byte(tc.p1))
						return
					}
					if tc.p2 != "" {
						_, _ = w.Write([]byte(tc.p2))
						return
					}
					_, _ = w.Write([]byte(`[]`))
				}))
				t.Cleanup(srv.Close)
				c, err := New(config.ForgejoConfig{BaseURL: srv.URL, Identity: "my-reviewer", TokenEnv: "TEST_STRICT_TOK"}, WithPageSize(1), WithMaxPages(3))
				if err != nil {
					t.Fatalf("New: %v", err)
				}
				_, err = c.ListReviews(context.Background(), "example-org/example-repo", 1)
				assertRefusal(t, err, contract.RefusalHistoryUnreadable)
				_, err = c.listComments(context.Background(), "/repos/example-org/example-repo/issues/1/comments", "issue comment history")
				assertRefusal(t, err, contract.RefusalHistoryUnreadable)
			})
		}

		// Identical overlapping record across pages deduplicates cleanly.
		overlapSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Total-Count", "2")
			if r.URL.Query().Get("page") == "1" {
				_, _ = w.Write([]byte(`[{"id":1,"user":{"login":"alice"},"state":"APPROVED","submitted_at":"2026-12-30T10:00:00Z"}]`))
				return
			}
			_, _ = w.Write([]byte(`[{"id":1,"user":{"login":"alice"},"state":"APPROVED","submitted_at":"2026-12-30T10:00:00Z"},{"id":2,"user":{"login":"bob"},"state":"COMMENT","submitted_at":"2026-12-30T11:00:00Z"}]`))
		}))
		t.Cleanup(overlapSrv.Close)
		oc, err := New(config.ForgejoConfig{BaseURL: overlapSrv.URL, Identity: "my-reviewer", TokenEnv: "TEST_STRICT_TOK"}, WithPageSize(1), WithMaxPages(3))
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		got, err := oc.ListReviews(context.Background(), "example-org/example-repo", 1)
		if err != nil || len(got) != 2 {
			t.Fatalf("overlap ListReviews = (%d, %v), want (2, nil)", len(got), err)
		}
	})

	// Invalid X-Total-Count header variants fail closed with HISTORY_UNREADABLE.
	for _, tc := range []struct {
		name string
		vals []string
	}{
		{name: "alpha", vals: []string{"abc"}},
		{name: "negative", vals: []string{"-1"}},
		{name: "overflow", vals: []string{"999999999999999999999999"}},
		{name: "empty", vals: []string{""}},
		{name: "multi_value", vals: []string{"1", "2"}},
	} {
		t.Run("bad_total_count_"+tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				for _, v := range tc.vals {
					w.Header().Add("X-Total-Count", v)
				}
				_, _ = w.Write([]byte(`[{"id":1,"user":{"login":"alice"},"state":"APPROVED","submitted_at":"2026-12-30T10:00:00Z"}]`))
			}))
			t.Cleanup(srv.Close)
			c, err := New(config.ForgejoConfig{BaseURL: srv.URL, Identity: "my-reviewer", TokenEnv: "TEST_STRICT_TOK"})
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			_, err = c.ListReviews(context.Background(), "example-org/example-repo", 1)
			assertRefusal(t, err, contract.RefusalHistoryUnreadable)
			_, err = c.listComments(context.Background(), "/repos/example-org/example-repo/issues/1/comments", "issue comment history")
			assertRefusal(t, err, contract.RefusalHistoryUnreadable)
		})
	}

	// Body-read errors in doJSON distinguish reset, net.Error timeout, and cancellation
	// from oversized responses.
	t.Run("doJSON_body_read_error_classification", func(t *testing.T) {
		cases := []struct {
			name        string
			ctxFn       func() (context.Context, context.CancelFunc)
			bodyErr     error
			wantCode    contract.RefusalCode
			wantContain string
		}{
			{
				name:        "connection_reset",
				ctxFn:       func() (context.Context, context.CancelFunc) { return context.Background(), func() {} },
				bodyErr:     errors.New("connection reset by peer"),
				wantCode:    contract.RefusalForgeError,
				wantContain: "connection reset by peer",
			},
			{
				name:     "net_timeout",
				ctxFn:    func() (context.Context, context.CancelFunc) { return context.Background(), func() {} },
				bodyErr:  timeoutNetError{msg: "i/o timeout"},
				wantCode: contract.RefusalForgeTimeout,
			},
			{
				name: "context_cancelled",
				ctxFn: func() (context.Context, context.CancelFunc) {
					ctx, cancel := context.WithCancel(context.Background())
					cancel()
					return ctx, cancel
				},
				bodyErr:  context.Canceled,
				wantCode: contract.RefusalCancelled,
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				hc := &http.Client{
					Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
						return &http.Response{
							StatusCode: http.StatusOK,
							Header:     make(http.Header),
							Body:       errReadCloser{err: tc.bodyErr},
						}, nil
					}),
				}
				c, err := New(config.ForgejoConfig{
					BaseURL:  "https://forge.example.test",
					Identity: "my-reviewer",
					TokenEnv: "TEST_STRICT_TOK",
				}, WithHTTPClient(hc))
				if err != nil {
					t.Fatalf("New: %v", err)
				}
				ctx, cancel := tc.ctxFn()
				defer cancel()
				_, err = c.GetIdentity(ctx)
				assertRefusal(t, err, tc.wantCode)
				if strings.Contains(err.Error(), "exceeded") {
					t.Fatalf("body read error misreported as oversized: %q", err.Error())
				}
				if tc.wantContain != "" && !strings.Contains(err.Error(), tc.wantContain) {
					t.Fatalf("error %q missing expected detail %q", err.Error(), tc.wantContain)
				}
			})
		}
	})
}

func TestReflectedSecretRedactionReadBackErrorsNullAndLinkNext(t *testing.T) {
	// Lowercase hex dynamic token so case-folding bypasses (e.g. strings.ToUpper) are tested.
	dynTok := strings.Repeat("a1b2c3d4", 3)
	dynTokUpper := strings.ToUpper(dynTok)
	t.Setenv("TEST_REFLECT_TOK", dynTok)
	const headSHA = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	assertNoToken := func(t *testing.T, label, s string) {
		t.Helper()
		if strings.Contains(s, dynTok) || strings.Contains(s, dynTokUpper) {
			t.Fatalf("%s leaked token (lower or upper): %q", label, s)
		}
	}

	// 1. Reflected credential redaction and case-insensitive rejection across client & redactor.
	t.Run("reflected_token_redacted", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/reviews") {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"id":77,"user":{"login":"my-reviewer"},"state":"APPROVED","commit_id":"` + headSHA + `"}`))
				return
			}
			switch r.URL.Path {
			case "/api/v1/repos/example-org/example-repo/pulls/9/reviews":
				w.Header().Set("X-Total-Count", "1")
				_, _ = w.Write([]byte(`[{"id":77,"user":{"login":"my-reviewer"},"state":"` + dynTok + `","commit_id":"` + headSHA + `"}]`))
			case "/api/v1/repos/example-org/example-repo/pulls/10/reviews":
				w.Header().Set("X-Total-Count", "1")
				_, _ = w.Write([]byte(`[{"id":10,"user":{"login":"` + r.URL.Query().Get("login") + `"},"state":"APPROVED"}]`))
			case "/api/v1/repos/example-org/example-repo/pulls/11/reviews":
				w.Header().Set("X-Total-Count", "1")
				_, _ = w.Write([]byte(`[{"id":11,"user":{"login":"` + dynTokUpper + `"},"state":"APPROVED"}]`))
			case "/api/v1/repos/example-org/example-repo/pulls/12/reviews":
				w.Header().Set("X-Total-Count", "1")
				_, _ = w.Write([]byte(`[{"id":12,"user":{"login":"` + dynTok + `"},"state":"APPROVED"}]`))
			case "/api/v1/repos/example-org/example-repo/issues/11/comments":
				w.Header().Set("X-Total-Count", "1")
				_, _ = w.Write([]byte(`[{"id":11,"user":{"login":"` + dynTokUpper + `"},"body":"hi"}]`))
			case "/api/v1/repos/example-org/example-repo/issues/12/comments":
				w.Header().Set("X-Total-Count", "1")
				_, _ = w.Write([]byte(`[{"id":12,"user":{"login":"` + dynTok + `"},"body":"hi"}]`))
			case "/api/v1/repos/example-org/example-repo/pulls/11":
				_, _ = w.Write([]byte(`{"number":11,"user":{"login":"` + dynTokUpper + `"},"base":{"ref":"main","sha":"` + headSHA + `","repo":{"full_name":"example-org/example-repo"}},"head":{"ref":"f","sha":"` + headSHA + `","repo":{"full_name":"example-org/example-repo"}},"state":"open"}`))
			case "/api/v1/repos/example-org/example-repo/pulls/12":
				_, _ = w.Write([]byte(`{"number":12,"user":{"login":"` + dynTok + `"},"base":{"ref":"main","sha":"` + headSHA + `","repo":{"full_name":"example-org/example-repo"}},"head":{"ref":"f","sha":"` + headSHA + `","repo":{"full_name":"example-org/example-repo"}},"state":"open"}`))
			default:
				w.Header().Set("X-Total-Count", dynTok)
				_, _ = w.Write([]byte(`[{"id":1,"user":{"login":"alice"},"state":"APPROVED","body":"ok"}]`))
			}
		}))
		t.Cleanup(srv.Close)

		c, err := New(config.ForgejoConfig{BaseURL: srv.URL, Identity: "my-reviewer", TokenEnv: "TEST_REFLECT_TOK"})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		if got := c.redactor.sanitize("prefix " + dynTokUpper + " suffix"); got != "prefix [REDACTED] suffix" {
			t.Fatalf("sanitize(upper) = %q, want %q", got, "prefix [REDACTED] suffix")
		}
		_, err = c.ListReviews(context.Background(), "example-org/example-repo", 1)
		assertRefusal(t, err, contract.RefusalHistoryUnreadable)
		assertNoToken(t, "ListReviews X-Total-Count", err.Error())
		_, err = c.listComments(context.Background(), "/repos/example-org/example-repo/issues/1/comments", "issue comment history")
		assertRefusal(t, err, contract.RefusalHistoryUnreadable)
		assertNoToken(t, "listComments X-Total-Count", err.Error())
		_, err = c.PostReview(context.Background(), forge.PostReviewRequest{
			Repository:  "example-org/example-repo",
			PullRequest: 9,
			CommitID:    headSHA,
			Event:       "APPROVE",
			Body:        "LGTM",
		})
		assertRefusal(t, err, contract.RefusalHistoryUnreadable)
		assertNoToken(t, "PostReview unknown state", err.Error())

		for _, prNum := range []int{11, 12} {
			_, err = c.ListReviews(context.Background(), "example-org/example-repo", prNum)
			assertRefusal(t, err, contract.RefusalHistoryUnreadable)
			assertNoToken(t, "ListReviews author", err.Error())
			_, err = c.ListIssueComments(context.Background(), "example-org/example-repo", prNum)
			assertRefusal(t, err, contract.RefusalHistoryUnreadable)
			assertNoToken(t, "ListIssueComments author", err.Error())
			_, err = c.GetPullRequest(context.Background(), "example-org/example-repo", prNum)
			assertRefusal(t, err, contract.RefusalHistoryUnreadable)
			assertNoToken(t, "GetPullRequest author", err.Error())
		}

		// CheckCleanRefresh declines cleanly when Author or State contains lower/upper token.
		bareRoot := t.TempDir()
		crClient, err := New(config.ForgejoConfig{
			BaseURL:           srv.URL,
			Identity:          "my-reviewer",
			TokenEnv:          "TEST_REFLECT_TOK",
			LocalBareRepoRoot: bareRoot,
		})
		if err != nil {
			t.Fatalf("New(crClient): %v", err)
		}
		for _, bad := range []forge.ReviewRecord{
			{ID: 1, Author: dynTok, State: "CHANGES_REQUESTED", SubmittedAt: "2026-12-30T10:00:00Z"},
			{ID: 2, Author: dynTokUpper, State: "CHANGES_REQUESTED", SubmittedAt: "2026-12-30T10:00:00Z"},
			{ID: 3, Author: "alice", State: dynTok, SubmittedAt: "2026-12-30T10:00:00Z"},
			{ID: 4, Author: "alice", State: dynTokUpper, SubmittedAt: "2026-12-30T10:00:00Z"},
		} {
			res, err := crClient.CheckCleanRefresh(context.Background(), CleanRefreshRequest{
				Repository:       "example-org/example-repo",
				ReviewedBase:     headSHA,
				ReviewedHead:     headSHA,
				BaseSHA:          headSHA,
				HeadSHA:          headSHA,
				EvidenceVerified: true,
				Reviews:          []forge.ReviewRecord{bad},
			})
			if err != nil {
				t.Fatalf("CheckCleanRefresh error = %v", err)
			}
			if res.Approved {
				t.Fatalf("expected CheckCleanRefresh decline for unsafe field %+v", bad)
			}
			assertNoToken(t, "CheckCleanRefresh reason", res.Reason)
		}
	})

	// 2. PostReview read-back failures (HTTP 500, invalid JSON, timeout) always return HISTORY_UNREADABLE.
	for _, tc := range []struct {
		name string
		mode string
	}{
		{name: "http_500", mode: "500"},
		{name: "invalid_json", mode: "badjson"},
		{name: "timeout", mode: "timeout"},
	} {
		t.Run("post_review_readback_"+tc.name, func(t *testing.T) {
			hc := &http.Client{
				Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
					if r.Method == http.MethodPost {
						return &http.Response{
							StatusCode: http.StatusOK,
							Header:     make(http.Header),
							Body:       io.NopCloser(strings.NewReader(`{"id":77,"user":{"login":"my-reviewer"},"state":"APPROVED","commit_id":"` + headSHA + `"}`)),
						}, nil
					}
					switch tc.mode {
					case "500":
						return &http.Response{
							StatusCode: http.StatusInternalServerError,
							Header:     make(http.Header),
							Body:       io.NopCloser(strings.NewReader("server err")),
						}, nil
					case "badjson":
						return &http.Response{
							StatusCode: http.StatusOK,
							Header:     make(http.Header),
							Body:       io.NopCloser(strings.NewReader("{bad")),
						}, nil
					default:
						return &http.Response{
							StatusCode: http.StatusOK,
							Header:     make(http.Header),
							Body:       errReadCloser{err: timeoutNetError{msg: "i/o timeout"}},
						}, nil
					}
				}),
			}
			c, err := New(config.ForgejoConfig{BaseURL: "https://forge.example.test", Identity: "my-reviewer", TokenEnv: "TEST_REFLECT_TOK"}, WithHTTPClient(hc))
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			_, err = c.PostReview(context.Background(), forge.PostReviewRequest{
				Repository:  "example-org/example-repo",
				PullRequest: 7,
				CommitID:    headSHA,
				Event:       "APPROVE",
				Body:        "LGTM",
			})
			assertRefusal(t, err, contract.RefusalHistoryUnreadable)
		})
	}

	// 3. JSON null fails closed while JSON [] succeeds with 0 items.
	t.Run("json_null_vs_empty_array", func(t *testing.T) {
		for _, tc := range []struct {
			body string
			want contract.RefusalCode
		}{
			{body: "null", want: contract.RefusalHistoryUnreadable},
			{body: "[]", want: ""},
		} {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte(tc.body))
			}))
			t.Cleanup(srv.Close)
			c, err := New(config.ForgejoConfig{BaseURL: srv.URL, Identity: "my-reviewer", TokenEnv: "TEST_REFLECT_TOK"})
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			revs, err := c.ListReviews(context.Background(), "example-org/example-repo", 1)
			if tc.want != "" {
				assertRefusal(t, err, tc.want)
			} else if err != nil || len(revs) != 0 {
				t.Fatalf("ListReviews([]) = (%d, %v), want (0, nil)", len(revs), err)
			}
			cms, err := c.listComments(context.Background(), "/repos/example-org/example-repo/issues/1/comments", "issue comment history")
			if tc.want != "" {
				assertRefusal(t, err, tc.want)
			} else if err != nil || len(cms) != 0 {
				t.Fatalf("listComments([]) = (%d, %v), want (0, nil)", len(cms), err)
			}
		}
	})

	// 4. RFC 8288 Link rel="next" handling on short and empty pages.
	t.Run("link_rel_next_pagination", func(t *testing.T) {
		// Short page with rel="next" continues to page 2 and returns both items.
		twoPageSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Query().Get("page") == "1" {
				w.Header().Set("Link", `<`+r.URL.Path+`?page=2&limit=5>; rel="next"`)
				if strings.HasSuffix(r.URL.Path, "/reviews") {
					_, _ = w.Write([]byte(`[{"id":1,"user":{"login":"a"},"state":"APPROVED","submitted_at":"2026-12-30T10:00:00Z"}]`))
					return
				}
				_, _ = w.Write([]byte(`[{"id":1,"user":{"login":"a"},"body":"one"}]`))
				return
			}
			w.Header().Set("Link", `<`+r.URL.Path+`?page=1&rel=next>; rel="prev"`)
			if strings.HasSuffix(r.URL.Path, "/reviews") {
				_, _ = w.Write([]byte(`[{"id":2,"user":{"login":"b"},"state":"COMMENT","submitted_at":"2026-12-30T11:00:00Z"}]`))
				return
			}
			_, _ = w.Write([]byte(`[{"id":2,"user":{"login":"b"},"body":"two"}]`))
		}))
		t.Cleanup(twoPageSrv.Close)
		c, err := New(config.ForgejoConfig{BaseURL: twoPageSrv.URL, Identity: "my-reviewer", TokenEnv: "TEST_REFLECT_TOK"}, WithPageSize(5), WithMaxPages(3))
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		revs, err := c.ListReviews(context.Background(), "example-org/example-repo", 1)
		if err != nil || len(revs) != 2 {
			t.Fatalf("ListReviews(rel=next) = (%d, %v), want (2, nil)", len(revs), err)
		}
		cms, err := c.listComments(context.Background(), "/repos/example-org/example-repo/issues/1/comments", "issue comment history")
		if err != nil || len(cms) != 2 {
			t.Fatalf("listComments(rel=next) = (%d, %v), want (2, nil)", len(cms), err)
		}

		// Contradictory X-Total-Count: 1 with rel="next", and empty page with rel="next".
		for _, tc := range []struct {
			name  string
			total string
			body  string
		}{
			{name: "total_matches_with_rel_next", total: "1", body: `[{"id":1,"user":{"login":"a"},"state":"APPROVED","body":"one"}]`},
			{name: "empty_page_with_rel_next", total: "", body: `[]`},
		} {
			t.Run(tc.name, func(t *testing.T) {
				badSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Set("Link", `<https://forge.example.test/next>; rel=next`)
					if tc.total != "" {
						w.Header().Set("X-Total-Count", tc.total)
					}
					_, _ = w.Write([]byte(tc.body))
				}))
				t.Cleanup(badSrv.Close)
				bc, err := New(config.ForgejoConfig{BaseURL: badSrv.URL, Identity: "my-reviewer", TokenEnv: "TEST_REFLECT_TOK"}, WithPageSize(5), WithMaxPages(3))
				if err != nil {
					t.Fatalf("New: %v", err)
				}
				_, err = bc.ListReviews(context.Background(), "example-org/example-repo", 1)
				assertRefusal(t, err, contract.RefusalHistoryUnreadable)
				_, err = bc.listComments(context.Background(), "/repos/example-org/example-repo/issues/1/comments", "issue comment history")
				assertRefusal(t, err, contract.RefusalHistoryUnreadable)
			})
		}
	})
}

type stubApproveReviewer struct{}

func (stubApproveReviewer) Review(context.Context, reviewer.Request) (reviewer.Result, error) {
	v := contract.Verdict{Verdict: contract.VerdictApprove, VerdictBasis: "looks good"}
	raw, err := contract.MarshalDeterministicJSON(v)
	if err != nil {
		return reviewer.Result{}, err
	}
	return reviewer.Result{Verdict: v, RawOutput: string(raw), Model: "stub-model"}, nil
}

func TestDoJSONReflectedSecretAndEngineInvalidPostID(t *testing.T) {
	// Lowercase hex dynamic token tested in raw lowercase, uppercase, and \u00xx-escaped JSON forms.
	dynTok := strings.Repeat("a1b2c3d4", 3)
	dynTokUpper := strings.ToUpper(dynTok)
	dynTokEscaped := `\u00` + strconv.FormatInt(int64(dynTok[0]), 16) + dynTok[1:]
	t.Setenv("TEST_JSON_TOK", dynTok)
	const headSHA = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	assertNoToken := func(t *testing.T, label, s string) {
		t.Helper()
		if strings.Contains(s, dynTok) || strings.Contains(s, dynTokUpper) {
			t.Fatalf("%s leaked token: %q", label, s)
		}
	}

	variants := []struct {
		name string
		val  string
	}{
		{name: "lower", val: dynTok},
		{name: "upper", val: dynTokUpper},
		{name: "unicode_escaped", val: dynTokEscaped},
	}

	for _, vr := range variants {
		for _, field := range []string{"pr_title", "pr_body", "pr_base_sha", "pr_head_sha", "review_body", "review_url", "comment_url", "post_review_url"} {
			t.Run(field+"_"+vr.name, func(t *testing.T) {
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					switch {
					case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/pulls/1"):
						title, body, bSHA, hSHA := "Clean", "Normal docs prose", headSHA, headSHA
						switch field {
						case "pr_title":
							title = vr.val
						case "pr_body":
							body = "ref " + vr.val
						case "pr_base_sha":
							bSHA = vr.val
						case "pr_head_sha":
							hSHA = vr.val
						}
						_, _ = w.Write([]byte(`{"number":1,"user":{"login":"alice"},"title":"` + title + `","body":"` + body + `","base":{"ref":"main","sha":"` + bSHA + `","repo":{"full_name":"example-org/example-repo"}},"head":{"ref":"f","sha":"` + hSHA + `","repo":{"full_name":"example-org/example-repo"}},"state":"open"}`))
					case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/pulls/1/reviews"):
						rb, ru := "ok", "https://forge.example.test/r/1"
						if field == "review_body" {
							rb = vr.val
						} else if field == "review_url" {
							ru = "https://forge.example.test/" + vr.val
						}
						w.Header().Set("X-Total-Count", "1")
						_, _ = w.Write([]byte(`[{"id":1,"user":{"login":"my-reviewer"},"state":"APPROVED","body":"` + rb + `","commit_id":"` + headSHA + `","html_url":"` + ru + `"}]`))
					case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/issues/1/comments"):
						cu := "https://forge.example.test/" + vr.val
						w.Header().Set("X-Total-Count", "1")
						_, _ = w.Write([]byte(`[{"id":1,"user":{"login":"alice"},"body":"ok","html_url":"` + cu + `"}]`))
					case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/pulls/1/reviews"):
						_, _ = w.Write([]byte(`{"id":5,"user":{"login":"my-reviewer"},"state":"APPROVED","commit_id":"` + headSHA + `","html_url":"https://forge.example.test/` + vr.val + `"}`))
					}
				}))
				t.Cleanup(srv.Close)

				c, err := New(config.ForgejoConfig{BaseURL: srv.URL, Identity: "my-reviewer", TokenEnv: "TEST_JSON_TOK"})
				if err != nil {
					t.Fatalf("New: %v", err)
				}
				switch field {
				case "pr_title", "pr_body", "pr_base_sha", "pr_head_sha":
					_, err = c.GetPullRequest(context.Background(), "example-org/example-repo", 1)
				case "review_body", "review_url":
					_, err = c.ListReviews(context.Background(), "example-org/example-repo", 1)
				case "comment_url":
					_, err = c.ListIssueComments(context.Background(), "example-org/example-repo", 1)
				case "post_review_url":
					_, err = c.PostReview(context.Background(), forge.PostReviewRequest{
						Repository: "example-org/example-repo", PullRequest: 1, CommitID: headSHA, Event: "APPROVE", Body: "ok",
					})
				}
				assertRefusal(t, err, contract.RefusalHistoryUnreadable)
				assertNoToken(t, field+"_"+vr.name, err.Error())
			})
		}
	}

	// Normal PR body mentioning unrelated documentation text succeeds cleanly.
	t.Run("normal_pr_prose_no_false_positive", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`{"number":1,"user":{"login":"alice"},"title":"Docs update","body":"Documents Authorization: bearer example-placeholder and sample config.","base":{"ref":"main","sha":"` + headSHA + `","repo":{"full_name":"example-org/example-repo"}},"head":{"ref":"f","sha":"` + headSHA + `","repo":{"full_name":"example-org/example-repo"}},"state":"open"}`))
		}))
		t.Cleanup(srv.Close)
		c, err := New(config.ForgejoConfig{BaseURL: srv.URL, Identity: "my-reviewer", TokenEnv: "TEST_JSON_TOK"})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		pr, err := c.GetPullRequest(context.Background(), "example-org/example-repo", 1)
		if err != nil || pr.Number != 1 {
			t.Fatalf("GetPullRequest normal prose = (%+v, %v), want PR 1 and nil err", pr, err)
		}
	})

	// Engine recovery path: POST returning {} or null with a mis-anchored review in GET
	// fails closed with HISTORY_UNREADABLE and sends exactly 1 POST (no retry, no false recovery).
	for _, tc := range []struct {
		name     string
		postBody string
	}{
		{name: "empty_object", postBody: "{}"},
		{name: "json_null", postBody: "null"},
	} {
		t.Run("engine_invalid_post_id_"+tc.name, func(t *testing.T) {
			fix := setupFixtureBareRepo(t)
			var (
				mu        sync.Mutex
				postCount int
			)
			misAnchoredBody := verdict.FrameReviewBody(verdict.FrameOptions{
				Base:    fix.baseSHA,
				Head:    fix.headSHA,
				Verdict: &contract.Verdict{Verdict: contract.VerdictApprove},
			})
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.Method == http.MethodGet && r.URL.Path == "/api/v1/user":
					_, _ = w.Write([]byte(`{"login":"my-reviewer"}`))
				case r.Method == http.MethodGet && r.URL.Path == "/api/v1/repos/example-org/example-repo/pulls/7":
					_, _ = w.Write([]byte(`{"number":7,"user":{"login":"alice"},"base":{"ref":"main","sha":"` + fix.baseSHA + `","repo":{"full_name":"example-org/example-repo"}},"head":{"ref":"feature","sha":"` + fix.headSHA + `","repo":{"full_name":"example-org/example-repo"}},"state":"open","draft":false,"title":"PR","body":"Body"}`))
				case r.Method == http.MethodGet && r.URL.Path == "/api/v1/repos/example-org/example-repo/issues/7/comments":
					w.Header().Set("X-Total-Count", "0")
					_, _ = w.Write([]byte(`[]`))
				case r.Method == http.MethodPost && r.URL.Path == "/api/v1/repos/example-org/example-repo/pulls/7/reviews":
					mu.Lock()
					postCount++
					mu.Unlock()
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write([]byte(tc.postBody))
				case r.Method == http.MethodGet && r.URL.Path == "/api/v1/repos/example-org/example-repo/pulls/7/reviews":
					mu.Lock()
					posted := postCount > 0
					mu.Unlock()
					if !posted {
						w.Header().Set("X-Total-Count", "0")
						_, _ = w.Write([]byte(`[]`))
						return
					}
					w.Header().Set("X-Total-Count", "1")
					_ = json.MarshalWrite(w, []forgejoReview{{
						ID:          55,
						User:        forgejoUser{Login: "my-reviewer"},
						State:       "APPROVED",
						CommitID:    fix.baseSHA, // wrong commit_id!
						Body:        misAnchoredBody,
						SubmittedAt: "2026-12-30T10:00:00Z",
					}})
				default:
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			t.Cleanup(srv.Close)

			c, err := New(config.ForgejoConfig{
				BaseURL:           srv.URL,
				Identity:          "my-reviewer",
				TokenEnv:          "TEST_JSON_TOK",
				LocalBareRepoRoot: fix.bareRoot,
			})
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			eng, err := engine.New(engine.Options{
				Forge:       c,
				Reviewer:    stubApproveReviewer{},
				LockRoot:    t.TempDir(),
				TempBaseDir: t.TempDir(),
			})
			if err != nil {
				t.Fatalf("engine.New: %v", err)
			}
			_, err = eng.Review(context.Background(), engine.RunRequest{
				Repository:  "example-org/example-repo",
				PullRequest: 7,
				Post:        engine.PostReview,
			})
			assertRefusal(t, err, contract.RefusalHistoryUnreadable)
			mu.Lock()
			gotPosts := postCount
			mu.Unlock()
			if gotPosts != 1 {
				t.Fatalf("POST count = %d, want 1 (no retry)", gotPosts)
			}
		})
	}

	// Additional non-2xx error-body redaction tests (escaped, truncated, NUL-split, ANSI-split, oversized).
	t.Run("non_2xx_error_body_redaction", func(t *testing.T) {
		errCases := []struct {
			name    string
			body    string
			wantErr string
		}{
			{name: "valid_json_unicode_escape", body: `{"message":"` + dynTokEscaped + `"}`, wantErr: "Forgejo API HTTP 400"},
			{name: "truncated_json_unicode_escape", body: `{"message":"` + dynTokEscaped, wantErr: "Forgejo API HTTP 400"},
			{name: "nul_split", body: dynTok[:6] + "\x00" + dynTok[6:], wantErr: "Forgejo API HTTP 400"},
			{name: "ansi_split", body: dynTok[:6] + "\x1b[31m" + dynTok[6:], wantErr: "Forgejo API HTTP 400"},
			{name: "oversized_error_body", body: strings.Repeat("x", defaultMaxErrorBodyBytes+32), wantErr: "Forgejo API HTTP 400"},
		}
		for _, tc := range errCases {
			t.Run(tc.name, func(t *testing.T) {
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					w.WriteHeader(http.StatusBadRequest)
					_, _ = w.Write([]byte(tc.body))
				}))
				t.Cleanup(srv.Close)
				c, err := New(config.ForgejoConfig{BaseURL: srv.URL, Identity: "my-reviewer", TokenEnv: "TEST_JSON_TOK"})
				if err != nil {
					t.Fatalf("New: %v", err)
				}
				_, err = c.GetIdentity(context.Background())
				assertRefusal(t, err, contract.RefusalForgeError)
				assertNoToken(t, tc.name, err.Error())
				ref, ok := errors.AsType[*contract.RefusalError](err)
				if !ok || ref.Detail != tc.wantErr {
					t.Fatalf("detail = %q, want %q (no snippet)", ref.Detail, tc.wantErr)
				}
			})
		}

		// Direct redactor.sanitize checks for NUL-split, ANSI-split, \u00xx-escaped, and literal replacement.
		r := newRedactor()
		r.add(dynTok)
		for _, tc := range []struct {
			name string
			in   string
			want string
		}{
			{name: "nul_split", in: "bad " + dynTok[:6] + "\x00" + dynTok[6:], want: "bad [REDACTED]"},
			{name: "ansi_split", in: "bad " + dynTok[:6] + "\x1b[31m" + dynTok[6:], want: "bad [REDACTED]"},
			{name: "unicode_escaped", in: "bad " + dynTokEscaped, want: "[REDACTED]"},
			{name: "literal_preserves_context", in: "bad " + dynTok, want: "bad [REDACTED]"},
		} {
			if got := r.sanitize(tc.in); got != tc.want {
				assertNoToken(t, "sanitize_"+tc.name, got)
				t.Fatalf("sanitize(%s) = %q, want %q", tc.name, got, tc.want)
			}
		}
	})

	// Engine recovery path: non-recoverable POST failures (2xx body issues,
	// transport drops/timeouts before headers, and 5xx) return HISTORY_UNREADABLE
	// with POST count == 1.
	for _, tc := range []struct {
		name string
		mode string
	}{
		{name: "truncated_json", mode: "truncated"},
		{name: "interrupted_read", mode: "reset"},
		{name: "oversized_body", mode: "oversized"},
		{name: "transport_drop_before_headers", mode: "drop"},
		{name: "transport_timeout_before_headers", mode: "timeout"},
		{name: "http_502_bad_gateway", mode: "502"},
		{name: "http_500_internal_error", mode: "500"},
	} {
		t.Run("engine_post_2xx_failure_"+tc.name, func(t *testing.T) {
			fix := setupFixtureBareRepo(t)
			var (
				mu        sync.Mutex
				postCount int
			)
			misAnchoredBody := verdict.FrameReviewBody(verdict.FrameOptions{
				Base:    fix.baseSHA,
				Head:    fix.headSHA,
				Verdict: &contract.Verdict{Verdict: contract.VerdictApprove},
			})
			makeJSONResp := func(body string) *http.Response {
				h := make(http.Header)
				h.Set("X-Total-Count", "0")
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     h,
					Body:       io.NopCloser(strings.NewReader(body)),
				}
			}
			hc := &http.Client{
				Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
					switch {
					case r.Method == http.MethodGet && r.URL.Path == "/api/v1/user":
						return makeJSONResp(`{"login":"my-reviewer"}`), nil
					case r.Method == http.MethodGet && r.URL.Path == "/api/v1/repos/example-org/example-repo/pulls/7":
						return makeJSONResp(`{"number":7,"user":{"login":"alice"},"base":{"ref":"main","sha":"` + fix.baseSHA + `","repo":{"full_name":"example-org/example-repo"}},"head":{"ref":"feature","sha":"` + fix.headSHA + `","repo":{"full_name":"example-org/example-repo"}},"state":"open","draft":false,"title":"PR","body":"Body"}`), nil
					case r.Method == http.MethodGet && r.URL.Path == "/api/v1/repos/example-org/example-repo/issues/7/comments":
						return makeJSONResp(`[]`), nil
					case r.Method == http.MethodPost && r.URL.Path == "/api/v1/repos/example-org/example-repo/pulls/7/reviews":
						mu.Lock()
						postCount++
						mu.Unlock()
						switch tc.mode {
						case "truncated":
							return makeJSONResp(`{"id":`), nil
						case "reset":
							return &http.Response{
								StatusCode: http.StatusOK,
								Header:     make(http.Header),
								Body:       errReadCloser{err: errors.New("connection reset by peer")},
							}, nil
						case "drop":
							return nil, errors.New("unexpected EOF")
						case "timeout":
							return nil, timeoutNetError{msg: "i/o timeout"}
						case "502":
							return &http.Response{
								StatusCode: http.StatusBadGateway,
								Header:     make(http.Header),
								Body:       io.NopCloser(strings.NewReader("Bad Gateway")),
							}, nil
						case "500":
							return &http.Response{
								StatusCode: http.StatusInternalServerError,
								Header:     make(http.Header),
								Body:       io.NopCloser(strings.NewReader(`{"message":"internal error"}`)),
							}, nil
						default:
							return makeJSONResp(strings.Repeat("a", 2048)), nil
						}
					case r.Method == http.MethodGet && r.URL.Path == "/api/v1/repos/example-org/example-repo/pulls/7/reviews":
						mu.Lock()
						posted := postCount > 0
						mu.Unlock()
						if !posted {
							return makeJSONResp(`[]`), nil
						}
						raw, _ := json.Marshal([]forgejoReview{{
							ID:          55,
							User:        forgejoUser{Login: "my-reviewer"},
							State:       "APPROVED",
							CommitID:    fix.baseSHA, // wrong commit_id
							Body:        misAnchoredBody,
							SubmittedAt: "2026-12-30T10:00:00Z",
						}})
						h := make(http.Header)
						h.Set("X-Total-Count", "1")
						return &http.Response{
							StatusCode: http.StatusOK,
							Header:     h,
							Body:       io.NopCloser(bytes.NewReader(raw)),
						}, nil
					default:
						return &http.Response{StatusCode: http.StatusNotFound, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(""))}, nil
					}
				}),
			}
			opts := []Option{WithHTTPClient(hc)}
			if tc.mode == "oversized" {
				opts = append(opts, WithMaxAPIBodyBytes(1024))
			}
			c, err := New(config.ForgejoConfig{
				BaseURL:           "https://forge.example.test",
				Identity:          "my-reviewer",
				TokenEnv:          "TEST_JSON_TOK",
				LocalBareRepoRoot: fix.bareRoot,
			}, opts...)
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			eng, err := engine.New(engine.Options{
				Forge:       c,
				Reviewer:    stubApproveReviewer{},
				LockRoot:    t.TempDir(),
				TempBaseDir: t.TempDir(),
			})
			if err != nil {
				t.Fatalf("engine.New: %v", err)
			}
			_, err = eng.Review(context.Background(), engine.RunRequest{
				Repository:  "example-org/example-repo",
				PullRequest: 7,
				Post:        engine.PostReview,
			})
			assertRefusal(t, err, contract.RefusalHistoryUnreadable)
			mu.Lock()
			gotPosts := postCount
			mu.Unlock()
			if gotPosts != 1 {
				t.Fatalf("POST count = %d, want 1 (no retry)", gotPosts)
			}
		})
	}

	// PostComment HTTP 502 normalizes to HISTORY_UNREADABLE; PostReview HTTP 429 stays FORGE_RATE_LIMITED.
	t.Run("submission_status_code_normalization", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "/comments") {
				w.WriteHeader(http.StatusBadGateway)
				_, _ = w.Write([]byte("Bad Gateway"))
				return
			}
			w.WriteHeader(http.StatusTooManyRequests)
		}))
		t.Cleanup(srv.Close)
		c, err := New(config.ForgejoConfig{BaseURL: srv.URL, Identity: "my-reviewer", TokenEnv: "TEST_JSON_TOK"})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		_, err = c.PostComment(context.Background(), forge.PostCommentRequest{
			Repository: "example-org/example-repo", PullRequest: 7, Body: "note",
		})
		assertRefusal(t, err, contract.RefusalHistoryUnreadable)
		_, err = c.PostReview(context.Background(), forge.PostReviewRequest{
			Repository: "example-org/example-repo", PullRequest: 7, CommitID: headSHA, Event: "APPROVE", Body: "ok",
		})
		assertRefusal(t, err, contract.RefusalForgeRateLimited)
	})
}

func TestVerifyCommitObjectRejectsMutableHexRefsAndSHA256Prefixes(t *testing.T) {
	t.Setenv("TEST_OID_TOK", "oid-tok-placeholder")

	// 1. SHA-1 repo with mutable 64-hex and 40-hex branch names pointing to a real commit.
	t.Run("sha1_rejects_64hex_and_40hex_branch_names", func(t *testing.T) {
		fix := setupFixtureBareRepo(t)
		branch64 := strings.Repeat("b", 64)
		branch40 := strings.Repeat("a", 40)
		runTestGit(t, fix.bareDir, "update-ref", "refs/heads/"+branch64, fix.headSHA)
		runTestGit(t, fix.bareDir, "update-ref", "refs/heads/"+branch40, fix.headSHA)

		c, err := New(config.ForgejoConfig{
			BaseURL:           "https://forge.example.test",
			Identity:          "my-reviewer",
			TokenEnv:          "TEST_OID_TOK",
			LocalBareRepoRoot: fix.bareRoot,
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		for _, badRef := range []string{branch64, branch40} {
			_, err = c.CompareDiff(context.Background(), "example-org/example-repo", fix.baseSHA, badRef, 0)
			assertRefusal(t, err, contract.RefusalRefInvalid)
			var buf bytes.Buffer
			_, err = c.DownloadTarball(context.Background(), "example-org/example-repo", badRef, 1<<20, &buf)
			assertRefusal(t, err, contract.RefusalRefInvalid)
			_, err = c.MaterializeSnapshot(context.Background(), SnapshotOptions{
				Repository:  "example-org/example-repo",
				BaseSHA:     fix.baseSHA,
				HeadSHA:     badRef,
				TempBaseDir: t.TempDir(),
			})
			assertRefusal(t, err, contract.RefusalRefInvalid)
		}
	})

	// 2. SHA-256 bare repo rejects 40-hex prefix and accepts full 64-hex SHAs.
	t.Run("sha256_repo_prefix_refused_full_oid_allowed", func(t *testing.T) {
		tmp := t.TempDir()
		bareRoot := filepath.Join(tmp, "bare-root")
		bareDir := filepath.Join(bareRoot, "example-org", "sha256-repo.git")
		workDir := filepath.Join(tmp, "work")
		if err := os.MkdirAll(filepath.Dir(bareDir), 0o755); err != nil {
			t.Fatalf("MkdirAll: %v", err)
		}
		if err := os.MkdirAll(workDir, 0o755); err != nil {
			t.Fatalf("MkdirAll: %v", err)
		}
		runTestGit(t, bareRoot, "init", "--quiet", "--bare", "--object-format=sha256", "--initial-branch=main", bareDir)
		runTestGit(t, workDir, "init", "--quiet", "--object-format=sha256", "--initial-branch=main")
		runTestGit(t, workDir, "remote", "add", "origin", bareDir)

		writeTestFile(t, workDir, "app.go", "package app\nfunc One() int { return 1 }\n")
		runTestGit(t, workDir, "add", "-A")
		runTestGit(t, workDir, "commit", "-q", "-m", "base")
		baseSHA := runTestGit(t, workDir, "rev-parse", "HEAD")

		writeTestFile(t, workDir, "app.go", "package app\nfunc One() int { return 2 }\n")
		runTestGit(t, workDir, "add", "-A")
		runTestGit(t, workDir, "commit", "-q", "-m", "head")
		headSHA := runTestGit(t, workDir, "rev-parse", "HEAD")
		if len(baseSHA) != 64 || len(headSHA) != 64 {
			t.Fatalf("expected 64-hex SHA-256 commits, got base=%d head=%d", len(baseSHA), len(headSHA))
		}
		pushCmd := exec.Command("git", "-C", workDir, "push", "-q", "origin", "main")
		if out, err := pushCmd.CombinedOutput(); err != nil {
			t.Fatalf("git push failed: %v\n%s", err, out)
		}

		c, err := New(config.ForgejoConfig{
			BaseURL:           "https://forge.example.test",
			Identity:          "my-reviewer",
			TokenEnv:          "TEST_OID_TOK",
			LocalBareRepoRoot: bareRoot,
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		prefix40 := headSHA[:40]
		_, err = c.CompareDiff(context.Background(), "example-org/sha256-repo", baseSHA, prefix40, 0)
		assertRefusal(t, err, contract.RefusalRefInvalid)
		var buf bytes.Buffer
		_, err = c.DownloadTarball(context.Background(), "example-org/sha256-repo", prefix40, 1<<20, &buf)
		assertRefusal(t, err, contract.RefusalRefInvalid)
		_, err = c.MaterializeSnapshot(context.Background(), SnapshotOptions{
			Repository:  "example-org/sha256-repo",
			BaseSHA:     baseSHA,
			HeadSHA:     prefix40,
			TempBaseDir: t.TempDir(),
		})
		assertRefusal(t, err, contract.RefusalRefInvalid)

		cmp, err := c.CompareDiff(context.Background(), "example-org/sha256-repo", baseSHA, headSHA, 0)
		if err != nil {
			t.Fatalf("CompareDiff(sha256 full OID) error = %v", err)
		}
		if cmp.AheadBy != 1 || cmp.TotalCommits != 1 || !strings.Contains(string(cmp.Diff), "return 2") {
			t.Fatalf("unexpected sha256 CompareDiff result: ahead=%d total=%d diff=%q", cmp.AheadBy, cmp.TotalCommits, cmp.Diff)
		}
		snap, err := c.MaterializeSnapshot(context.Background(), SnapshotOptions{
			Repository:  "example-org/sha256-repo",
			BaseSHA:     baseSHA,
			HeadSHA:     headSHA,
			TempBaseDir: t.TempDir(),
		})
		if err != nil {
			t.Fatalf("MaterializeSnapshot(sha256 full OID) error = %v", err)
		}
		t.Cleanup(func() { _ = snap.Cleanup() })
		got, err := os.ReadFile(filepath.Join(snap.RepositoryDir, "app.go"))
		if err != nil || !strings.Contains(string(got), "return 2") {
			t.Fatalf("sha256 snapshot app.go = (%q, %v)", got, err)
		}
	})
}

func TestDownloadTarballErrorsAndLocalSnapshotCancellation(t *testing.T) {
	t.Setenv("TEST_CANCEL_TOK", "cancel-tok-placeholder")
	const headSHA = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

	// 1. DownloadTarball pre-header error classification.
	t.Run("tarball_timeout_net_error", func(t *testing.T) {
		hc := &http.Client{
			Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
				return nil, timeoutNetError{msg: "i/o timeout"}
			}),
		}
		c, err := New(config.ForgejoConfig{BaseURL: "https://forge.example.test", Identity: "my-reviewer", TokenEnv: "TEST_CANCEL_TOK"}, WithHTTPClient(hc))
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		var buf bytes.Buffer
		_, err = c.DownloadTarball(context.Background(), "example-org/example-repo", headSHA, 1024, &buf)
		assertRefusal(t, err, contract.RefusalForgeTimeout)
	})

	t.Run("tarball_client_timeout_before_headers", func(t *testing.T) {
		block := make(chan struct{})
		srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			<-block
		}))
		t.Cleanup(func() {
			close(block)
			srv.Close()
		})
		c, err := New(
			config.ForgejoConfig{BaseURL: srv.URL, Identity: "my-reviewer", TokenEnv: "TEST_CANCEL_TOK"},
			WithHTTPClient(&http.Client{Timeout: 40 * time.Millisecond}),
		)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		var buf bytes.Buffer
		_, err = c.DownloadTarball(context.Background(), "example-org/example-repo", headSHA, 1024, &buf)
		assertRefusal(t, err, contract.RefusalForgeTimeout)
	})

	t.Run("tarball_expired_deadline_and_cancelled_ctx", func(t *testing.T) {
		c, err := New(config.ForgejoConfig{BaseURL: "https://forge.example.test", Identity: "my-reviewer", TokenEnv: "TEST_CANCEL_TOK"})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		dlCtx, dlCancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
		defer dlCancel()
		var buf bytes.Buffer
		_, err = c.DownloadTarball(dlCtx, "example-org/example-repo", headSHA, 1024, &buf)
		assertRefusal(t, err, contract.RefusalForgeTimeout)

		cCtx, cCancel := context.WithCancel(context.Background())
		cCancel()
		_, err = c.DownloadTarball(cCtx, "example-org/example-repo", headSHA, 1024, &buf)
		assertRefusal(t, err, contract.RefusalCancelled)
	})

	// 2. wrapLocalGitError preserves typed refusals and wraps plain errors as FORGE_ERROR.
	t.Run("wrap_local_git_error", func(t *testing.T) {
		cancelled := contract.NewRefusal(contract.RefusalCancelled, "stopped")
		assertRefusal(t, wrapLocalGitError("op", cancelled), contract.RefusalCancelled)
		tooLarge := contract.NewRefusal(contract.RefusalDiffTooLarge, "big")
		assertRefusal(t, wrapLocalGitError("op", tooLarge), contract.RefusalDiffTooLarge)
		assertRefusal(t, wrapLocalGitError("op", errors.New("boom")), contract.RefusalForgeError)
	})

	// 3. streamBlobs and local snapshot entry points preserve CANCELLED deterministically.
	t.Run("local_snapshot_cancellation", func(t *testing.T) {
		fix := setupFixtureBareRepo(t)
		c, err := New(config.ForgejoConfig{
			BaseURL:           "https://forge.example.test",
			Identity:          "my-reviewer",
			TokenEnv:          "TEST_CANCEL_TOK",
			LocalBareRepoRoot: fix.bareRoot,
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		entries, err := c.listTreeEntries(context.Background(), fix.bareDir, fix.headSHA)
		if err != nil || len(entries) < 2 {
			t.Fatalf("listTreeEntries = (%d, %v), want >= 2 entries", len(entries), err)
		}

		// Cancel inside consume during blob read.
		ctx1, cancel1 := context.WithCancel(context.Background())
		err = c.streamBlobs(ctx1, fix.bareDir, entries, defaultMaxSnapshotBytes, func(_ treeEntry, _ int64, _ io.Reader) error {
			cancel1()
			return errors.New("interrupted by cancel")
		})
		assertRefusal(t, err, contract.RefusalCancelled)

		// Cancel after entry 1 completes so entry 2 hits runCtx.Err().
		ctx2, cancel2 := context.WithCancel(context.Background())
		seen := 0
		err = c.streamBlobs(ctx2, fix.bareDir, entries, defaultMaxSnapshotBytes, func(_ treeEntry, size int64, r io.Reader) error {
			if _, err := io.Copy(io.Discard, io.LimitReader(r, size)); err != nil {
				return err
			}
			seen++
			if seen == 1 {
				cancel2()
			}
			return nil
		})
		assertRefusal(t, err, contract.RefusalCancelled)
		if seen != 1 {
			t.Fatalf("seen = %d, want 1 before cancellation stopped entry 2", seen)
		}

		// Pre-cancelled ctx on MaterializeSnapshot, CompareDiff, and local DownloadTarball.
		preCtx, preCancel := context.WithCancel(context.Background())
		preCancel()
		_, err = c.MaterializeSnapshot(preCtx, SnapshotOptions{
			Repository:  "example-org/example-repo",
			BaseSHA:     fix.baseSHA,
			HeadSHA:     fix.headSHA,
			TempBaseDir: t.TempDir(),
		})
		assertRefusal(t, err, contract.RefusalCancelled)
		_, err = c.CompareDiff(preCtx, "example-org/example-repo", fix.baseSHA, fix.headSHA, 0)
		assertRefusal(t, err, contract.RefusalCancelled)
		var buf bytes.Buffer
		_, err = c.DownloadTarball(preCtx, "example-org/example-repo", fix.headSHA, 1<<20, &buf)
		assertRefusal(t, err, contract.RefusalCancelled)
	})
}

func TestCompareDiffMissingBaseInterdiffFallbackAndCurrentSnapshotFailClosed(t *testing.T) {
	fix := setupFixtureBareRepo(t)
	missing40 := strings.Repeat("9", 40)
	wrongWidth64 := strings.Repeat("b", 64)
	treeSHA := runTestGit(t, fix.bareDir, "rev-parse", fix.headSHA+"^{tree}")

	t.Setenv("TEST_MISSING_BASE_TOK", "missing-base-placeholder")
	c, err := New(config.ForgejoConfig{
		BaseURL:           "https://forge.example.test",
		Identity:          "my-reviewer",
		TokenEnv:          "TEST_MISSING_BASE_TOK",
		LocalBareRepoRoot: fix.bareRoot,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// Missing base commit in CompareDiff wraps ErrCompareNotAncestor for interdiff fallback.
	_, err = c.CompareDiff(context.Background(), "example-org/example-repo", missing40, fix.headSHA, 0)
	assertRefusal(t, err, contract.RefusalRefInvalid)
	if !errors.Is(err, forge.ErrCompareNotAncestor) {
		t.Fatalf("missing base CompareDiff must wrap ErrCompareNotAncestor, got %v", err)
	}

	// Missing head, tree OID as base, and wrong-width base must NOT wrap ErrCompareNotAncestor.
	for _, tc := range []struct {
		name string
		base string
		head string
	}{
		{name: "missing_head", base: fix.baseSHA, head: missing40},
		{name: "tree_oid_base", base: treeSHA, head: fix.headSHA},
		{name: "wrong_width_base", base: wrongWidth64, head: fix.headSHA},
	} {
		_, err = c.CompareDiff(context.Background(), "example-org/example-repo", tc.base, tc.head, 0)
		assertRefusal(t, err, contract.RefusalRefInvalid)
		if errors.Is(err, forge.ErrCompareNotAncestor) {
			t.Fatalf("%s must not wrap ErrCompareNotAncestor, got %v", tc.name, err)
		}
	}

	// MaterializeSnapshot and DownloadTarball must fail closed without ErrCompareNotAncestor.
	_, err = c.MaterializeSnapshot(context.Background(), SnapshotOptions{
		Repository:  "example-org/example-repo",
		BaseSHA:     missing40,
		HeadSHA:     fix.headSHA,
		TempBaseDir: t.TempDir(),
	})
	assertRefusal(t, err, contract.RefusalRefInvalid)
	if errors.Is(err, forge.ErrCompareNotAncestor) {
		t.Fatalf("MaterializeSnapshot(missing base) must not wrap ErrCompareNotAncestor, got %v", err)
	}
	var tarBuf bytes.Buffer
	_, err = c.DownloadTarball(context.Background(), "example-org/example-repo", missing40, 1<<20, &tarBuf)
	assertRefusal(t, err, contract.RefusalRefInvalid)
	if errors.Is(err, forge.ErrCompareNotAncestor) {
		t.Fatalf("DownloadTarball(missing ref) must not wrap ErrCompareNotAncestor, got %v", err)
	}

	// End-to-end repeated review via engine.New: prior CHANGES_REQUESTED recorded a
	// missing 40-hex commit absent from the bare repo; review completes cleanly with
	// InterdiffStatus == not_ancestor.
	prevBody := verdict.FrameReviewBody(verdict.FrameOptions{
		Base: fix.baseSHA,
		Head: missing40,
		Verdict: &contract.Verdict{
			Verdict:      contract.VerdictRequestChanges,
			VerdictBasis: "prior finding",
		},
	})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/user":
			_, _ = w.Write([]byte(`{"login":"my-reviewer"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/repos/example-org/example-repo/pulls/7":
			_, _ = w.Write([]byte(`{"number":7,"user":{"login":"alice"},"base":{"ref":"main","sha":"` + fix.baseSHA + `","repo":{"full_name":"example-org/example-repo"}},"head":{"ref":"feature","sha":"` + fix.headSHA + `","repo":{"full_name":"example-org/example-repo"}},"state":"open","draft":false,"title":"PR","body":"Body"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/repos/example-org/example-repo/issues/7/comments":
			w.Header().Set("X-Total-Count", "0")
			_, _ = w.Write([]byte(`[]`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/repos/example-org/example-repo/pulls/7/reviews":
			w.Header().Set("X-Total-Count", "1")
			_ = json.MarshalWrite(w, []forgejoReview{{
				ID:          41,
				User:        forgejoUser{Login: "my-reviewer"},
				State:       "REQUEST_CHANGES",
				CommitID:    missing40,
				Body:        prevBody,
				SubmittedAt: "2026-12-30T09:00:00Z",
			}})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)

	ec, err := New(config.ForgejoConfig{
		BaseURL:           srv.URL,
		Identity:          "my-reviewer",
		TokenEnv:          "TEST_MISSING_BASE_TOK",
		LocalBareRepoRoot: fix.bareRoot,
	})
	if err != nil {
		t.Fatalf("New(ec): %v", err)
	}
	eng, err := engine.New(engine.Options{
		Forge:       ec,
		Reviewer:    stubApproveReviewer{},
		LockRoot:    t.TempDir(),
		TempBaseDir: t.TempDir(),
	})
	if err != nil {
		t.Fatalf("engine.New: %v", err)
	}
	res, err := eng.Review(context.Background(), engine.RunRequest{
		Repository:  "example-org/example-repo",
		PullRequest: 7,
		Post:        engine.PostNone,
	})
	if err != nil {
		t.Fatalf("eng.Review repeated review error = %v", err)
	}
	if !res.OK || res.Verdict == nil || res.Verdict.Verdict != contract.VerdictApprove {
		t.Fatalf("unexpected review result: %+v", res)
	}
	if res.InterdiffStatus != string(snapshot.InterdiffNotAncestor) {
		t.Fatalf("InterdiffStatus = %q, want %q", res.InterdiffStatus, snapshot.InterdiffNotAncestor)
	}
}

func TestGetPullRequestMergeableAndListReviewsRequestReview(t *testing.T) {
	t.Setenv("TEST_MERGE_RR_TOK", "tok-merge-rr-test")
	const baseSHA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	const headSHA = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	newClient := func(t *testing.T, fn http.HandlerFunc, opts ...Option) *Client {
		t.Helper()
		srv := httptest.NewServer(fn)
		t.Cleanup(srv.Close)
		c, err := New(config.ForgejoConfig{BaseURL: srv.URL, Identity: "my-reviewer", TokenEnv: "TEST_MERGE_RR_TOK"}, opts...)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		return c
	}

	for _, tc := range []struct {
		name, mJSON               string
		wantNil, wantVal, wantCon bool
	}{
		{"true", "true", false, true, false},
		{"false", "false", false, false, true},
		{"null", "null", true, false, false},
	} {
		t.Run("mergeable_"+tc.name, func(t *testing.T) {
			c := newClient(t, func(w http.ResponseWriter, _ *http.Request) {
				_, _ = fmt.Fprintf(w, `{"number":1,"user":{"login":"alice"},"base":{"ref":"main","sha":%q,"repo":{"full_name":"example-org/example-repo"}},"head":{"ref":"topic","sha":%q,"repo":{"full_name":"example-org/example-repo"}},"state":"open","mergeable":%s}`, baseSHA, headSHA, tc.mJSON)
			})
			pr, err := c.GetPullRequest(context.Background(), "example-org/example-repo", 1)
			if err != nil {
				t.Fatalf("GetPullRequest: %v", err)
			}
			if (pr.Mergeable == nil) != tc.wantNil || (!tc.wantNil && *pr.Mergeable != tc.wantVal) || pr.HasMergeConflict() != tc.wantCon {
				t.Fatalf("got Mergeable=%v conflict=%v, want nil=%v val=%v conflict=%v", pr.Mergeable, pr.HasMergeConflict(), tc.wantNil, tc.wantVal, tc.wantCon)
			}
		})
	}

	t.Run("skips_request_review_across_pages", func(t *testing.T) {
		c := newClient(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Total-Count", "3")
			if r.URL.Query().Get("page") == "1" {
				w.Header().Set("Link", `<`+r.URL.Path+`?limit=2&page=2>; rel="next"`)
				_, _ = w.Write([]byte(`[{"id":1,"user":null,"state":"REQUEST_REVIEW","body":"","commit_id":"","submitted_at":""},{"id":2,"user":{"login":""},"state":"request_review","dismissed":true,"body":"","commit_id":""}]`))
				return
			}
			_, _ = w.Write([]byte(`[{"id":3,"user":{"login":"alice"},"state":"APPROVED","body":"ok","commit_id":"` + headSHA + `","submitted_at":"2026-12-30T10:00:00Z"}]`))
		}, WithPageSize(2))
		got, err := c.ListReviews(context.Background(), "example-org/example-repo", 1)
		if err != nil || len(got) != 1 || got[0].ID != 3 || got[0].State != "APPROVED" {
			t.Fatalf("ListReviews = %+v, err=%v, want single APPROVED id=3", got, err)
		}
	})

	for _, tc := range []struct {
		name, total, body string
		opts              []Option
	}{
		{"request_review_then_approved_same_id", "2", `[{"id":5,"user":null,"state":"REQUEST_REVIEW"},{"id":5,"user":{"login":"alice"},"state":"APPROVED","submitted_at":"2026-12-30T10:00:00Z"}]`, nil},
		{"approved_then_request_review_same_id", "2", `[{"id":5,"user":{"login":"alice"},"state":"APPROVED","submitted_at":"2026-12-30T10:00:00Z"},{"id":5,"user":null,"state":"REQUEST_REVIEW"}]`, nil},
		{"duplicate_request_review_stall", "", `[{"id":7,"user":null,"state":"REQUEST_REVIEW"}]`, []Option{WithMaxPages(3), WithPageSize(1)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newClient(t, func(w http.ResponseWriter, _ *http.Request) {
				if tc.total != "" {
					w.Header().Set("X-Total-Count", tc.total)
				}
				_, _ = w.Write([]byte(tc.body))
			}, tc.opts...)
			_, err := c.ListReviews(context.Background(), "example-org/example-repo", 1)
			assertRefusal(t, err, contract.RefusalHistoryUnreadable)
		})
	}
}
