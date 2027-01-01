package engine

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mikomiel/review-guard/internal/classifier"
	"github.com/mikomiel/review-guard/internal/config"
	"github.com/mikomiel/review-guard/internal/contract"
	"github.com/mikomiel/review-guard/internal/forge"
	"github.com/mikomiel/review-guard/internal/prompt"
	"github.com/mikomiel/review-guard/internal/receipt"
	"github.com/mikomiel/review-guard/internal/receipt/privfile"
	"github.com/mikomiel/review-guard/internal/reviewer"
	"github.com/mikomiel/review-guard/internal/routing"
	"github.com/mikomiel/review-guard/internal/stoprule"
	"github.com/mikomiel/review-guard/internal/verdict"
)

const testFinding = "SYNTHETIC_FINDING_SENTINEL"

// crash stands for a killed process: it unwinds the run, so the lock is freed
// and no later step runs.
type crash struct{}

// landingForge shows posted reviews in its history, as a real forge does.
type landingForge struct {
	*fakeForge
	beforePost func()
	afterPost  func()
	onUnmoved  func() // runs in the second pull request read, before the POST
	listErr    error
	prReads    int
	posts      int
}

func (f *landingForge) GetPullRequest(ctx context.Context, repo string, n int) (*forge.PullRequest, error) {
	f.prReads++
	if f.prReads == 2 && f.onUnmoved != nil {
		f.onUnmoved()
	}
	return f.fakeForge.GetPullRequest(ctx, repo, n)
}

func (f *landingForge) ListReviews(ctx context.Context, repo string, n int) ([]forge.ReviewRecord, error) {
	if f.listErr != nil && f.listRevCalls > 0 {
		return nil, f.listErr
	}
	return f.fakeForge.ListReviews(ctx, repo, n)
}

func (f *landingForge) PostReview(ctx context.Context, req forge.PostReviewRequest) (*contract.PostedReview, error) {
	if f.beforePost != nil {
		f.beforePost()
	}
	f.posts++
	p, err := f.fakeForge.PostReview(ctx, req)
	if err == nil {
		f.reviews = append(f.reviews, forge.ReviewRecord{
			ID: int64(900 + f.posts), Author: f.identity, State: p.Event, Body: req.Body,
			SubmittedAt: fmt.Sprintf("2026-05-01T10:00:%02dZ", f.posts),
		})
	}
	if f.afterPost != nil {
		f.afterPost()
	}
	return p, err
}

func (f *landingForge) PostComment(ctx context.Context, req forge.PostCommentRequest) (*contract.PostedReview, error) {
	f.posts++
	p, err := f.fakeForge.PostComment(ctx, req)
	if err == nil {
		f.comments = append(f.comments, forge.CommentRecord{ID: int64(900 + f.posts), Author: f.identity, Body: req.Body})
	}
	if f.afterPost != nil {
		f.afterPost()
	}
	return p, err
}

// harness keeps the state directory, the forge history, and the reviewer call
// count over several runs.
type harness struct {
	t     *testing.T
	forge *fakeForge
	rev   *fakeReviewer
	posts int
	opts  Options
	req   RunRequest
	logs  bytes.Buffer
}

func newHarness(t *testing.T, result reviewer.Result) *harness {
	h := &harness{t: t, forge: newFakeForge(t), rev: &fakeReviewer{result: result}}
	h.opts = Options{
		ReviewerName: "primary", LockRoot: t.TempDir(), TempBaseDir: t.TempDir(),
		StateDir: filepath.Join(t.TempDir(), "state"), ForgeURL: "https://forge.example.test",
	}
	h.req = RunRequest{Repository: testRepo, PullRequest: 42, Post: PostReview}
	return h
}

// run executes one review as a fresh process would. crashed reports whether a
// hook ended it.
func (h *harness) run(hooks ...func(*landingForge)) (res *contract.ReviewResult, err error, crashed bool) {
	h.t.Helper()
	f := &landingForge{fakeForge: h.forge}
	f.prCalls, f.listRevCalls = 0, 0
	for _, hook := range hooks {
		hook(f)
	}
	opts := h.opts
	opts.Forge, opts.Stderr = f, &h.logs
	if opts.Router == nil {
		opts.Reviewer = h.rev
	}
	eng, nerr := New(opts)
	if nerr != nil {
		h.t.Fatal(nerr)
	}
	defer func() {
		h.posts += f.posts
		if r := recover(); r != nil {
			if _, ok := r.(crash); !ok {
				panic(r)
			}
			crashed = true
		}
	}()
	res, err = eng.Review(context.Background(), h.req)
	return res, err, false
}

func (h *harness) want(models, posts int) {
	h.t.Helper()
	if h.rev.calls != models || h.posts != posts {
		h.t.Fatalf("model calls = %d, posts = %d, want %d and %d", h.rev.calls, h.posts, models, posts)
	}
}

// stored returns the content of every JSON file in the state directory.
func (h *harness) stored() string {
	h.t.Helper()
	names, err := filepath.Glob(filepath.Join(h.opts.StateDir, "*.json"))
	if err != nil {
		h.t.Fatal(err)
	}
	var b strings.Builder
	for _, name := range names {
		data, err := os.ReadFile(name)
		if err != nil {
			h.t.Fatal(err)
		}
		b.Write(data)
		b.WriteByte('\n')
	}
	return b.String()
}

func (h *harness) wantState(s receipt.State) {
	h.t.Helper()
	if want := fmt.Sprintf(`"state":%q`, s); !strings.Contains(h.stored(), want) {
		h.t.Fatalf("no receipt with %s in %s", want, h.stored())
	}
}

// rejecting returns a rejection with the proof that the whole diff was read.
func rejecting(sev contract.Severity, path string) reviewer.Result {
	v := contract.Verdict{Verdict: contract.VerdictRequestChanges, VerdictBasis: "synthetic",
		Findings: []contract.Finding{{Severity: sev, Path: path, Line: 1, Summary: testFinding}}}
	raw, _ := contract.MarshalDeterministicJSON(v)
	return reviewer.Result{Verdict: v, RawOutput: string(raw), Model: "test-model", DiffRead: true}
}

func TestReceiptCrashPoints(t *testing.T) {
	die := func() { panic(crash{}) }
	for name, tc := range map[string]struct {
		hook  func(*landingForge)
		state receipt.State // after the crash
		posts int           // in both runs together
	}{
		"after complete": {func(f *landingForge) { f.onUnmoved = die }, receipt.StateCompleted, 1},
		"during post":    {func(f *landingForge) { f.beforePost = die }, receipt.StatePublicationUncertain, 1},
		"after post":     {func(f *landingForge) { f.afterPost = die }, receipt.StatePublicationUncertain, 1},
	} {
		for _, mode := range []PostMode{PostReview, PostComment} {
			if mode == PostComment && name == "during post" {
				continue // the comment fake has no hook before the POST
			}
			t.Run(name+"/"+string(mode), func(t *testing.T) {
				h := newHarness(t, requestChangesResult())
				h.req.Post = mode
				if _, err, crashed := h.run(tc.hook); !crashed {
					t.Fatalf("run did not crash: %v", err)
				}
				h.wantState(tc.state)

				res, err, _ := h.run()
				if err != nil || !res.OK || res.Posted == nil || res.Verdict == nil || res.Verdict.Verdict != contract.VerdictRequestChanges {
					t.Fatalf("second run = %+v, %v", res, err)
				}
				if res.Repository != testRepo || res.DiffSHA256 == "" || res.ReviewerModel != "test-model" {
					t.Fatalf("stored metadata is missing: %+v", res)
				}
				h.want(1, tc.posts)
				h.wantState(receipt.StatePublished)

				_, err, _ = h.run()
				assertRefusal(t, err, contract.RefusalReviewExists)
				h.want(1, tc.posts)
			})
		}
	}
}

func TestInterruptedReviewerGetsOneRetry(t *testing.T) {
	h := newHarness(t, approveResult())
	h.rev.err = contract.NewRefusal(contract.RefusalReviewerError, "synthetic")
	for range 2 {
		_, err, _ := h.run()
		assertRefusal(t, err, contract.RefusalReviewerError)
		h.wantState(receipt.StateFailed)
	}
	h.rev.err = nil
	_, err, _ := h.run()
	assertRefusal(t, err, contract.RefusalReceiptBlocked)
	h.want(2, 0)

	// The refusal names the file whose removal permits a new review.
	names, _ := filepath.Glob(filepath.Join(h.opts.StateDir, "*.json"))
	if len(names) != 1 || !strings.Contains(err.Error(), filepath.Base(names[0])) {
		t.Fatalf("refusal %q does not name %v", err, names)
	}
	if err := os.Remove(names[0]); err != nil {
		t.Fatal(err)
	}
	if res, err, _ := h.run(); err != nil || !res.OK {
		t.Fatalf("run after the removal = %+v, %v", res, err)
	}
	h.want(3, 1)
}

// stepReviewer fails as told by its step function.
type stepReviewer func() (reviewer.Result, error)

func (f stepReviewer) Review(context.Context, reviewer.Request) (reviewer.Result, error) { return f() }

func TestOnlyFailuresWithoutModelCallAreFree(t *testing.T) {
	down := contract.NewRefusal(contract.RefusalReviewerUnavailable, "synthetic")
	free := stepReviewer(func() (reviewer.Result, error) { return reviewer.Result{NoModelCall: true}, down })
	paid := stepReviewer(func() (reviewer.Result, error) { return reviewer.Result{}, down })
	answered := stepReviewer(func() (reviewer.Result, error) { return reviewer.Result{Answered: true}, down })
	works := stepReviewer(func() (reviewer.Result, error) { return approveResult(), nil })

	for name, tc := range map[string]struct {
		chain   []stepReviewer // nil stands for a backend that cannot be built
		blocked bool
	}{
		"not built":        {[]stepReviewer{nil}, false},
		"no call":          {[]stepReviewer{free}, false},
		"no call in chain": {[]stepReviewer{nil, free}, false},
		"no proof":         {[]stepReviewer{paid}, true},
		"paid then free":   {[]stepReviewer{paid, free}, true},
		"free then paid":   {[]stepReviewer{free, paid}, true},
		"paid not built":   {[]stepReviewer{paid, nil}, true},
		"answered":         {[]stepReviewer{answered, works}, true},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, approveResult())
			cfg := &config.Config{Reviewers: map[string]config.ReviewerConfig{}}
			byName := map[string]stepReviewer{}
			for i, rev := range tc.chain {
				n := fmt.Sprintf("r%d", i)
				cfg.Reviewers[n], byName[n] = config.ReviewerConfig{Kind: "direct", Model: "m-1"}, rev
				cfg.Routing.TierOrdinaryChain = append(cfg.Routing.TierOrdinaryChain, n)
			}
			r, err := routing.NewRouter(cfg, func(n string) (reviewer.Reviewer, error) {
				if byName[n] == nil {
					return nil, down
				}
				return byName[n], nil
			})
			if err != nil {
				t.Fatal(err)
			}
			h.opts.Router = r
			for range 2 {
				_, err, _ := h.run()
				assertRefusal(t, err, contract.RefusalReviewerUnavailable)
			}
			if !tc.blocked {
				_, err, _ := h.run()
				assertRefusal(t, err, contract.RefusalReviewerUnavailable)
			}
			for n := range byName {
				byName[n] = works
			}
			res, err, _ := h.run()
			if tc.blocked {
				assertRefusal(t, err, contract.RefusalReceiptBlocked)
				return
			}
			if err != nil || !res.OK {
				t.Fatalf("run after the outage = %+v, %v", res, err)
			}
		})
	}

	// Free failures do not give a paid failure more than its one retry.
	t.Run("single reviewer", func(t *testing.T) {
		h := newHarness(t, approveResult())
		h.rev.err = down
		for _, noCall := range []bool{true, false, true, true, false} {
			h.rev.result = reviewer.Result{NoModelCall: noCall}
			_, err, _ := h.run()
			assertRefusal(t, err, contract.RefusalReviewerUnavailable)
		}
		_, err, _ := h.run()
		assertRefusal(t, err, contract.RefusalReceiptBlocked)
		h.want(5, 0)
	})
}

func TestIncompleteReviewIsNeverStoredAsResult(t *testing.T) {
	h := newHarness(t, reviewer.Result{RawOutput: `{"verdict":"REVIEW_INCOMPLETE"}`})
	_, err, _ := h.run()
	assertRefusal(t, err, contract.RefusalVerdictIncomplete)
	h.wantState(receipt.StateFailed)
	h.rev.result = approveResult()
	if res, err, _ := h.run(); err != nil || !res.OK {
		t.Fatalf("retry = %+v, %v", res, err)
	}
	h.want(2, 1)
}

func TestUncertainPublicationIsPostedOnlyOnProof(t *testing.T) {
	setup := func(t *testing.T) *harness {
		h := newHarness(t, requestChangesResult())
		if _, _, crashed := h.run(func(f *landingForge) { f.beforePost = func() { panic(crash{}) } }); !crashed {
			t.Fatal("run did not crash")
		}
		return h
	}

	t.Run("history cannot be read", func(t *testing.T) {
		h := setup(t)
		_, err, _ := h.run(func(f *landingForge) {
			f.listErr = contract.NewRefusal(contract.RefusalForgeTimeout, "synthetic")
		})
		assertRefusal(t, err, contract.RefusalPublicationUncertain)
		h.want(1, 0)
		h.wantState(receipt.StatePublicationUncertain)
	})

	t.Run("another run posted a different decision", func(t *testing.T) {
		h := setup(t)
		other := *h
		other.rev, other.logs = &fakeReviewer{result: approveResult()}, bytes.Buffer{}
		other.req.Focus = "synthetic focus"
		if res, err, _ := other.run(); err != nil || !res.OK {
			t.Fatalf("other run = %+v, %v", res, err)
		}
		res, err, _ := h.run()
		assertRefusal(t, err, contract.RefusalReviewExists)
		if res.Posted != nil {
			t.Fatalf("a foreign review was reported as posted: %+v", res.Posted)
		}
		h.want(1, 0)
		h.wantState(receipt.StatePublicationUncertain)
	})
}

// Another run of the same head with other inputs posts the same decision. Its
// review must not pass for the stored one, whose finding is not on the forge.
func TestForeignReviewWithSameDecisionIsNotOwn(t *testing.T) {
	foreign := func(h *harness) {
		h.t.Helper()
		other := *h
		other.rev, other.logs = &fakeReviewer{result: rejecting(contract.SeverityBlocker, "hello.go")}, bytes.Buffer{}
		other.req.Focus = "synthetic focus"
		if res, err, _ := other.run(); err != nil || !res.OK {
			h.t.Fatalf("other run = %+v, %v", res, err)
		}
	}
	refused := func(h *harness, res *contract.ReviewResult, err error) {
		h.t.Helper()
		assertRefusal(h.t, err, contract.RefusalReviewExists)
		if res.Posted != nil {
			h.t.Fatalf("a foreign review was reported as posted: %+v", res.Posted)
		}
		h.wantState(receipt.StatePublicationUncertain)
	}
	for _, tc := range []struct {
		name      string
		mode      PostMode
		dismissed bool
	}{{"review", PostReview, false}, {"dismissed review", PostReview, true}, {"comment", PostComment, false}} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, requestChangesResult())
			h.req.Post = tc.mode
			// The process dies after the POST, and the forge never kept the review.
			if _, _, crashed := h.run(func(f *landingForge) { f.afterPost = func() { panic(crash{}) } }); !crashed {
				t.Fatal("run did not crash")
			}
			h.forge.reviews, h.forge.comments = nil, nil
			foreign(h)
			if tc.dismissed {
				h.forge.reviews[0].State = "DISMISSED"
			}
			res, err, _ := h.run()
			refused(h, res, err)
			h.want(1, 1)
		})
	}

	t.Run("failed POST", func(t *testing.T) {
		h := newHarness(t, requestChangesResult())
		res, err, _ := h.run(func(f *landingForge) {
			f.beforePost = func() {
				h.opts.LockRoot = t.TempDir() // the other run is on another host
				foreign(h)
				f.postReviewErrs = make([]error, f.postReviewCalls+1)
				f.postReviewErrs[f.postReviewCalls] = contract.NewRefusal(contract.RefusalForgeTimeout, "synthetic")
			}
		})
		refused(h, res, err)
	})
}

// A forge may change line endings and white space, and a person may dismiss the
// review. It is still the stored one.
func TestOwnReviewIsFoundAfterForgeChanges(t *testing.T) {
	for _, mode := range []PostMode{PostReview, PostComment} {
		t.Run(string(mode), func(t *testing.T) {
			h := newHarness(t, requestChangesResult())
			h.req.Post = mode
			if _, _, crashed := h.run(func(f *landingForge) { f.afterPost = func() { panic(crash{}) } }); !crashed {
				t.Fatal("run did not crash")
			}
			changed := func(body string) string { return strings.ReplaceAll(body, "\n", " \r\n") + "\r\n" }
			for i := range h.forge.reviews {
				h.forge.reviews[i].Body, h.forge.reviews[i].State = changed(h.forge.reviews[i].Body), "DISMISSED"
			}
			for i := range h.forge.comments {
				h.forge.comments[i].Body = changed(h.forge.comments[i].Body)
			}
			if res, err, _ := h.run(); err != nil || !res.OK || res.Posted == nil {
				t.Fatalf("second run = %+v, %v", res, err)
			}
			h.want(1, 1)
			h.wantState(receipt.StatePublished)
		})
	}
}

// One head on two bases is two changes: neither a review nor a receipt of one
// blocks the other or passes for it.
func TestSameHeadOnAnotherBaseIsAnotherReview(t *testing.T) {
	h := newHarness(t, approveResult())
	h.req.NoCleanRefresh = true
	if _, _, crashed := h.run(func(f *landingForge) { f.beforePost = func() { panic(crash{}) } }); !crashed {
		t.Fatal("run did not crash")
	}
	h.wantState(receipt.StatePublicationUncertain)

	h.forge.pr.BaseSHA = testOldBaseSHA
	if res, err, _ := h.run(); err != nil || !res.OK || res.Base != testOldBaseSHA {
		t.Fatalf("review on another base = %+v, %v", res, err)
	}
	h.want(2, 1)

	// The other review proves nothing about the stored one, which is posted now.
	h.forge.pr.BaseSHA = testBaseSHA
	if res, err, _ := h.run(); err != nil || !res.OK || res.Posted == nil || res.Base != testBaseSHA {
		t.Fatalf("resumed review = %+v, %v", res, err)
	}
	h.want(2, 2)

	for _, base := range []string{testBaseSHA, testOldBaseSHA} {
		h.forge.pr.BaseSHA = base
		_, err, _ := h.run()
		assertRefusal(t, err, contract.RefusalReviewExists)
	}
	h.want(2, 2)
}

func TestHeadMovedBeforePostKeepsResult(t *testing.T) {
	h := newHarness(t, approveResult())
	moved := *h.forge.pr
	moved.HeadSHA = testMovedSHA
	h.forge.prSequence = []*forge.PullRequest{h.forge.pr, &moved}
	_, err, _ := h.run()
	assertRefusal(t, err, contract.RefusalHeadMoved)
	h.wantState(receipt.StateCompleted)
	h.forge.prSequence = nil
	if res, err, _ := h.run(); err != nil || !res.OK {
		t.Fatalf("resume = %+v, %v", res, err)
	}
	h.want(1, 1)
}

func TestReceiptIdentityCoversReviewInputs(t *testing.T) {
	cfg := &config.Config{Reviewers: map[string]config.ReviewerConfig{"primary": {Kind: "direct", Model: "m-1"}}}
	cfg.Routing.DefaultReviewer = "primary"
	router := func(change func(*config.Config)) *routing.Router {
		c := *cfg
		c.Reviewers = map[string]config.ReviewerConfig{"primary": cfg.Reviewers["primary"]}
		change(&c)
		r, err := routing.NewRouter(&c, func(string) (reviewer.Reviewer, error) { return nil, nil })
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	type input struct {
		opts     Options
		req      RunRequest
		pr       forge.PullRequest
		reviews  []forge.ReviewRecord
		identity string
	}
	framed := func(head string) string {
		return "<!-- review-guard:" + head + " -->\n<!-- review-guard-base:" + testBaseSHA + " -->\n\nx\n\nReviewed-Head: " + head
	}
	id := func(change func(*input)) receipt.Identity {
		in := input{
			opts: Options{Forge: newFakeForge(t), StateDir: "/state", ForgeURL: "https://a.example.test", Router: router(func(*config.Config) {})},
			req:  RunRequest{Repository: testRepo, PullRequest: 42, Post: PostReview},
			pr:   *newFakeForge(t).pr, identity: testIdentity,
		}
		change(&in)
		e, err := New(in.opts)
		if err != nil {
			t.Fatal(err)
		}
		got, err := e.receiptIdentity(in.req, in.identity, &in.pr, in.reviews, false)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	base := id(func(*input) {})
	for name, change := range map[string]func(*input){
		"unchanged":       func(*input) {},
		"repository case": func(in *input) { in.req.Repository = strings.ToUpper(testRepo) },
		"own review of this head": func(in *input) {
			in.reviews = []forge.ReviewRecord{{ID: 1, Author: testIdentity, State: "CHANGES_REQUESTED", Body: framed(testHeadSHA)}}
		},
	} {
		if id(change) != base {
			t.Errorf("%s changed the identity", name)
		}
	}
	for name, change := range map[string]func(*input){
		"repository":        func(in *input) { in.req.Repository = "example-org/other" },
		"pull request":      func(in *input) { in.req.PullRequest = 43 },
		"base":              func(in *input) { in.pr.BaseSHA = testOldBaseSHA },
		"head":              func(in *input) { in.pr.HeadSHA = testMovedSHA },
		"reviewer identity": func(in *input) { in.identity = "other[bot]" },
		"forge":             func(in *input) { in.opts.ForgeURL = "https://b.example.test" },
		"post mode":         func(in *input) { in.req.Post = PostComment },
		"reviewer override": func(in *input) { in.req.Reviewer = "primary" },
		"focus":             func(in *input) { in.req.Focus = "locks" },
		"since head":        func(in *input) { in.req.SinceHead = testOldHeadSHA },
		"title":             func(in *input) { in.pr.Title = "other" },
		"body":              func(in *input) { in.pr.Body = "other" },
		"earlier review": func(in *input) {
			in.reviews = []forge.ReviewRecord{{ID: 1, Author: testIdentity, State: "CHANGES_REQUESTED", Body: framed(testOldHeadSHA)}}
		},
		"earlier review of this head on another base": func(in *input) {
			body := strings.ReplaceAll(framed(testHeadSHA), testBaseSHA, testOldBaseSHA)
			in.reviews = []forge.ReviewRecord{{ID: 1, Author: testIdentity, State: "CHANGES_REQUESTED", Body: body}}
		},
		"prompt texts": func(in *input) {
			p, err := prompt.DefaultProfile()
			if err != nil {
				t.Fatal(err)
			}
			p.Rubric += "Synthetic extra rule."
			in.opts.Profile = p
		},
		"model": func(in *input) {
			in.opts.Router = router(func(c *config.Config) { c.Reviewers["primary"] = config.ReviewerConfig{Kind: "direct", Model: "m-2"} })
		},
		"route": func(in *input) {
			in.opts.Router = router(func(c *config.Config) { c.Routing.TierOrdinary = "primary" })
		},
		"policy": func(in *input) {
			in.opts.Router = router(func(c *config.Config) { c.Policy.ProtectedPaths = []string{"**"} })
		},
		"max turns":       func(in *input) { in.opts.MaxTurns = 9 },
		"effort":          func(in *input) { in.opts.Effort = "high" },
		"stop rule":       func(in *input) { in.opts.StopRule.Enabled = true },
		"stop rule limit": func(in *input) { in.opts.StopRule.MaxRejections = 5 },
		"classifier escalate_only": func(in *input) {
			clf, err := classifier.NewClient(config.ClassifierConfig{Primary: config.ClassifierBackendConfig{URL: "https://clf.example.test"}, Tier: config.ClassifierTaskConfig{Mode: "escalate_only"}})
			if err != nil {
				t.Fatal(err)
			}
			in.opts.Classifier = clf
		},
	} {
		if id(change) == base {
			t.Errorf("%s did not change the identity", name)
		}
	}
	newCLF := func(cfg config.ClassifierConfig) *classifier.Client {
		t.Helper()
		clf, err := classifier.NewClient(cfg)
		if err != nil {
			t.Fatal(err)
		}
		return clf
	}
	if id(func(in *input) {
		in.opts.Classifier = newCLF(config.ClassifierConfig{Primary: config.ClassifierBackendConfig{URL: "https://clf.example.test"}, Tier: config.ClassifierTaskConfig{Mode: "shadow"}})
	}) != base {
		t.Error("classifier shadow changed the identity")
	}
	escCfg := func(url, model string, th float64) config.ClassifierConfig {
		return config.ClassifierConfig{
			Primary: config.ClassifierBackendConfig{URL: url, Model: model},
			Tier:    config.ClassifierTaskConfig{Mode: "escalate_only", Threshold: &th},
		}
	}
	escBase := id(func(in *input) { in.opts.Classifier = newCLF(escCfg("https://clf.example.test", "clf-1", 0.5)) })
	withPrimary := func(mod func(*config.ClassifierBackendConfig)) config.ClassifierConfig {
		c := escCfg("https://clf.example.test", "clf-1", 0.5)
		mod(&c.Primary)
		return c
	}
	for name, cfg := range map[string]config.ClassifierConfig{
		"classifier url":                    escCfg("https://clf2.example.test", "clf-1", 0.5),
		"classifier model":                  escCfg("https://clf.example.test", "clf-2", 0.5),
		"classifier threshold":              escCfg("https://clf.example.test", "clf-1", 0.7),
		"classifier primary timeout":        withPrimary(func(b *config.ClassifierBackendConfig) { b.TimeoutSeconds = new(20) }),
		"classifier primary health timeout": withPrimary(func(b *config.ClassifierBackendConfig) { b.HealthTimeoutSec = new(5) }),
		"classifier primary cooldown":       withPrimary(func(b *config.ClassifierBackendConfig) { b.CooldownSeconds = new(0) }),
	} {
		if id(func(in *input) { in.opts.Classifier = newCLF(cfg) }) == escBase {
			t.Errorf("%s did not change the identity", name)
		}
	}
	withFailover := func(mod func(*config.ClassifierBackendConfig)) config.ClassifierConfig {
		c := escCfg("https://clf.example.test", "clf-1", 0.5)
		c.Failover = config.ClassifierBackendConfig{URL: "https://fail.example.test"}
		mod(&c.Failover)
		return c
	}
	escFailoverBase := id(func(in *input) { in.opts.Classifier = newCLF(withFailover(func(*config.ClassifierBackendConfig) {})) })
	for name, cfg := range map[string]config.ClassifierConfig{
		"classifier failover timeout":        withFailover(func(b *config.ClassifierBackendConfig) { b.TimeoutSeconds = new(20) }),
		"classifier failover health timeout": withFailover(func(b *config.ClassifierBackendConfig) { b.HealthTimeoutSec = new(5) }),
		"classifier failover cooldown":       withFailover(func(b *config.ClassifierBackendConfig) { b.CooldownSeconds = new(0) }),
	} {
		if id(func(in *input) { in.opts.Classifier = newCLF(cfg) }) == escFailoverBase {
			t.Errorf("%s did not change the identity", name)
		}
	}
	legacyBase := id(func(in *input) {
		in.opts.Classifier = newCLF(config.ClassifierConfig{Mode: "escalate_only", PrimaryURL: "https://clf.example.test", TimeoutSeconds: new(10)})
	})
	if id(func(in *input) {
		in.opts.Classifier = newCLF(config.ClassifierConfig{Mode: "escalate_only", PrimaryURL: "https://clf.example.test", TimeoutSeconds: new(20)})
	}) == legacyBase {
		t.Error("classifier legacy timeout_seconds did not change the identity")
	}

	writeKeyFile := func(dir, name, val string) string {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(val), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	keyDir := filepath.Join(t.TempDir(), "keys")
	if err := os.Mkdir(keyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	const k1, k2 = "example-fp-key-one", "example-fp-key-two"
	t.Setenv("TEST_CLF_FP_ENV1", k1)
	t.Setenv("TEST_CLF_FP_ENV2", k1)
	kf1 := writeKeyFile(keyDir, "k1", k1)
	kf2 := writeKeyFile(keyDir, "k2", k1)

	for _, scope := range []string{"primary", "failover"} {
		baseNoAuth := escBase
		mk := func(env, file string) config.ClassifierConfig {
			c := escCfg("https://clf.example.test", "clf-1", 0.5)
			if scope == "primary" {
				c.Primary.APIKeyEnv, c.Primary.APIKeyFile = env, file
			} else {
				c.Failover = config.ClassifierBackendConfig{URL: "https://fail.example.test", APIKeyEnv: env, APIKeyFile: file}
			}
			return c
		}
		if scope == "failover" {
			baseNoAuth = id(func(in *input) { in.opts.Classifier = newCLF(mk("", "")) })
		}
		env1CLF := newCLF(mk("TEST_CLF_FP_ENV1", ""))
		if fp := env1CLF.TierReceiptFingerprint(); strings.Contains(fp, k1) {
			t.Fatalf("%s fingerprint leaked raw env key: %s", scope, fp)
		}
		env1ID := id(func(in *input) { in.opts.Classifier = env1CLF })
		if env1ID == baseNoAuth || strings.Contains(env1ID.Policy, k1) {
			t.Errorf("%s adding api_key_env did not change identity or leaked key", scope)
		}
		if id(func(in *input) { in.opts.Classifier = newCLF(mk("TEST_CLF_FP_ENV2", "")) }) == env1ID {
			t.Errorf("%s changing api_key_env name did not change identity", scope)
		}
		t.Setenv("TEST_CLF_FP_ENV1", k2)
		if id(func(in *input) { in.opts.Classifier = newCLF(mk("TEST_CLF_FP_ENV1", "")) }) == env1ID {
			t.Errorf("%s rotating api_key_env value did not change identity", scope)
		}
		t.Setenv("TEST_CLF_FP_ENV1", k1)

		writeKeyFile(keyDir, "k1", k1)
		file1CLF := newCLF(mk("", kf1))
		if fp := file1CLF.TierReceiptFingerprint(); strings.Contains(fp, k1) {
			t.Fatalf("%s fingerprint leaked raw file key: %s", scope, fp)
		}
		file1ID := id(func(in *input) { in.opts.Classifier = file1CLF })
		if file1ID == baseNoAuth || strings.Contains(file1ID.Policy, k1) {
			t.Errorf("%s adding api_key_file did not change identity or leaked key", scope)
		}
		if id(func(in *input) { in.opts.Classifier = newCLF(mk("", kf2)) }) == file1ID {
			t.Errorf("%s changing api_key_file path did not change identity", scope)
		}
		writeKeyFile(keyDir, "k1", k2)
		if id(func(in *input) { in.opts.Classifier = newCLF(mk("", kf1)) }) == file1ID {
			t.Errorf("%s rotating api_key_file value did not change identity", scope)
		}
	}
	overrideNoCLF := id(func(in *input) { in.req.Reviewer = "primary" })
	if id(func(in *input) {
		in.req.Reviewer = "primary"
		in.opts.Classifier = newCLF(escCfg("https://clf.example.test", "clf-1", 0.5))
	}) != overrideNoCLF {
		t.Error("--reviewer override did not ignore classifier tier settings")
	}
}

func TestClassifierEscalationDoesNotReuseOrdinaryReceipt(t *testing.T) {
	intPtr := func(v int) *int { return &v }
	int64Ptr := func(v int64) *int64 { return &v }
	cfg := &config.Config{
		Policy: config.PolicyConfig{
			OrdinaryMaxDiffBytes: int64Ptr(10000), OrdinaryMaxFiles: intPtr(10),
			BudgetSeconds: intPtr(300), StepTimeoutSeconds: intPtr(120),
			FallbackMarginSeconds: intPtr(30), FirstProgressTimeoutSeconds: intPtr(60), IdleTimeoutSeconds: intPtr(60),
		},
		Reviewers: map[string]config.ReviewerConfig{
			"primary": {Kind: "direct", BaseURL: "https://a.example.test/v1", Model: "m-1"},
			"stage2":  {Kind: "direct", BaseURL: "https://b.example.test/v1", Model: "m-2"},
		},
		Routing: config.RoutingConfig{
			DefaultReviewer: "primary", TierOrdinaryChain: []string{"primary"},
			TierProtectedStage1Chain: []string{"primary"}, TierProtectedStage2Chain: []string{"stage2"},
		},
	}
	var called []string
	router, err := routing.NewRouter(cfg, func(name string) (reviewer.Reviewer, error) {
		called = append(called, name)
		return &fakeReviewer{result: approveResult()}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	stateDir, lockRoot, tmpBase := filepath.Join(t.TempDir(), "state"), t.TempDir(), t.TempDir()
	ff := &landingForge{fakeForge: newFakeForge(t), onUnmoved: func() { panic(crash{}) }}
	req := RunRequest{Repository: testRepo, PullRequest: 42, Post: PostReview}
	runWith := func(clf *classifier.Client) (res *contract.ReviewResult, runErr error, crashed bool) {
		eng, err := New(Options{Forge: ff, Router: router, Classifier: clf, Policy: &cfg.Policy, StateDir: stateDir, ForgeURL: "https://a.example.test", LockRoot: lockRoot, TempBaseDir: tmpBase})
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			if r := recover(); r != nil {
				if _, ok := r.(crash); !ok {
					panic(r)
				}
				crashed = true
			}
		}()
		res, runErr = eng.Review(context.Background(), req)
		return res, runErr, false
	}

	if _, err, crashed := runWith(nil); !crashed {
		t.Fatalf("first run did not crash after completeReceipt: %v", err)
	}
	if strings.Join(called, ",") != "primary" || ff.posts != 0 {
		t.Fatalf("first run called=%v posts=%d, want [primary] and 0 posts", called, ff.posts)
	}

	called = nil
	ff.onUnmoved = nil
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"model":"clf-1","answers":{"needs_deep_audit":{"noul":0.9}}}`))
	}))
	t.Cleanup(srv.Close)
	clf, err := classifier.NewClient(config.ClassifierConfig{Primary: config.ClassifierBackendConfig{URL: srv.URL}, Tier: config.ClassifierTaskConfig{Mode: "escalate_only"}})
	if err != nil {
		t.Fatal(err)
	}
	res, err, _ := runWith(clf)
	if err != nil || !res.OK || res.Tier != "tier_protected" || res.TierReason != "classifier_escalated" || res.Stage != "stage2" || strings.Join(called, ",") != "primary,stage2" || ff.posts != 1 {
		t.Fatalf("second run res=%+v err=%v called=%v posts=%d", res, err, called, ff.posts)
	}

	t.Run("short_to_long_timeout", func(t *testing.T) {
		stateDir, lockRoot, tmpBase = filepath.Join(t.TempDir(), "state"), t.TempDir(), t.TempDir()
		ff = &landingForge{fakeForge: newFakeForge(t), onUnmoved: func() { panic(crash{}) }}
		called = nil
		slowSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			timer := time.NewTimer(1100 * time.Millisecond)
			defer timer.Stop()
			select {
			case <-timer.C:
				_, _ = w.Write([]byte(`{"model":"clf-1","answers":{"needs_deep_audit":{"noul":0.9}}}`))
			case <-r.Context().Done():
			}
		}))
		t.Cleanup(slowSrv.Close)
		shortCLF, err := classifier.NewClient(config.ClassifierConfig{Primary: config.ClassifierBackendConfig{URL: slowSrv.URL, TimeoutSeconds: new(1)}, Tier: config.ClassifierTaskConfig{Mode: "escalate_only"}})
		if err != nil {
			t.Fatal(err)
		}
		if _, err, crashed := runWith(shortCLF); !crashed {
			t.Fatalf("short-timeout run did not crash after completeReceipt: %v", err)
		}
		if strings.Join(called, ",") != "primary" || ff.posts != 0 {
			t.Fatalf("short-timeout run called=%v posts=%d, want [primary] and 0 posts", called, ff.posts)
		}

		called = nil
		ff.onUnmoved = nil
		longCLF, err := classifier.NewClient(config.ClassifierConfig{Primary: config.ClassifierBackendConfig{URL: slowSrv.URL, TimeoutSeconds: new(10)}, Tier: config.ClassifierTaskConfig{Mode: "escalate_only"}})
		if err != nil {
			t.Fatal(err)
		}
		res, err, _ := runWith(longCLF)
		if err != nil || !res.OK || res.Tier != "tier_protected" || res.TierReason != "classifier_escalated" || res.Stage != "stage2" || strings.Join(called, ",") != "primary,stage2" || ff.posts != 1 {
			t.Fatalf("long-timeout retry res=%+v err=%v called=%v posts=%d", res, err, called, ff.posts)
		}
	})

	for _, kind := range []string{"api_key_env", "api_key_file"} {
		t.Run("auth_401_to_"+kind, func(t *testing.T) {
			const authKey = "example-auth-recovery-key"
			stateDir, lockRoot, tmpBase = filepath.Join(t.TempDir(), "state"), t.TempDir(), t.TempDir()
			ff = &landingForge{fakeForge: newFakeForge(t), onUnmoved: func() { panic(crash{}) }}
			called = nil
			authSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Authorization") != "Bearer "+authKey {
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				_, _ = w.Write([]byte(`{"model":"clf-1","answers":{"needs_deep_audit":{"noul":0.9}}}`))
			}))
			t.Cleanup(authSrv.Close)

			unauthCLF, err := classifier.NewClient(config.ClassifierConfig{
				Primary: config.ClassifierBackendConfig{URL: authSrv.URL},
				Tier:    config.ClassifierTaskConfig{Mode: "escalate_only"},
			})
			if err != nil {
				t.Fatal(err)
			}
			if _, err, crashed := runWith(unauthCLF); !crashed {
				t.Fatalf("unauthenticated run did not crash after completeReceipt: %v", err)
			}
			if strings.Join(called, ",") != "primary" || ff.posts != 0 {
				t.Fatalf("unauthenticated run called=%v posts=%d, want [primary] and 0 posts", called, ff.posts)
			}

			primary := config.ClassifierBackendConfig{URL: authSrv.URL}
			if kind == "api_key_env" {
				t.Setenv("TEST_CLF_RECOV_KEY", authKey)
				primary.APIKeyEnv = "TEST_CLF_RECOV_KEY"
			} else {
				keyDir := filepath.Join(t.TempDir(), "keys")
				if err := os.Mkdir(keyDir, 0o700); err != nil {
					t.Fatal(err)
				}
				kf := filepath.Join(keyDir, "clf.key")
				if err := os.WriteFile(kf, []byte(authKey), 0o600); err != nil {
					t.Fatal(err)
				}
				primary.APIKeyFile = kf
			}
			called = nil
			ff.onUnmoved = nil
			authCLF, err := classifier.NewClient(config.ClassifierConfig{
				Primary: primary,
				Tier:    config.ClassifierTaskConfig{Mode: "escalate_only"},
			})
			if err != nil {
				t.Fatal(err)
			}
			res, err, _ := runWith(authCLF)
			if err != nil || !res.OK || res.Tier != "tier_protected" || res.TierReason != "classifier_escalated" || res.Stage != "stage2" || strings.Join(called, ",") != "primary,stage2" || ff.posts != 1 {
				t.Fatalf("authenticated retry res=%+v err=%v called=%v posts=%d", res, err, called, ff.posts)
			}
		})
	}

	t.Run("same_config_500_to_200", func(t *testing.T) {
		stateDir, lockRoot, tmpBase = filepath.Join(t.TempDir(), "state"), t.TempDir(), t.TempDir()
		ff = &landingForge{fakeForge: newFakeForge(t), onUnmoved: func() { panic(crash{}) }}
		called = nil
		var healthy atomic.Bool
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if !healthy.Load() {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			_, _ = w.Write([]byte(`{"model":"clf-1","answers":{"needs_deep_audit":{"noul":0.9}}}`))
		}))
		t.Cleanup(srv.Close)
		clf, err := classifier.NewClient(config.ClassifierConfig{
			Primary: config.ClassifierBackendConfig{URL: srv.URL, CooldownSeconds: new(0)},
			Tier:    config.ClassifierTaskConfig{Mode: "escalate_only"},
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err, crashed := runWith(clf); !crashed {
			t.Fatalf("500 run did not crash after completeReceipt: %v", err)
		}
		if strings.Join(called, ",") != "primary" || ff.posts != 0 {
			t.Fatalf("500 run called=%v posts=%d", called, ff.posts)
		}
		healthy.Store(true)
		called = nil
		ff.onUnmoved = nil
		res, err, _ := runWith(clf)
		if err != nil || !res.OK || res.Tier != "tier_protected" || res.TierReason != "classifier_escalated" || res.Stage != "stage2" || strings.Join(called, ",") != "primary,stage2" || ff.posts != 1 {
			t.Fatalf("200 retry res=%+v err=%v called=%v posts=%d", res, err, called, ff.posts)
		}
	})

	t.Run("same_config_failover_recovers", func(t *testing.T) {
		stateDir, lockRoot, tmpBase = filepath.Join(t.TempDir(), "state"), t.TempDir(), t.TempDir()
		ff = &landingForge{fakeForge: newFakeForge(t), onUnmoved: func() { panic(crash{}) }}
		called = nil
		var failHealthy atomic.Bool
		pSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusInternalServerError) }))
		t.Cleanup(pSrv.Close)
		fSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if !failHealthy.Load() {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			_, _ = w.Write([]byte(`{"model":"clf-f","answers":{"needs_deep_audit":{"noul":0.9}}}`))
		}))
		t.Cleanup(fSrv.Close)
		clf, err := classifier.NewClient(config.ClassifierConfig{
			Primary:  config.ClassifierBackendConfig{URL: pSrv.URL, CooldownSeconds: new(0)},
			Failover: config.ClassifierBackendConfig{URL: fSrv.URL, CooldownSeconds: new(0)},
			Tier:     config.ClassifierTaskConfig{Mode: "escalate_only"},
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err, crashed := runWith(clf); !crashed {
			t.Fatalf("both-500 run did not crash after completeReceipt: %v", err)
		}
		if strings.Join(called, ",") != "primary" || ff.posts != 0 {
			t.Fatalf("both-500 run called=%v posts=%d", called, ff.posts)
		}
		failHealthy.Store(true)
		called = nil
		ff.onUnmoved = nil
		res, err, _ := runWith(clf)
		if err != nil || !res.OK || res.Tier != "tier_protected" || res.TierReason != "classifier_escalated" || res.Stage != "stage2" || strings.Join(called, ",") != "primary,stage2" || ff.posts != 1 {
			t.Fatalf("failover retry res=%+v err=%v called=%v posts=%d", res, err, called, ff.posts)
		}
	})

	t.Run("same_config_still_ordinary_reuses_receipt", func(t *testing.T) {
		stateDir, lockRoot, tmpBase = filepath.Join(t.TempDir(), "state"), t.TempDir(), t.TempDir()
		ff = &landingForge{fakeForge: newFakeForge(t), onUnmoved: func() { panic(crash{}) }}
		called = nil
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`{"model":"clf-1","answers":{"needs_deep_audit":{"noul":0.1}}}`))
		}))
		t.Cleanup(srv.Close)
		clf, err := classifier.NewClient(config.ClassifierConfig{
			Primary: config.ClassifierBackendConfig{URL: srv.URL},
			Tier:    config.ClassifierTaskConfig{Mode: "escalate_only"},
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err, crashed := runWith(clf); !crashed {
			t.Fatalf("first ordinary run did not crash after completeReceipt: %v", err)
		}
		if strings.Join(called, ",") != "primary" || ff.posts != 0 {
			t.Fatalf("first ordinary run called=%v posts=%d", called, ff.posts)
		}
		called = nil
		ff.onUnmoved = nil
		res, err, _ := runWith(clf)
		if err != nil || !res.OK || res.Tier != "tier_ordinary" || len(called) != 0 || ff.posts != 1 {
			t.Fatalf("ordinary reuse res=%+v err=%v called=%v posts=%d", res, err, called, ff.posts)
		}
	})

	for _, run3Mode := range []string{"http_500", "below_threshold"} {
		t.Run("three_run_escalated_receipt_preferred_over_ordinary/"+run3Mode, func(t *testing.T) {
			stateDir, lockRoot, tmpBase = filepath.Join(t.TempDir(), "state"), t.TempDir(), t.TempDir()
			ff = &landingForge{fakeForge: newFakeForge(t), onUnmoved: func() { panic(crash{}) }}
			var mode atomic.Value
			mode.Store("http_500")
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				switch mode.Load().(string) {
				case "http_500":
					w.WriteHeader(http.StatusInternalServerError)
				case "escalate":
					_, _ = w.Write([]byte(`{"model":"clf-1","answers":{"needs_deep_audit":{"noul":0.9}}}`))
				default:
					_, _ = w.Write([]byte(`{"model":"clf-1","answers":{"needs_deep_audit":{"noul":0.1}}}`))
				}
			}))
			t.Cleanup(srv.Close)
			clf, err := classifier.NewClient(config.ClassifierConfig{
				Primary: config.ClassifierBackendConfig{URL: srv.URL, CooldownSeconds: new(0)},
				Tier:    config.ClassifierTaskConfig{Mode: "escalate_only"},
			})
			if err != nil {
				t.Fatal(err)
			}

			called = nil
			if _, err, crashed := runWith(clf); !crashed || strings.Join(called, ",") != "primary" || ff.posts != 0 {
				t.Fatalf("run 1 crashed=%v err=%v called=%v posts=%d", crashed, err, called, ff.posts)
			}
			mode.Store("escalate")
			called = nil
			ff.prReads = 0
			if _, err, crashed := runWith(clf); !crashed || strings.Join(called, ",") != "primary,stage2" || ff.posts != 0 {
				t.Fatalf("run 2 crashed=%v err=%v called=%v posts=%d", crashed, err, called, ff.posts)
			}
			mode.Store(run3Mode)
			called = nil
			ff.onUnmoved = nil
			res, err, _ := runWith(clf)
			if err != nil || !res.OK || res.Tier != "tier_protected" || res.TierReason != "classifier_escalated" || res.Stage != "stage2" || len(called) != 0 || ff.posts != 1 {
				t.Fatalf("run 3 (%s) res=%+v err=%v called=%v posts=%d", run3Mode, res, err, called, ff.posts)
			}
		})
	}

	t.Run("fresh_escalation_uses_escalated_identity", func(t *testing.T) {
		stateDir, lockRoot, tmpBase = filepath.Join(t.TempDir(), "state"), t.TempDir(), t.TempDir()
		ff = &landingForge{fakeForge: newFakeForge(t), onUnmoved: func() { panic(crash{}) }}
		var healthy atomic.Bool
		healthy.Store(true)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if !healthy.Load() {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			_, _ = w.Write([]byte(`{"model":"clf-1","answers":{"needs_deep_audit":{"noul":0.9}}}`))
		}))
		t.Cleanup(srv.Close)
		clf, err := classifier.NewClient(config.ClassifierConfig{
			Primary: config.ClassifierBackendConfig{URL: srv.URL, CooldownSeconds: new(0)},
			Tier:    config.ClassifierTaskConfig{Mode: "escalate_only"},
		})
		if err != nil {
			t.Fatal(err)
		}

		called = nil
		if _, err, crashed := runWith(clf); !crashed || strings.Join(called, ",") != "primary,stage2" || ff.posts != 0 {
			t.Fatalf("run 1 crashed=%v err=%v called=%v posts=%d", crashed, err, called, ff.posts)
		}
		healthy.Store(false)
		called = nil
		ff.onUnmoved = nil
		res, err, _ := runWith(clf)
		if err != nil || !res.OK || res.Tier != "tier_protected" || res.TierReason != "classifier_escalated" || res.Stage != "stage2" || len(called) != 0 || ff.posts != 1 {
			t.Fatalf("run 2 res=%+v err=%v called=%v posts=%d", res, err, called, ff.posts)
		}
	})
}

func TestRunsWithoutReceipt(t *testing.T) {
	for name, change := range map[string]func(*harness){
		"post none":    func(h *harness) { h.req.Post = PostNone },
		"no state dir": func(h *harness) { h.opts.StateDir = "" },
		"fork": func(h *harness) {
			h.forge.pr.IsFork = true
			h.opts.AllowFork, h.opts.ForkAllowedReviewers = true, []string{"primary"}
		},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, approveResult())
			dir := h.opts.StateDir
			change(h)
			if res, err, _ := h.run(); err != nil || !res.OK {
				t.Fatalf("run = %+v, %v", res, err)
			}
			if _, err := os.Lstat(dir); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("state directory was touched: %v", err)
			}
		})
	}

	t.Run("clean refresh", func(t *testing.T) {
		h := newHarness(t, approveResult())
		h.forge.reviews = []forge.ReviewRecord{{
			ID: 10, NodeID: "PRR_10", Author: testIdentity, State: "APPROVED", SubmittedAt: "2026-05-01T09:00:00Z",
			Body: "<!-- review-guard:" + testOldHeadSHA + " -->\n<!-- review-guard-base:" + testOldBaseSHA + " -->\n" + verdict.DefaultEvidenceMarker + "\n\nx\n\nReviewed-Head: " + testOldHeadSHA,
		}}
		h.opts.ProveCleanRefresh = func(context.Context, string, string, string, string, string) contract.CleanRefreshResult {
			return contract.CleanRefreshResult{Approved: true}
		}
		res, err, _ := h.run()
		if err != nil || !res.OK || !res.CleanRefresh.Approved {
			t.Fatalf("run = %+v, %v", res, err)
		}
		h.want(0, 1)
		if got := h.stored(); got != "" {
			t.Fatalf("a clean refresh wrote %s", got)
		}
	})
}

func TestUnusableStateFailsBeforeModelCall(t *testing.T) {
	for name, tc := range map[string]struct {
		spoil func(dir string) error
		want  contract.RefusalCode
	}{
		"unreadable receipt": {func(dir string) error {
			names, _ := filepath.Glob(filepath.Join(dir, "*.json"))
			return os.WriteFile(names[0], []byte("{"), 0o600)
		}, contract.RefusalHistoryUnreadable},
		"directory is a file": {func(dir string) error {
			return errors.Join(os.RemoveAll(dir), os.WriteFile(dir, nil, 0o600))
		}, contract.RefusalLockUnsafe},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, approveResult())
			if _, _, crashed := h.run(func(f *landingForge) { f.onUnmoved = func() { panic(crash{}) } }); !crashed {
				t.Fatal("run did not crash")
			}
			if err := tc.spoil(h.opts.StateDir); err != nil {
				t.Fatal(err)
			}
			_, err, _ := h.run()
			assertRefusal(t, err, tc.want)
			h.want(1, 0)
		})
	}
}

func TestNewChecksStateOptions(t *testing.T) {
	for name, opts := range map[string]Options{
		"stop rule without state": {StopRule: stoprule.Config{Enabled: true}},
		"state without forge url": {StateDir: "/state"},
	} {
		opts.Forge = newFakeForge(t)
		_, err := New(opts)
		if err == nil {
			t.Fatalf("%s was accepted", name)
		}
		assertRefusal(t, err, contract.RefusalConfigInvalid)
	}
}

// stopRuleHarness routes hello.go to an ordinary or protected tier.
func stopRuleHarness(t *testing.T, result reviewer.Result, protected ...string) *harness {
	h := newHarness(t, result)
	cfg := &config.Config{Reviewers: map[string]config.ReviewerConfig{"primary": {Kind: "direct", Model: "m-1"}}}
	cfg.Routing.DefaultReviewer = "primary"
	cfg.Policy.ProtectedPaths = protected
	r, err := routing.NewRouter(cfg, func(string) (reviewer.Reviewer, error) { return h.rev, nil })
	if err != nil {
		t.Fatal(err)
	}
	h.opts.Router, h.opts.Policy = r, &cfg.Policy
	h.opts.StopRule = stoprule.Config{Enabled: true, MaxRejections: 2}
	return h
}

func (h *harness) head(n int) { h.forge.pr.HeadSHA = fmt.Sprintf("%040x", n) }

func (h *harness) reject(heads ...int) {
	h.t.Helper()
	for _, n := range heads {
		h.head(n)
		res, err, _ := h.run()
		if err != nil || res.Verdict.Verdict != contract.VerdictRequestChanges || len(res.DemotedFindings) != 0 {
			h.t.Fatalf("head %d = %+v, %v", n, res, err)
		}
	}
}

// streak returns the number of rejected heads on record for the current identity.
func (h *harness) streak() int {
	h.t.Helper()
	lane := (&Engine{forgeURL: h.opts.ForgeURL}).lane(h.req, h.forge.identity)
	d, err := stoprule.Decide(h.opts.StopRule, h.opts.StateDir, stoprule.Input{
		Lane: lane, Head: testMovedSHA, FindingsStatus: receipt.FindingsUnavailable, Verdict: &contract.Verdict{Verdict: contract.VerdictIncomplete}})
	if err != nil {
		h.t.Fatal(err)
	}
	return len(d.Transition.Before.Heads)
}

func TestStopRuleDemotesAfterLimit(t *testing.T) {
	for name, tc := range map[string]struct {
		result    reviewer.Result
		protected []string
		approve   bool
	}{
		"important":      {rejecting(contract.SeverityImportant, "hello.go"), nil, true},
		"blocker":        {rejecting(contract.SeverityBlocker, "hello.go"), nil, false},
		"protected path": {rejecting(contract.SeverityImportant, "hello.go"), []string{"hello.go"}, false},
		"unknown path":   {rejecting(contract.SeverityImportant, "other.go"), nil, false},
	} {
		t.Run(name, func(t *testing.T) {
			h := stopRuleHarness(t, tc.result, tc.protected...)
			h.reject(1, 2)
			if got := h.streak(); got != 2 {
				t.Fatalf("streak = %d, want 2", got)
			}
			h.head(3)
			res, err, _ := h.run()
			if err != nil {
				t.Fatal(err)
			}
			body := h.forge.lastReviewReq.Body
			if !tc.approve {
				if res.Verdict.Verdict != contract.VerdictRequestChanges || h.forge.lastReviewReq.Event != "REQUEST_CHANGES" ||
					strings.Contains(body, "Demoted by the stop rule") || h.streak() != 3 {
					t.Fatalf("result = %+v, streak = %d", res, h.streak())
				}
				return
			}
			if res.Verdict.Verdict != contract.VerdictApprove || h.forge.lastReviewReq.Event != "APPROVE" || h.streak() != 0 {
				t.Fatalf("result = %+v, streak = %d", res, h.streak())
			}
			if len(res.DemotedFindings) != 1 || res.DemotedFindings[0].Severity != contract.SeverityImportant {
				t.Fatalf("demoted = %+v", res.DemotedFindings)
			}
			if !strings.Contains(body, "### Demoted by the stop rule") || !strings.Contains(body, "- `hello.go:1`: "+testFinding) {
				t.Fatalf("posted body does not name the demoted finding:\n%s", body)
			}
			if strings.Contains(h.logs.String(), testFinding) {
				t.Fatal("telemetry leaked a finding")
			}
			if !strings.Contains(h.stored(), testFinding) {
				t.Fatal("the receipt does not keep the finding")
			}
		})
	}
}

// A rejection after a partial read is valid, but the rule must not turn it into
// an approval: nobody read the whole change.
func TestStopRuleNeedsReadDiff(t *testing.T) {
	result := rejecting(contract.SeverityImportant, "hello.go")
	result.DiffRead = false
	h := stopRuleHarness(t, result)
	h.reject(1, 2, 3)
	if got := h.forge.lastReviewReq; got.Event != "REQUEST_CHANGES" || strings.Contains(got.Body, "Demoted by the stop rule") {
		t.Fatalf("posted %s:\n%s", got.Event, got.Body)
	}
	if got := h.streak(); got != 3 {
		t.Fatalf("streak = %d, want 3", got)
	}
}

// Without a router the change has no tier, so the rule never demotes, with or
// without the proof. Each rejection still counts.
func TestStopRuleSingleReviewerNeverDemotes(t *testing.T) {
	for _, diffRead := range []bool{false, true} {
		t.Run(fmt.Sprintf("diff read %v", diffRead), func(t *testing.T) {
			result := rejecting(contract.SeverityImportant, "hello.go")
			result.DiffRead = diffRead
			h := newHarness(t, result)
			h.opts.StopRule = stoprule.Config{Enabled: true, MaxRejections: 2}
			h.reject(1, 2, 3)
			if got := h.streak(); got != 3 {
				t.Fatalf("streak = %d, want 3", got)
			}
		})
	}
}

// A rejection by one reviewer must not demote the first one of another.
func TestStopRuleKeepsReviewersApart(t *testing.T) {
	h := stopRuleHarness(t, rejecting(contract.SeverityImportant, "hello.go"))
	h.reject(1, 2)
	h.forge.identity = "second-reviewer[bot]"
	if got := h.streak(); got != 0 {
		t.Fatalf("streak of the second reviewer = %d, want 0", got)
	}
	h.reject(3)
	if got := h.streak(); got != 1 {
		t.Fatalf("streak of the second reviewer = %d, want 1", got)
	}
	h.forge.identity = testIdentity
	if got := h.streak(); got != 2 {
		t.Fatalf("streak of the first reviewer = %d, want 2", got)
	}
}

func TestStreakCountsOnlyProvenPublications(t *testing.T) {
	die := func() { panic(crash{}) }
	h := stopRuleHarness(t, rejecting(contract.SeverityImportant, "hello.go"))
	h.reject(1)

	// A review that was never posted does not count.
	h.head(2)
	if _, _, crashed := h.run(func(f *landingForge) { f.beforePost = die }); !crashed {
		t.Fatal("run did not crash")
	}
	if got := h.streak(); got != 1 {
		t.Fatalf("streak after a lost POST = %d, want 1", got)
	}

	// A posted review counts as soon as the next run proves it.
	h.head(3)
	if _, _, crashed := h.run(func(f *landingForge) { f.afterPost = die }); !crashed {
		t.Fatal("run did not crash")
	}
	if got := h.streak(); got != 1 {
		t.Fatalf("streak before the proof = %d, want 1", got)
	}
	if res, err, _ := h.run(); err != nil || res.Posted == nil {
		t.Fatalf("reconcile = %+v, %v", res, err)
	}
	if got := h.streak(); got != 2 {
		t.Fatalf("streak after the proof = %d, want 2", got)
	}

	// The demotion survives a crash: the resumed review still names it.
	h.head(4)
	if _, _, crashed := h.run(func(f *landingForge) { f.beforePost = die }); !crashed {
		t.Fatal("run did not crash")
	}
	models := h.rev.calls
	res, err, _ := h.run()
	if err != nil || res.Verdict.Verdict != contract.VerdictApprove || len(res.DemotedFindings) != 1 ||
		!strings.Contains(h.forge.lastReviewReq.Body, "Demoted by the stop rule") {
		t.Fatalf("resumed demotion = %+v, %v", res, err)
	}
	if h.rev.calls != models || h.streak() != 0 {
		t.Fatalf("model calls = %d, streak = %d", h.rev.calls-models, h.streak())
	}
}

// The forge has the review, but the streak cannot be stored. The run must say
// so, and the next one must finish the work without another POST.
func TestStreakFailureAfterPostIsSettledLater(t *testing.T) {
	h := stopRuleHarness(t, rejecting(contract.SeverityImportant, "hello.go"))
	h.reject(1)
	var streakFile string
	names, _ := filepath.Glob(filepath.Join(h.opts.StateDir, "*.json"))
	for _, name := range names {
		if data, _ := os.ReadFile(name); bytes.Contains(data, []byte(stoprule.Schema)) {
			streakFile = name
		}
	}
	good, err := os.ReadFile(streakFile)
	if err != nil {
		t.Fatal(err)
	}
	h.head(2)
	res, err, _ := h.run(func(f *landingForge) {
		f.afterPost = func() { _ = os.WriteFile(streakFile, []byte("{"), 0o600) }
	})
	assertRefusal(t, err, contract.RefusalHistoryUnreadable)
	if res.OK || res.Posted == nil {
		t.Fatalf("result = %+v, want a refusal with the posted review", res)
	}
	h.wantState(receipt.StatePublicationUncertain)

	res, err, _ = h.run()
	assertRefusal(t, err, contract.RefusalHistoryUnreadable)
	if res.OK || res.Posted == nil || res.Verdict == nil {
		t.Fatalf("second result = %+v, want a refusal with the posted review", res)
	}
	if err := os.WriteFile(streakFile, good, 0o600); err != nil {
		t.Fatal(err)
	}
	if res, err, _ := h.run(); err != nil || !res.OK || res.Posted == nil {
		t.Fatalf("settling run = %+v, %v", res, err)
	}
	h.want(2, 2)
	if got := h.streak(); got != 2 {
		t.Fatalf("streak = %d, want 2", got)
	}
}

func TestStopRuleIgnoresComments(t *testing.T) {
	h := stopRuleHarness(t, rejecting(contract.SeverityImportant, "hello.go"))
	h.req.Post = PostComment
	h.reject(1, 2, 3)
	if got := h.streak(); got != 0 {
		t.Fatalf("comments counted as %d rejections", got)
	}
}

// A review that is too large to store is posted as it is stored, with a note, so
// that a run after a crash finds its own review and never posts a second one.
func TestCutOffReviewIsPostedAsStored(t *testing.T) {
	die := func() { panic(crash{}) }
	v := contract.Verdict{Verdict: contract.VerdictRequestChanges}
	for range receipt.MaxFindings {
		v.Findings = append(v.Findings, contract.Finding{Severity: contract.SeverityOptional, Path: "hello.go", Summary: "synthetic"})
	}
	v.Findings = append(v.Findings, contract.Finding{Severity: contract.SeverityBlocker, Path: "hello.go", Summary: testFinding})
	raw, _ := contract.MarshalDeterministicJSON(v)
	for name, hook := range map[string]func(*landingForge){
		"no crash":       nil,
		"after complete": func(f *landingForge) { f.onUnmoved = die },
		"after post":     func(f *landingForge) { f.afterPost = die },
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, reviewer.Result{RawOutput: string(raw)})
			if hook != nil {
				if _, _, crashed := h.run(hook); !crashed {
					t.Fatal("run did not crash")
				}
			}
			res, err, _ := h.run()
			if err != nil || !res.OK || res.Posted == nil {
				t.Fatalf("run = %+v, %v", res, err)
			}
			if len(res.Verdict.Findings) != receipt.MaxFindings || res.FindingsOmitted != 1 {
				t.Fatalf("result has %d findings and %d omitted", len(res.Verdict.Findings), res.FindingsOmitted)
			}
			body := h.forge.lastReviewReq.Body
			if !strings.Contains(body, "**Findings cut off:** 1 more finding(s)") || !strings.Contains(body, testFinding) ||
				strings.Count(body, "**OPTIONAL**") != receipt.MaxFindings-1 {
				t.Fatalf("posted body does not match the stored review:\n%.400s", body)
			}
			h.want(1, 1)
			h.wantState(receipt.StatePublished)
		})
	}
}

func TestPublicationUncertainLegacyFindingOrderRecovery(t *testing.T) {
	v := contract.Verdict{
		Verdict:      contract.VerdictRequestChanges,
		VerdictBasis: "synthetic",
		Findings: []contract.Finding{
			{Severity: contract.SeverityOptional, Path: "opt.go", Line: 1, Summary: "OPT_FIRST"},
			{Severity: contract.SeverityBlocker, Path: "blk.go", Line: 2, Summary: testFinding},
		},
	}
	raw, _ := contract.MarshalDeterministicJSON(v)
	legacyBody := verdict.FrameReviewBody(verdict.FrameOptions{
		Base: testBaseSHA, Head: testHeadSHA, Verdict: &v, PreserveFindingOrder: true,
	})
	canonicalBody := verdict.FrameReviewBody(verdict.FrameOptions{
		Base: testBaseSHA, Head: testHeadSHA, Verdict: &v,
	})
	if verdict.SameBody(legacyBody, canonicalBody) {
		t.Fatal("expected legacy and canonical bodies to differ")
	}
	differentBody := verdict.FrameReviewBody(verdict.FrameOptions{
		Base: testBaseSHA, Head: testHeadSHA,
		Verdict: &contract.Verdict{Verdict: contract.VerdictRequestChanges, VerdictBasis: "other"},
	})

	for name, tc := range map[string]struct {
		body    string
		wantRef contract.RefusalCode
	}{
		"recovers legacy order":  {body: legacyBody},
		"refuses different body": {body: differentBody, wantRef: contract.RefusalReviewExists},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, reviewer.Result{Verdict: v, RawOutput: string(raw), Model: "test-model"})
			if _, err, crashed := h.run(func(f *landingForge) {
				f.afterPost = func() {
					f.reviews[len(f.reviews)-1].Body = tc.body
					panic(crash{})
				}
			}); !crashed {
				t.Fatalf("run did not crash: %v", err)
			}
			h.wantState(receipt.StatePublicationUncertain)

			res, err, _ := h.run()
			if tc.wantRef != "" {
				assertRefusal(t, err, tc.wantRef)
				h.want(1, 1)
				return
			}
			if err != nil || !res.OK || res.Posted == nil {
				t.Fatalf("recovery failed: res=%+v err=%v", res, err)
			}
			h.want(1, 1)
			h.wantState(receipt.StatePublished)
		})
	}
}

func TestReceiptIdentityRejectsPreEvidenceReceipt(t *testing.T) {
	h := newHarness(t, approveResult())
	e, err := New(Options{
		Forge: h.forge, Reviewer: h.rev, ReviewerName: h.opts.ReviewerName,
		LockRoot: h.opts.LockRoot, TempBaseDir: h.opts.TempBaseDir,
		StateDir: h.opts.StateDir, ForgeURL: h.opts.ForgeURL,
	})
	if err != nil {
		t.Fatal(err)
	}
	pr := h.forge.pr
	oldID := receipt.Identity{
		Repository:  strings.ToLower(h.req.Repository),
		PullRequest: h.req.PullRequest,
		Base:        pr.BaseSHA,
		Head:        pr.HeadSHA,
		Reviewer:    testIdentity,
		Policy: privfile.Key(
			h.opts.ForgeURL, string(h.req.Post), h.opts.ReviewerName, "", "",
			"", "", pr.Title, pr.Body, e.profile.Digest(),
			"0", "", "0s", "false", "0",
		),
	}
	newID, err := e.receiptIdentity(h.req, testIdentity, pr, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if newID == oldID {
		t.Fatal("receiptIdentity matched pre-evidence key without approval_evidence:read_proof_v1")
	}

	att, err := receipt.Acquire(h.opts.StateDir, oldID)
	if err != nil {
		t.Fatal(err)
	}
	if err := att.Start(); err != nil {
		att.Close()
		t.Fatal(err)
	}
	if err := att.Complete(&contract.ReviewResult{
		Schema: contract.SchemaVersion, Repository: oldID.Repository, PullRequest: h.req.PullRequest,
		Base: pr.BaseSHA, Head: pr.HeadSHA, ReviewerIdentity: testIdentity,
		Verdict: &contract.Verdict{Verdict: contract.VerdictApprove, VerdictBasis: "stale"},
	}); err != nil {
		att.Close()
		t.Fatal(err)
	}
	att.Close()

	res, err, _ := h.run()
	if err != nil || !res.OK || h.rev.calls != 1 || h.posts != 1 {
		t.Fatalf("expected fresh review instead of pre-evidence receipt: res=%+v err=%v calls=%d posts=%d", res, err, h.rev.calls, h.posts)
	}
	if !verdict.HasReadProofEvidence(h.forge.lastReviewReq.Body) {
		t.Fatalf("posted review missing evidence marker: %q", h.forge.lastReviewReq.Body)
	}
}
