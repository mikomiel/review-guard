package receipt_test

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/mikomiel/review-guard/internal/contract"
	"github.com/mikomiel/review-guard/internal/receipt"
)

func testIdentity() receipt.Identity {
	return receipt.Identity{
		Repository: "example-org/example-repo", PullRequest: 7,
		Base: strings.Repeat("a", 40), Head: strings.Repeat("b", 40),
		Reviewer: "example-reviewer[bot]", Policy: "policy-1",
	}
}

func testResult(findings ...contract.Finding) *contract.ReviewResult {
	id := testIdentity()
	v := &contract.Verdict{Verdict: contract.VerdictApprove, VerdictBasis: "checked", Findings: findings}
	for _, f := range findings {
		if f.Severity == contract.SeverityImportant {
			v.Verdict = contract.VerdictRequestChanges
		}
	}
	return &contract.ReviewResult{
		Schema: contract.SchemaVersion, Repository: id.Repository, PullRequest: id.PullRequest,
		Base: id.Base, Head: id.Head, ReviewerIdentity: id.Reviewer, Verdict: v,
	}
}

func important(summary string) contract.Finding {
	return contract.Finding{Severity: contract.SeverityImportant, Path: "main.go", Line: 3, Summary: summary}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func wantErr(t *testing.T, err error, code contract.RefusalCode, sentinel error) {
	t.Helper()
	ref, ok := errors.AsType[*contract.RefusalError](err)
	if !ok || ref.Code != code || sentinel != nil && !errors.Is(err, sentinel) {
		t.Fatalf("error = %v, want code %s and sentinel %v", err, code, sentinel)
	}
}

func acquire(t *testing.T, dir string) *receipt.Attempt {
	t.Helper()
	a, err := receipt.Acquire(dir, testIdentity())
	must(t, err)
	t.Cleanup(a.Close)
	return a
}

func wantStatus(t *testing.T, dir string, state receipt.State, action receipt.Action) *receipt.Receipt {
	t.Helper()
	s, err := receipt.ReadStatus(dir, testIdentity())
	must(t, err)
	if s.State != state || s.Action != action {
		t.Fatalf("status = %s/%s, want %s/%s", s.State, s.Action, state, action)
	}
	return s.Receipt
}

func posted() (*contract.PostedReview, error) {
	return &contract.PostedReview{Kind: "review", ID: "11"}, nil
}

// stateSteps drive a fresh receipt into each stored state.
var stateSteps = map[receipt.State]func(*receipt.Attempt) error{
	receipt.StateLive: func(a *receipt.Attempt) error { return a.Start() },
	receipt.StateFailed: func(a *receipt.Attempt) error {
		return errors.Join(a.Start(), a.Fail(contract.RefusalReviewerError, true))
	},
	receipt.StateCompleted: func(a *receipt.Attempt) error {
		return errors.Join(a.Start(), a.Complete(testResult(important("x"))))
	},
	receipt.StatePublicationUncertain: func(a *receipt.Attempt) error {
		errPost := errors.New("connection lost")
		err := errors.Join(a.Start(), a.Complete(testResult(important("x"))))
		if got := a.Publish(func() (*contract.PostedReview, error) { return nil, errPost }); !errors.Is(got, errPost) {
			return errors.Join(err, errors.New("post error was not returned"), got)
		}
		return err
	},
	receipt.StatePublished: func(a *receipt.Attempt) error {
		return errors.Join(a.Start(), a.Complete(testResult(important("x"))), a.Publish(posted))
	},
}

func TestStatusOfAbsentReceiptCreatesNothing(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	if r := wantStatus(t, dir, receipt.StateNone, receipt.ActionNone); r != nil {
		t.Fatal("absent receipt returned a record")
	}
	if _, err := os.Lstat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("status created the directory: %v", err)
	}
	must(t, os.Mkdir(dir, 0o700))
	wantStatus(t, dir, receipt.StateNone, receipt.ActionNone)
	entries, err := os.ReadDir(dir)
	must(t, err)
	if len(entries) != 0 {
		t.Fatalf("status created %v", entries)
	}
}

func TestTransitions(t *testing.T) {
	ops := map[string]func(*receipt.Attempt) error{
		"start":     func(a *receipt.Attempt) error { return a.Start() },
		"complete":  func(a *receipt.Attempt) error { return a.Complete(testResult()) },
		"fail":      func(a *receipt.Attempt) error { return a.Fail(contract.RefusalReviewerError, false) },
		"publish":   func(a *receipt.Attempt) error { return a.Publish(posted) },
		"found":     func(a *receipt.Attempt) error { p, _ := posted(); return a.ReconcilePosted(p) },
		"notPosted": func(a *receipt.Attempt) error { return a.ReconcileProvenNotPosted() },
	}
	// The state is entered by one handle and the operation runs on the next, so
	// a live receipt here is an interrupted one.
	legal := map[receipt.State]map[string]receipt.State{
		receipt.StateNone:                 {"start": receipt.StateLive},
		receipt.StateLive:                 {"start": receipt.StateLive},
		receipt.StateFailed:               {"start": receipt.StateLive},
		receipt.StateCompleted:            {"publish": receipt.StatePublished},
		receipt.StatePublicationUncertain: {"found": receipt.StatePublished, "notPosted": receipt.StateCompleted},
		receipt.StatePublished:            {},
	}
	for from, targets := range legal {
		for name, op := range ops {
			t.Run(string(from)+"/"+name, func(t *testing.T) {
				dir := t.TempDir()
				must(t, os.Chmod(dir, 0o700))
				if step := stateSteps[from]; step != nil {
					a := acquire(t, dir)
					must(t, step(a))
					a.Close()
				}
				a := acquire(t, dir)
				err := op(a)
				want, ok := targets[name]
				if ok {
					must(t, err)
				} else {
					wantErr(t, err, contract.RefusalLockUnsafe, receipt.ErrConflict)
					want = from
				}
				a.Close()
				s, err := receipt.ReadStatus(dir, testIdentity())
				must(t, err)
				if s.State != want {
					t.Fatalf("state = %s, want %s", s.State, want)
				}
			})
		}
	}
}

func TestStartTwiceOnOneHandleIsRefused(t *testing.T) {
	a := acquire(t, filepath.Join(t.TempDir(), "state"))
	must(t, a.Start())
	wantErr(t, a.Start(), contract.RefusalLockUnsafe, receipt.ErrConflict)
	must(t, a.Complete(testResult()))
}

func TestFailedRetry(t *testing.T) {
	for _, retryable := range []bool{true, false} {
		dir := filepath.Join(t.TempDir(), "state")
		a := acquire(t, dir)
		must(t, a.Start())
		must(t, a.Fail(contract.RefusalReviewerError, retryable))
		if !retryable {
			wantErr(t, a.Start(), contract.RefusalLockUnsafe, receipt.ErrConflict)
			a.Close()
			wantStatus(t, dir, receipt.StateFailed, receipt.ActionOperator)
			continue
		}
		must(t, a.Start())
		must(t, a.Fail(contract.RefusalReviewerError, true))
		wantErr(t, a.Start(), contract.RefusalLockUnsafe, receipt.ErrConflict)
		a.Close()
		if r := wantStatus(t, dir, receipt.StateFailed, receipt.ActionOperator); r.Attempts != 2 {
			t.Fatalf("attempts = %d", r.Attempts)
		}
	}
}

func TestUncertainPublicationNeedsReconcile(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	a := acquire(t, dir)
	must(t, a.Start())
	must(t, a.Complete(testResult()))
	posts := 0
	lost := func() (*contract.PostedReview, error) {
		posts++
		// The uncertain state must be durable before the POST runs.
		s, err := receipt.ReadStatus(dir, testIdentity())
		if err != nil || s.State != receipt.StatePublicationUncertain || s.Action != receipt.ActionWait {
			t.Errorf("status during POST = %+v, %v", s, err)
		}
		return nil, nil
	}
	if err := a.Publish(lost); err == nil {
		t.Fatal("a nil posted record was accepted")
	}
	wantErr(t, a.Publish(lost), contract.RefusalLockUnsafe, receipt.ErrConflict)
	a.Close()
	wantStatus(t, dir, receipt.StatePublicationUncertain, receipt.ActionOperator)

	a = acquire(t, dir)
	wantErr(t, a.Publish(lost), contract.RefusalLockUnsafe, receipt.ErrConflict)
	if posts != 1 {
		t.Fatalf("posts = %d before reconcile, want 1", posts)
	}
	must(t, a.ReconcileProvenNotPosted())
	must(t, a.Publish(posted))
	a.Close()
	if r := wantStatus(t, dir, receipt.StatePublished, receipt.ActionNone); r.Result.Posted == nil || r.Result.Posted.ID != "11" {
		t.Fatalf("posted record = %+v", r.Result.Posted)
	}
}

func TestClosedAndBusyHandles(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	a := acquire(t, dir)
	must(t, a.Start())
	_, err := receipt.Acquire(dir, testIdentity())
	wantErr(t, err, contract.RefusalLockUnsafe, receipt.ErrBusy)
	wantStatus(t, dir, receipt.StateLive, receipt.ActionWait)

	other := testIdentity()
	other.Policy = "policy-2"
	b, err := receipt.Acquire(dir, other)
	must(t, err)
	b.Close()

	a.Close()
	a.Close()
	wantErr(t, a.Complete(testResult()), contract.RefusalLockUnsafe, receipt.ErrConflict)
	wantStatus(t, dir, receipt.StateLive, receipt.ActionRetry)

	a = acquire(t, dir)
	must(t, a.Start())
	must(t, a.Complete(testResult()))
	a.Close()
	called := false
	err = a.Publish(func() (*contract.PostedReview, error) { called = true; return posted() })
	wantErr(t, err, contract.RefusalLockUnsafe, receipt.ErrConflict)
	if called {
		t.Fatal("a closed handle ran the POST")
	}
}

func TestFindingsBounds(t *testing.T) {
	many := make([]contract.Finding, receipt.MaxFindings+1)
	for i := range many {
		many[i] = contract.Finding{Severity: contract.SeverityOptional, Summary: "note"}
	}
	many[receipt.MaxFindings] = important("last") // the supporting finding is dropped
	big := important("big")
	big.Detail = strings.Repeat("d", receipt.MaxFindingsBytes)
	for name, tc := range map[string]struct {
		result        *contract.ReviewResult
		status        receipt.FindingsStatus
		stored, total int
	}{
		"complete": {testResult(many[1:]...), receipt.FindingsComplete, receipt.MaxFindings, receipt.MaxFindings},
		"count":    {testResult(many...), receipt.FindingsOverflow, receipt.MaxFindings, receipt.MaxFindings + 1},
		"bytes":    {testResult(important("a"), big), receipt.FindingsOverflow, 1, 2},
		// The first one is never dropped: its texts are cut.
		"one too large":   {testResult(big), receipt.FindingsComplete, 1, 1},
		"first too large": {testResult(many[0], big, important("a")), receipt.FindingsComplete, 3, 3},
	} {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "state")
			a := acquire(t, dir)
			must(t, a.Start())
			must(t, a.Complete(tc.result))
			a.Close()
			r := wantStatus(t, dir, receipt.StateCompleted, receipt.ActionResume)
			if r.FindingsStatus != tc.status || r.FindingsTotal != tc.total {
				t.Fatalf("findings = %s/%d", r.FindingsStatus, r.FindingsTotal)
			}
			if r.Result.Verdict.Verdict != contract.VerdictRequestChanges || len(r.Result.Verdict.Findings) != tc.stored {
				t.Fatalf("stored verdict %s with %d findings", r.Result.Verdict.Verdict, len(r.Result.Verdict.Findings))
			}
			if r.Result.FindingsOmitted != tc.total-tc.stored {
				t.Fatalf("%d findings omitted", r.Result.FindingsOmitted)
			}
			if tc.stored < tc.total && r.Result.Verdict.Findings[0].Severity != contract.SeverityImportant {
				t.Fatal("a blocking finding was dropped before the others")
			}
			for _, f := range r.Result.Verdict.Findings {
				if f.Summary == "" || f.Summary == big.Summary && !strings.HasSuffix(f.Detail, "d\n[text cut]") {
					t.Fatalf("stored finding %q does not show that it was cut", f.Summary)
				}
			}
			if len(tc.result.Verdict.Findings) != tc.total || len(big.Detail) != receipt.MaxFindingsBytes {
				t.Fatal("Complete changed the caller result")
			}
			a = acquire(t, dir)
			must(t, a.Publish(posted))
		})
	}
}

func TestCompleteRefusesForeignOrInvalidResult(t *testing.T) {
	a := acquire(t, filepath.Join(t.TempDir(), "state"))
	must(t, a.Start())
	if err := a.Complete(nil); contract.ExitCodeFor(err) != contract.ExitRefusal {
		t.Fatalf("Complete(nil) = %v", err)
	}
	notes := make([]contract.Finding, receipt.MaxFindings)
	for i := range notes {
		notes[i] = contract.Finding{Severity: contract.SeverityOptional, Summary: "note"}
	}
	big := important("big")
	big.Detail = strings.Repeat("d", receipt.MaxFindingsBytes)
	// An APPROVE that contradicts a finding is refused even when the bounds
	// would drop that finding from the stored copy.
	approve := func(findings ...contract.Finding) func(*contract.ReviewResult) {
		return func(r *contract.ReviewResult) {
			r.Verdict = &contract.Verdict{Verdict: contract.VerdictApprove, Findings: findings}
		}
	}
	for name, change := range map[string]func(*contract.ReviewResult){
		"repository":               func(r *contract.ReviewResult) { r.Repository = "example-org/other" },
		"pull request":             func(r *contract.ReviewResult) { r.PullRequest = 8 },
		"base":                     func(r *contract.ReviewResult) { r.Base = strings.Repeat("c", 40) },
		"head":                     func(r *contract.ReviewResult) { r.Head = strings.Repeat("c", 40) },
		"reviewer":                 func(r *contract.ReviewResult) { r.ReviewerIdentity = "other-reviewer[bot]" },
		"already posted":           func(r *contract.ReviewResult) { r.Posted, _ = posted() },
		"contradictory":            approve(important("x")),
		"contradictory past count": approve(append(notes, important("last"))...),
		"contradictory past bytes": approve(notes[0], big),
	} {
		r := testResult()
		change(r)
		if err := a.Complete(r); contract.ExitCodeFor(err) != contract.ExitRefusal {
			t.Errorf("%s: Complete = %v, want a refusal", name, err)
		}
		if s, err := a.Status(); err != nil || s.State != receipt.StateLive {
			t.Fatalf("%s: state = %s, %v, want live", name, s.State, err)
		}
	}
	must(t, a.Complete(testResult()))
}

// A result without a verdict cannot be published, so it must not become a
// completed receipt that every later run would try to resume.
func TestResultWithoutVerdictIsAFailure(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	a := acquire(t, dir)
	must(t, a.Start())
	r := testResult()
	r.Verdict = nil
	wantErr(t, a.Complete(r), contract.RefusalVerdictMissing, nil)
	must(t, a.Fail(contract.RefusalVerdictMissing, true))
	a.Close()
	if r := wantStatus(t, dir, receipt.StateFailed, receipt.ActionRetry); r.FindingsStatus != receipt.FindingsUnavailable {
		t.Fatalf("findings status = %s", r.FindingsStatus)
	}
}

// An incomplete review stored as completed would be handed to every later run as
// a result, and no other reviewer would ever look at the change.
func TestIncompleteReviewIsNotAResult(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	a := acquire(t, dir)
	must(t, a.Start())
	r := testResult()
	r.Verdict.Verdict = contract.VerdictIncomplete
	wantErr(t, a.Complete(r), contract.RefusalVerdictIncomplete, nil)
	must(t, a.Fail(contract.RefusalVerdictIncomplete, true))
	must(t, errors.Join(a.Start(), a.Complete(testResult())))
	a.Close()

	path := receiptFile(t, dir)
	data, err := os.ReadFile(path)
	must(t, err)
	must(t, os.WriteFile(path, bytes.Replace(data, []byte(`"APPROVE"`), []byte(`"REVIEW_INCOMPLETE"`), 1), 0o600))
	_, err = receipt.ReadStatus(dir, testIdentity())
	wantErr(t, err, contract.RefusalHistoryUnreadable, receipt.ErrInvalid)
}

func TestCloseWaitsForPublish(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	a := acquire(t, dir)
	must(t, errors.Join(a.Start(), a.Complete(testResult())))
	closed := make(chan struct{})
	must(t, a.Publish(func() (*contract.PostedReview, error) {
		go func() { a.Close(); close(closed) }()
		// Acquire waits a moment for the lock, so Close has time to run.
		if _, err := receipt.Acquire(dir, testIdentity()); !errors.Is(err, receipt.ErrBusy) {
			t.Errorf("Acquire during the POST = %v, want ErrBusy", err)
		}
		return posted()
	}))
	<-closed
	wantStatus(t, dir, receipt.StatePublished, receipt.ActionNone)
}

func TestInvalidIdentity(t *testing.T) {
	for _, mutate := range []func(*receipt.Identity){
		func(id *receipt.Identity) { id.Repository = "" },
		func(id *receipt.Identity) { id.PullRequest = 0 },
		func(id *receipt.Identity) { id.Head = "main" },
		func(id *receipt.Identity) { id.Policy = "\xff" },
	} {
		id := testIdentity()
		mutate(&id)
		_, err := receipt.Acquire(t.TempDir(), id)
		wantErr(t, err, contract.RefusalArgumentInvalid, nil)
	}
}

func TestFileNameNamesTheStoredFile(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	must(t, acquire(t, dir).Start())
	if got := filepath.Base(receiptFile(t, dir)); got != testIdentity().FileName() {
		t.Fatalf("stored file = %s, FileName = %s", got, testIdentity().FileName())
	}
}

func receiptFile(t *testing.T, dir string) string {
	t.Helper()
	names, err := filepath.Glob(filepath.Join(dir, "*.json"))
	must(t, err)
	if len(names) != 1 {
		t.Fatalf("receipt files = %v", names)
	}
	return names[0]
}

// dropVerdict removes the verdict and its counts from a stored receipt.
func dropVerdict(b []byte) []byte {
	verdict := regexp.MustCompile(`,"verdict":\{.*?\}\]\}`)
	b = verdict.ReplaceAll(b, nil)
	b = bytes.Replace(b, []byte(`"findings_status":"complete"`), []byte(`"findings_status":"unavailable"`), 1)
	return bytes.Replace(b, []byte(`"findings_total":1`), []byte(`"findings_total":0`), 1)
}

func TestInvalidContentFailsClosed(t *testing.T) {
	replace := func(old, new string) func([]byte) []byte {
		return func(b []byte) []byte {
			if !bytes.Contains(b, []byte(old)) {
				panic("test receipt does not contain " + old)
			}
			return bytes.Replace(b, []byte(old), []byte(new), 1)
		}
	}
	for name, change := range map[string]func([]byte) []byte{
		"empty":           func([]byte) []byte { return nil },
		"truncated":       func(b []byte) []byte { return b[:len(b)/2] },
		"oversized":       func(b []byte) []byte { return append(b, bytes.Repeat([]byte(" "), receipt.MaxBytes)...) },
		"trailing":        func(b []byte) []byte { return append(b, "{}"...) },
		"schema":          replace(receipt.Schema, "review-guard.receipt.v9"),
		"state":           replace(`"state":"completed"`, `"state":"done"`),
		"state mismatch":  replace(`"state":"completed"`, `"state":"live"`),
		"attempts":        replace(`"attempts":1`, `"attempts":0`),
		"attempts high":   replace(`"attempts":1`, `"attempts":3`),
		"failure code":    replace(`"attempts":1`, `"attempts":1,"failure_code":"REVIEWER_ERROR"`),
		"retryable":       replace(`"attempts":1`, `"attempts":1,"retryable":true`),
		"name case":       replace(`"attempts":1`, `"Attempts":1`),
		"invalid UTF-8":   replace(`"summary":"x"`, "\"summary\":\"\xff\""),
		"missing verdict": func(b []byte) []byte { return dropVerdict(b) },
		"identity":        replace(`"pull_request":7`, `"pull_request":8`),
		"unknown field":   replace(`"attempts":1`, `"attempts":1,"extra":1`),
		"duplicate field": replace(`"attempts":1`, `"attempts":1,"attempts":1`),
		"findings total":  replace(`"findings_total":1`, `"findings_total":2`),
		"verdict":         replace(`"REQUEST_CHANGES"`, `"APPROVE"`),
	} {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "state")
			a := acquire(t, dir)
			must(t, stateSteps[receipt.StateCompleted](a))
			a.Close()
			path := receiptFile(t, dir)
			data, err := os.ReadFile(path)
			must(t, err)
			bad := change(data)
			must(t, os.WriteFile(path, bad, 0o600))
			_, err = receipt.ReadStatus(dir, testIdentity())
			wantErr(t, err, contract.RefusalHistoryUnreadable, receipt.ErrInvalid)
			_, err = receipt.Acquire(dir, testIdentity())
			wantErr(t, err, contract.RefusalHistoryUnreadable, receipt.ErrInvalid)
			after, err := os.ReadFile(path)
			must(t, err)
			if !bytes.Equal(after, bad) {
				t.Fatal("an invalid receipt was overwritten")
			}
		})
	}
}

func TestFailUncalledUsesNoAttempt(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	step := func(fail func(*receipt.Attempt) error, want receipt.Action, attempts int) {
		t.Helper()
		a := acquire(t, dir)
		must(t, a.Start())
		must(t, fail(a))
		a.Close()
		if r := wantStatus(t, dir, receipt.StateFailed, want); r.Attempts != attempts {
			t.Fatalf("attempts = %d, want %d", r.Attempts, attempts)
		}
	}
	free := func(a *receipt.Attempt) error { return a.FailUncalled(contract.RefusalReviewerUnavailable) }
	paid := func(a *receipt.Attempt) error { return a.Fail(contract.RefusalReviewerError, true) }
	step(free, receipt.ActionRetry, 0)
	step(free, receipt.ActionRetry, 0)
	step(paid, receipt.ActionRetry, 1)
	step(free, receipt.ActionRetry, 1)
	step(paid, receipt.ActionOperator, 2)

	a := acquire(t, dir)
	defer a.Close()
	wantErr(t, free(a), contract.RefusalLockUnsafe, receipt.ErrConflict)
}

func TestFailedWriteKeepsPreviousReceipt(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	a := acquire(t, dir)
	must(t, a.Start())
	path := receiptFile(t, dir)
	before, err := os.ReadFile(path)
	must(t, err)
	// A non-empty directory in place of the temporary file breaks the write.
	tmp := strings.TrimSuffix(path, ".json") + ".tmp"
	must(t, os.MkdirAll(filepath.Join(tmp, "x"), 0o700))
	wantErr(t, a.Complete(testResult()), contract.RefusalLockUnsafe, nil)
	after, err := os.ReadFile(path)
	must(t, err)
	if !bytes.Equal(before, after) {
		t.Fatal("failed write changed the receipt")
	}
	must(t, os.RemoveAll(tmp))
	wantErr(t, a.Complete(testResult()), contract.RefusalLockUnsafe, receipt.ErrConflict)
	wantStatus(t, dir, receipt.StateLive, receipt.ActionRetry)
}

func TestWriteDetectsForeignChange(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	a := acquire(t, dir)
	must(t, a.Start())
	must(t, os.Remove(receiptFile(t, dir)))
	wantErr(t, a.Complete(testResult()), contract.RefusalLockUnsafe, receipt.ErrConflict)
}
