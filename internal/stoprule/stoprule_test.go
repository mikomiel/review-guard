package stoprule_test

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mikomiel/review-guard/internal/contract"
	"github.com/mikomiel/review-guard/internal/receipt"
	"github.com/mikomiel/review-guard/internal/stoprule"
	"github.com/mikomiel/review-guard/internal/verdict"
)

var enabled = stoprule.Config{Enabled: true}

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

func sha(n int) string { return fmt.Sprintf("%040x", n) }

func finding(s contract.Severity, path string) contract.Finding {
	return contract.Finding{Severity: s, Path: path, Summary: "synthetic " + path}
}

func rejection(head int, findings ...contract.Finding) stoprule.Input {
	if len(findings) == 0 {
		findings = []contract.Finding{finding(contract.SeverityImportant, "pkg/a.go")}
	}
	return stoprule.Input{
		Lane: stoprule.LaneKey("example-org/example-repo", 7), Head: sha(head), Tier: "tier_ordinary",
		ChangedPaths:   []string{"pkg/a.go", "pkg/b.go", "secure/key.go"},
		Verdict:        &contract.Verdict{Verdict: contract.VerdictRequestChanges, Findings: findings},
		FindingsStatus: receipt.FindingsComplete,
		DiffRead:       true,
		Protected:      func(p string) bool { return strings.HasPrefix(p, "secure/") },
	}
}

func withDecision(in stoprule.Input, d contract.VerdictDecision) stoprule.Input {
	in.Verdict = &contract.Verdict{Verdict: d}
	return in
}

func decide(t *testing.T, dir string, in stoprule.Input) stoprule.Decision {
	t.Helper()
	d, err := stoprule.Decide(enabled, dir, in)
	must(t, err)
	return d
}

func decideAndCommit(t *testing.T, dir string, in stoprule.Input) stoprule.Decision {
	t.Helper()
	d := decide(t, dir, in)
	must(t, stoprule.Commit(dir, d.Transition))
	return d
}

// rejectedTimes returns a state directory with n rejected heads 1..n.
func rejectedTimes(t *testing.T, n int) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "state")
	for i := 1; i <= n; i++ {
		if d := decideAndCommit(t, dir, rejection(i)); d.Verdict.Verdict != contract.VerdictRequestChanges || len(d.Demoted) != 0 {
			t.Fatalf("rejection %d was rewritten to %s", i, d.Verdict.Verdict)
		}
	}
	return dir
}

// The file is still there, as on a system that removes nothing or while another
// run has the lock.
func TestOldStreakCountsNothing(t *testing.T) {
	dir := rejectedTimes(t, 3)
	names, err := filepath.Glob(filepath.Join(dir, "*.json"))
	must(t, err)
	old := time.Now().Add(-receipt.Retention - time.Hour)
	for _, name := range names {
		must(t, os.Chtimes(name, old, old))
	}
	d := decideAndCommit(t, dir, rejection(4))
	if d.Verdict.Verdict != contract.VerdictRequestChanges || len(d.Demoted) != 0 {
		t.Fatalf("an old streak demoted %d findings", len(d.Demoted))
	}
	if got := storedHeads(t, dir); got != 1 {
		t.Fatalf("stored heads = %d, want 1", got)
	}
}

func storedHeads(t *testing.T, dir string) int {
	t.Helper()
	return len(decide(t, dir, rejection(99)).Transition.Before.Heads)
}

func TestDisabledChangesNothing(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	in := rejection(1)
	d, err := stoprule.Decide(stoprule.Config{}, dir, in)
	must(t, err)
	must(t, stoprule.Commit(dir, d.Transition))
	if !reflect.DeepEqual(d.Verdict, in.Verdict) || d.Transition.Changed() {
		t.Fatalf("disabled decision = %+v", d)
	}
	if _, err := os.Lstat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("disabled rule touched the disk: %v", err)
	}
}

func TestDecideWritesNothing(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	decide(t, dir, rejection(1))
	if _, err := os.Lstat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Decide touched the disk: %v", err)
	}
}

func TestDemotionMatrix(t *testing.T) {
	const (
		blocker   = contract.SeverityBlocker
		important = contract.SeverityImportant
	)
	edit := func(change func(*stoprule.Input)) stoprule.Input {
		in := rejection(4)
		change(&in)
		return in
	}
	for name, tc := range map[string]struct {
		in      stoprule.Input
		approve bool
		demoted int
	}{
		"unprotected":       {rejection(4), true, 1},
		"dot slash path":    {rejection(4, finding(important, "./pkg/a.go")), true, 1},
		"two unprotected":   {rejection(4, finding(important, "pkg/a.go"), finding(important, "pkg/b.go")), true, 2},
		"blocker":           {rejection(4, finding(blocker, "pkg/a.go")), false, 0},
		"blocker and other": {rejection(4, finding(blocker, "pkg/a.go"), finding(important, "pkg/b.go")), false, 1},
		"protected path":    {rejection(4, finding(important, "secure/key.go")), false, 0},
		"dotted protected":  {rejection(4, finding(important, "./secure/key.go")), false, 0},
		"no path":           {rejection(4, finding(important, "")), false, 0},
		"unchanged path":    {rejection(4, finding(important, "pkg/z.go")), false, 0},
		"path suffix":       {rejection(4, finding(important, "a.go")), false, 0},
		"path with parent":  {rejection(4, finding(important, "pkg/../secure/key.go")), false, 0},
		"tier protected":    {edit(func(in *stoprule.Input) { in.Tier = "tier_protected" }), false, 0},
		"tier stage 1":      {edit(func(in *stoprule.Input) { in.Tier = "tier_protected_stage1" }), false, 0},
		"tier stage 2":      {edit(func(in *stoprule.Input) { in.Tier = "tier_protected_stage2" }), false, 0},
		"tier other case":   {edit(func(in *stoprule.Input) { in.Tier = "TIER_PROTECTED" }), false, 0},
		"tier misspelled":   {edit(func(in *stoprule.Input) { in.Tier = "tier_protectd" }), false, 0},
		"tier docs":         {edit(func(in *stoprule.Input) { in.Tier = "tier_docs" }), true, 1},
		"tier unknown":      {edit(func(in *stoprule.Input) { in.Tier = "" }), false, 0},
		"nil predicate":     {edit(func(in *stoprule.Input) { in.Protected = nil }), false, 0},
		"overflow":          {edit(func(in *stoprule.Input) { in.FindingsStatus = receipt.FindingsOverflow }), false, 0},
		"unavailable":       {edit(func(in *stoprule.Input) { in.FindingsStatus = receipt.FindingsUnavailable }), false, 0},
		"file not reviewed": {edit(func(in *stoprule.Input) { in.Verdict.FilesNotReviewed = []string{"pkg/b.go"} }), false, 0},
		"diff not read":     {edit(func(in *stoprule.Input) { in.DiffRead = false }), false, 0},
		"still present": {edit(func(in *stoprule.Input) {
			in.Verdict.EarlierFindings = []contract.EarlierFinding{{Status: contract.EarlierStillPresent, Reference: "r1"}}
		}), false, 1},
		"earlier resolved": {edit(func(in *stoprule.Input) {
			in.Verdict.EarlierFindings = []contract.EarlierFinding{{Status: contract.EarlierResolved, Reference: "r1"}}
		}), true, 1},
	} {
		t.Run(name, func(t *testing.T) {
			dir := rejectedTimes(t, 3)
			input, err := contract.MarshalDeterministicJSON(tc.in.Verdict)
			must(t, err)
			d := decideAndCommit(t, dir, tc.in)
			want, heads := contract.VerdictRequestChanges, 4
			if tc.approve {
				want, heads = contract.VerdictApprove, 0
			}
			if d.Verdict.Verdict != want || len(d.Demoted) != tc.demoted || d.Original != contract.VerdictRequestChanges {
				t.Fatalf("decision = %s from %s with %d demoted", d.Verdict.Verdict, d.Original, len(d.Demoted))
			}
			for _, f := range d.Demoted {
				if f.Severity != important {
					t.Errorf("demoted record lost its severity: %+v", f)
				}
			}
			if tc.in.FindingsStatus == receipt.FindingsComplete {
				raw, err := contract.MarshalDeterministicJSON(d.Verdict)
				must(t, err)
				_, err = verdict.ParseAndValidate(raw)
				must(t, err)
			}
			after, err := contract.MarshalDeterministicJSON(tc.in.Verdict)
			must(t, err)
			if string(after) != string(input) {
				t.Error("Decide changed the input verdict")
			}
			if got := storedHeads(t, dir); got != heads {
				t.Errorf("streak = %d, want %d", got, heads)
			}
		})
	}
}

func TestStreakCounting(t *testing.T) {
	dir := rejectedTimes(t, 3)
	// A repeated review of a counted head neither counts nor reaches demotion.
	if d := decideAndCommit(t, dir, rejection(3)); d.Verdict.Verdict != contract.VerdictRequestChanges || d.Transition.Changed() {
		t.Fatalf("repeated head: %+v", d)
	}
	decideAndCommit(t, dir, withDecision(rejection(4), contract.VerdictIncomplete))
	if got := storedHeads(t, dir); got != 3 {
		t.Fatalf("streak after an incomplete review = %d, want 3", got)
	}
	decideAndCommit(t, dir, withDecision(rejection(5), contract.VerdictApprove))
	if got := storedHeads(t, dir); got != 0 {
		t.Fatalf("streak after approval = %d, want 0", got)
	}
	other := rejection(6)
	other.Lane = "opaque-lane"
	decideAndCommit(t, dir, other)
	if got := storedHeads(t, dir); got != 0 {
		t.Fatalf("another lane changed this streak to %d", got)
	}
}

func TestMaxRejections(t *testing.T) {
	dir := rejectedTimes(t, 1)
	d, err := stoprule.Decide(stoprule.Config{Enabled: true, MaxRejections: 1}, dir, rejection(2))
	must(t, err)
	if d.Verdict.Verdict != contract.VerdictApprove {
		t.Fatalf("verdict = %s", d.Verdict.Verdict)
	}
	d, err = stoprule.Decide(stoprule.Config{Enabled: true, MaxRejections: -1}, dir, rejection(2))
	wantErr(t, err, contract.RefusalArgumentInvalid, nil)
	if d.Verdict.Verdict != contract.VerdictRequestChanges || stoprule.Commit(dir, d.Transition) == nil {
		t.Fatalf("invalid limit gave %+v", d)
	}
}

func TestReplayAndStaleTransitions(t *testing.T) {
	dir := rejectedTimes(t, 1)
	reject := decide(t, dir, rejection(2)).Transition
	staleReset := decide(t, dir, withDecision(rejection(3), contract.VerdictApprove)).Transition
	for range 3 {
		must(t, stoprule.Commit(dir, reject))
	}
	if got := storedHeads(t, dir); got != 2 {
		t.Fatalf("streak after replay = %d, want 2", got)
	}
	wantErr(t, stoprule.Commit(dir, staleReset), contract.RefusalLockUnsafe, stoprule.ErrConflict)
	if got := storedHeads(t, dir); got != 2 {
		t.Fatalf("a stale reset changed the streak to %d", got)
	}
	decideAndCommit(t, dir, withDecision(rejection(4), contract.VerdictApprove))
	wantErr(t, stoprule.Commit(dir, reject), contract.RefusalLockUnsafe, stoprule.ErrConflict)
	if got := storedHeads(t, dir); got != 0 {
		t.Fatalf("an old rejection came back: %d", got)
	}
}

// Each case decides two reviews on one stored streak and commits the second one
// first. The first decision is then stale, even when it changes no head.
func TestStaleDecisionAfterCommit(t *testing.T) {
	approve := func(head int) stoprule.Input {
		return withDecision(rejection(head), contract.VerdictApprove)
	}
	for name, tc := range map[string]struct {
		rejected     int
		stale, newer stoprule.Input
		heads        int
	}{
		"rejection after approval of an empty streak": {0, rejection(1), approve(2), 0},
		"approval of an empty streak after rejection": {0, approve(2), rejection(1), 1},
		"counted head after approval":                 {1, rejection(1), approve(2), 0},
		"approval after approval of another head":     {1, approve(2), approve(3), 0},
	} {
		t.Run(name, func(t *testing.T) {
			dir := rejectedTimes(t, tc.rejected)
			stale, newer := decide(t, dir, tc.stale).Transition, decide(t, dir, tc.newer).Transition
			must(t, stoprule.Commit(dir, newer))
			must(t, stoprule.Commit(dir, newer))
			wantErr(t, stoprule.Commit(dir, stale), contract.RefusalLockUnsafe, stoprule.ErrConflict)
			if got := storedHeads(t, dir); got != tc.heads {
				t.Fatalf("streak = %d, want %d", got, tc.heads)
			}
		})
	}
}

// FilesRead is adapter evidence that no other check rejects, so it must not
// break the rule once the limit is reached.
func TestFilesReadDoesNotBreakTheLimit(t *testing.T) {
	for severity, want := range map[contract.Severity]contract.VerdictDecision{
		contract.SeverityBlocker:   contract.VerdictRequestChanges,
		contract.SeverityImportant: contract.VerdictApprove,
	} {
		dir := rejectedTimes(t, 3)
		in := rejection(4, finding(severity, "pkg/a.go"))
		in.Verdict.FilesRead = []contract.FileRead{{Path: "pkg/a.go", StartLine: 9, EndLine: 2}}
		if d := decideAndCommit(t, dir, in); d.Verdict.Verdict != want || len(d.Verdict.FilesRead) != 1 {
			t.Errorf("%s: decision = %+v", severity, d.Verdict)
		}
	}
}

func TestConcurrentCommits(t *testing.T) {
	dir := rejectedTimes(t, 1)
	const n = 16
	transitions := make([]stoprule.Transition, n) // all decided on one state
	for i := range transitions {
		transitions[i] = decide(t, dir, rejection(10+i)).Transition
	}
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i, tr := range transitions {
		wg.Go(func() { errs[i] = stoprule.Commit(dir, tr) })
	}
	wg.Wait()
	applied := 0
	for _, err := range errs {
		if err == nil {
			applied++
			continue
		}
		wantErr(t, err, contract.RefusalLockUnsafe, stoprule.ErrConflict)
	}
	if got := storedHeads(t, dir); applied != 1 || got != 2 {
		t.Fatalf("applied = %d, streak = %d, want 1 and 2", applied, got)
	}
}

// streakJSON returns the stored form of a streak at revision 3.
func streakJSON(lane string, heads ...string) string {
	return fmt.Sprintf(`{"schema":%q,"lane":%q,"revision":3,"heads":["%s"],"token":"%s"}`,
		stoprule.Schema, lane, strings.Join(heads, `","`), strings.Repeat("0", 64))
}

func TestUnreadableStreakIsNeverOverwritten(t *testing.T) {
	lane := rejection(1).Lane
	// The unchanged form is valid, so the rows below fail for their own reason.
	control := rejectedTimes(t, 1)
	files, err := filepath.Glob(filepath.Join(control, "*.json"))
	must(t, err)
	must(t, os.WriteFile(files[0], []byte(streakJSON(lane, sha(1), sha(2))), 0o600))
	if got := storedHeads(t, control); got != 2 {
		t.Fatalf("control streak = %d, want 2", got)
	}
	for name, content := range map[string]string{
		"other lane":    streakJSON("example-org/example-repo#8", sha(1), sha(2)),
		"repeated head": streakJSON(lane, sha(1), sha(1)),
		"truncated":     `{"schema":`,
		"empty":         "",
		"schema":        `{"schema":"other","lane":"x","revision":1,"token":"x"}`,
		"oversized":     strings.Repeat(" ", 1<<20),
	} {
		t.Run(name, func(t *testing.T) {
			dir := rejectedTimes(t, 3)
			good := decide(t, dir, rejection(4, finding(contract.SeverityBlocker, "pkg/a.go"))).Transition
			files, err := filepath.Glob(filepath.Join(dir, "*.json"))
			must(t, err)
			if len(files) != 1 {
				t.Fatalf("streak files = %v", files)
			}
			must(t, os.WriteFile(files[0], []byte(content), 0o600))
			d, err := stoprule.Decide(enabled, dir, rejection(4))
			wantErr(t, err, contract.RefusalHistoryUnreadable, stoprule.ErrInvalid)
			if d.Verdict.Verdict != contract.VerdictRequestChanges || len(d.Demoted) != 0 {
				t.Fatalf("an unreadable streak demoted: %+v", d)
			}
			for _, tr := range []stoprule.Transition{d.Transition, good} {
				wantErr(t, stoprule.Commit(dir, tr), contract.RefusalHistoryUnreadable, stoprule.ErrInvalid)
			}
			got, err := os.ReadFile(files[0])
			must(t, err)
			if string(got) != content {
				t.Fatal("an unreadable streak was overwritten")
			}
		})
	}
}

func TestInvalidInput(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	_, err := stoprule.Decide(enabled, dir, stoprule.Input{})
	wantErr(t, err, contract.RefusalVerdictMissing, nil)
	in := rejection(1)
	in.Head = "main"
	_, err = stoprule.Decide(enabled, dir, in)
	wantErr(t, err, contract.RefusalArgumentInvalid, nil)
	in = rejection(1)
	in.Verdict.Verdict = contract.VerdictApprove
	_, err = stoprule.Decide(enabled, dir, in)
	wantErr(t, err, contract.RefusalVerdictInconsistent, nil)
}
