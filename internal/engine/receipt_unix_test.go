//go:build unix

package engine

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mikomiel/review-guard/internal/contract"
	"github.com/mikomiel/review-guard/internal/receipt"
	"github.com/mikomiel/review-guard/internal/reviewer"
	"github.com/mikomiel/review-guard/internal/stoprule"
)

const receiptHelperEnv = "ENGINE_TEST_RECEIPT_DIR"

// blockingReviewer keeps its process inside the model call.
type blockingReviewer struct{}

func (blockingReviewer) Review(context.Context, reviewer.Request) (reviewer.Result, error) {
	fmt.Println("ready")
	_, _ = io.Copy(io.Discard, os.Stdin)
	return reviewer.Result{}, contract.NewRefusal(contract.RefusalCancelled, "helper ended")
}

// TestReceiptHelperProcess is the child of TestSecondProcessHoldsReceipt.
func TestReceiptHelperProcess(t *testing.T) {
	dir := os.Getenv(receiptHelperEnv)
	if dir == "" {
		t.Skip("only runs as a child process")
	}
	h := newHarness(t, reviewer.Result{})
	h.opts.StateDir = dir
	h.opts.Forge, h.opts.Reviewer = h.forge, blockingReviewer{}
	eng, err := New(h.opts)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = eng.Review(context.Background(), h.req)
}

func TestSecondProcessHoldsReceipt(t *testing.T) {
	h := newHarness(t, approveResult())
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, "-test.run=^TestReceiptHelperProcess$")
	cmd.Env = append(os.Environ(), receiptHelperEnv+"="+h.opts.StateDir)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer stdin.Close()
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	line, readErr := bufio.NewReader(stdout).ReadString('\n')
	if line == "ready\n" {
		_, err, _ := h.run()
		if ref, ok := err.(*contract.RefusalError); !ok || ref.Code != contract.RefusalReceiptBusy {
			t.Errorf("run with a live second process = %v, want %s", err, contract.RefusalReceiptBusy)
		}
		if h.rev.calls != 0 || h.posts != 0 {
			t.Errorf("busy run made %d model calls and %d posts", h.rev.calls, h.posts)
		}
	} else {
		t.Errorf("child said %q: %v", line, readErr)
	}
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = cmd.Wait()

	// The killed run counts as interrupted, and its one retry is left.
	h.wantState(receipt.StateLive)
	if res, err, _ := h.run(); err != nil || !res.OK {
		t.Fatalf("run after the kill = %+v, %v", res, err)
	}
	h.want(1, 1)
}

// age moves the last write of every state file past the retention.
func (h *harness) age() {
	h.t.Helper()
	names, _ := filepath.Glob(filepath.Join(h.opts.StateDir, "*"))
	old := time.Now().Add(-receipt.Retention - time.Hour)
	for _, name := range names {
		if err := os.Chtimes(name, old, old); err != nil {
			h.t.Fatal(err)
		}
	}
}

func TestOldReceiptsAreRemovedButStreaksCount(t *testing.T) {
	h := stopRuleHarness(t, rejecting(contract.SeverityImportant, "hello.go"))
	h.reject(1, 2)
	h.age()
	h.head(3)
	res, err, _ := h.run()
	if err != nil || res.Verdict.Verdict != contract.VerdictApprove || len(res.DemotedFindings) != 1 {
		t.Fatalf("run after two old rejections = %+v, %v", res, err)
	}
	stored := h.stored()
	if n := strings.Count(stored, receipt.Schema); n != 1 || !strings.Contains(stored, stoprule.Schema) {
		t.Fatalf("%d receipts are left, want the new one and the streak:\n%s", n, stored)
	}

	// Without its receipt, a reviewed head is still not reviewed or posted again.
	h.head(1)
	_, err, _ = h.run()
	assertRefusal(t, err, contract.RefusalReviewExists)
	h.want(3, 3)
}

func TestCleanupFailureDoesNotFailTheReview(t *testing.T) {
	h := newHarness(t, approveResult())
	h.head(1)
	if _, err, _ := h.run(); err != nil {
		t.Fatal(err)
	}
	h.age()
	names, _ := filepath.Glob(filepath.Join(h.opts.StateDir, "*.json"))
	if len(names) != 1 {
		t.Fatalf("state files = %v", names)
	}
	if err := os.Chmod(names[0], 0o644); err != nil {
		t.Fatal(err)
	}
	h.logs.Reset()
	h.head(2)
	if res, err, _ := h.run(); err != nil || !res.OK {
		t.Fatalf("run = %+v, %v", res, err)
	}
	if !strings.Contains(h.logs.String(), `"step":"prune_receipts","status":"refusal"`) {
		t.Fatalf("the failed cleanup is not logged:\n%s", h.logs.String())
	}
	if _, err := os.Stat(names[0]); err != nil {
		t.Fatalf("the unsafe file was touched: %v", err)
	}
}
