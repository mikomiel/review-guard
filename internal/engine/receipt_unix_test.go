//go:build unix

package engine

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"testing"

	"github.com/mikomiel/review-guard/internal/contract"
	"github.com/mikomiel/review-guard/internal/receipt"
	"github.com/mikomiel/review-guard/internal/reviewer"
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
