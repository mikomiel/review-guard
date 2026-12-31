package routing

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/mikomiel/review-guard/internal/contract"
	"github.com/mikomiel/review-guard/internal/reviewer"
)

const defaultCancelGrace = 2 * time.Second

// WatchdogConfig defines progress, idle, hard step, and cancellation grace
// timeouts for one reviewer invocation.
type WatchdogConfig struct {
	FirstProgressTimeout time.Duration
	IdleTimeout          time.Duration
	StepTimeout          time.Duration
	CancelGrace          time.Duration
}

// RunWithWatchdog invokes rev.Review under first-progress stall, mid-stream
// idle stall, and hard step-timeout enforcement. Reviewer implementations
// should honor ctx.Done() to avoid lingering background goroutines; if a
// reviewer does not return within CancelGrace after cancellation, the watchdog
// refusal is returned so fallback can advance. All timers are stopped and the
// watchdog goroutine exits before returning.
func RunWithWatchdog(ctx context.Context, rev reviewer.Reviewer, req reviewer.Request, wcfg WatchdogConfig) (reviewer.Result, error) {
	if rev == nil {
		return reviewer.Result{}, contract.NewRefusal(contract.RefusalReviewerUnavailable, "reviewer backend is nil")
	}
	if err := ctx.Err(); err != nil {
		return reviewer.Result{}, contract.WrapRefusal(contract.RefusalCancelled, "reviewer run cancelled", err)
	}

	runCtx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)

	progress := make(chan struct{}, 1)
	turnStart := make(chan struct{}, 1)
	origProgress := req.OnProgress
	origTurnStart := req.OnTurnStart
	reqCopy := req
	if wcfg.StepTimeout > 0 && (reqCopy.Timeout <= 0 || reqCopy.Timeout > wcfg.StepTimeout) {
		reqCopy.Timeout = wcfg.StepTimeout
	}
	reqCopy.OnProgress = func() {
		select {
		case progress <- struct{}{}:
		default:
		}
		if origProgress != nil {
			origProgress()
		}
	}
	reqCopy.OnTurnStart = func() {
		select {
		case turnStart <- struct{}{}:
		default:
		}
		if origTurnStart != nil {
			origTurnStart()
		}
	}

	stopWatchdog := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()

		var firstTimer *time.Timer
		var firstCh <-chan time.Time
		if wcfg.FirstProgressTimeout > 0 {
			firstTimer = time.NewTimer(wcfg.FirstProgressTimeout)
			defer firstTimer.Stop()
			firstCh = firstTimer.C
		}

		var idleTimer *time.Timer
		var idleCh <-chan time.Time
		defer func() {
			if idleTimer != nil {
				idleTimer.Stop()
			}
		}()

		var stepTimer *time.Timer
		var stepCh <-chan time.Time
		if wcfg.StepTimeout > 0 {
			stepTimer = time.NewTimer(wcfg.StepTimeout)
			defer stepTimer.Stop()
			stepCh = stepTimer.C
		}

		sawProgress := false
		for {
			select {
			case <-stopWatchdog:
				return
			case <-ctx.Done():
				cancel(contract.WrapRefusal(contract.RefusalCancelled, "reviewer run cancelled", ctx.Err()))
				return
			case <-turnStart:
				sawProgress = false
				if idleTimer != nil {
					idleTimer.Stop()
					idleCh = nil
				}
				if wcfg.FirstProgressTimeout > 0 {
					if firstTimer == nil {
						firstTimer = time.NewTimer(wcfg.FirstProgressTimeout)
					} else {
						firstTimer.Stop()
						firstTimer.Reset(wcfg.FirstProgressTimeout)
					}
					firstCh = firstTimer.C
				}
			case <-progress:
				if !sawProgress {
					sawProgress = true
					if firstTimer != nil {
						firstTimer.Stop()
					}
					firstCh = nil
				}
				if wcfg.IdleTimeout > 0 {
					if idleTimer == nil {
						idleTimer = time.NewTimer(wcfg.IdleTimeout)
					} else {
						idleTimer.Stop()
						idleTimer.Reset(wcfg.IdleTimeout)
					}
					idleCh = idleTimer.C
				}
			case <-firstCh:
				cancel(contract.NewRefusal(contract.RefusalReviewerStalled, "reviewer produced no progress before first-progress timeout"))
				return
			case <-idleCh:
				cancel(contract.NewRefusal(contract.RefusalReviewerStalled, "reviewer stalled past idle timeout"))
				return
			case <-stepCh:
				cancel(contract.NewRefusal(contract.RefusalReviewerTimeout, "reviewer exceeded step timeout"))
				return
			}
		}
	}()

	type outcome struct {
		res reviewer.Result
		err error
	}
	done := make(chan outcome, 1)
	go func() {
		res, err := rev.Review(runCtx, reqCopy)
		done <- outcome{res: res, err: err}
	}()

	grace := wcfg.CancelGrace
	if grace <= 0 {
		grace = defaultCancelGrace
	}

	select {
	case out := <-done:
		close(stopWatchdog)
		wg.Wait()
		if out.err == nil && ctx.Err() == nil {
			return out.res, nil
		}
		if cause := context.Cause(runCtx); cause != nil {
			if ref, ok := errors.AsType[*contract.RefusalError](cause); ok {
				return out.res, ref
			}
			if ctx.Err() != nil {
				return out.res, contract.WrapRefusal(contract.RefusalCancelled, "reviewer run cancelled", ctx.Err())
			}
		}
		return out.res, out.err
	case <-runCtx.Done():
		close(stopWatchdog)
		wg.Wait()
		graceTimer := time.NewTimer(grace)
		defer graceTimer.Stop()
		var out outcome // keeps the usage and Answered of the cancelled run
		select {
		case out = <-done:
		case <-graceTimer.C:
		}
		if cause := context.Cause(runCtx); cause != nil {
			if ref, ok := errors.AsType[*contract.RefusalError](cause); ok {
				return out.res, ref
			}
		}
		if ctx.Err() != nil {
			return out.res, contract.WrapRefusal(contract.RefusalCancelled, "reviewer run cancelled", ctx.Err())
		}
		return out.res, contract.NewRefusal(contract.RefusalCancelled, "reviewer run cancelled")
	}
}
