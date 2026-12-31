package receipt

import (
	"fmt"
	"strings"
	"sync"

	"github.com/mikomiel/review-guard/internal/contract"
	"github.com/mikomiel/review-guard/internal/receipt/privfile"
)

// Attempt is the exclusive handle on one receipt. It has the lock from Acquire
// until Close, or until the process dies. A failed write also closes it: open
// the receipt again to learn which state is durable.
type Attempt struct {
	mu      sync.Mutex
	doc     *privfile.Doc
	id      Identity
	rec     *Receipt // nil when no receipt is stored
	started bool     // the live state belongs to this handle
}

// Acquire locks the receipt of id and reads it, but writes no receipt. It fails
// with ErrBusy when another live handle has the lock.
//
// Callers dispatch on Status: StateNone and ActionRetry permit Start,
// ActionResume permits Publish, and StatePublicationUncertain needs a
// Reconcile call.
func Acquire(dir string, id Identity) (*Attempt, error) {
	if err := id.validate(); err != nil {
		return nil, err
	}
	doc, err := privfile.Open(dir, id.key(), MaxBytes, lockWait)
	if err != nil {
		return nil, err
	}
	rec, err := decode(doc.Data(), id)
	if err != nil {
		doc.Close()
		return nil, err
	}
	return &Attempt{doc: doc, id: id, rec: rec}, nil
}

// Status returns the last state that this handle read or wrote. LockHeld is
// false, because no other handle has the lock. The receipt is a copy.
func (a *Attempt) Status() (Status, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	rec, err := decode(a.doc.Data(), a.id)
	if err != nil {
		return Status{}, err
	}
	s := Status{State: a.state(), Action: Classify(rec, false), Receipt: rec}
	if a.started {
		s.Action = ActionNone
	}
	return s, nil
}

// Close releases the lock. A live receipt stays live and counts as interrupted.
// Close waits for a running Publish, so that the lock covers the whole POST.
func (a *Attempt) Close() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.doc.Close()
}

// Start durably records a new live attempt. Call it before the model call.
func (a *Attempt) Start() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.started || a.rec != nil && Classify(a.rec, false) != ActionRetry {
		return a.illegal(StateLive)
	}
	next := a.next(StateLive)
	next.Attempts++
	err := a.store(next)
	a.started = err == nil
	return err
}

// Fail ends the live attempt without a result.
func (a *Attempt) Fail(code contract.RefusalCode, retryable bool) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.started {
		return a.illegal(StateFailed)
	}
	next := a.next(StateFailed)
	next.FailureCode, next.Retryable = code, retryable
	return a.store(next)
}

// FailUncalled ends the live attempt and takes it off the count, so it can
// always be repeated. By this call the caller states a proof that no model was
// called; without a proof, call Fail.
func (a *Attempt) FailUncalled(code contract.RefusalCode) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.started {
		return a.illegal(StateFailed)
	}
	next := a.next(StateFailed)
	next.Attempts--
	next.FailureCode, next.Retryable = code, true
	return a.store(next)
}

// Complete durably stores the result of the live attempt before publication.
// The result must describe this exact review, have a decisive verdict (APPROVE
// or REQUEST_CHANGES), and not be posted yet. For any other review call Fail,
// which keeps the retry count.
// Findings past MaxFindings or MaxFindingsBytes are dropped in the stored copy,
// the blocking ones last; the verdict decision and the total count are kept. The
// first finding always stays: when it is too large alone, its texts are cut.
// Publish the stored copy from Status, never the argument, because only a stored
// review can be recognized on the forge later.
func (a *Attempt) Complete(result *contract.ReviewResult) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.started {
		return a.illegal(StateCompleted)
	}
	if result == nil {
		return contract.NewRefusal(contract.RefusalArgumentInvalid, "review result must not be nil")
	}
	if result.Verdict != nil && result.Verdict.Verdict == contract.VerdictIncomplete {
		return contract.NewRefusal(contract.RefusalVerdictIncomplete, "an incomplete review decides nothing and cannot complete a receipt")
	}
	// Validate all findings before some are dropped.
	if err := ValidateVerdict(result.Verdict, FindingsComplete); err != nil {
		return err
	}
	keep, err := boundedFindings(result.Verdict.Findings)
	if err != nil {
		return err
	}
	res, v := *result, *result.Verdict
	res.Verdict = &v
	next := a.next(StateCompleted)
	next.Result, next.FindingsStatus, next.FindingsTotal = &res, FindingsComplete, len(v.Findings)
	if keep < len(v.Findings) {
		sorted := contract.BlockingFirst(v.Findings)
		if keep, err = boundedFindings(sorted); err == nil && keep == 0 {
			sorted[0] = cutTexts(sorted[0])
			keep, err = boundedFindings(sorted)
		}
		if err != nil {
			return err
		}
		if keep < len(sorted) {
			next.FindingsStatus = FindingsOverflow
		}
		v.Findings = sorted[:keep]
	}
	res.FindingsOmitted = next.FindingsTotal - keep
	return a.store(next)
}

// cutTexts shortens the texts of f, so that it fits in MaxFindingsBytes even
// when JSON needs six bytes for each character.
func cutTexts(f contract.Finding) contract.Finding {
	const limit = MaxFindingsBytes / 32
	for _, text := range []*string{&f.Path, &f.Summary, &f.Detail, &f.Suggestion} {
		if len(*text) > limit {
			*text = strings.ToValidUTF8((*text)[:limit], "") + "\n[text cut]"
		}
	}
	return f
}

// boundedFindings returns how many findings from the start fit in the bounds.
func boundedFindings(findings []contract.Finding) (int, error) {
	size := 0
	for i, f := range findings {
		data, err := contract.MarshalDeterministicJSON(f)
		if err != nil {
			return 0, contract.WrapRefusal(contract.RefusalVerdictInvalid, "encode finding", err)
		}
		if size += len(data); i == MaxFindings || size > MaxFindingsBytes {
			return i, nil
		}
	}
	return len(findings), nil
}

// Publish durably records publication_uncertain, runs post, and records its
// result. When post fails, returns nil, or the process dies, the receipt stays
// publication_uncertain, and only a Reconcile call can leave that state. post
// must not call methods of this Attempt.
func (a *Attempt) Publish(post func() (*contract.PostedReview, error)) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.state() != StateCompleted {
		return a.illegal(StatePublicationUncertain)
	}
	if err := a.store(a.next(StatePublicationUncertain)); err != nil {
		return err
	}
	posted, err := post()
	if err != nil {
		return err
	}
	return a.recordPosted(posted)
}

// ReconcilePosted records the review that the caller found in forge history.
func (a *Attempt) ReconcilePosted(posted *contract.PostedReview) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.state() != StatePublicationUncertain {
		return a.illegal(StatePublished)
	}
	return a.recordPosted(posted)
}

// ReconcileProvenNotPosted returns to completed, which permits another Publish.
// By this call the caller states that a complete read of the forge history,
// made under this handle, proved that nothing was posted. A failed or partial
// read is not such a proof.
func (a *Attempt) ReconcileProvenNotPosted() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.state() != StatePublicationUncertain {
		return a.illegal(StateCompleted)
	}
	return a.store(a.next(StateCompleted))
}

func (a *Attempt) recordPosted(posted *contract.PostedReview) error {
	if posted == nil || posted.Kind == "" {
		return contract.NewRefusal(contract.RefusalForgeInvalidJSON, "posted review record is missing")
	}
	next := a.next(StatePublished)
	res, record := *next.Result, *posted
	res.Posted = &record
	next.Result = &res
	return a.store(next)
}

func (a *Attempt) state() State {
	if a.rec == nil {
		return StateNone
	}
	return a.rec.State
}

func (a *Attempt) illegal(to State) error {
	return privfile.Conflict(fmt.Sprintf("receipt transition %s to %s is not permitted", a.state(), to))
}

// next builds the successor of the stored receipt and carries over its attempt
// count and its result, which live and failed receipts do not have.
func (a *Attempt) next(to State) *Receipt {
	n := &Receipt{Schema: Schema, Identity: a.id, State: to, FindingsStatus: FindingsUnavailable}
	if a.rec != nil {
		n.Attempts = a.rec.Attempts
		n.Result, n.FindingsStatus, n.FindingsTotal = a.rec.Result, a.rec.FindingsStatus, a.rec.FindingsTotal
	}
	return n
}

func (a *Attempt) store(next *Receipt) error {
	if err := next.validate(); err != nil {
		return contract.WrapRefusal(contract.RefusalArgumentInvalid, "receipt change is invalid", err)
	}
	data, err := contract.MarshalDeterministicJSON(next)
	if err != nil {
		return contract.WrapRefusal(contract.RefusalArgumentInvalid, "encode receipt", err)
	}
	// Keep a decoded copy, so that later changes of caller values cannot leak
	// into the receipt.
	rec, err := decode(data, a.id)
	if err != nil {
		return err
	}
	if err := a.doc.Write(data); err != nil {
		return err
	}
	a.rec, a.started = rec, a.started && next.State == StateLive
	return nil
}
