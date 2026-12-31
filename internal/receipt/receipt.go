// Package receipt keeps one durable, private receipt per exact review, so that
// an interrupted run can resume a paid result and never publishes it twice.
//
// A receipt holds typed review results only. No function here accepts prompts,
// raw reviewer output, or secrets; callers must not put them in the free text
// fields of contract.ReviewResult.
package receipt

import (
	"encoding/json/v2"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"time"
	"unicode/utf8"

	"github.com/mikomiel/review-guard/internal/contract"
	"github.com/mikomiel/review-guard/internal/receipt/privfile"
	"github.com/mikomiel/review-guard/internal/verdict"
)

// Schema identifies the stored receipt format.
const Schema = "review-guard.receipt.v1"

// Bounds of a stored receipt. Findings past either findings bound are dropped.
const (
	MaxBytes         = 4 << 20
	MaxFindings      = 500
	MaxFindingsBytes = 512 << 10

	// Retention is how long Prune keeps a document after its last write.
	Retention = 30 * 24 * time.Hour

	maxAttempts      = 2 // the first attempt and one automatic retry
	maxIdentityBytes = 1024

	// lockWait covers the moment in which a ReadStatus or Prune call has the lock.
	lockWait = 100 * time.Millisecond
)

// Sentinel errors behind the contract refusals; test them with errors.Is.
var (
	ErrBusy     = privfile.ErrBusy
	ErrInvalid  = privfile.ErrInvalid
	ErrConflict = privfile.ErrConflict
)

// State is a closed enum of receipt states.
type State string

const (
	StateNone                 State = "none" // no receipt; never stored
	StateLive                 State = "live"
	StateCompleted            State = "completed"
	StatePublicationUncertain State = "publication_uncertain"
	StatePublished            State = "published"
	StateFailed               State = "failed"
)

// Action is the recovery step that a receipt allows.
type Action string

const (
	ActionNone     Action = "none"     // nothing to recover
	ActionWait     Action = "wait"     // another live process has the lock
	ActionRetry    Action = "retry"    // the one automatic retry is available
	ActionResume   Action = "resume"   // publish the stored result, no model call
	ActionOperator Action = "operator" // automatic recovery is not permitted
)

// FindingsStatus tells whether a stored verdict has all structured findings. It
// is FindingsUnavailable in the states without a verdict: live and failed.
type FindingsStatus string

const (
	FindingsComplete    FindingsStatus = "complete"
	FindingsOverflow    FindingsStatus = "overflow"
	FindingsUnavailable FindingsStatus = "unavailable"
)

// Identity names one exact review. Values are compared exactly, so callers
// pass canonical spellings. Policy is an opaque policy fingerprint.
type Identity struct {
	Repository  string `json:"repository"`
	PullRequest int    `json:"pull_request"`
	Base        string `json:"base"`
	Head        string `json:"head"`
	Reviewer    string `json:"reviewer_identity"`
	Policy      string `json:"policy"`
}

// Receipt is the stored record of one exact review.
type Receipt struct {
	Schema         string                 `json:"schema"`
	Identity       Identity               `json:"identity"`
	State          State                  `json:"state"`
	Attempts       int                    `json:"attempts"`
	FailureCode    contract.RefusalCode   `json:"failure_code,omitzero"`
	Retryable      bool                   `json:"retryable,omitzero"`
	FindingsStatus FindingsStatus         `json:"findings_status"`
	FindingsTotal  int                    `json:"findings_total"`
	Result         *contract.ReviewResult `json:"result,omitzero"`
}

var sha40Re = regexp.MustCompile(`^[0-9a-f]{40}$`)

// ValidSHA reports whether s is a full lowercase commit SHA.
func ValidSHA(s string) bool { return sha40Re.MatchString(s) }

func (id Identity) validate() error {
	ok := id.PullRequest > 0 && ValidSHA(id.Base) && ValidSHA(id.Head)
	for _, s := range []string{id.Repository, id.Reviewer, id.Policy} {
		ok = ok && s != "" && len(s) <= maxIdentityBytes && utf8.ValidString(s)
	}
	if !ok {
		return contract.NewRefusal(contract.RefusalArgumentInvalid, "receipt identity is incomplete or invalid")
	}
	return nil
}

// FileName returns the name of the receipt file of id in the state directory,
// so that a refusal can tell the operator which file to inspect.
func (id Identity) FileName() string { return id.key() + ".json" }

func (id Identity) key() string {
	return privfile.Key(id.Repository, strconv.Itoa(id.PullRequest), id.Base, id.Head, id.Reviewer, id.Policy)
}

// ValidateVerdict checks a verdict with the rules of internal/verdict. With
// FindingsOverflow it does not require the finding that supports
// REQUEST_CHANGES, because that finding may be among the dropped ones.
// FilesRead is evidence from the reviewer adapter and is not checked.
func ValidateVerdict(v *contract.Verdict, status FindingsStatus) error {
	if v == nil || status != FindingsComplete && status != FindingsOverflow {
		return contract.NewRefusal(contract.RefusalVerdictMissing, "no verdict with stored findings")
	}
	check := *v
	check.FilesRead = nil
	if status == FindingsOverflow && v.Verdict == contract.VerdictRequestChanges {
		check.Findings = append(slices.Clone(v.Findings),
			contract.Finding{Severity: contract.SeverityImportant, Summary: "dropped finding"})
	}
	data, err := contract.MarshalDeterministicJSON(check)
	if err != nil {
		return contract.WrapRefusal(contract.RefusalVerdictInvalid, "encode verdict", err)
	}
	_, err = verdict.ParseAndValidate(data)
	return err
}

// Classify maps a receipt and its lock to the permitted recovery action. A nil
// receipt means that none is stored. A caller that gets ActionOperator for
// StatePublicationUncertain must read the forge history and reconcile before
// any further POST.
func Classify(r *Receipt, lockHeld bool) Action {
	switch {
	case lockHeld:
		return ActionWait
	case r == nil:
		return ActionNone
	}
	retryLeft := r.Attempts < maxAttempts
	switch r.State {
	case StatePublished:
		return ActionNone
	case StateCompleted:
		return ActionResume
	case StateLive:
		if retryLeft {
			return ActionRetry
		}
	case StateFailed:
		if retryLeft && r.Retryable {
			return ActionRetry
		}
	}
	return ActionOperator
}

// Status is a view of one receipt.
type Status struct {
	State    State
	LockHeld bool
	Action   Action
	Receipt  *Receipt // nil for StateNone
}

// ReadStatus reports the state and recovery action of id. It creates no file.
// An unsafe or invalid receipt is an error, never StateNone.
func ReadStatus(dir string, id Identity) (Status, error) {
	if err := id.validate(); err != nil {
		return Status{}, err
	}
	data, _, held, err := privfile.Peek(dir, id.key(), MaxBytes)
	if err != nil {
		return Status{}, err
	}
	r, err := decode(data, id)
	if err != nil {
		return Status{}, err
	}
	s := Status{State: StateNone, LockHeld: held, Action: Classify(r, held), Receipt: r}
	if r != nil {
		s.State = r.State
	}
	return s, nil
}

// Prune removes every document in dir, streaks included, whose last write is
// older than Retention, together with its lock file, and every lock file of that
// age without a document. Only a publication_uncertain receipt stays, because it
// is the only record of a post that may exist. A damaged document goes too,
// because no run can use it. Prune skips what a live handle has locked, and
// removes nothing on !unix platforms, where the lock of another process is not
// visible.
func Prune(dir string) error {
	return privfile.Prune(dir, MaxBytes, time.Now().Add(-Retention), func(data []byte) bool {
		// Not strict, so that a receipt of a newer version is recognized.
		var doc struct {
			State State `json:"state"`
		}
		return json.Unmarshal(data, &doc) == nil && doc.State == StatePublicationUncertain
	})
}

// decode returns nil for absent data.
func decode(data []byte, id Identity) (*Receipt, error) {
	if data == nil {
		return nil, nil
	}
	r := &Receipt{}
	if err := privfile.Decode(data, r); err != nil {
		return nil, err
	}
	if r.Identity != id {
		return nil, privfile.Invalid("stored receipt identity does not match")
	}
	if err := r.validate(); err != nil {
		return nil, errors.Join(privfile.Invalid("stored receipt is inconsistent"), err)
	}
	return r, nil
}

func (r *Receipt) validate() error {
	if r.Schema != Schema {
		return errors.New("unknown receipt schema")
	}
	// Only a failure that called no model can leave no counted attempt.
	minAttempts := 1
	if r.State == StateFailed && r.Retryable {
		minAttempts = 0
	}
	if r.Attempts < minAttempts || r.Attempts > maxAttempts {
		return errors.New("attempt count is out of range")
	}
	failed := r.State == StateFailed
	if failed != contract.IsValidRefusalCode(r.FailureCode) || !failed && (r.FailureCode != "" || r.Retryable) {
		return errors.New("failure fields do not fit the state")
	}
	switch r.State {
	case StateLive, StateFailed:
		if r.Result != nil || r.FindingsStatus != FindingsUnavailable || r.FindingsTotal != 0 {
			return errors.New("result fields do not fit the state")
		}
		return nil
	case StateCompleted, StatePublicationUncertain, StatePublished:
		return r.validateResult()
	default:
		return errors.New("unknown receipt state")
	}
}

func (r *Receipt) validateResult() error {
	res := r.Result
	if res == nil || res.Schema != contract.SchemaVersion ||
		res.Repository != r.Identity.Repository || res.PullRequest != r.Identity.PullRequest ||
		res.Base != r.Identity.Base || res.Head != r.Identity.Head ||
		res.ReviewerIdentity != r.Identity.Reviewer {
		return errors.New("review result is missing or belongs to another review")
	}
	if (res.Posted != nil) != (r.State == StatePublished) {
		return errors.New("posted record does not fit the state")
	}
	if res.RefusalCode != "" && !contract.IsValidRefusalCode(res.RefusalCode) {
		return errors.New("review result has an unknown refusal code")
	}
	if res.Verdict == nil {
		return errors.New("review result has no verdict")
	}
	if res.Verdict.Verdict == contract.VerdictIncomplete {
		return errors.New("review result has no decisive verdict")
	}
	stored := len(res.Verdict.Findings)
	if r.FindingsTotal-stored != res.FindingsOmitted ||
		r.FindingsStatus == FindingsComplete && r.FindingsTotal != stored ||
		r.FindingsStatus == FindingsOverflow && r.FindingsTotal <= stored {
		return fmt.Errorf("findings total %d does not fit %d stored findings", r.FindingsTotal, stored)
	}
	return ValidateVerdict(res.Verdict, r.FindingsStatus)
}
