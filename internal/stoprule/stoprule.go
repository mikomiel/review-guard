// Package stoprule limits how long unprotected IMPORTANT findings can keep one
// pull request in rejection. After a streak of rejected heads it may demote
// such findings to OPTIONAL. It never demotes a BLOCKER, a finding on a
// protected or unknown path, or an earlier finding that is still present, and it
// demotes nothing without the proof that the reviewer read the whole diff.
//
// Order of use: Decide before the review is published, and Commit only after the
// publication is proven, so that a review that nobody saw never counts. The
// caller must keep a record that the commit is due until it is done; the engine
// uses the publication_uncertain receipt for this. A commit that a crash skipped
// is recovered by a new Decide with the published verdict and a nil Protected
// function, which demotes nothing.
package stoprule

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/mikomiel/review-guard/internal/contract"
	"github.com/mikomiel/review-guard/internal/receipt"
	"github.com/mikomiel/review-guard/internal/receipt/privfile"
)

const (
	// Schema identifies the stored streak format.
	Schema = "review-guard.streak.v1"
	// DefaultMaxRejections applies when Config.MaxRejections is zero.
	DefaultMaxRejections = 3
	// MaxMaxRejections is the highest usable limit: a longer streak is not stored.
	MaxMaxRejections = maxHeads - 1

	maxHeads     = 1000 // the streak stops growing here
	maxBytes     = 64 << 10
	maxLaneBytes = 1024
	commitWait   = 2 * time.Second
)

// Sentinel errors behind the contract refusals; test them with errors.Is.
var (
	ErrBusy     = privfile.ErrBusy
	ErrInvalid  = privfile.ErrInvalid
	ErrConflict = privfile.ErrConflict
)

// Config controls the rule. The zero value disables it.
type Config struct {
	Enabled       bool
	MaxRejections int // rejected heads before demotion; 0 means the default
}

// Input is one validated review of an exact head.
type Input struct {
	Lane           string // LaneKey or another opaque key
	Head           string
	Tier           string
	ChangedPaths   []string
	Verdict        *contract.Verdict
	FindingsStatus receipt.FindingsStatus
	// DiffRead reports the proof that the reviewer read the whole diff. Without
	// it nothing is demoted, so the zero value fails closed.
	DiffRead bool
	// Protected reports whether a changed path is protected. With nil, every
	// path is protected.
	Protected func(path string) bool
}

// Streak is the stored run of rejected heads of one lane.
type Streak struct {
	Schema   string   `json:"schema"`
	Lane     string   `json:"lane"`
	Revision int64    `json:"revision"` // increases with every commit
	Heads    []string `json:"heads,omitzero"`
	Token    string   `json:"token"` // transition that produced this revision
}

// Transition is a proposed streak change. Pass it unchanged to Commit.
type Transition struct {
	Before Streak
	After  Streak
	// compare makes Commit check Before even without a change, because a
	// rejection of a counted head is on record only while that streak stands.
	compare bool
	err     error // why Commit must refuse
}

// Changed reports whether Commit would write.
func (t Transition) Changed() bool { return t.After.Revision != t.Before.Revision }

// Decision is the outcome of Decide.
type Decision struct {
	Verdict    *contract.Verdict        // copy of the input, possibly rewritten
	Original   contract.VerdictDecision // decision of the reviewer
	Demoted    []contract.Finding       // demoted findings as the reviewer wrote them
	Transition Transition               // Before is the streak that was read
}

// LaneKey returns the lane of a pull request.
func LaneKey(repository string, pullRequest int) string {
	return repository + "#" + strconv.Itoa(pullRequest)
}

// Decide applies the rule and writes nothing. On an error the decision still
// has the unchanged verdict (when there is one), demotes nothing, and has a
// transition that Commit refuses.
//
// Demotion starts when MaxRejections heads other than in.Head were rejected, so
// a repeated review of one rejected head cannot reach it.
func Decide(cfg Config, dir string, in Input) (Decision, error) {
	if in.Verdict == nil {
		err := contract.NewRefusal(contract.RefusalVerdictMissing, "stop rule needs a verdict")
		return Decision{Transition: Transition{err: err}}, err
	}
	d := Decision{Verdict: clone(in.Verdict), Original: in.Verdict.Verdict}
	if !cfg.Enabled {
		return d, nil
	}
	refuse := func(err error) (Decision, error) {
		d.Transition.err = err
		return d, err
	}
	limit := cfg.MaxRejections
	if limit == 0 {
		limit = DefaultMaxRejections
	}
	if limit < 0 || limit > MaxMaxRejections || !validLane(in.Lane) || !receipt.ValidSHA(in.Head) {
		return refuse(contract.NewRefusal(contract.RefusalArgumentInvalid, "stop rule limit, lane, or head is invalid"))
	}
	status := in.FindingsStatus
	if status == receipt.FindingsUnavailable {
		status = receipt.FindingsOverflow // the decision still counts
	}
	if err := receipt.ValidateVerdict(in.Verdict, status); err != nil {
		return refuse(err)
	}
	data, written, _, err := privfile.Peek(dir, privfile.Key(in.Lane), maxBytes)
	if err != nil {
		return refuse(err)
	}
	before, err := decode(data, written, in.Lane)
	if err != nil {
		return refuse(err)
	}

	if in.Verdict.Verdict == contract.VerdictRequestChanges {
		others := len(before.Heads)
		if slices.Contains(before.Heads, in.Head) {
			others--
		}
		if others >= limit {
			rewritten, demoted, err := demote(in)
			if err != nil {
				return refuse(err)
			}
			d.Verdict, d.Demoted = rewritten, demoted
		}
	}
	d.Transition = transition(before, in.Head, d.Verdict.Verdict)
	return d, nil
}

// demote returns a rewritten copy of the verdict. It becomes APPROVE only when
// nothing blocking remains.
func demote(in Input) (*contract.Verdict, []contract.Finding, error) {
	v := clone(in.Verdict)
	// Every other tier, known or not, is protected.
	if in.Tier != "tier_docs" && in.Tier != "tier_ordinary" ||
		in.FindingsStatus != receipt.FindingsComplete || len(v.FilesNotReviewed) > 0 || !in.DiffRead || in.Protected == nil {
		return v, nil, nil
	}
	var demoted []contract.Finding
	blocked := slices.ContainsFunc(v.EarlierFindings, func(f contract.EarlierFinding) bool {
		return f.Status == contract.EarlierStillPresent
	})
	for i, f := range v.Findings {
		path := strings.TrimPrefix(f.Path, "./")
		switch {
		case f.Severity == contract.SeverityImportant && slices.Contains(in.ChangedPaths, path) && !in.Protected(path):
			demoted = append(demoted, f)
			v.Findings[i].Severity = contract.SeverityOptional
		case f.Severity == contract.SeverityImportant || f.Severity == contract.SeverityBlocker:
			blocked = true
		}
	}
	if !blocked {
		v.Verdict = contract.VerdictApprove
	}
	if err := receipt.ValidateVerdict(v, receipt.FindingsComplete); err != nil {
		return nil, nil, contract.WrapRefusal(contract.RefusalVerdictInvalid, "rewritten verdict is invalid", err)
	}
	return v, demoted, nil
}

func transition(before Streak, head string, decision contract.VerdictDecision) Transition {
	after := before
	switch decision {
	case contract.VerdictRequestChanges:
		if slices.Contains(before.Heads, head) || len(before.Heads) >= maxHeads {
			return Transition{Before: before, After: before, compare: true}
		}
		after.Heads = append(slices.Clone(before.Heads), head)
	case contract.VerdictApprove:
		// The revision advances even without heads, so that a rejection that
		// was decided earlier cannot be committed after this approval.
		after.Heads = nil
	default:
		return Transition{Before: before, After: before}
	}
	// The token depends on the exact previous state, so equal decisions about
	// one state share it, and the revision keeps later states distinct.
	after.Token = privfile.Key(before.Lane, strconv.FormatInt(before.Revision, 10), before.Token, string(decision), head)
	after.Revision++
	return Transition{Before: before, After: after}
}

// Commit applies t when the stored streak still equals t.Before. A replay of
// the commit that produced the stored streak is a no-op. Any other stored
// streak fails with ErrConflict, so a stale decision cannot roll back a newer
// one; the caller then has to Decide again. An unreadable streak is never
// overwritten. A transition without a change writes no streak.
func Commit(dir string, t Transition) error {
	if t.err != nil {
		return t.err
	}
	if !t.Changed() && !t.compare {
		return nil
	}
	if err := t.After.validate(t.Before.Lane); err != nil || t.Changed() && t.After.Revision != t.Before.Revision+1 {
		return contract.WrapRefusal(contract.RefusalArgumentInvalid, "streak transition is invalid", err)
	}
	doc, err := privfile.Open(dir, privfile.Key(t.Before.Lane), maxBytes, commitWait)
	if err != nil {
		return err
	}
	defer doc.Close()
	stored, err := decode(doc.Data(), doc.Written(), t.Before.Lane)
	if err != nil {
		return err
	}
	switch {
	case stored.equal(t.After):
		return nil
	case !stored.equal(t.Before):
		return privfile.Conflict("stored streak changed after the decision")
	}
	data, err := contract.MarshalDeterministicJSON(t.After)
	if err != nil {
		return contract.WrapRefusal(contract.RefusalArgumentInvalid, "encode streak", err)
	}
	return doc.Write(data)
}

func validLane(lane string) bool {
	return lane != "" && len(lane) <= maxLaneBytes && utf8.ValidString(lane)
}

// decode returns the empty revision 0 streak for absent data. A streak that is
// older than receipt.Retention has no heads, also when its file is still there.
func decode(data []byte, written time.Time, lane string) (Streak, error) {
	if data == nil {
		return Streak{Schema: Schema, Lane: lane}, nil
	}
	var s Streak
	if err := privfile.Decode(data, &s); err != nil {
		return Streak{}, err
	}
	if err := s.validate(lane); err != nil {
		return Streak{}, errors.Join(privfile.Invalid("stored streak is inconsistent"), err)
	}
	if time.Since(written) > receipt.Retention {
		s.Heads = nil
	}
	return s, nil
}

func (s Streak) validate(lane string) error {
	if s.Schema != Schema || s.Lane != lane || !validLane(lane) || s.Revision < 1 || len(s.Token) != 64 || len(s.Heads) > maxHeads {
		return errors.New("streak fields are invalid")
	}
	seen := make(map[string]bool, len(s.Heads))
	for i, h := range s.Heads {
		if !receipt.ValidSHA(h) || seen[h] {
			return fmt.Errorf("streak head %d is invalid or repeated", i)
		}
		seen[h] = true
	}
	return nil
}

func (s Streak) equal(o Streak) bool {
	return s.Schema == o.Schema && s.Lane == o.Lane && s.Revision == o.Revision &&
		s.Token == o.Token && slices.Equal(s.Heads, o.Heads)
}

// clone copies every slice of v, so that a rewrite cannot reach the input.
func clone(v *contract.Verdict) *contract.Verdict {
	c := *v
	c.EarlierFindings = slices.Clone(v.EarlierFindings)
	c.Findings = slices.Clone(v.Findings)
	c.FilesNotReviewed = slices.Clone(v.FilesNotReviewed)
	c.FilesRead = slices.Clone(v.FilesRead)
	return &c
}
