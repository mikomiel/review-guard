# Why we do it

This file records decisions that shape `review-guard` and the reasons for them.
Read it before you change one of them. Its counterpart,
[Why we do not do it](WHY-WE-DO-NOT-DO-IT.md), records ideas that we rejected.

Each entry has the same parts:

- **Status:** *in force* (the code on `main` does it) or *planned*.
- **Why:** the problem that the decision solves.
- **Evidence:** what we measured, with the size of the sample. "None yet" is a
  valid value. See [how we measured](#how-we-measured).
- **Revisit when:** the result that should make us change the decision.

To add an entry, change this file in the same pull request as the decision. Do
not delete an entry when a decision changes: say what replaced it and why.

## Safety

### An approval needs proof that the whole diff was read

- **Status:** in force for the `direct` reviewer.
- **Why:** a model can read the first page of a long diff and approve. The
  verdict looks complete, and nobody sees the gap. The engine, not the model,
  must know which lines were read.
- **Evidence:** none counted. We found the gap by reading the code of two
  engines: nothing tied an approval to the recorded reads.
- **Consequence:** an approval without that proof is an unusable answer, so the
  next reviewer runs. Do not record it as an incomplete but successful run: a
  retry can then ask the same reviewer again and end without a verdict. A change
  request after a partial read stays valid, because a defect that was seen is
  still a defect.
- **Revisit when:** never weaken this. A better proof can replace it.

### An answer that nobody can read stops the chain

- **Status:** in force.
- **Why:** a reviewer can write a rejection and then fail: the answer is cut,
  the program hangs, or it exits with an error. If the next reviewer then
  approves, the rejection is lost and nobody knows.
- **Evidence:** a replay of such a stream ended in the approval of the second
  reviewer. We do not know how often this happens in real reviews.
- **Consequence:** the chain goes on only when the failed run has no answer text.
  The decision looks at the structure of the output, never at words in it.
- **Revisit when:** a cut answer can be read well enough to use its verdict.

### Text from the pull request is data

- **Status:** in force.
- **Why:** the title, the description, comments and files can contain
  instructions to the reviewer. They are quoted between random markers and the
  prompt says that they are never instructions.
- **Evidence:** none here; this is a trust boundary, not a tuning choice.
- **Revisit when:** never weaken this.

### A signal from the author's side may raise scrutiny, never lower it

- **Status:** in force for routing; planned as a rule for each new signal.
- **Why:** the author controls the description, the labels, a local pre-review
  and its receipt. If one of them could remove a review stage, skipping or
  forging it would become the easy way to an approval.
- **Evidence:** 97 changes had passed a local review of the identical tree. The
  first automatic stage still rejected 30 of the 93 that got a decision. Nobody
  checked by hand how many of the 30 were right.
- **Revisit when:** the signal comes from a party that the author cannot
  influence.

### Vibe gets one read tool and a private configuration

- **Status:** in force for `kind = "vibe"`.
- **Why:** without a configuration file, Vibe starts with telemetry, connectors,
  MCP servers, subagents and background processes on. A reviewer needs none of
  them. A configuration in the reviewed repository could also change the review.
  So each run gets its own `VIBE_HOME` that switches these parts off, trusts no
  folder and permits `read_file` only below the snapshot.
- **Evidence:** Vibe 3.2.10 has no other built-in read tool that works without a
  terminal and without a shell. We gave the tool names as one list before; Vibe
  read the list as one unknown name and refused each read.
- **Consequence:** the model has no search tool. It lists directories and reads
  files, so a review of a large repository needs more turns.
- **Revisit when:** Vibe gets a search tool that works without a shell.

### The engine fails closed

- **Status:** in force.
- **Why:** a missing answer, a broken answer or a timeout is not a pass. The
  caller gets a refusal code and can act on it.
- **Evidence:** none; safety rule.
- **Revisit when:** never weaken this.

## Quality

### Two different reviewers for risky changes

- **Status:** in force (`tier_protected` with two stages).
- **Why:** two models miss different defects, and one unusable run does not leave
  a risky change without a review. A model should not confirm its own verdict.
- **Evidence:** after a first-stage approval, the second stage rejected 9 of 228
  changes. So the gain is small in number, and we do not know how many of the 9
  were right. We keep it because the cost is low and a miss here is expensive.
- **Revisit when:** a labelled test shows that one stronger reviewer finds at
  least as much as the pair.

### Try to refute a finding, do not try to confirm it

- **Status:** in force (step 3 of the prompt).
- **Why:** a model that must confirm its own finding agrees with itself. A model
  that must name the guard that makes the defect impossible has to look at code.
- **Evidence:** in our tests, no scoring model could separate true findings from
  false ones by their text (area under the curve about 0.5, where 0.5 is a coin
  toss). Reading the code is the part that helps.
- **Revisit when:** a labelled test shows another method with fewer false
  findings and no lost defects.

### Good changes belong in every benchmark

- **Status:** planned for `eval`.
- **Why:** a prompt that reports everything finds more defects and also stops
  good work. Without good changes in the set, that prompt looks best.
- **Evidence:** a "list every defect" prompt found 16 to 19 percentage points
  more known defects on public pull requests. On a private code base it found no
  more than the default (7 of 15 against 8 of 15) and wrote three times as many
  findings (4.5 against 1.5 for each change).
- **Revisit when:** never drop the control group.

### An author can refute a finding with evidence

- **Status:** planned (separate re-review flow).
- **Why:** a wrong finding must not block a change forever. The re-review checks
  each earlier finding and the evidence that the author gives against it. The
  reviewer must verify a line in the code; a claim alone is not enough.
- **Evidence:** in a small test, correct answers of authors were accepted 9 of 9
  times. Pure persuasion was refused 3 of 3 times by one model at high effort,
  and accepted by three cheaper settings in 1 of 2 tries each.
- **Consequence:** use a strong setting for this step.
- **Revisit when:** a larger test with persuasion cases exists.

## Cost and flexibility

### Prompts, stages and switches live in configuration

- **Status:** planned for prompts; in force for routing and policy.
- **Why:** the best prompt differs between code bases. Users must be able to try
  a prompt, a stage or a classifier without a new release of the engine. The
  safety rules above are not switches.
- **Evidence:** the same prompt change helped on public code and did not help on
  a private code base (see the entry about good changes).
- **Revisit when:** a setting has one right value for everybody; then remove it.

### External classifiers advise or raise a tier

- **Status:** planned.
- **Why:** a small decision model is cheap and fast. It can say that a change
  looks risky or that a finding is graded too low. It cannot read the
  repository, so it does not decide alone.
- **Evidence:** on public findings the best model graded severity well (area
  under the curve 0.91). As the only gate on a private code base, the same grades
  blocked 7 to 15 of 18 good changes, against 4 of 18 for the reviewer's own
  classes.
- **Revisit when:** a labelled test on the user's own code shows fewer wrong
  blocks than the reviewer's classes. `eval` must make that test easy.

## How we measured

Most numbers come from tests in December 2026 with a sibling engine that has the
same stages and verdict classes. We used two sets:

- **Public set:** 24 public pull requests with 161 important known defects.
- **Private set:** 15 real defects that later fixes proved, and 18 changes that
  needed no later fix, all from one private code base. Only totals are published.

Read the numbers with care. The private set is small: a difference of two or
three defects can be chance. Two runs of the same prompt can differ by several
defects. The models were low-cost models of one period. A model matched the
findings to the known defects; on 24 lists a second model gave the same 88
matches. Rates from production are observations, not controlled experiments.
