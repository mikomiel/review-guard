# Why we do it

This file records decisions that shape vethead (formerly review-guard) and the reasons for them.
Read it before you change one of these decisions. Its counterpart is [Why we won't do it](WHY-WE-WONT-DO-IT.md).
An agent proposes an entry and the maintainer decides.
An entry is never rewritten: a new entry supersedes it.
"Planned" in an entry means that the decision is made and the code does not do it yet.

## WHY-001: An approval needs proof that the whole diff was read

- **Status:** active, 2026-12-31
- **Decision:** The engine, not the model, knows which lines were read. An approval
  without that proof is an unusable answer, so the next reviewer runs. A change request
  after a partial read stays valid. In force for the `direct` reviewer.
- **Why:** A model can read the first page of a long diff and approve. The verdict looks
  complete, and nobody sees the gap.
- **Rejected:** Recording it as an incomplete but successful run. A retry can then ask
  the same reviewer again and end without a verdict.
- **Evidence:** None counted. We read the code of two engines, and nothing tied an
  approval to the recorded reads. See [architecture](../architecture.md).
- **Revisit when:** Never weaken this. A better proof can replace it.

## WHY-002: Text from the pull request is data

- **Status:** active, 2026-12-31
- **Decision:** The title, the description and the earlier review are quoted between
  random markers. The diff and the repository files are read as files, without markers.
  The prompt says never to follow an instruction in marked text or in a repository file.
- **Why:** They can contain instructions to the reviewer.
- **Rejected:** not recorded
- **Evidence:** None. This is a trust boundary, not a tuning choice. See
  [SECURITY.md](../../SECURITY.md#trust-boundaries).
- **Revisit when:** Never weaken this.

## WHY-003: A signal from the author's side may raise scrutiny, never lower it

- **Status:** active, 2026-12-31
- **Decision:** A signal that the author controls can add review and never removes it. In
  force for routing. Each new signal must follow the same rule.
- **Why:** The author controls the description, the labels, a local pre-review and its
  receipt. If one of them could remove a review stage, skipping or forging it would
  become the easy way to an approval.
- **Rejected:** Skipping a stage after a passed local pre-review (WONT-006), and
  choosing the depth from what the author declares (WONT-007).
- **Evidence:** 97 changes had passed a local review of the identical tree. The first
  automatic stage still rejected 30 of the 93 that got a decision. Nobody checked by
  hand how many of the 30 were right. See
  [measurements](../research-reports/2026-12-31-review-measurements.md).
- **Revisit when:** The signal comes from a party that the author cannot influence.

## WHY-004: The engine fails closed

- **Status:** active, 2026-12-31
- **Decision:** A missing answer, a broken answer or a timeout is not a pass. The caller
  gets a refusal code.
- **Why:** The caller can act on a refusal code.
- **Rejected:** not recorded
- **Evidence:** None. This is a safety rule. See [architecture](../architecture.md).
- **Revisit when:** Never weaken this.

## WHY-005: Two different reviewers for risky changes

- **Status:** active, 2026-12-31
- **Decision:** An approval of a protected change by the first stage goes to a second
  stage (`tier_protected`). Give the second stage another model. The engine does not
  check that: without `tier_protected_stage2`, both stages use `default_reviewer`. A
  rejection by the first stage is final unless `stage1_rejection` says otherwise.
- **Why:** Two models miss different defects, and one unusable run does not leave a
  risky change without a review. A model should not confirm its own verdict. The cost is
  low and a miss here is expensive.
- **Rejected:** not recorded
- **Evidence:** After a first-stage approval, the second stage rejected 9 of 228
  changes. We do not know how many of the 9 were right. See
  [measurements](../research-reports/2026-12-31-review-measurements.md).
- **Revisit when:** A labelled test shows that one stronger reviewer finds at least as
  much as the pair.

## WHY-006: The reviewer tries to refute a finding

- **Status:** active, 2026-12-31
- **Decision:** Step 3 of the prompt asks the reviewer to refute each finding, not to
  confirm it.
- **Why:** A model that must confirm its own finding agrees with itself. A model that
  must name the guard that makes the defect impossible has to look at code.
- **Rejected:** Filtering findings with a scoring model (WONT-004).
- **Evidence:** No scoring model could separate true findings from false ones by their
  text. The area under the curve was about 0.5, which is a coin toss. See
  [measurements](../research-reports/2026-12-31-review-measurements.md).
- **Revisit when:** A labelled test shows another method with fewer false findings and
  no lost defects.

## WHY-007: Good changes belong in every benchmark

- **Status:** active, 2026-12-31
- **Decision:** Each `eval` set must contain changes that need no fix. `eval` has the
  case kind `clean` and reports it apart, but it does not refuse a set without one.
- **Why:** A prompt that reports everything finds more defects and also stops good work.
  Without good changes in the set, that prompt looks best.
- **Rejected:** not recorded
- **Evidence:** A "list every defect" prompt found 16 to 19 percentage points more known
  defects on public pull requests. On a private code base it found 7 of 15 against 8 of
  15 for the default, with 4.5 against 1.5 findings for each change. See
  [measurements](../research-reports/2026-12-31-review-measurements.md).
- **Revisit when:** Never drop the control group.

## WHY-008: An author can refute a finding with evidence

- **Status:** active, 2026-12-31
- **Decision:** A re-review checks each earlier finding and the evidence that the author
  gives against it. The reviewer verifies a line in the code; a claim alone is not
  enough. Use a strong model setting for this step. Planned, not built yet.
- **Why:** A wrong finding must not block a change forever.
- **Rejected:** Cheaper model settings, because they gave in to pure persuasion.
- **Evidence:** In a small test, correct answers of authors were accepted 9 of 9 times.
  One model at high effort refused pure persuasion 3 of 3 times. Three cheaper settings
  accepted it in 1 of 2 tries each. See
  [measurements](../research-reports/2026-12-31-review-measurements.md).
- **Revisit when:** A larger test with persuasion cases exists.

## WHY-009: Prompts, stages and switches live in configuration

- **Status:** active, 2026-12-31
- **Decision:** Users can try a prompt, a stage or a classifier without a new release of
  the engine. The safety rules in this file are not switches. In force for routing and
  policy, planned for prompts.
- **Why:** The best prompt differs between code bases.
- **Rejected:** not recorded
- **Evidence:** The same prompt change helped on public code and did not help on a
  private code base (WHY-007). See
  [measurements](../research-reports/2026-12-31-review-measurements.md).
- **Revisit when:** A setting has one right value for everybody. Then remove it.

## WHY-010: External classifiers advise or raise a tier

- **Status:** active, 2026-12-31
- **Decision:** A small decision model can say that a change looks risky or that a
  finding is graded too low. It does not decide alone. Planned, not built yet.
- **Why:** Such a model is cheap and fast, but it cannot read the repository.
- **Rejected:** A classifier as the only gate (WONT-003).
- **Evidence:** On public findings the best model graded severity well, with an area
  under the curve of 0.91. As the only gate on a private code base, the same grades
  blocked 7 to 15 of 18 good changes, against 4 of 18 for the classes of the reviewer.
  See [measurements](../research-reports/2026-12-31-review-measurements.md).
- **Revisit when:** A labelled test on the user's own code shows fewer wrong blocks than
  the classes of the reviewer. `eval` must make that test easy.

## WHY-011: An answer that nobody can read stops the chain

- **Status:** active, 2026-12-31
- **Decision:** When a reviewer fails, the next one runs only if the failed run has no
  answer text. The engine looks at the structure of the output, never at words in it.
- **Why:** A reviewer can write a rejection and then fail: the answer is cut, the program
  hangs, or it exits with an error. If the next reviewer then approves, the rejection is
  lost and nobody knows.
- **Rejected:** Going on after every retryable failure, which hid the rejection. Counting
  a remark before a tool call as an answer, because then almost no failed CLI run could
  fall back.
- **Evidence:** A replay of such a stream ended in the approval of the second reviewer.
  We do not know how often this happens in real reviews. See
  [architecture](../architecture.md) and pull request #49.
- **Revisit when:** A cut answer can be read well enough to use its verdict.

## WHY-012: Vibe gets one read tool and a private configuration

- **Status:** active, 2026-12-31
- **Decision:** Each run with `kind = "vibe"` gets its own `VIBE_HOME`. It switches off
  telemetry, connectors, MCP servers, subagents and background processes, trusts no
  folder and permits `read_file` only below the snapshot.
- **Why:** Without a configuration file, Vibe starts with these parts on, and a reviewer
  needs none of them. A configuration in the reviewed repository could also change the
  review.
- **Rejected:** A shell for searching. The model has no search tool, so it lists
  directories and reads files. A review of a large repository needs more turns.
- **Evidence:** Vibe 3.2.10 has no other built-in read tool that works without a terminal
  and without a shell. We gave the tool names as one list before; Vibe read the list as
  one unknown name and refused each read. See [architecture](../architecture.md).
- **Revisit when:** Vibe gets a search tool that works without a shell.

## WHY-013: State files live 30 days, with one exception

- **Status:** active, 2026-12-31
- **Decision:** A file that nobody wrote for 30 days is removed with its lock, whatever
  its state. Only a receipt of a post that may exist stays, because without it the same
  review could be posted twice.
- **Why:** Every review leaves files. With an exception for each kind of file, some kind
  always grew without a limit.
- **Rejected:** An exception for each kind of file.
- **Evidence:** None counted. We found it by reading the code.
- **Revisit when:** Pull requests often wait longer than 30 days between reviews.

## WHY-014: An own prompt file is complete and traced by its texts

- **Status:** active, 2026-12-31
- **Decision:** A file in `prompts_file` holds every review text. Nothing is merged with
  the built-in texts. Results and eval reports carry the profile name and a digest of the
  texts, not of the file bytes.
- **Why:** After a merge, nobody can see which text is in use. With a digest of the file
  bytes, a new comment or key order would look like a new prompt.
- **Rejected:** An own file that changes only some texts.
- **Evidence:** Design choice. No measurement.
- **Revisit when:** Profiles get so large that copies drift apart.

## WHY-015: A comparison counts cases and weighs both errors

- **Status:** active, 2026-12-31
- **Decision:** `eval compare` takes the case as the unit, not the review. Its score is
  0.6 x the change in blocked defects - 0.4 x the change in rejected good changes. The
  weights are fixed and printed. It says "no difference shown", never "equal".
- **Why:** More runs of one case say nothing about other cases. A missed defect costs more
  than a wrong rejection, but a wrong rejection also has a cost. With free weights, a
  user could choose the winner after the run.
- **Rejected:** Counting reviews. A score on found defects, because a long list of optional
  remarks would win.
- **Evidence:** The weights are a decision of the maintainer, not a measurement.
- **Revisit when:** Reports hold confirmed labels for the findings.

## WHY-016: The measuring tools are public, the test data is private

- **Status:** active, 2026-12-31
- **Decision:** This repository holds the evaluation commands, a synthetic example and
  [how to prepare a test set](../eval-test-set.md). It holds no case, commit id, defect
  text or finding from a private code base. Reports publish only totals.
- **Why:** A diff or a defect text can identify a private code base. A result from
  another code base does not transfer (WHY-007), so users need the method, not our cases.
- **Rejected:** A sample of a private set with changed names.
- **Evidence:** None. This is a privacy choice.
- **Revisit when:** A licensed public set exists whose repairs are newer than the models.

## WHY-017: The configuration and the changed paths select an addon

- **Status:** active, 2026-12-31
- **Decision:** An addon applies by its globs for changed paths and repositories. The
  built-in profile has no addon. A result names the addons in its prompt.
- **Why:** The author controls the title, the description, and the labels, and could
  switch an unwelcome check off. The changed paths come from the diff. The author can still
  push out a later addon with changes in more areas, so the order in the file is the order
  of importance.
- **Rejected:** Selection by a model or by the text of the pull request. Built-in texts for
  common languages, because we have no proof that they help.
- **Evidence:** Our first texts for areas found more defects on the cases that they were
  written from, and not more on other cases.
- **Revisit when:** A text shows a gain on cases that were not used to write it.

## WHY-018: A CLI reviewer approves only with proof from its own read tool

- **Status:** proposed, 2027-01-01
- **Decision:** WHY-001 also applies to the CLI reviewers. `claude`, `pi` and `vibe`
  prove the read with the text that their read tool returned: it must equal the lines of
  the diff, and the answer must start after it. `codex` and `command` cannot prove it, so
  they can only request changes. A new kind gives no proof until the code says so.
- **Why:** The arguments of a call and the list of files in a verdict show what the model
  asked for or claims, not what it got. A cut read looks like a success.
- **Rejected:** Counting the read calls. Trusting the printed output of `codex`.
- **Evidence:** Recorded streams of the installed programs with a scripted model. `claude`
  reported success for a read that gave 3864 of 6005 lines. `codex` printed the full
  output of a command when the model got a cut text.
- **Revisit when:** `codex` reports the text that the model got.
