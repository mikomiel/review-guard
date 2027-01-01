# Why we won't do it

This file records ideas that vethead (formerly review-guard) deliberately does not follow.
Read it before you change one of these decisions. Its counterpart is [Why we do it](WHY-WE-DO-IT.md).
An agent proposes an entry and the maintainer decides.
An entry is never rewritten: a new entry supersedes it.
If you have the result that "Revisit when" names, open an issue with the numbers.

## WONT-001: No self-approval and no over-scoped token

- **Status:** active, 2026-12-30
- **Decision:** review-guard refuses pull requests authored by its own reviewer App, and
  rejects a GitHub App installation token with any right that the step did not ask for.
  `contents` is always `read`. The review token also has `pull_requests: write`, and the
  token that posts a comment has `issues: write`.
- **Why:** An independent review needs a different identity, and a leaked token should
  have a small effect.
- **Rejected:** not recorded
- **Evidence:** [SECURITY.md](../../SECURITY.md#trust-boundaries),
  [README](../../README.md#security-boundaries)
- **Revisit when:** not recorded

## WONT-002: Evidence only, no merge authority

- **Status:** active, 2026-12-31
- **Decision:** review-guard produces review verdicts and posts framed reviews. It never
  merges, pushes commits, changes branch rules or edits existing reviews.
- **Why:** Merging and branch protection are left to the forge gate, such as
  merge-guard, and authorized maintainers.
- **Rejected:** not recorded
- **Evidence:** [architecture](../architecture.md),
  [SECURITY.md](../../SECURITY.md#trust-boundaries),
  [skill](../../skills/vethead/SKILL.md)
- **Revisit when:** not recorded

## WONT-003: No classifier decides a verdict alone

- **Status:** active, 2026-12-31
- **Decision:** We do not ask a cheap decision model for the kind of each finding and
  then block by a fixed table. A classifier can advise or raise the tier (WHY-010).
- **Why:** It blocked more good changes and about the same number of real defects.
- **Rejected:** The class from a classifier instead of the class that the reviewer gave.
- **Evidence:** On a private code base it blocked 7 to 15 of 18 good changes, depending
  on the prompt, against 4 of 18 for the classes of the reviewer. It blocked 5 to 7 of
  15 real defects, against 6. See
  [measurements](../research-reports/2026-12-31-review-measurements.md).
- **Revisit when:** A test on at least 50 good changes shows fewer wrong blocks at the
  same number of blocked defects.

## WONT-004: No scoring model filters false findings

- **Status:** active, 2026-12-31
- **Decision:** We do not score each finding as true or false and drop the low scores.
  The reviewer tries to refute each finding in the code (WHY-006), and the author can
  refute it with evidence (WHY-008).
- **Why:** No model that we tried could do it, also when it got the code around the
  finding.
- **Rejected:** A score from the text of the finding, with and without the code around
  it.
- **Evidence:** The area under the curve was about 0.5. See
  [measurements](../research-reports/2026-12-31-review-measurements.md).
- **Revisit when:** A model reaches an area under the curve of 0.8 on findings that
  people labelled.

## WONT-005: No single risk score from many signals

- **Status:** active, 2026-12-31
- **Decision:** We do not combine size, paths, history, conflicts, author and other
  signals. We use plain rules for paths, size and file count.
- **Why:** The gain does not pay for a score that nobody can explain.
- **Rejected:** A score from 13 signals.
- **Evidence:** With 13 signals, the riskiest fifth of the changes held 53% of the later
  repaired ones. With the number of added source lines alone it held 46%. There were 112
  repaired changes, and the label is noisy. See
  [measurements](../research-reports/2026-12-31-review-measurements.md).
- **Revisit when:** A simple rule fails in a way that a new signal would fix.

## WONT-006: No skipped stage because a local pre-review passed

- **Status:** active, 2026-12-31
- **Decision:** We do not reuse a passed local review of the same tree to save the first
  stage. The local pre-review helps the author before publication.
- **Why:** The receipt lies on the author's side, and a second look still finds
  problems.
- **Rejected:** Reuse of the local result. In the system that we measured it would have
  saved about one US dollar each day.
- **Evidence:** A second look rejected 30 of 93 such trees. See
  [measurements](../research-reports/2026-12-31-review-measurements.md).
- **Revisit when:** An independent party signs the receipt, and a test shows that the
  skipped stage finds nothing.

## WONT-007: No review depth from what the author declares

- **Status:** active, 2026-12-31
- **Decision:** We do not review less when the author declares a low risk, tests or a
  small runtime effect. The declaration is quoted as data and can be checked.
- **Why:** These fields did not predict later repairs, and they are easy to write.
- **Rejected:** A smaller review for a declared low risk.
- **Evidence:** About 1,000 merged changes, compared at the same change size. See
  [measurements](../research-reports/2026-12-31-review-measurements.md).
- **Revisit when:** A field can be computed without the author.

## WONT-008: No routing by the author or the tool that wrote the change

- **Status:** active, 2026-12-31
- **Decision:** We do not review more because a certain person, agent or model wrote the
  change.
- **Why:** The task type and the period differ between authors, so the raw numbers are
  not a fair comparison. The field is also partly self-reported.
- **Rejected:** not recorded
- **Evidence:** No controlled comparison exists.
- **Revisit when:** A controlled comparison exists.

## WONT-009: No "the tests pass" in the prompt

- **Status:** active, 2026-12-31
- **Decision:** We do not tell the model that the checks are green.
- **Why:** A review normally runs after the checks, so the sentence carries almost no
  information. It can make the model less careful.
- **Rejected:** not recorded
- **Evidence:** None measured.
- **Revisit when:** The message is negative and precise, for example "no test ran for
  these files".

## WONT-010: "List every defect" is not the default prompt

- **Status:** active, 2026-12-31
- **Decision:** We do not ask for each possible defect and grade the list in a second
  step. It can be a profile that a user selects and measures.
- **Why:** It wins on public pull requests and does not win on a private code base,
  where it wrote three times as many findings.
- **Rejected:** not recorded
- **Evidence:** The numbers are in WHY-007 and in the
  [measurements](../research-reports/2026-12-31-review-measurements.md).
- **Revisit when:** It finds more defects on two different private sets without more
  blocked good changes.

## WONT-011: No large context pack on top of a reading agent

- **Status:** active, 2026-12-31
- **Decision:** We do not put callers, history and related files in the prompt of a
  model that can also read files. We give short facts that code computed, with file and
  line.
- **Why:** A list of "callers" is mostly noise when a changed name is a common word, and
  the model spends calls on it.
- **Rejected:** not recorded
- **Evidence:** A real caller of the changed code was in none of 15 such lists. See
  [measurements](../research-reports/2026-12-31-review-measurements.md).
- **Revisit when:** A test shows more defects found at the same cost.

## WONT-012: No review of only the difference after a rejection

- **Status:** active, 2026-12-31
- **Decision:** We do not read only what changed since the last review. The re-review
  starts with the earlier findings and the difference, and the verdict still covers the
  complete change.
- **Why:** A fix can break a part that the first round accepted, and the first round can
  have missed something. For risky changes, reading only the difference is not enough.
- **Rejected:** not recorded
- **Evidence:** None measured.
- **Revisit when:** A test on real multi-round changes shows no missed defect.

## WONT-013: No second model call that confirms each blocking finding

- **Status:** active, 2026-12-31
- **Decision:** We do not let the same low-cost model check its own blocking findings in a
  second call and drop those that it refutes.
- **Why:** The second call drops right findings more often than wrong ones.
- **Rejected:** The check at low and at high effort.
- **Evidence:** On 33 private cases with two runs, right blocks fell from 14 to 11 of 30
  at both efforts. Blocked good changes went from 5 to 5 of 36 at low effort and to 4 of
  36 at high effort. See
  [measurements](../research-reports/2026-12-31-review-measurements.md).
- **Revisit when:** A stronger or different model does the check, and it removes more wrong
  blocks than right ones.
