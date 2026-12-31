# How we measured the review decisions

This report explains the numbers in the [decisions](../decisions/WHY-WE-DO-IT.md) and in
the [rejected ideas](../decisions/WHY-WE-WONT-DO-IT.md).

## Method and samples

Most numbers come from tests in December 2026 with a sibling engine that has the same
stages and verdict classes. We used two sets:

- **Public set:** 24 public pull requests with 161 important known defects.
- **Private set:** 15 real defects that later fixes proved, and 18 changes that needed no
  later fix, all from one private code base. Only totals are published.

A model matched the findings to the known defects. On 24 lists a second model gave the
same 88 matches.

## Results

| Question | Result | Entry |
| --- | --- | --- |
| Does a "list every defect" prompt find more? | Public set: 16 to 19 percentage points more. Private set: 7 of 15 against 8 of 15, with 4.5 against 1.5 findings for each change | WHY-007, WONT-010 |
| Can a classifier decide alone? | It blocked 7 to 15 of 18 good changes, against 4 of 18 for the classes of the reviewer | WHY-010, WONT-003 |
| Can a classifier grade severity? | On public findings the best model reached an area under the curve of 0.91 | WHY-010 |
| Can a score drop false findings? | Area under the curve about 0.5, a coin toss | WHY-006, WONT-004 |
| Can an author refute a finding? | Correct answers accepted 9 of 9 times. Pure persuasion refused 3 of 3 times by one model at high effort, and accepted by three cheaper settings in 1 of 2 tries each | WHY-008 |
| Do callers in the prompt help? | A real caller of the changed code was in none of 15 lists | WONT-011 |
| Does a second check of blocking findings by the same model help? | Private set, two runs: right blocks 14 to 11 of 30, blocked good changes 5 to 5 of 36 (low effort) or 4 of 36 (high effort) | WONT-013 |

These numbers are observations, not controlled experiments:

| Observation | Result | Entry |
| --- | --- | --- |
| Second stage after a first-stage approval | It rejected 9 of 228 changes | WHY-005 |
| First stage after a passed local review of the identical tree | It rejected 30 of the 93 changes that got a decision | WHY-003, WONT-006 |
| Risk score with 13 signals | The riskiest fifth held 53% of 112 later repaired changes, against 46% for added source lines alone | WONT-005 |
| Fields that the author declares | They did not predict later repairs in about 1,000 merged changes of the same size | WONT-007 |

## Limits

- The private set is small. A difference of two or three defects can be chance.
- Two runs of the same prompt can differ by several defects: they disagreed in 55 of 233
  pairs on defects and in 10 of 54 pairs on good changes.
- The models were low-cost models of one period.
- Nobody checked by hand how many rejections of the first or second stage were right.
- The label "later repaired" is noisy.
