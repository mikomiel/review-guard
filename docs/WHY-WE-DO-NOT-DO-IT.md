# Why we do not do it

This file records ideas that we looked at and rejected, so that nobody has to
find out the same thing twice. Its counterpart is
[Why we do it](WHY-WE-DO-IT.md), which also explains
[how we measured](WHY-WE-DO-IT.md#how-we-measured).

A rejected idea is not forbidden. Each entry says what result would change our
mind. If you have that result, open an issue with the numbers. To add an entry,
name the idea, the reason, the evidence and the condition to look at it again.

## Verdicts

### We do not let a classifier decide a verdict alone

- **Idea:** ask a cheap decision model for the kind of each finding and block by
  a fixed table, instead of using the class that the reviewer gave.
- **Why not:** it blocked 7 to 15 of 18 good changes on a private code base,
  depending on the prompt. The reviewer's own classes blocked 4 of 18. The number
  of real defects that it blocked was about the same (5 to 7 of 15 against 6).
- **What we do:** a classifier can advise or raise the tier.
- **Look again when:** a test on at least 50 good changes shows fewer wrong
  blocks at the same number of blocked defects.

### We do not filter false findings with a scoring model

- **Idea:** score each finding as true or false and drop the low scores.
- **Why not:** none of the models that we tried could do it, also when they got
  the code around the finding (area under the curve about 0.5).
- **What we do:** the reviewer tries to refute each finding in the code, and the
  author can refute it with evidence in the re-review.
- **Look again when:** a model reaches an area under the curve of 0.8 on findings
  that people labelled.

### We do not build one risk score from many signals

- **Idea:** combine size, paths, history, conflicts, author and other signals.
- **Why not:** with 13 signals the riskiest fifth of the changes held 53% of the
  later repaired ones; with the number of added source lines alone it held 46%
  (112 repaired changes, and the label is noisy). The gain does not pay for a
  score that nobody can explain.
- **What we do:** plain rules for paths, size and file count.
- **Look again when:** a simple rule fails in a way that a new signal would fix.

## Signals

### We do not skip a stage because a local pre-review passed

- **Idea:** reuse a passed local review of the same tree to save the first stage.
- **Why not:** the receipt lies on the author's side, and a second look still
  rejected 30 of 93 such trees. In that system the reuse would have saved about
  one US dollar each day.
- **What we do:** the local pre-review helps the author before publication.
- **Look again when:** an independent party signs the receipt, and a test shows
  that the skipped stage finds nothing.

### We do not choose the depth from what the author declares

- **Idea:** review less when the author declares a low risk, tests or a small
  runtime effect.
- **Why not:** at the same change size, these fields did not predict later
  repairs in about 1,000 merged changes. They are also easy to write.
- **What we do:** the declaration is quoted as data and can be checked.
- **Look again when:** a field can be computed without the author.

### We do not route by the author or by the tool that wrote the change

- **Idea:** review more when a certain person, agent or model wrote the change.
- **Why not:** the task type and the period differ between authors, so the raw
  numbers are not a fair comparison. The field is also partly self-reported.
- **Look again when:** a controlled comparison exists.

### We do not calm the reviewer with "the tests pass"

- **Idea:** tell the model that the checks are green.
- **Why not:** a review normally runs after the checks, so the sentence carries
  almost no information. It can make the model less careful.
- **Look again when:** the message is negative and precise, for example "no test
  ran for these files".

## Prompts and context

### We do not make "list every defect" the default prompt

- **Idea:** ask for each possible defect and grade the list in a second step.
- **Why not:** it wins on public pull requests and does not win on a private code
  base, where it wrote three times as many findings.
- **What we do:** it can be a profile that a user selects and measures.
- **Look again when:** it finds more defects on two different private sets
  without more blocked good changes.

### We do not add a large context pack on top of a reading agent

- **Idea:** give the model callers, history and related files in the prompt and
  also let it read files.
- **Why not:** a list of "callers" is mostly noise when a changed name is a common
  word, and the model spends calls on it. In our test, a real caller of the
  changed code was in none of 15 such lists.
- **What we do:** short facts that code computed, with file and line.
- **Look again when:** a test shows more defects found at the same cost.

### We do not review only the difference after a rejection

- **Idea:** in the next round, read only what changed since the last review.
- **Why not:** a fix can break a part that the first round accepted, and the
  first round can have missed something. For risky changes that is not enough.
- **What we do:** the re-review starts with the earlier findings and the
  difference. The verdict still covers the complete change.
- **Look again when:** a test on real multi-round changes shows no missed defect.
