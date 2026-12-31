# Prepare your own test set

Use this page to build the cases for [`review-guard eval`](evals.md) from your own
code. The tools are public; your cases stay private. A result from another code base
does not transfer to yours ([WHY-007](decisions/WHY-WE-DO-IT.md)).

You need a repository with some history, a configuration that already reviews a pull
request, and permission to send this code to your model provider.

## 1. Collect defects that got through

A defect case is a merged change that caused a failure which a later change repaired.
Start from the repair, not from the change:

- Look at reverts, bug tickets with a fixing change, incident reports, and regression
  tests that a repair added.
- `git log --format='%H %cs %s' -i --grep='^Revert' --grep='regression' --grep='Fixes:'`
  gives candidates.
- `git blame -w -C <repair>^ -- <file>` on the lines that the repair changed names a
  suspect. It is not proof.

Do not choose or drop a case because a model finds or misses it. Write each dropped
candidate and the reason in a list.

Mark each case as **escaped** (the review at that time let it through) or **caught** (a
review found it). A set of only escaped defects is unfair to the setting that was in use
then: that setting missed all of them by definition. Read the two groups apart.

## 2. Prove each defect

Keep a case only if every answer is yes:

1. `head` is the last commit that a reviewer could read before the merge. `base` is
   `git merge-base <target before the merge> <head>`.
2. The failure exists at `head` and not at `base`. The best proof is the regression test
   of the repair: it fails at `head`.
3. The wrong or missing line is in the diff, or the diff breaks an unchanged consumer.
4. A person who has only the diff and the files at `head` can name the trigger and the
   wrong result. Drop a case that needs a log, a production value or a secret.
5. The description names the cause, the trigger and the result in one to three sentences.

Ask a second person or another model to disprove points 2 to 4.

**The proof runs old code.** Use a container or a virtual machine without credentials,
and without a network after the dependencies are installed. `eval` itself never runs code
of a case.

## 3. Choose good changes

Without them, a prompt that rejects everything wins.

- Take changes that were merged at least 90 days ago and that people used since then.
- Drop a change with a later revert, a later repair of its lines, or a bug ticket.
- Match each defect with one good change of similar size in the same area.
- Read each one. "No later repair" alone is weak proof.

When a setting rejects a good change with a concrete claim, check the claim without
looking which setting made it. If the claim is right, remove the case for all settings
and report the score with and without it.

## 4. Write the corpus

```json
{
  "schema": "review-guard.eval-corpus.v1",
  "cases": [
    {
      "id": "esc-014",
      "kind": "defect",
      "title": "feat: add page size option",
      "git": {
        "base": "1f3d5b7a9c0e2f4d6b8a0c1e3f5d7b9a2c4e6f80",
        "head": "8a6c4e2f0b9d7f5e3c1a0b8d6f4e2c0a9b7d5f3e"
      },
      "defect": {
        "path": "src/page.go",
        "start_line": 40,
        "description": "The last page is read past its end when the count is a multiple of the page size."
      }
    },
    {
      "id": "good-021",
      "kind": "clean",
      "title": "refactor: split the page reader",
      "git": {
        "base": "2a4c6e8f0b1d3f5a7c9e0b2d4f6a8c1e3b5d7f90",
        "head": "9b7d5f3e1a0c8e6f4d2b1c9e7f5d3a0b8c6e4f21"
      }
    }
  ]
}
```

- `start_line` is a line in the file at `head`. Leave it out if the defect has no single
  place.
- Use the title and description as they were before the merge.
- `head` must not contain a text that names the later repair, for example a changelog.
- [Corpus file](evals.md#corpus-file) owns the format, and
  [Cases from a repository](evals.md#cases-from-a-repository) the mirror and its flags.
- The free plan lists a defect outside the diff in `outside_diff`. Check these cases again.

## 5. Split, then freeze

- `tuning.json`: read the findings and change your prompt with it.
- `final.json`: newer changes. Do not read it while you change a prompt. Use it once for
  each decision, and write down the date and the question. After you change something
  because of its result, it is a tuning set, and you need new cases.
- Keep one case of each repair and of each chain of pull requests, and choose it before
  the first run. `eval compare` counts each case as independent, so related cases make the
  interval too narrow. Use the other ones only for tuning.

Before the first paid run, save the output of `eval` without `--accept-cost`: it holds
the digests of the corpus, the prompts and the configuration. Add the question, the
number of runs, the version of each CLI reviewer, and the smallest difference that would
change your decision.

## 6. How many cases

The case is the unit. Ten runs of 10 cases are still 10 cases. The table gives the
smallest true difference that two runs of each case show in 8 of 10 tries, in percentage
points:

| Cases of one kind | Defects blocked | Good changes rejected |
|---|---|---|
| 15 | about 30 | about 25 |
| 30 | about 20 | about 15 to 20 |
| 50 | about 15 | about 15 |
| 100 | about 10 | about 10 |
| 200 | about 8 | about 7 |

The values follow from the spread between settings on one private code base with 15
defects and 18 good changes. Settings that differ more from each other need up to 1.5
times these differences, so read them as a guide. More cases help more than more runs.

- 15 and 15 cases are a pilot. They find a broken setting and prove no small gain.
- Start a final set when it can hold 30 defects and 30 good changes, better 50 and 50.
- First compare a setting with itself. The difference that you see is noise.
- If the present setting blocks nearly all defects, the set cannot show an improvement.

## 7. Run and decide

1. Run 5 cases of different size first. Multiply their average calls and tokens for one
   review by cases x settings x runs. `--max-calls` limits one `eval` run, so set it to
   about 1.5 times the calls of one setting.
2. Start both settings at the same time, one process for each. A provider can change a
   model behind the same name.
3. Compare them with [`eval compare`](evals.md#compare-two-reports).
4. The score compares the place of a finding, not its meaning. Read the findings of each
   case that differs, without the name of the setting, before you trust the result. Keep
   them with `--include-findings`.
5. Change your default only if the interval of the score is above zero and you accept the
   change in rejected good changes. "No difference shown" does not mean "equal".

The score weighs a blocked defect with 0.6 and a rejected good change with 0.4. The two
rates have different bases: if 10 of 100 changes have a defect, 10 points more blocked
defects are 1 change, and 10 points more rejected good changes are 9 changes.

## 8. Keep it private

- Keep the mirror, the corpus, the reports and your lists outside every repository, in a
  directory with mode `0700`. Commit ids, paths and defect texts are private data too.
- A mirror holds every branch and every old secret. Remove its remote after the clone.
- Use `direct` reviewers or `sandbox = "bwrap"`. Another CLI reviewer runs as your user
  and can open the corpus with the answers.
- Publish only totals, intervals, dates and the method.

## Limits

- A model can know a public repair from its training. Prefer repairs that are newer than
  the model.
- An equal digest does not prove an equal model, and it does not prove that your labels
  are right.
