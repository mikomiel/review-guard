# Architecture

`vethead` is designed as an **evidence-only** reviewer. It reads pull-request metadata, SHA-addressed diffs, and a confined repository snapshot, runs a read-only reviewer, validates the structured verdict, and optionally posts a framed review or comment. It never merges pull requests, pushes commits, modifies branch rules, or edits existing reviews.

## Component Status

| Area | Status | Notes |
|---|---|---|
| Core contracts, strict TOML config, CLI (`version`, `config init`, `init-app`, `doctor`, `verify`, `review`) | Implemented (M1) | Go stdlib plus `github.com/pelletier/go-toml/v2`. |
| GitHub App forge client (pure-Go RS256 JWT, cached `GET /app`, downscoped tokens, REST + GraphQL, `Probe`, `GitFetchOptions`) | Implemented (M1) | Pure stdlib; `http.ErrUseLastResponse` on all API calls. |
| Clean-refresh Git DAG proof (`internal/gitproof`) | Implemented (M1) | Blobless bare fetch, `exactmerge`-equivalent invariants, external veto ordering. |
| Snapshot, prompt, verdict (`internal/snapshot`, `internal/prompt`, `internal/verdict`) | Implemented (M1) | `os.Root` extraction, random-hex fences, strict `encoding/json/v2`, canonical framing. |
| Built-in `direct` reviewer (`internal/reviewer/direct`) | Implemented (M1/M2.1) | OpenAI-compatible and Anthropic Messages wire loops, `os.Root` read-only tools, `REVIEWER_TRUNCATED`, HTTP `402`/`429`/`502`/`503`/`504` -> `REVIEWER_UNAVAILABLE`, `OnProgress`. |
| Tiered routing, watchdogs, fallback chains, fork confinement (`internal/routing`) | Implemented (M2.1) | 3-tier classification, 2-stage protected escalation, monotonic budget, stall/idle watchdogs, `ChainWarnings`. |
| Engine orchestration & posting lock (`internal/engine`) | Implemented (M1/M2.1) | 10-step lifecycle, content-free `review_step` logs, failed-POST recovery, router integration. |
| Subprocess CLI reviewer adapters (`pi`, `vibe`, `claude`, `codex`, `command`), optional Linux `bwrap` | Implemented (M2.2) | Minimal allowlisted env, read-only flags, discarded stderr, bounded output, Unix `Setpgid` reaping, NDJSON stream reducer, single-file `bwrap` binary bind. |
| Stdio MCP server, skill, client guides & PyPI wheels | Implemented (M2.3) | `vethead mcp` (`internal/mcpserver`), bundled skill, client integration docs, and PyPI wheel packaging reusing `executeReviewWithClient`. |
| Composite GitHub Action (`action.yml`), poller and webhook server (`internal/daemon`) | Implemented (M3) | The action needs a released version. `vethead poll` handles review labels and clean refreshes; `vethead serve` receives the same events as webhooks. |
| GHCR OCI image | Release job on `main` (M3) | No image exists before the first tagged release. |
| Review receipts and stop rule (`internal/receipt`, `internal/stoprule`) | Implemented (M4.2) | Opt-in with `state.dir`. One paid result per exact review, no blind second POST, demotion after repeated rejections. |
| Evaluation runner (`vethead eval`, `internal/eval`) | Implemented (M4.4) | Scores reviewers on a local corpus without contacting a forge. |
| Forgejo adapter (`internal/forge/forgejo`) | Implemented (M4.1), wired in `review`, `verify`, `doctor`, and `mcp` | Selected via `--forge github|forgejo` (auto-selected when only one forge is enabled). `eval` uses only its local repository reader. |
| External classifiers & local `pre-review` | Implemented (M4.3) | Optional external HTTP classifiers (`internal/classifier`) and forge-free local worktree pre-review (`internal/prereview`, `vethead pre-review`, MCP `pre_review`). |

## 10-Step Exact-Head Review Lifecycle

`(*engine.Engine).Review` (`internal/engine/engine.go`) executes these steps in order. Request validation (`owner/name`, positive PR number, valid `--post` mode, optional 40-character lowercase-normalized hex SHAs, `len(focus) <= 2000`) runs before Step 1. Every step records a content-free `review_step` JSON log entry on `stderr`.

```text
validateRunRequest
  1. verify_identity         -> GET /app cached identity (<slug>[bot])
  2. verify_pr               -> 40-hex base/head, expected SHAs, fork allowlist, IDENTITY_IS_AUTHOR
  3. check_existing_reviews  -> framed body via verdict.NamesHead (incl. DISMISSED + comments)
     receipt (state.dir)     -> lock, resume a stored result, or reconcile a lost POST
  4. compare_diff            -> SHA-addressed compare/base...head (never mutable pulls/N diff)
  5. clean_refresh           -> zero-LLM proof & lock-protected APPROVE (PostReview only)
  6. since_head_interdiff    -> optional interdiff (ErrCompareNotAncestor -> not_ancestor)
  7. download_tarball &
     build_snapshot          -> 0600 temp file + os.Root confined extraction + pr.json
  8. build_prompt            -> 4-step Map/Trace/Refute/Classify + random-hex untrusted fences
     classify_tier           -> optional prose-free classifier escalation (never lowers tier)
  9. run_reviewer &
     validate_verdict        -> direct os.Root toolbox + verdict.ParseAndValidate
     complete_receipt        -> stop-rule decision + durable result (state.dir)
 10. post_review             -> 0700 flock lock + HEAD_MOVED/author/dup checks + postAndRecover
```

### 1. `verify_identity`

Calls `forge.GetIdentity(ctx)`. In the GitHub client, a mutex-guarded cached `GET /app` call populates both the authenticated `<slug>[bot]` identity and the App permission map once per client.

### 2. `verify_pr`

Fetches the pull request and validates:

- `BaseSHA` and `HeadSHA` are valid 40-character hex commit SHAs (normalized to lowercase).
- Optional `--expected-base` (`BASE_MISMATCH`) and `--expected-head` (`HEAD_MISMATCH`).
- Merge conflicts (open or empty-state PRs): `hasOpenMergeConflict` refuses with `MERGE_CONFLICT` when `mergeable` is `false` or `mergeable_state` is `"dirty"` (also checked in `vethead verify` before `CompareDiff`).
- Fork policy (fail-closed): when `pr.IsFork` is `true`, `routing.CheckForkPolicy` enforces `allow_fork_reviews = true` (`FORK_HEAD`), a non-empty `HeadRepoFullName` (deleted/unavailable forks fail closed with `FORK_HEAD`), and case-insensitive membership in `fork_review_repositories` when configured (`FORK_HEAD`). `routing.FilterForkChain` filters active reviewer chains to `fork_allowed_reviewers` and fails closed with `FORK_REVIEWER_REFUSED` if empty.
- Author separation: case-insensitive match between `identity` and `pr.Author` refuses with `IDENTITY_IS_AUTHOR`.

### 3. `check_existing_reviews`

Fetches paginated review history (and issue comments when `--post comment` or when clean refresh is eligible). When `--post != none`, checks whether the authenticated identity already has a review—including `DISMISSED` reviews—or an issue comment (for `--post comment`) whose body records this change: `pr.BaseSHA` and `pr.HeadSHA`. A body without a base marker matches on the head only. Matching uses the framed body markers or final `Reviewed-Head:` line, **never** the mutable GitHub `commit_id` field, so a duplicate review cannot be hidden or fabricated by commit-pointer changes. A match refuses with `REVIEW_EXISTS`.

By default, `legacyPrefixes` includes `<!-- github-review:` so existing reviews written with that legacy marker are recognized on read. Markers with the former name of this program (`<!-- review-guard:`) are always recognized on read.

#### Receipt (`state.dir` only)

Runs with `--post review` or `--post comment` on a non-fork pull request keep one receipt (`internal/engine/receipt.go`). The run holds its lock until it ends. The stored state decides what happens:

| State | Next step |
|---|---|
| none | Normal run. The receipt is started just before the reviewer call, so a clean refresh writes none. |
| `live` (interrupted) or `failed` | One more attempt, then `RECEIPT_BLOCKED`. A failure that proves that no model was called is not counted. |
| `completed` | Post the stored result. No model call. |
| `publication_uncertain` | Read the forge history. Found with the body of the stored result: record it as posted. Found with another body: `REVIEW_EXISTS`, and the receipt stays. Read completely and not found: post the stored result. Not readable: `PUBLICATION_UNCERTAIN`. |
| `published` | `REVIEW_EXISTS`, or `RECEIPT_BLOCKED` when the forge no longer shows the review. |

A held lock is `RECEIPT_BUSY`. A damaged file or an unsafe directory fails before any model call. The receipt becomes `publication_uncertain` directly before the POST, after the in-lock checks of Step 10, and `published` after the forge confirmed the review.

The identity of a receipt digests all inputs of the review, not only the commits. A changed input therefore starts a new review. A receipt with an uncertain publication is then no longer read, and the duplicate check on the forge remains the guard against a second review.

A review with more findings than a receipt can keep is posted as it is stored, with a note. The posted text is therefore always the text of the receipt, and a lost POST can be settled.

Before it reads its receipt, a run removes every document that nobody wrote for 30 days, together with its lock file, whatever its state (`receipt.Prune`). Streaks and damaged documents are included, and a lock file without a document goes at the same age. Only a `publication_uncertain` receipt stays, because it is the only record of a post that may exist. On non-Unix systems nothing is removed, because a run cannot see the lock of another process there.

A file is removed only under its exclusive lock, the document first and the lock file last. Another process can still have the removed lock file open. Therefore each lock counts only after a check that the name still refers to the locked file; if not, the process opens the file again. The directory is read in batches. There is no limit for the time of one cleanup: it looks only at the age of a recent file, and the rule itself keeps the number of files small.

**Stop rule:** the decision is made after the verdict is valid and before it is stored, so the receipt holds exactly what will be posted. Without the proof that the reviewer read the whole diff, the rule demotes nothing, and the rejection still counts. The new streak is committed after the forge confirmed the review and before the receipt becomes `published`. A crash between these steps leaves an uncertain receipt, and the next run of the same change finishes both. If the pull request gets a new base or head first, that one rejection is not counted. A streak that was removed after 30 days starts again at zero. In both cases the rule demotes later, never earlier.

### 4. `compare_diff`

Fetches the authoritative unified diff from `GET /repos/{owner}/{repo}/compare/{base}...{head}` (never the mutable `pulls/N` diff endpoint). Computes `diff_sha256`, `diff_bytes`, and `changed_paths` (merged with hunk-aware diff header parsing so GitHub's 300-file metadata cap cannot silently truncate `changed_paths`; fails closed with `HISTORY_UNREADABLE` if metadata hits 300 files and parsing cannot prove completeness).

### 5. `clean_refresh` (Zero-LLM Shortcut)

Runs only when `--post review`, `--focus` is empty, and `--no-clean-refresh` is `false`. Otherwise the step logs `skipped` and falls through to full review.

Eligibility and proof fail closed and fall through to a normal model review whenever any check declines:

1. No issue-comment review record exists from the delegated reviewer identity.
2. `gitproof.CheckRefreshEligibility` confirms a single unambiguous latest decisive review from the delegated identity that is `APPROVED`, not edited (`LastEditedAt == ""`), with no `BaseRefChanged` timeline event (checked via GraphQL `GetReviewEvidence`), and no external veto (`DISMISSED` review or latest decisive `CHANGES_REQUESTED` review from any non-delegated author). Timestamps require timezone-aware RFC3339 ordering with `int64` review ID tie-break; all seen `(lowercased author, id)` keys are checked order-independently so equal-timestamp/equal-ID ties fail closed.
3. The standing approval records valid 40-hex base and head SHAs via `verdict.ExtractRecordedChange`.
4. `gitproof.FetchBloblessBare` fetches a `0700` bare SHA-1 repo (`--filter=blob:none`, stripped caller `GIT_*` env vars, `GIT_NO_REPLACE_OBJECTS=1`, `GIT_GRAFT_FILE=<devnull>`, `GIT_NO_LAZY_FETCH=1`, `http.followRedirects=false`, origin-scoped `GIT_CONFIG_COUNT` auth header) using a minimal `contents: read` + `metadata: read` token.
5. `gitproof.IsCleanRefresh` verifies: non-shallow clone, exact single `merge-base --all`, `base` is an ancestor of `head`, `1..64` strict 2-parent merge commits with first-parent walk ending at `reviewedHead` and all second parents contained in `base`, and non-empty byte-identical raw `diff-tree -r --raw --no-abbrev --ignore-submodules=none` (`-c diff.renames=false`).
6. Under the posting lock (see Step 10), re-verifies unmoved refs, absence of duplicate reviews, and unchanged standing approval before framing via `verdict.FrameRefreshBody` and posting with `postAndRecover`. Requires the returned `posted.Event` to equal `APPROVED` (else `REVIEW_EXISTS`).

### 6. `since_head_interdiff`

Determines the effective `sinceHead` from `--since-head` or (when unset) the recorded head of the delegated identity's latest `CHANGES_REQUESTED` review (whose body is also saved as `earlier-review.md`). If `sinceHead` is set and differs from `pr.HeadSHA`, calls `CompareDiff`:

- Errors wrapping `forge.ErrCompareNotAncestor` (HTTP `404`/`422` or mismatched `merge_base_commit.sha`) or `RefusalBaseMismatch` map non-fatally to `interdiff_status: "not_ancestor"`.
- `RefusalDiffTooLarge` maps non-fatally to `interdiff_status: "too_large"`.
- Empty diff maps to `interdiff_status: "unchanged"`; non-empty maps to `interdiff_status: "included"`.
- All other errors (5xx, transport, rate-limit, 401/403, `HEAD_MISMATCH`) propagate and abort the run.

### 7. `download_tarball` & `build_snapshot`

Downloads the head repository `.tar.gz` into a `0600` temp file (removed via `defer`), bounded by `TarballLimit` (`64 MiB` compressed; allows at most one validated redirect and strips `Authorization` cross-origin).

`snapshot.Build` creates an isolated `0700` temp directory (cleaned up via `defer snap.Cleanup()`) containing:

- `candidate.diff`: authoritative compare diff (bounded by `policy.max_diff_bytes`, which defaults to `2 MiB` in the CLI; `snapshot.DefaultMaxDiffBytes` falls back to `4 MiB` when callers omit a limit).
- `since-head.diff`: optional interdiff when `interdiff_status == "included"`.
- `earlier-review.md`: optional body of the latest open change request (written to file, never placed in argv).
- `pr.json`: deterministic JSON (`contract.MarshalDeterministicJSON`) with distinct unambiguous keys `pr_author` and `reviewer_identity`.
- `repository/`: extracted strictly through `os.Root` (`64 MiB` compressed, `128 MiB` extracted, `20,000` entries, bounded decompressed stream covering PAX/GNU headers and tar framing, drained gzip CRC32/ISIZE check, trailing-data refusal, single top-level directory strip). Rejects symlinks, hardlinks, device/FIFO/special entries, `..`, absolute paths, backslashes, Windows drive prefixes, NUL bytes, duplicate/conflicting paths, and case-insensitive `.git` segments including trailing dots/spaces (`.git`, `.GIT`, `.git.`, `.git `).

### 8. `build_prompt`

`prompt.BuildReviewPrompt` composes:

- Security notice explaining that fenced content is untrusted data.
- Snapshot file guide (`pr.json`, `candidate.diff`, optional `since-head.diff`, `earlier-review.md`, `./repository`).
- Prior-review limitation notice when earlier heads or reviews are absent.
- Random-hex untrusted quotation fences (`prompt.Fence`, 8-byte `crypto/rand` hex nonce with collision re-roll) wrapping PR metadata, title, body, optional focus, and optional earlier review.
- 4-step procedure (**Map**, **Trace**, **Refute**, **Classify**), closed severity rubric (`BLOCKER`, `IMPORTANT`, `OPTIONAL`, `PRE_EXISTING`, `RUNTIME_ONLY_GAP`), and strict raw-JSON output instructions matching `contract.Verdict`.

The role sentence, the procedure, and the rubric come from the embedded profile `internal/prompt/default.toml`. With an earlier head or an open change request, the procedure is the one of the phase `re_review`; without an own text it is the same as for a first review. The security notice, the fences, the output format, and the consistency rules stay in Go code.

### 9. `run_reviewer` & `validate_verdict`

When configured with `routing.Router` (default in `vethead review`), Step 9 delegates execution to `(*routing.Router).Run` (`internal/routing/`):

- **3-tier classification (`routing.Classify`):** assigns a tier using exact precedence:
  1. Any changed path matching `policy.protected_paths` -> `tier_protected` (`protected_path`).
  2. `diffBytes > policy.ordinary_max_diff_bytes` -> `tier_protected` (`oversized_diff`).
  3. `len(changedPaths) > policy.ordinary_max_files` (default `25`) -> `tier_protected` (`too_many_files`).
  4. Non-empty `changedPaths` and `policy.docs_paths` where every changed path matches -> `tier_docs` (`docs_only`).
  5. Otherwise -> `tier_ordinary` (`ordinary`).
- **2-stage `tier_protected` escalation:** runs the Stage 1 chain first and validates its verdict via `verdict.ParseAndValidate` (overriding `files_read` with the toolbox-verified slice). If Stage 1 returns `REQUEST_CHANGES`:
  - `stage1_rejection = "final"` (default): short-circuits at `stage1`.
  - `stage1_rejection = "confirm_single_important"`: escalates to Stage 2 only when there are zero `BLOCKER` findings, zero `still_present` earlier findings, and exactly one `IMPORTANT` finding; otherwise short-circuits at `stage1`.
  - `stage1_rejection = "confirm"`: always escalates to Stage 2.
  - Escalated Stage 1 `REQUEST_CHANGES` verdicts append Stage 1's blocking findings inside `prompt.Fence("stage1-findings", ...)` so Stage 2 independently verifies or refutes each finding against the snapshot.
  - If no Stage 1 reviewer gives a valid answer, the run ends and Stage 2 does not start. An `APPROVE` from `codex` or `command` is no valid answer, so Stage 1 needs another kind too.
  - If Stage 1 returns `APPROVE` and the filtered Stage 2 chain is non-empty, execution escalates to Stage 2. Token/tool `Usage` accumulates across Stage 1 and Stage 2, and `stage1_reviewer`, `stage1_model`, and `stage1_verdict` record Stage 1 metadata.
- **Shared monotonic budget & fallback:** `budget_seconds` sets a single monotonic deadline shared across fallback attempts and Stage 2. Before each fallback attempt or Stage 2 step, remaining budget must be at least `fallback_margin_seconds` (else `REVIEWER_TIMEOUT`). Only the 5 retryable refusal codes (`REVIEWER_ERROR`, `REVIEWER_UNAVAILABLE`, `REVIEWER_STALLED`, `REVIEWER_NOT_STARTED`, `REVIEWER_TRUNCATED`) and `VERDICT_INCOMPLETE` advance to the next reviewer in the chain. `VERDICT_INCOMPLETE` is an answer that decides nothing and names no blocking finding: `REVIEW_INCOMPLETE`, or an `APPROVE` that did not cover the whole change. It does not advance when the model wrote a complete rejection earlier in the same run (`reviewer.Result.Rejected`). A retryable code does not advance when the model already wrote answer text before the run failed (`reviewer.Result.Answered`). Non-retryable codes (`REVIEWER_TIMEOUT`, `REVIEWER_MALFORMED`, `REVIEWER_OUTPUT_OVERFLOW`, all other verdict errors, `CANCELLED`) stop immediately. The reason is the same for both: such an answer can be a rejection that nobody can read, and a later approval must not hide it. The tokens of a refused run stay in `usage` when the backend reported them. `FallbackAttempt.Detail` is capped to 300 UTF-8 bytes and never emitted to `review_step` telemetry on `stderr`.
- **What counts as answer text:** the rule looks at the structure of the output and never searches for words in the text.
  - Every kind except `command`: a text block that is a complete, valid `REQUEST_CHANGES` verdict always counts, also with a tool call after it. A verdict is never a remark.
  - `direct`: any text in the turn that was cut. Reasoning and a cut tool call are not text.
  - `pi`, `claude`, `codex`, `vibe`: assistant text with no tool call after it, any text in a message that was cut, or the final answer. `claude` normally gives its answer in a call of the tool `StructuredOutput`, so such a call also counts, whatever follows it. Other text before a tool call is a remark ("I read the diff first"): the model continued its work, and a run that ends well ignores such text too. If remarks counted, almost no failed CLI run could fall back. When the CLI reports zero tokens for a `claude` message, the CLI wrote the text itself (for example a usage limit notice), so it does not count. Zero tokens for the whole run prove nothing, because some model providers report no usage. A `vibe` message with the outcome `discarded` does not count.
  - `command`: any output on `stdout`, because this kind has no other structure. Write diagnostics to `stderr`.
  - The same rule covers a CLI that writes its answer and then exits with an error, reports an error or hangs.
- **Watchdogs (`routing.RunWithWatchdog`):** uses non-blocking buffered progress signaling (`req.OnProgress()`). Before the first progress event, `first_progress_timeout_seconds` (default `180s`) fires `REVIEWER_STALLED`. After first progress, each progress event resets `idle_timeout_seconds` (default `120s`), firing `REVIEWER_STALLED` on silence. `step_timeout_seconds` fires non-retryable `REVIEWER_TIMEOUT`; parent context cancellation fires `CANCELLED`.
- **Runtime `docs_forbidden` & `--reviewer` override:** `tier_docs` chains enforce `policy.docs_forbidden` at runtime as defense-in-depth. Passing `--reviewer NAME` bypasses multi-tier routing (`tier` and `stage` left empty) while still enforcing `FilterForkChain`, watchdogs, and `step_timeout_seconds`.

The M1/M2.1 built-in `direct` reviewer (`internal/reviewer/direct`):

- Runs pure-Go `net/http` wire loops for OpenAI-compatible (`/v1/chat/completions`, `reasoning_effort`, optional `max_completion_tokens` when explicitly configured, Bearer auth) and Anthropic Messages (`/v1/messages`, grouped `tool_use`/`tool_result`, `anthropic-version: 2023-06-01`, `x-api-key`, `output_config.effort`, default `max_tokens: 8192`).
- Enforces `https://` except loopback (`127.0.0.1`, `localhost`, `::1`), rejects userinfo/fragments, refuses redirects (`http.ErrUseLastResponse`), caps responses at `limit + 1` (`4 MiB` default -> `REVIEWER_OUTPUT_OVERFLOW`), maps HTTP `402`, `429`, `502`, `503`, and `504` to `REVIEWER_UNAVAILABLE`, detects truncation before verdict decoding (OpenAI `finish_reason == "length"` and Anthropic `stop_reason == "max_tokens"` -> `REVIEWER_TRUNCATED`), enforces `max_turns` (`20` default -> `REVIEWER_TIMEOUT`), invokes `req.OnProgress()` after each completed model turn and tool execution, maps caller cancellation to `CANCELLED`, and scrubs API keys, bearer/header tokens, ANSI escapes, and control characters from all error details and causes.
- Exposes a pure-Go `os.Root`-confined read-only toolbox (`read`, `grep`, `find`, `ls`) rejecting `..`, absolute paths (Unix and Windows drive/UNC), backslashes, NUL bytes, symlinks (checked per component via `root.Lstat`), non-regular files, binary files (NUL probe in first `8,192` bytes), and case-insensitive `.git` variants. `read` caps at `500` lines (default `200`), `64 KiB` line length, and `32 KiB` output; `grep` caps RE2 patterns at `512` bytes, files at `2 MiB`, snippets at `300` bytes, and results at `100` (default `50`); `find` and `ls` hide `.git*` and cap at `200` entries (default `100`).
- Refuses `APPROVE` with `VERDICT_INCOMPLETE` unless `read` calls returned every line of `candidate.diff` (grep hits do not count; a cut line counts, because no tool returns the rest of it). It first names the unread lines to the model once, if at least two turns remain.
- **Built-in vs external confinement:** the `direct` reviewer enforces pure-Go `os.Root` read-only snapshot confinement on all platforms. External CLI adapters (`pi`, `vibe`, `claude`, `codex`, `command`) run outside `os.Root` with minimal allowlisted env, read-only tool flags, discarded stderr, bounded output, and Unix `Setpgid` process-group reaping by default, plus optional Linux Bubblewrap (`sandbox = "bwrap"`) for OS-level read-only snapshot confinement. Operators enabling `allow_fork_reviews` should only list `direct` or externally/`bwrap`-confined reviewers in `fork_allowed_reviewers`.
- Tracks every file and line range actually inspected in `FilesRead()` (never `nil`, sorted, deduplicated, adjacent ranges merged). Model-supplied `files_read` entries are **overridden** by the toolbox-verified `FilesRead()` slice in both `direct.Reviewer.Review` and `validateReviewerVerdict`.

The CLI adapters (`internal/reviewer/cli`) refuse an `APPROVE` without that proof too, but do not remind the model:

- `claude`, `pi` and `vibe`: `diffproof.go` compares the text in each result of the read tool with the lines of `candidate.diff` from the start line of the call. Only equal lines count, so a cut read, a cut line, the notice after a cut read, another file or an unknown event format gives no proof. Invalid UTF-8 is compared with the text that the program makes of it: `claude` and `pi` show one U+FFFD for each cut character, and `vibe` shows one for each byte or reads the file as cp1252. In such a file, a text that is a whole line in UTF-8 but a cut line in cp1252 gives no proof.
- The message with the answer must start after the last result that counts. A run of `claude` can have more than one answer. The text of the last result that is not empty tells which one counts. A `StructuredOutput` call that `claude` refused is no answer. A compaction of the context drops all earlier reads. A read of a subagent (`claude`) or of a script (`vibe`) does not count, because the reviewer itself did not see its text.
- `codex` and `command` give no proof, so their `APPROVE` always ends with `VERDICT_INCOMPLETE`. `codex` prints the full output of a command also when the model got a cut text. It also has no record of its reads: `files_read` is absent, not empty. A new kind gives no proof until `reviewer.CanApprove` names it.

`verdict.ParseAndValidate` (`internal/verdict/parse.go`) is the single canonical verdict validator used by both `direct` and `engine`. It enforces:

- `MaxVerdictBytes = 1 MiB`
- Rejects fenced JSON (`VERDICT_FENCED`), empty/missing verdict (`VERDICT_MISSING`), non-object JSON, trailing tokens, unknown members, case-mismatched names, duplicate keys, and invalid UTF-8 (`VERDICT_INVALID`) via `encoding/json/v2`
- Preserves multiline `verdict_basis` including blank lines
- Closed enums for `verdict`, `findings[].severity`, and `earlier_findings[].status`
- Consistency: `APPROVE` with non-empty `files_not_reviewed` -> `VERDICT_INCOMPLETE`; `APPROVE` or `REVIEW_INCOMPLETE` with `BLOCKER`/`IMPORTANT`/`still_present` -> `VERDICT_INCONSISTENT`; `REQUEST_CHANGES` without any `BLOCKER`/`IMPORTANT`/`still_present` -> `VERDICT_INCONSISTENT`

The engine also refuses `REVIEW_INCOMPLETE` with `VERDICT_INCOMPLETE` before posting when `parsed.Verdict == contract.VerdictIncomplete`.

### 10. `post_review`

Skipped when `--post none`. Otherwise frames the body using `verdict.FrameReviewBody` (or `verdict.FrameRefreshBody` in Step 5):

```markdown
<!-- vethead:<head-sha> -->
<!-- vethead-base:<base-sha> -->

...neutralized and UTF-8-safely capped reviewer output (60,000 bytes)...

Reviewed-Head: <head-sha>
```

When the text is larger than `60,000` bytes, whole findings are left out, blocking ones last, and the text gives their number. Only a text that is still too large is cut at a UTF-8 boundary. Before that, line endings are normalized (`\r\n` and `\r` to `\n`) and every line matching `(?im)^[ \t]*reviewed-head` is prefixed with `(reviewer output) `. Line 1 and Line 2 use the canonical no-space marker format (`<!-- vethead:<head> -->` and `<!-- vethead-base:<base> -->`). `verdict.ExtractRecordedChange` and `verdict.NamesHead` also accept caller-supplied legacy prefixes (default `<!-- github-review:`) and fail closed if the final non-blank `Reviewed-Head:` line contradicts Line 1.

#### Posting Lock

- **Unix (`//go:build unix`, `internal/engine/lock_unix.go`):** creates a host-local directory `<lockRoot>/vethead-locks-<uid>` (default `lockRoot = "/tmp"`, deliberately ignoring `TMPDIR`) with mode `0700`; verifies via `Lstat` that it is a non-symlink directory owned by the current UID with `mode & 0o077 == 0`; opens `<sha256(repo#pr#identity)[:32]>.lock` with `O_CREAT|O_RDWR|O_NOFOLLOW` and mode `0600`; verifies via `f.Stat()` that it is a regular file owned by the current UID with `mode & 0o077 == 0`; acquires an exclusive `syscall.Flock(fd, LOCK_EX)`. Any check failure returns `LOCK_UNSAFE`.
- **Non-Unix (`//go:build !unix`, `internal/engine/lock_other.go`):** Windows and other `!unix` targets do **not** implement cross-process OS file locking. They coordinate via a process-local `sync.Mutex` map plus a `0600` lock file under `lockRoot` (or `os.TempDir()`), backed by the forge review/comment history re-check inside the lock.

#### In-Lock Checks and Failed-POST Recovery

Inside the lock:

1. `fetchHistory` + `hasOwnDuplicateForChange`: refuses with `REVIEW_EXISTS` if a matching review (including `DISMISSED`) or issue comment (for `--post comment`) appeared.
2. `verifyUnmoved`: re-fetches the PR and refuses with `HEAD_MOVED` if either `BaseSHA` or `HeadSHA` changed (or if `requireOpen` / `disallowDraft` trips), `MERGE_CONFLICT` if an open or empty-state PR now reports `mergeable: false` or `mergeable_state: "dirty"`, or `IDENTITY_IS_AUTHOR` if authorship now matches. A run with a receipt does this once more before the receipt becomes `publication_uncertain`.
3. `postAndRecover`: does the check of step 2, then sends the POST once. On `FORGE_ERROR`, `FORGE_TIMEOUT`, or `FORGE_INVALID_JSON`:
   - Reads the same history listing (`ListReviews` for `review`, `ListIssueComments` for `comment`) matching `identity` and the base and head of this change.
   - If found: returns the recovered `PostedReview` without retrying. A run with a receipt accepts only its own body and otherwise refuses with `REVIEW_EXISTS`.
   - If not found and the error was `FORGE_INVALID_JSON`: **never retries**; returns the original `FORGE_INVALID_JSON`.
   - If not found and the error was `FORGE_ERROR` or `FORGE_TIMEOUT`: calls `verifyUnmoved` (`HEAD_MOVED` check), then retries POST **at most once**.
   - If recovery history reads fail: returns the original POST error.
