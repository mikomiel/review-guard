---
name: review-guard
description: Request and inspect exact-head, evidence-only pull request reviews through review-guard's stdio MCP tools without merge authority.
---

# review-guard

Use `review-guard` MCP tools to verify pull requests, inspect existing review state, and run confined exact-head code reviews. `review-guard` is evidence-only: it never merges pull requests, pushes commits, or edits existing reviews.

## Available tools

| Tool | Purpose | Posting behavior |
| --- | --- | --- |
| `verify_pr` | Verify App identity, author separation (`IDENTITY_IS_AUTHOR`), optional `expected_base`/`expected_head` SHAs, and the SHA-addressed compare diff. | Read-only |
| `review_status` | Summarize base/head SHAs, PR author, reviewer identity, own reviews/markers matching base and head SHAs, open change requests, and external vetoes. | Read-only |
| `review_pr` | Run an exact-head review using a configured reviewer name. Accepts `post`: `none` (default), `comment`, or `review`. | Read-only for `none`; posts framed review/comment otherwise |
| `pre_review` | Inspect and review a local Git worktree inside configured `pre_review.allowed_roots` without contacting any forge. Never skips pull-request review stages. | Read-only (no forge) |

## Recommended workflow

1. **Check status first:** call `review_status` with `repository` (`OWNER/NAME`) and `pull_request` (integer) to see the current base/head SHAs, whether this identity already reviewed the head, and whether any open change request or external veto exists.
2. **Pin exact SHAs when verifying or reviewing:** pass `expected_base` and `expected_head` (40-character hex commit SHAs) to `verify_pr` or `review_pr` whenever you know the target commit pair.
3. **Dry run before posting:** call `review_pr` with `post: "none"` first when checking a new repository or configuration. Use `post: "review"` (or `post: "comment"`) only when the user or workflow authorizes publishing a review/comment.
4. **Select only configured reviewer names:** leave `reviewer` unset to use tier routing, or pass a configured name from `review-guard.toml`. Never pass raw binary paths, model IDs, or CLI flags.
5. **Respect `focus` and `since_head`:** supply `focus` only to narrow attention (disables the zero-LLM clean-refresh shortcut). Pass `since_head` to compute an interdiff against a prior reviewed head.

## Refusal handling

- **`IDENTITY_IS_AUTHOR`:** never bypass or swap identities to self-approve. Stop and report that the reviewer App cannot review its own PR.
- **`FORK_HEAD` / `FORK_REVIEWER_REFUSED`:** fork PR reviews are disabled by default and fail closed when `fork_allowed_reviewers` is empty or excludes the active reviewer. Do not attempt to weaken fork policy.
- **`REVIEW_EXISTS`:** the identity already recorded a review (including `DISMISSED`) or comment for that exact head SHA. Do not force duplicates; inspect `review_status`.
- **`PUBLICATION_UNCERTAIN`:** the review or comment may have been posted. Call `review_status` for the repository and pull request before retrying `review_pr`.
- **`HEAD_MOVED` / `BASE_MISMATCH` / `HEAD_MISMATCH`:** the PR moved; re-read `review_status` and start fresh for the new exact head.
- **`VERDICT_INCOMPLETE` / `VERDICT_INCONSISTENT` / `VERDICT_INVALID`:** treat as unreviewed and stop; never fabricate an approval.
- **`REVIEWER_STALLED` / `REVIEWER_TRUNCATED` / `REVIEWER_UNAVAILABLE`:** retryable only through configured fallback chains inside `review-guard`.
- **Never merge:** `review-guard` provides review evidence only. Leave merging and branch protection to the forge gate (such as `merge-guard`) and authorized maintainers.
