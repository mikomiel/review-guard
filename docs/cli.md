# CLI Reference

`review-guard` is a single Go binary that emits deterministic JSON (key-sorted via `encoding/json/v2`) on `stdout` and diagnostics or content-free step telemetry on `stderr`.

- Schema version: `review-guard.v1`
- Status: the GitHub and Forgejo CLI flows (including `eval`), the built-in `direct` reviewer, tiered routing, CLI reviewer adapters, optional external classifiers, the MCP server, the composite GitHub Action, the `poll`, `serve`, and `pre-review` commands, review receipts, and the stop rule are implemented on `main`. `review`, `verify`, `doctor`, and `mcp` accept `--forge github|forgejo` (auto-selected when only one forge is enabled); `eval` uses only its local repository reader. Nothing is released until a tagged release says so.

## Global Options and Commands

```text
Usage: review-guard [options] [command]

Commands:
  config init    Write a starter TOML configuration
  doctor         Validate configuration, local git, and optional forge probe
  eval           Score reviewers on your own cases
  init-app       Generate a least-privilege GitHub App Manifest
  mcp            Run the stdio MCP server
  poll           Poll GitHub pull requests for review labels and clean refreshes
  pre-review     Review a local Git worktree without contacting a forge
  review         Run an exact-head pull request review
  serve          Run the HTTP webhook server for GitHub pull request events
  verify         Verify forge identity, pull request SHAs, and compare diff
  version        Print version information as JSON

Options:
  -version, --version    Print version information as JSON
  -h, --help             Print this usage message
```

Running `review-guard` with no arguments writes usage to `stderr` and exits `2`. Passing unknown flags, unknown commands, or unexpected positional arguments writes an error to `stderr` and exits `2`. Passing `-h` or `--help` writes usage to `stdout` and exits `0`.

## Exit Codes

| Code | Constant | Meaning |
|---:|---|---|
| `0` | `ExitOK` | Command succeeded (`--help`, `version`, valid `doctor`, passing `verify`, completed `review`, or written starter/manifest output). |
| `1` | `ExitUnexpected` | Unexpected non-refusal failure (canceled context before start, I/O error writing output, or internal error not wrapped in `RefusalError`). |
| `2` | `ExitRefusal` | Structured fail-closed refusal (`RefusalError`), invalid CLI arguments/flags, unavailable `git` in `doctor`, or refusing to overwrite an existing file in `config init` without `--force`. |

## Commands

### `version`, `--version`, `-version`

Prints the binary name and build version as a single-line deterministic JSON object on `stdout`:

```json
{"name":"review-guard","version":"dev"}
```

Leading `v` prefixes are stripped from tagged build versions; empty or `(devel)` build info maps to `"dev"`. Extra positional arguments exit `2`.

### `config init`

Writes a starter TOML configuration file atomically (or to `stdout` when `--output -`).

```text
Usage: review-guard config init [--output PATH] [--tiered] [--force]
```

| Flag | Default | Description |
|---|---|---|
| `--output PATH` | `review-guard.toml` | Destination file path, or `-` to print raw TOML to `stdout`. Must not be empty. |
| `--tiered` | `false` | Emit the tiered multi-reviewer starter configuration. |
| `--force` | `false` | Overwrite an existing destination file via temp-file rename. When `false`, refuses existing files via hard-link creation and exits `2`. |
| `-h`, `--help` | `false` | Print usage to `stdout` and exit `0`. |

When writing to a file, `stdout` receives:

```json
{"ok":true,"path":"review-guard.toml","tiered":false}
```

### `init-app`

Generates a least-privilege GitHub App Manifest and optional setup instructions.

```text
Usage: review-guard init-app [--name NAME] [--url URL] [--redirect-url URL] [--webhook-url URL] [--public] [--format json|manifest]
```

| Flag | Default | Description |
|---|---|---|
| `--name NAME` | `""` (`"review-guard"` in manifest) | GitHub App name (1–34 printable runes, no surrounding whitespace or control characters). |
| `--url URL` | `""` (`"https://example.test/review-guard"` in manifest) | GitHub App homepage URL (`https://` only, no userinfo, fragment, or control characters). |
| `--redirect-url URL` | `""` | Optional manifest creation redirect URL (`https://` or loopback `http://`, no userinfo, fragment, or control characters). |
| `--webhook-url URL` | `""` | Optional `https://` webhook URL. Setting this enables `hook_attributes.active: true` and `default_events: ["pull_request", "issue_comment"]`; omitting it keeps webhooks disabled. |
| `--public` | `false` | Mark the GitHub App as public. |
| `--format FORMAT` | `json` | `json` emits `{"schema":"review-guard.v1","ok":true,"manifest":{...},"instructions":"..."}`; `manifest` emits the raw GitHub App Manifest JSON alone. |
| `-h`, `--help` | `false` | Print usage to `stdout` and exit `0`. |

Default permissions in the generated manifest are `contents: read`, `pull_requests: write`, `issues: write`, `metadata: read`, and `checks: read`.

### `doctor`

Validates the TOML configuration, private-key file permissions, local `git` availability, and (with `--probe`) GitHub App identity, downscoped installation token minting, and REST/GraphQL rate-limit headroom.

```text
Usage: review-guard doctor --config PATH [--forge NAME] [--probe]
```

| Flag | Default | Description |
|---|---|---|
| `--config PATH` | required | Path to the TOML configuration file. |
| `--forge NAME` | auto | Forge adapter for `--probe`: `github` or `forgejo` (auto-selected when only one is enabled; `CONFIG_INVALID` when both are enabled and omitted). |
| `--probe` | `false` | For GitHub, call `GET /app`, mint `ReviewTokenPermissions` and `IssueCommentWritePermissions` installation tokens, and query `GET /rate_limit`. For Forgejo, verify token identity via `GET /api/v1/user`. |
| `-h`, `--help` | `false` | Print usage to `stdout` and exit `0`. |

`stdout` JSON report fields (zero-valued fields tagged `omitzero` are omitted):

| Field | Type | Description |
|---|---|---|
| `schema` | `string` | Always `"review-guard.v1"`. |
| `ok` | `bool` | `true` only when config validation succeeds, `git` is available, and `--probe` (if enabled) passes. |
| `config_valid` | `bool` | `true` when the configuration and its `prompts_file` are valid. |
| `github_enabled` | `bool` | `true` when `forge.github` is enabled and `app_id > 0`. |
| `forgejo_enabled` | `bool` | `true` when `forge.forgejo` is enabled and `base_url` is set. |
| `key_source` | `string` | `"file"`, `"env"`, `"cmd"`, or `"none"`. |
| `key_env_set` | `bool` | Present only when `key_source == "env"`. Boolean only; never prints the key value. |
| `forgejo_token_source` | `string` | `"file"`, `"env"`, or `"none"` when `forge.forgejo` is configured/enabled. |
| `forgejo_token_env_set` | `bool` | Present only when `forgejo_token_source == "env"`. Boolean only; never prints the token value. |
| `forgejo_identity` | `string` | Present when `--probe` succeeds against Forgejo. |
| `reviewers` | `object` | Map of configured reviewer name to `{"kind":"...","api_key_env_set":bool}`. Booleans only; never prints secret values. |
| `git_available` | `bool` | `true` if `git --version` succeeds within 5 seconds (`WaitDelay: 2s`, no shell). |
| `git_version` | `string` | Trimmed first line of `git --version` when available. |
| `probe` | `object` | Present when `--probe` succeeds: `{"identity":"...","permissions":{...},"core_rate":{"limit":...,"remaining":...,"reset":...},"graphql_rate":{...}}`. |
| `warnings` | `array` | Optional non-fatal warnings from `routing.ChainWarnings` when an effective fallback chain resolves to only one distinct provider, or has only `codex` and `command` reviewers and so can never approve. Does not set `ok: false`. |
| `refusal_code` | `string` | Refusal code on failure. |
| `refusal_detail` | `string` | Refusal detail on failure. |

If `git` is unavailable after config/probe checks succeed, `doctor` writes the report with `ok: false`, logs `git binary is unavailable` to `stderr`, and exits `2`.

### `verify`

Verifies forge identity, pull-request author separation (`IDENTITY_IS_AUTHOR`), optional expected base/head SHAs, and the SHA-addressed compare diff without running a reviewer or posting anything.

```text
Usage: review-guard verify --config PATH --repository OWNER/NAME --pull-request N [--forge NAME] [--expected-base SHA] [--expected-head SHA]
```

| Flag | Default | Description |
|---|---|---|
| `--config PATH` | required | Path to the TOML configuration file. |
| `--forge NAME` | auto | Forge adapter: `github` or `forgejo` (auto-selected when only one is enabled). |
| `--repository OWNER/NAME` | required | Target repository in `OWNER/NAME` form. |
| `--pull-request N` | required | Positive pull request number. |
| `--expected-base SHA` | `""` | Optional full 40- or 64-character hex commit SHA; fails with `BASE_MISMATCH` on mismatch. |
| `--expected-head SHA` | `""` | Optional full 40- or 64-character hex commit SHA; fails with `HEAD_MISMATCH` on mismatch. |
| `-h`, `--help` | `false` | Print usage to `stdout` and exit `0`. |

Emits a `review-guard.v1` `ReviewResult` JSON object on `stdout` on both success and refusal.

### `pre-review`

Inspects and reviews a local Git worktree without contacting any forge or mutating the worktree. Requires `[pre_review] allowed_roots` in the configuration; paths outside `allowed_roots` fail closed. Local pre-review never skips pull-request review stages.

```text
Usage: review-guard pre-review --config PATH [--dir PATH] [options]
```

| Flag | Default | Description |
|---|---|---|
| `--config PATH` | required | Path to the TOML configuration file (must configure `[pre_review] allowed_roots`). |
| `--dir PATH` | `.` | Local Git worktree path inside configured `pre_review.allowed_roots` (optional; defaults to current directory). |
| `--base-ref REF` | `""` | Optional base branch or commit ref for the diff. |
| `--repository OWNER/NAME` | `""` | Optional repository label in `OWNER/NAME` form. |
| `--reviewer NAME` | `""` | Optional configured reviewer name from `cfg.Reviewers`. |
| `--focus TEXT` | `""` | Optional narrow review focus note. |
| `-h`, `--help` | `false` | Print usage to `stdout` and exit `0`. |

Emits deterministic JSON on `stdout` and diagnostics on `stderr`, exiting `0` on success, `2` on refusal or argument validation errors, and `1` on unexpected errors. All non-empty configured `api_key_env` values are redacted verbatim from CLI and MCP outputs, so use a distinct placeholder (such as `no-key-local`) rather than a single letter for unauthenticated local servers.

### `review`

Runs the full exact-head review lifecycle and optionally posts a framed review or comment.

```text
Usage: review-guard review --config PATH --repository OWNER/NAME --pull-request N [options]
```

| Flag | Default | Description |
|---|---|---|
| `--config PATH` | required | Path to the TOML configuration file. |
| `--forge NAME` | auto | Forge adapter: `github` or `forgejo` (auto-selected when only one is enabled). |
| `--repository OWNER/NAME` | required | Target repository in `OWNER/NAME` form. |
| `--pull-request N` | required | Positive pull request number. |
| `--post MODE` | `none` | `none` (dry run; no lock or forge post), `review` (post PR review anchored to head SHA), or `comment` (post issue comment). |
| `--reviewer NAME` | `""` | Override tiered routing and run the named reviewer directly. Must exist in `cfg.Reviewers` (`CONFIG_INVALID` otherwise). Still runs under fork filtering (`FilterForkChain`), stall/idle watchdogs, and `step_timeout_seconds`. When omitted, `routing.Router` selects the tier chain automatically. |
| `--expected-base SHA` | `""` | Optional 40-character hex commit SHA (normalized to lowercase). |
| `--expected-head SHA` | `""` | Optional 40-character hex commit SHA (normalized to lowercase). |
| `--since-head SHA` | `""` | Optional 40-character hex prior reviewed head SHA for `since-head.diff` interdiff. |
| `--focus TEXT` | `""` | Optional narrow focus note (max 2,000 bytes). Setting this disables clean-refresh short-circuiting. |
| `--no-clean-refresh` | `false` | Disable the zero-LLM clean-refresh approval shortcut. |
| `-h`, `--help` | `false` | Print usage to `stdout` and exit `0`. |

CLI flag/argument validation errors (missing `--config`, invalid `--post`, unknown flags, or unexpected positional arguments) write diagnostics to `stderr` and exit `2` with no JSON on `stdout`. Once validation passes, `review` always writes a deterministic `review-guard.v1` `ReviewResult` JSON object to `stdout` on both success and refusal and returns the exit code from `contract.ExitCodeFor(err)`.

### `eval`

Runs configured reviewers on a local corpus and scores the results. It never contacts a forge. See [Test reviewers on your own cases](evals.md).

```text
Usage: review-guard eval --corpus FILE --config FILE [options]
       review-guard eval compare A.json[#reviewer] B.json[#reviewer]
```

| Flag | Default | Description |
|---|---|---|
| `--corpus FILE` | required | JSON corpus file. |
| `--config FILE` | required | Path to the TOML configuration file. |
| `--reviewer NAMES` | `@routing` | Comma list of reviewer names. `@routing` runs the configured tiers, fallbacks, and stages. |
| `--runs N` | `1` | Reviews of each case by each reviewer (1-100). |
| `--only ID` | `""` | Run only the case with this id. |
| `--repo-root DIR` | `""` | Directory that holds `OWNER/NAME.git`, the bare repository of the [`git` cases](evals.md#cases-from-a-repository). Required when a selected case uses `git`, refused otherwise. |
| `--repository OWNER/NAME` | `""` | Name of that repository below `--repo-root`. Same rule. |
| `--output FILE` | `""` | Also write the JSON report to this new file. |
| `--accept-cost` | `false` | Agree to paid model calls. Without it the command prints the plan and exits `2`. |
| `--max-calls N` | `0` | Hard limit on model calls. With `--accept-cost` it must be at least the number of planned reviews. |
| `--include-findings` | `false` | Copy finding text into the report. It can quote private code. |

The plan and the JSON report have `corpus_sha256`, `config_sha256`, and `prompt`: `{profile, digest}`, as in the result schema below.

`eval compare` reads two reports, sends nothing, and needs no configuration. It writes JSON to `stdout` and a short text to `stderr`. It exits `0` when it made the comparison and `2` when it refuses. See [Compare two reports](evals.md#compare-two-reports).

### `mcp`

Runs the stdio MCP server against the selected forge:

```text
Usage: review-guard mcp --config PATH [--forge NAME]
```

| Flag | Default | Description |
|---|---|---|
| `--config PATH` | required | Path to the TOML configuration file. |
| `--forge NAME` | auto | Forge adapter: `github` or `forgejo` (auto-selected when only one is enabled). |
| `-h`, `--help` | `false` | Print usage to `stdout` and exit `0`. |

## `review-guard.v1` Result Schema

Top-level fields of `contract.ReviewResult` (fields tagged `omitzero` are omitted when empty/zero):

| Field | Type | Description |
|---|---|---|
| `schema` | `string` | Always `"review-guard.v1"`. |
| `ok` | `bool` | `true` on success, `false` on refusal or error. |
| `refusal_code` | `string` | Closed `RefusalCode` when `ok` is `false`. |
| `refusal_detail` | `string` | Diagnostic refusal detail (scrubbed of secrets and ANSI sequences). |
| `repository` | `string` | Target `OWNER/NAME`. |
| `pull_request` | `int` | Pull request number. |
| `base` | `string` | Verified base commit SHA. |
| `head` | `string` | Verified head commit SHA. |
| `author` | `string` | Pull request author login. |
| `reviewer_identity` | `string` | Authenticated forge App identity (for example, `my-reviewer[bot]`). |
| `tier` | `string` | Assigned routing tier (`tier_docs`, `tier_ordinary`, or `tier_protected`); empty when `--reviewer` overrides routing. |
| `tier_reason` | `string` | Short classification reason (`protected_path`, `oversized_diff`, `too_many_files`, `docs_only`, or `ordinary`). |
| `stage` | `string` | Review stage executed (`stage1` or `stage2` for `tier_protected`). |
| `reviewer_used` | `string` | Configured reviewer name that produced the final verdict. |
| `reviewer_model` | `string` | Resolved model ID reported by the reviewer backend. |
| `primary_reviewer` | `string` | First reviewer attempted when fallback occurred. |
| `primary_refusal` | `string` | Refusal code returned by the primary reviewer when fallback occurred. |
| `fallback_attempts` | `array` | Ordered fallback history: `[{reviewer, code, detail}]`. `detail` is omitted from `review_step` stderr logs. |
| `stage1_reviewer` | `string` | Stage 1 reviewer name when a `tier_protected` review escalated to Stage 2. |
| `stage1_model` | `string` | Stage 1 resolved model ID when escalated to Stage 2. |
| `stage1_verdict` | `string` | Stage 1 verdict decision (`APPROVE` or `REQUEST_CHANGES`) when escalated to Stage 2. |
| `clean_refresh` | `object` | Clean-refresh outcome: `{approved, reason, review_id, reviewed_base, reviewed_head}`. |
| `interdiff_status` | `string` | One of `included`, `unchanged`, `not_ancestor`, `too_large`, or `empty`. |
| `diff_sha256` | `string` | Lowercase hex SHA-256 of the authoritative compare diff. |
| `diff_bytes` | `int64` | Byte length of the authoritative compare diff. |
| `changed_paths` | `array` | Sorted repository-relative paths changed in the compare diff. |
| `verdict` | `object` | Structured `Verdict`: `{verdict, verdict_basis, earlier_findings, findings, files_not_reviewed, files_read}`. |
| `demoted_findings` | `array` | Findings that the stop rule demoted, as the reviewer wrote them. In `verdict` the same findings are `OPTIONAL`. |
| `findings_omitted` | `int` | Number of findings that were cut off because the review was too large to store. They are neither in `verdict` nor in the posted text. The posted text can leave out more findings, because it has its own limit of 60,000 bytes; it gives the full number. |
| `usage` | `object` | Accumulated reviewer metrics: `{input_tokens, output_tokens, cache_read_tokens, cache_write_tokens, tool_calls, latency_ms}`. `input_tokens` does not include the cached tokens, for any backend. |
| `posted` | `object` | Published record: `{kind, id, url, event}` (`kind` is `"review"` or `"comment"`). Together with `ok: false` it means that the forge has the review, but the local state could not be written. Run the same review again to settle it. |
| `seconds` | `float64` | Wall-clock duration in seconds. |
| `prompt` | `object` | Prompt texts used: `{profile, digest, addons}`; `digest` is `sha256:` over the profile name, texts, and addon rules. `addons` holds the names of the addons in this prompt and is omitted when there are none. Omitted when no prompt was built. |

## Content-Free `review_step` Telemetry (`stderr`)

During `review`, the engine writes newline-delimited JSON objects to `stderr` via Go's `slog.NewJSONHandler`. Each record carries only metadata and timing—never diffs, titles, PR bodies, prompts, review text, API keys, or tokens:

```json
{"time":"2026-01-01T00:00:00Z","level":"INFO","msg":"review_step","event":"review_step","step":"verify_pr","status":"ok","duration_ms":14,"repository":"example-org/example-repo","pull_request":42}
```

Fields emitted per step:

- `event`: always `"review_step"`
- `step`: lifecycle step name (`verify_identity`, `verify_pr`, `check_existing_reviews`, `receipt`, `compare_diff`, `clean_refresh`, `since_head_interdiff`, `download_tarball`, `build_snapshot`, `build_prompt`, `run_reviewer`, `validate_verdict`, `complete_receipt`, `post_review`, `prune_receipts`). `receipt`, `complete_receipt`, and `prune_receipts` appear only when `state.dir` is set and the run writes a receipt. `prune_receipts` removes state files that nobody wrote for 30 days; a refusal in it does not change the result. When a stored result is reused, `run_reviewer` is `"skipped"`.
- `status`: `"ok"`, `"refusal"`, `"skipped"`, or `"error"`
- `duration_ms`: step duration in milliseconds
- `repository`: target `OWNER/NAME`
- `pull_request`: pull request number
- `refusal_code`: included only when `status` is `"refusal"`

## Refusal Codes (51)

All refusal codes belong to the closed `contract.RefusalCode` enum in `internal/contract/contract.go` and map to exit code `2`.

### Arguments and Configuration (4)

| Code | Meaning |
|---|---|
| `ARGUMENT_INVALID` | Invalid CLI input, repository format, post mode, focus length, tarball entry, or diff header path. |
| `CONFIG_INVALID` | Invalid TOML syntax, unknown/duplicate/case-colliding config field, inline secret, invalid endpoint URL, missing reviewer, unsupported reviewer kind, `stop_rule` enabled without `state.dir`, or `max_rejections` outside `1..999`. |
| `APP_CONFIG_MISSING` | `forge.github` is disabled or `app_id` is unset. |
| `APP_CONFIG_UNSAFE` | Private-key file path is unsafe (relative, `..`, symlink, directory, or group/world-readable on Unix). |

### App Key, Identity, and Downscoped Tokens (10)

| Code | Meaning |
|---|---|
| `APP_KEY_INVALID` | Private key is unreadable, malformed, encrypted, multi-block, non-RSA, or under 2048 bits. |
| `APP_KEY_MISSING` | Configured key source (`private_key_file`, `private_key_env`, or `private_key_cmd`) is missing or empty. |
| `APP_IDENTITY_MISMATCH` | Authenticated App `<slug>[bot]` does not match the configured `identity`. |
| `APP_IDENTITY_INVALID` | Forge returned an empty or malformed App identity/slug. |
| `APP_IDENTITY_UNAVAILABLE` | App identity could not be fetched from the forge. |
| `APP_PERMISSION_MISSING` | App or installation token lacks a required permission or returned an under-scoped level. |
| `APP_TOKEN_OVERSCOPED` | Token request asked for `contents != "read"`, or forge granted any unrequested, unknown, or elevated permission (discarded uncached). |
| `APP_TOKEN_REFUSED` | Forge refused to mint an installation token. |
| `APP_TOKEN_INVALID` | Forge returned a malformed or empty installation token response. |
| `APP_TOKEN_UNAVAILABLE` | Installation token could not be obtained. |

### Refs, Authorization, History, and Snapshot Limits (15)

| Code | Meaning |
|---|---|
| `REF_INVALID` | Commit SHA is missing, has surrounding whitespace, or fails hex-length validation. |
| `BASE_MISMATCH` | Pull request base SHA does not match `--expected-base`, or compare merge base does not match. |
| `HEAD_MISMATCH` | Pull request head SHA does not match `--expected-head`, or compare head does not match. |
| `HEAD_MOVED` | Base or head SHA changed before posting (detected under the posting lock or prior to retry). |
| `MERGE_CONFLICT` | The forge reports that the pull request conflicts with its base branch. Resolve the conflict, then run again. |
| `IDENTITY_IS_AUTHOR` | Authenticated reviewer identity matches the pull request author (checked in `verify`, initial `verify_pr`, and inside the posting lock). |
| `FORK_HEAD` | Pull request comes from a fork while `allow_fork_reviews` is `false`. |
| `FORK_REVIEWER_REFUSED` | Pull request comes from a fork and the active reviewer is absent from `fork_allowed_reviewers` (fail-closed when empty). |
| `REVIEW_EXISTS` | An existing review (including `DISMISSED`) or issue comment (for `--post comment`) from this identity already records this base and head SHA, or clean refresh did not return `APPROVED`. |
| `RECEIPT_BUSY` | Another process runs this exact review now. No model call was made. Wait for it, then run again. |
| `RECEIPT_BLOCKED` | The receipt permits no automatic step: both attempts failed or were interrupted, the failure cannot be retried, or the forge no longer shows a review that was posted. The detail names the file in `state.dir`; remove it to permit a new review. |
| `PUBLICATION_UNCERTAIN` | An earlier run may have posted this review, and the forge history could not be read to prove it. Nothing was posted. Run again when the forge answers. |
| `HISTORY_UNREADABLE` | A stored receipt or streak is damaged (never overwritten), review/comment pagination hit the safety cap, GraphQL timeline was truncated, or compare metadata hit 300 files without a complete parsed diff path list. |
| `DIFF_TOO_LARGE` | Candidate diff, earlier review, compressed tarball, or decompressed tarball stream exceeds configured limits. |
| `LOCK_UNSAFE` | Posting lock directory, posting lock file, `state.dir`, or a file in it failed symlink, ownership, regular-file, permission (`0o077`), or `flock` checks. |

### Forge and Clean Refresh (5)

| Code | Meaning |
|---|---|
| `FORGE_ERROR` | Non-rate-limit forge API, redirect-refusal, or transport failure. |
| `FORGE_TIMEOUT` | Forge HTTP request or response read timed out. |
| `FORGE_INVALID_JSON` | Forge returned malformed JSON. Never triggers a POST retry. |
| `FORGE_RATE_LIMITED` | Forge returned HTTP 429, rate-limit HTTP 403, or GraphQL `RATE_LIMITED`. |
| `NOT_A_CLEAN_REFRESH` | Reserved refusal code when a clean-refresh proof fails closed. |

### Reviewer Execution (8)

"Retryable" means that a fallback chain goes on to its next reviewer. It does not go on when the model already wrote answer text, because that text can be a rejection. See [architecture](architecture.md) for what counts as answer text.

| Code | Meaning |
|---|---|
| `REVIEWER_ERROR` | Reviewer backend failed to start, returned a non-2xx HTTP error, refused a redirect, or hit a transport error. *(Retryable for fallback.)* |
| `REVIEWER_UNAVAILABLE` | No reviewer backend is configured/supported, its binary was not found, its `api_key_env` variable is not set, or upstream returned HTTP `402`, `429`, `502`, `503`, or `504`. *(Retryable for fallback.)* |
| `REVIEWER_STALLED` | Reviewer exceeded `first_progress_timeout_seconds` (default `180s`) before first progress or `idle_timeout_seconds` (default `120s`) after first progress. *(Retryable for fallback.)* |
| `REVIEWER_NOT_STARTED` | CLI reviewer did not start, or ended without a usable result (no output, no reported token usage, or no final message). *(Retryable for fallback.)* |
| `REVIEWER_TRUNCATED` | Upstream reviewer stopped due to token limit (OpenAI `finish_reason: "length"` or Anthropic `stop_reason: "max_tokens"`, or a CLI message with one of these stop reasons). *(Retryable for fallback only when the cut turn has no answer text.)* |
| `REVIEWER_TIMEOUT` | Reviewer exceeded its step timeout, shared budget (`< fallback_margin_seconds`), or `max_turns`. |
| `REVIEWER_MALFORMED` | Reviewer API response could not be decoded into a completion or expected structure. |
| `REVIEWER_OUTPUT_OVERFLOW` | Upstream reviewer response exceeded the bounded byte cap (`limit + 1`, default `4 MiB`). |

### Verdict Validation and Cancellation (9)

| Code | Meaning |
|---|---|
| `VERDICT_MISSING` | Verdict input or `verdict` field is empty/missing. |
| `VERDICT_AMBIGUOUS` | Reserved refusal code for ambiguous multi-verdict output. |
| `VERDICT_NOT_TERMINAL` | Reserved refusal code for non-terminal verdict output. |
| `VERDICT_FENCED` | Reviewer wrapped verdict JSON in Markdown code fences. |
| `VERDICT_INCOMPLETE` | `APPROVE` listed non-empty `files_not_reviewed`, the reviewer did not prove that it read all of `candidate.diff` before `APPROVE` (`codex` and `command` never can), or reviewer returned `REVIEW_INCOMPLETE` (blocked before posting). A fallback chain goes on to its next reviewer, unless the model wrote a complete rejection earlier in the same run. |
| `VERDICT_INCONSISTENT` | `APPROVE` or `REVIEW_INCOMPLETE` included `BLOCKER`/`IMPORTANT` findings or `still_present` earlier findings, or `REQUEST_CHANGES` lacked any blocking/`still_present` finding. |
| `VERDICT_INVALID` | Verdict exceeds `1 MiB`, is not a JSON object, has unknown/duplicate/case-mismatched/trailing tokens, contains invalid UTF-8, or fails closed enum/field checks. |
| `SECRET_SCAN_FAILED` | Pre-review secret-scan command failed or timed out; staging and LLM review were skipped without retaining raw output. |
| `CANCELLED` | Caller context was canceled (or caller deadline expired) during the run. |
