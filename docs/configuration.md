# Configuration reference

`review-guard` loads strict TOML configuration files validated by
`internal/config`. Complete synthetic examples live in
[`examples/review-guard.toml`](../examples/review-guard.toml) and
[`examples/review-guard-tiered.toml`](../examples/review-guard-tiered.toml).

## Parsing and security rules

- **Size bound:** configuration files are capped at `1 MiB` (`1048576` bytes);
  reads inspect up to `1 MiB + 1` bytes and reject oversized files with
  `CONFIG_INVALID`.
- **Strict schema:** decoding uses `DisallowUnknownFields()`. Unknown keys
  and trailing tokens are rejected with `CONFIG_INVALID` (for example an inline
  `api_key` field is refused).
- **Case-collision rejection:** duplicate keys colliding case-insensitively
  anywhere in the file (including `[reviewers.<name>]`) return
  `CONFIG_INVALID`.
- **No inline secrets:** PEM headers (`-----BEGIN` / `PRIVATE KEY`) are
  rejected in key-source fields (`APP_KEY_INVALID`). Token-like prefixes
  (`sk-`, `ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`, `github_pat_`, `xox`, `akia`,
  `bearer `) are rejected in `*_env` fields (`CONFIG_INVALID`).
- **URL validation:** `base_url`, `api_base_url`, `git_remote_base`, and
  `primary_url` must use `https://`, or `http://` strictly on loopback hosts
  (`127.0.0.1`, `localhost`, `::1`). Userinfo, fragments, NUL bytes, and
  surrounding whitespace are rejected.
- **Private file checks (`LoadFile`):** `private_key_file`, `token_file`, and
  `webhook_secret_file` must be absolute paths without `..` segments, NUL bytes,
  or surrounding whitespace. At runtime `os.Lstat` requires an existing regular
  non-symlink file (`APP_CONFIG_MISSING` if absent, `APP_CONFIG_UNSAFE`
  otherwise). On Unix (`//go:build unix`), the file must be owned by the
  current UID and have `mode.Perm() & 0o077 == 0` (for example `0600`). On
  non-Unix platforms (`!unix`), POSIX ownership/mode checks are a no-op while
  path, existence, regular-file, and non-symlink checks still run.

## `prompts_file`

A top-level key, so write it before the first `[section]`. It names a TOML file
with your own texts for the review prompt.

| Key | Default | Rules |
| --- | --- | --- |
| `prompts_file` | `""` (built-in profile) | A relative path starts at the directory of the configuration file. No `..` segments, NUL bytes, or surrounding whitespace. |

The file holds one complete profile with the same keys as
[`default.toml`](../internal/prompt/default.toml): `name`, `role`, `rubric`,
and `phases.review.procedure`. Copy that file and edit it. Nothing is merged
with the built-in texts, so a missing or empty text is `CONFIG_INVALID`.
Two more phases are optional:

| Table | Used for |
| --- | --- |
| `[phases.review]` | The first review of a pull request. Required. |
| `[phases.re_review]` | A review when an earlier head or an open change request of the reviewer is known. |
| `[phases.pre_review]` | The local `pre-review` command and MCP `pre_review` tool. The text is checked and included in the prompt digest. |

Each phase holds its own `procedure`. A phase that is left out uses the text of
`[phases.review]` from the same file. A phase that is present must hold a text.
The role and the rubric are shared, so every phase judges by the same rules.

The name must match `^[a-z0-9][a-z0-9._-]{0,63}$`, because results show it.

The file must be a regular file (not a symlink) of at most 64 KiB, without
unknown keys, keys that differ only in case, or fence markers. On Unix it must
not be group- or world-writable and must belong to the current user or root.
Every refusal is `CONFIG_INVALID` and happens at start, before any forge or
model call. `verify` runs no reviewer and does not read the file. The path comes
only from your configuration, never from the pull request or its snapshot.

You cannot configure the security notice, the untrusted-data fences, the output
format, the verdict consistency rules, or the snapshot confinement.

### Addons

An addon is a short extra text for some changes, for example checks for one
language or one repository. The built-in profile has none. The prompt shows the
addons after the rubric.

```toml
max_addons = 3 # before the first table

[[addons]]
name = "ci-workflows"
paths = [".github/workflows/*.yml"]
text = '''
- Does a job with write access run code from the pull request?
- Can a skipped job make a required check pass?
'''
```

| Key | Rules |
| --- | --- |
| `max_addons` | At most this many addons for one review, `1` to `10`. Default `3`. The first matching addons in the order of the file win, so write the most important one first: a change that also touches other files can push out a later one. |
| `addons[].name` | Required and unique, same form as the profile name. Results show it. |
| `addons[].paths` | Matches when a changed path matches one of these globs. |
| `addons[].repositories` | Matches when `owner/name` matches one of these globs, without case. |
| `addons[].text` | Required. |

An addon needs `paths`, `repositories`, or both. When it has both, both must
match. The text of the pull request never selects an addon, because its author
controls it. For another text on another forge, name another `prompts_file` in the
configuration of that forge.

**Measure an addon before you use it**, with cases that you did not use to write
it. A text can look better on the cases that it was written from and change
nothing on others. See [evals](evals.md). An evaluation uses the repository name
`example-org/example-repo`, so an addon with `repositories` needs a glob for that
name in the prompt file that you measure.

## Implementation status by section

| Section | Status |
| --- | --- |
| `[forge.github]` | **Implemented (M1)** |
| `[forge.forgejo]` | **Implemented (M4.1)** (wired via `--forge github|forgejo` on `review`, `verify`, `doctor`, and `mcp`) |
| `[reviewers.<name>]` (`kind = "direct"`) | **Implemented (M1)** (`openai` and `anthropic`; `effort` and `max_tokens` added in **M2.1**) |
| `[reviewers.<name>]` (`pi`, `vibe`, `claude`, `codex`, `command`) | **Implemented (M2.2)** (external CLI adapters with optional Linux `bwrap` sandbox) |
| `[routing]` (`default_reviewer`, `tier_*`, `tier_*_chain`) | **Implemented (M2.1)** (single keys and ordered fallback chains, mutually exclusive) |
| `[policy]` (diff/file limits, budgets, watchdogs, `docs_paths`, `protected_paths`, `docs_forbidden`, `stage1_rejection`, `allow_fork_reviews`, `fork_allowed_reviewers`, `fork_review_repositories`) | **Implemented (M2.1)** |
| `[classifier]` | **Implemented** (optional `tier` escalation and opt-in `severity` advisory; default off) |
| `[state]` | **Implemented** (private directory for review receipts and rejection streaks) |
| `[stop_rule]` | **Implemented** (needs `[state]`) |
| `[triggers]` | **Implemented** for the `poll` and `serve` commands |

## `[forge.github]`

Enabled when `enabled = true`, or when `enabled` is omitted and any GitHub
field is set.

| Key | Default | Rules |
| --- | --- | --- |
| `enabled` | inferred | Optional boolean. Set `false` to skip GitHub validation. |
| `app_id` | required | Positive integer. |
| `installation_id` | required | Positive integer. |
| `identity` | required | Bot login matching `^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}(\[bot\])?$`. |
| `private_key_file` | — | Exactly one key source required. Absolute path without `..`; `0600` regular non-symlink file on Unix. |
| `private_key_env` | — | Env var name matching `^[A-Z][A-Z0-9_]{0,127}$`. |
| `private_key_cmd` | — | Non-empty argv slice, non-empty `argv[0]`, no NUL bytes, executed without a shell. |
| `api_base_url` | `"https://api.github.com"` | `https://` or loopback `http://`. |
| `git_remote_base` | `"https://github.com"` | `https://` or loopback `http://`. |

## `[forge.forgejo]` *(implemented in M4.1; wired via `--forge` on `review`, `verify`, `doctor`, and `mcp`)*

Enabled when `enabled = true`, or when `enabled` is omitted and any Forgejo
field is set:

| Key | Rules |
| --- | --- |
| `enabled` | Optional boolean. |
| `base_url` | Required. `https://` or loopback `http://`. |
| `identity` | Required. Matches `^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}(\[bot\])?$`. |
| `token_env` | Exactly one of `token_env` or `token_file`. Env var name, no inline key material. |
| `token_file` | Absolute path without `..`; subject to the platform-specific private file checks documented under **Private file checks (`LoadFile`)** above. |
| `local_bare_repo_root` | Optional clean absolute path without `..`. Symlinks escaping this root and non-bare repositories are rejected; reads are strictly read-only with isolated Git env/args. Required for SHA-addressed `CompareDiff`, clean-refresh proofs, and filtered tarballs. |
| `private_path_globs` | Optional non-empty glob list without NUL bytes. Matching paths are excluded before diffing, tree materialization, and tarball streaming. Setting `private_path_globs` without `local_bare_repo_root` fails closed on `DownloadTarball` (`CONFIG_INVALID`). |

## `[reviewers.<name>]`

At least one reviewer is required. Names must match `^[a-z0-9][a-z0-9_-]{0,63}$`
and be unique case-insensitively.

### `kind = "direct"` *(implemented in M1; `effort` and `max_tokens` added in M2.1)*

| Key | Default | Rules |
| --- | --- | --- |
| `kind` | required | `"direct"`. |
| `api_family` | required | `"openai"` or `"anthropic"`. |
| `base_url` | required | `https://` or loopback `http://`. Trailing `/`, `/v1`, `/chat/completions`, or `/messages` are normalized. |
| `model` | required | Non-empty model identifier. |
| `api_key_env` | required | Env var name matching `^[A-Z][A-Z0-9_]{0,127}$`. If the variable is empty or not set, the reviewer is not called (`REVIEWER_UNAVAILABLE`). Because every non-empty configured `api_key_env` value is redacted verbatim from CLI/MCP outputs, use a distinct placeholder (such as `no-key-local`) rather than a single letter for an unauthenticated local server. |
| `max_turns` | `20` | Integer in `1..100`. |
| `effort` | `""` | Optional provider-specific lowercase effort token matching `^[a-z0-9_-]{1,32}$` (for example `low`, `medium`, `high`, `xhigh`, or `max`). Passed through to the provider without assuming cost differences between aliased levels. |
| `max_tokens` | `0` | Optional token cap: `0` (use backend default; Anthropic defaults to `8192`) or `1..1000000`. Sent as `max_completion_tokens` on OpenAI requests only when explicitly configured. |

`binary` is rejected for `kind = "direct"`.

### `kind = "pi" | "vibe" | "claude" | "codex" | "command"` *(implemented in M2.2)*

External CLI adapters run outside `os.Root` with a minimal allowlisted
environment, read-only tool flags, discarded stderr, bounded output, and Unix
`Setpgid` process-group reaping (plus optional Linux Bubblewrap confinement
when `sandbox = "bwrap"`). `policy.fork_allowed_reviewers` enforces
`kind = "direct"` or `sandbox = "bwrap"`, refusing unconfined CLI reviewers
fail-closed at config load and routing time.

| Key | Default | Rules |
| --- | --- | --- |
| `binary` | — | Required for `command`; optional for others. Absolute path without `..` or bare binary name (`^[A-Za-z0-9][A-Za-z0-9._-]*$`); no whitespace, NUL, or shell metacharacters. Missing binaries fail closed with `REVIEWER_UNAVAILABLE`. |
| `args` | `[]` | Optional string slice; no NUL bytes. |
| `model` | `""` | Optional model identifier forwarded via `--model` (`pi`, `vibe`, `claude`) or `-m` (`codex`). |
| `effort` | `""` | Optional lowercase token matching `^[a-z0-9_-]{1,32}$`; forwarded via `--thinking` (`pi`, `vibe`) or `--effort` (`claude`). `codex` and `command` ignore it. |
| `api_key_env` | `""` | Optional env var name passed through the minimal allowlisted environment and scrubbed from outputs and error details. If you name a variable that is empty or not set, the CLI is not started (`REVIEWER_UNAVAILABLE`). Leave this key out when the CLI uses its own stored login. |
| `sandbox` | `""` (`"none"`) | Optional: `""`, `"none"`, or `"bwrap"` (rejected on `kind = "direct"`). `"bwrap"` requires Linux Bubblewrap on `PATH` and fails closed with `REVIEWER_UNAVAILABLE` otherwise. |
| `max_turns` | `0` | Optional integer in `0..100` (`0` uses backend default). Forwarded via `--max-turns` to `claude` and `vibe`; ignored by other CLI adapters. |
| `max_tokens` | `0` | Applies to `kind = "direct"` only. |

`claude`, `codex` and `pi` were tested with Claude Code 2.1.358, Codex CLI 0.180.0
and pi 1.12.0. An older version can refuse an argument; the review then ends with
`REVIEWER_ERROR`. `claude` runs with `--setting-sources user`, so it does not load
`CLAUDE.md`, skills or settings from the reviewed repository. The three programs
run without a saved session. `pi` does not start with `sandbox = "bwrap"` yet,
because the sandbox contains only its entry file.

`kind = "vibe"` is written for the stream format of Mistral Vibe 3.2.10. Each
run gets a private `VIBE_HOME`, so your own `config.toml` and login are not used.
Set `api_key_env` (normally `MISTRAL_API_KEY`) and use a built-in model alias.
[WHY-012](decisions/WHY-WE-DO-IT.md#why-012-vibe-gets-one-read-tool-and-a-private-configuration)
gives the reasons.

An `APPROVE` counts only with the proof that the model got every line of
`candidate.diff` from its read tool before it started the answer:

| Kind | `APPROVE` |
| --- | --- |
| `claude`, `pi`, `vibe` | Counts when the text that the read tool returned covers the whole diff. |
| `codex`, `command` | Never counts, because these kinds cannot prove what the model got. They can only request changes. |

An `APPROVE` without the proof ends with `VERDICT_INCOMPLETE`, and the next reviewer
in the chain runs, unless the model wrote a complete rejection earlier in the same run.
Each chain needs a `direct`, `claude`, `pi` or `vibe` reviewer, or it can never approve;
`doctor` warns about such a chain. Stage 1 and stage 2 of `tier_protected` are two
chains, and stage 2 starts only after a valid answer from stage 1. So with only `codex` or `command` in stage 1, no protected change can be
approved. A change with a diff line that is longer than the read tool can return needs
the `direct` reviewer. See
[WHY-018](decisions/WHY-WE-DO-IT.md#why-018-a-cli-reviewer-approves-only-with-proof-from-its-own-read-tool).

## `[routing]`

Every non-empty reviewer name referenced in `[routing]` must exist in
`[reviewers]`. Setting both a single tier key and its corresponding `*_chain`
key simultaneously returns `CONFIG_INVALID`. Chains reject empty, unknown, or
duplicate entries. When resolving an effective chain, `review-guard` checks
`tier_*_chain`, then the single `tier_*` key, then `[default_reviewer]`.

| Key | Status |
| --- | --- |
| `default_reviewer` | **Implemented (M1)** — fallback reviewer when a tier key/chain is unset. |
| `tier_docs` / `tier_docs_chain` | **Implemented (M2.1)** — docs-only PRs. Every reviewer in the effective chain is checked against `policy.docs_forbidden`. |
| `tier_ordinary` / `tier_ordinary_chain` | **Implemented (M2.1)** — standard PRs within ordinary diff/file limits. |
| `tier_protected_stage1` / `tier_protected_stage1_chain` | **Implemented (M2.1)** — first stage for protected, oversized, or high-file-count PRs. |
| `tier_protected_stage2` / `tier_protected_stage2_chain` | **Implemented (M2.1)** — second stage for escalated protected PRs. |

## `[policy]`

| Key | Default | Constraints |
| --- | --- | --- |
| `max_diff_bytes` | `2097152` (`2 MiB`) | Positive integer. Enforced by `verify` and `review`. |
| `ordinary_max_diff_bytes` | `min(524288, max_diff_bytes)` | Positive integer, `<= max_diff_bytes`. Exceeding this classifies the PR as `tier_protected` (`oversized_diff`). |
| `ordinary_max_files` | `25` | Positive integer when set. Exceeding this classifies the PR as `tier_protected` (`too_many_files`). |
| `budget_seconds` | `600` | Positive integer (`>= 2` when `fallback_margin_seconds` is omitted). Shared monotonic budget across routing attempts and stages. |
| `step_timeout_seconds` | `min(300, budget_seconds)` | Positive integer, `<= budget_seconds`. Hard per-step timeout (`REVIEWER_TIMEOUT`). |
| `fallback_margin_seconds` | `min(60, budget_seconds - 1)` | Positive integer, `< budget_seconds`. Minimum remaining budget required before starting a fallback attempt or Stage 2 step. |
| `timeout_seconds` | `300` | Positive integer. Clamps default `first_progress_timeout_seconds` and `idle_timeout_seconds`. |
| `first_progress_timeout_seconds` | `min(180, timeout_seconds)` | Positive integer, `<= timeout_seconds`. Fires `REVIEWER_STALLED` if no forward progress arrives before deadline. *(Note: `examples/review-guard.toml` explicitly sets `60` while the schema default is `180`.)* |
| `idle_timeout_seconds` | `min(120, timeout_seconds)` | Positive integer, `<= timeout_seconds`. Fires `REVIEWER_STALLED` if silent past deadline after first progress. |
| `allow_fork_reviews` | `false` | When `false`, fork PRs fail closed with `FORK_HEAD`. Deleted/unavailable fork source repos also fail closed with `FORK_HEAD`. |
| `fork_review_repositories` | `[]` | Optional list of allowed `owner/name` repositories for fork PRs (no spaces, control chars, or `..`). When non-empty, unlisted repos fail closed with `FORK_HEAD`. |
| `fork_allowed_reviewers` | `[]` | Every entry must exist in `[reviewers]` and use `kind = "direct"` or `sandbox = "bwrap"` (unconfined CLI reviewers fail closed with `CONFIG_INVALID` at config load and `FORK_REVIEWER_REFUSED` at routing time). Even when `allow_fork_reviews = true`, fork PRs fail closed with `FORK_REVIEWER_REFUSED` if this list is empty or leaves no allowed reviewer in the active chain. |
| `stage1_rejection` | `"final"` | `""`, `"final"`, `"confirm"`, or `"confirm_single_important"`. Controls whether a Stage 1 `REQUEST_CHANGES` verdict short-circuits or escalates to Stage 2 with fenced `stage1-findings`. When pairing a faster Stage 1 model with a stronger Stage 2 model, `"confirm"` is recommended to catch false-positive rejections; `"final"` and single-stage setups remain supported. |
| `docs_paths` | `[]` | Pure-Go slash-path globs (`*`, `?`, `**`). When all changed paths match and no protected/size/file-count rule triggers, classifies as `tier_docs` (`docs_only`). |
| `protected_paths` | `[]` | Pure-Go slash-path globs (`*`, `?`, `**`). Any match classifies as `tier_protected` (`protected_path`). |
| `docs_forbidden` | `[]` | Every entry must exist in `[reviewers]`. Parse fails with `CONFIG_INVALID` (and runtime routing refuses) if any reviewer in the effective `tier_docs` chain appears in this list. |

## `[classifier]`

Optional external HTTP classifier integration. Default is off; runtime HTTP
and classification failures fail open and never block a review, whereas
configuration and credential-loading errors refuse before the review starts.
`review-guard eval` with `@routing` refuses an effective tier mode of
`"escalate_only"` (via `classifier.tier.mode` or legacy `classifier.mode`,
returning `CONFIG_INVALID`; select explicit `--reviewer`, set
`classifier.tier.enabled = false`, or use `"off"` or `"shadow"`).

- **Prose-free tier invariant (`S3_no_prose_stat_hunks`):** `tier` requests send
  only repository/PR numbers, fork flag, diff byte count, file count, commit
  count, changed paths, and `diff --git` / `@@ ` hunk headers. PR titles,
  bodies, comments, labels, and branch names are never sent.
- **Escalation-only guarantee:** `tier` can only elevate `tier_docs` or
  `tier_ordinary` to `tier_protected` (`classifier_escalated`); it never lowers
  `tier_protected` or overrides deterministic reasons such as `protected_path`.
- **Advisory-only severity disclosure:** When `[classifier.severity]` has
  `enabled = true` (opt-in), the engine sends up to 10 non-blocking findings
  (`OPTIONAL`, `PRE_EXISTING`, `RUNTIME_ONLY_GAP`) per review together with a
  bounded (`<= 2 KiB`) code snippet read safely through `os.OpenRoot` from the
  head snapshot (symlinks, `..`, absolute paths, and non-regular files are
  rejected; read errors send an empty snippet). Severity responses are logged
  as content-free telemetry only and never mutate verdicts or severities.

### Top-level keys (legacy shorthand)

| Key | Default | Rules |
| --- | --- | --- |
| `mode` | `""` | `""`, `"off"`, `"shadow"`, `"advise"`, or `"escalate_only"`. |
| `primary_url` | — | Mutually exclusive with `[classifier.primary].url`. Required when active. `https://` or loopback `http://`. |
| `threshold` | `0.5` (when active) | Float in `0..1` (no `NaN`/`Inf`). |
| `max_state_chars` | `16384` (when legacy `mode` active) | Positive integer; when omitted with task-scoped config, `tier` defaults to `1600` (`S3_no_prose_stat_hunks`) and `severity` defaults to `4096`. |
| `timeout_seconds` | `10` (when active) | Positive integer. |

### `[classifier.primary]` and `[classifier.failover]`

`[classifier.failover]` requires a primary backend.

| Key | Default | Rules |
| --- | --- | --- |
| `name` | `"primary"` / `"failover"` | Optional; must match the reviewer name pattern. |
| `url` | — | `https://` or loopback `http://` (no userinfo). |
| `model` | `""` | Optional; when set, sent in requests and verified against responses. |
| `api_key_env` | `""` | Environment variable name; mutually exclusive with `api_key_file`. |
| `api_key_file` | `""` | Private regular file (mutually exclusive with `api_key_env`, max `64 KiB`). |
| `health_check` | `false` | Optional `GET <health_path>` probe before classifying. |
| `health_path` | `"/health"` | Leading `/`; no query, fragment, whitespace, control bytes, or `..`. |
| `classify_path` | `"/v1/systemone"` | Leading `/`; no query, fragment, whitespace, control bytes, or `..`. |
| `max_queued` | `3` | Positive integer; health probe treats `queued >= max_queued` as busy. |
| `health_timeout_seconds` | `2` | Positive integer. |
| `cooldown_seconds` | `60` | Non-negative integer (`0` disables cooldown after transport/5xx errors). |
| `timeout_seconds` | `10` | Positive integer. |

### `[classifier.tier]` and `[classifier.severity]`

| Key | Default | Rules |
| --- | --- | --- |
| `enabled` | `tier`: follows `mode`; `severity`: `false` | Boolean. `severity.enabled = true` is required when `severity.mode` is `"shadow"` or `"advise"`. |
| `mode` | `""` (`"off"`) | `tier`: `""`, `"off"`, `"shadow"`, `"advise"`, or `"escalate_only"`. `severity`: `""`, `"off"`, `"shadow"`, or `"advise"`. |
| `threshold` | `0.5` | Float in `0..1` (no `NaN`/`Inf`). |
| `max_state_chars` | `tier`: `1600`; `severity`: `4096` | Positive integer. |

## `[state]`

| Key | Default | Rules |
| --- | --- | --- |
| `dir` | `""` | Absolute path without `..`. Created with mode `0700` when it is missing. On Unix an existing directory must have mode `0700` and belong to the current UID, or the run refuses with `LOCK_UNSAFE`. |

Without `dir`, no receipt is written. With it, a run keeps one `0600` receipt
file per exact review, so that an interrupted run is not paid for twice and is
not posted twice. A receipt holds the review result, findings included.

| Run | Receipt |
| --- | --- |
| `--post review` or `--post comment` that calls a reviewer | yes |
| `--post none` | no |
| Fork pull request | no |
| Clean refresh | no (only an empty lock file) |

- Use a directory that survives between runs. On a fresh CI runner there is no
  earlier receipt, so the directory changes nothing.
- A stored result is reused only when these are all unchanged: forge URL,
  repository, pull request, base, head, reviewer identity, post mode,
  `--reviewer`, `--focus`, `--since-head`, the earlier review, the title and body
  of the pull request, the prompt texts, the effective `[classifier]` escalation
  settings, and the sections `[reviewers]`, `[routing]`, `[policy]`, and
  `[stop_rule]`.
- A failed or interrupted review gets one more attempt. After that the run
  refuses with `RECEIPT_BLOCKED` and names the receipt file. Remove that file to
  permit a new review.
- A failure that proves that no model was called does not count as an attempt:
  the API key variable is not set, the reviewer could not be built or started, no
  network connection to the provider or its proxy could be opened, or the first
  request got HTTP `401`, `402`, `403`, or `429`. If any reviewer of the
  chain did run, or there is no such proof, the attempt counts.
- A receipt keeps at most 500 findings or 512 KiB of findings, blocking ones
  first. For a larger review the result has `findings_omitted`. The first one
  always stays: when it is too large alone, its texts are cut. The posted text
  holds at most 60,000 bytes. The findings come first, so any other text is cut
  before them. If they still do not fit, whole findings are left out, blocking
  ones last, and the text says how many are missing in total. One finding always
  stays, but the end of a very long one can be cut.
- Each run with a receipt first removes every document in the directory that
  nobody wrote for 30 days, together with its lock file. This includes
  damaged documents and the rejection streaks of the stop rule. A lock file
  without a document goes at the same age. The time is fixed.
- One document stays: a receipt in state `publication_uncertain`, because it is
  the only record of a post that may exist. You can delete it by hand when no run
  is active.
- A file that another run has locked is skipped. A file with an unsafe owner,
  mode, type, or size stays, and `prune_receipts` reports a refusal. A failed
  cleanup does not fail the review.
- After the removal, a head that was blocked (`RECEIPT_BLOCKED`) can be reviewed
  again. A head whose review is still on the forge is not: the run refuses with
  `REVIEW_EXISTS`. A removed streak starts again at zero, so the stop rule
  demotes later, never earlier.
- On Windows and other non-Unix systems the lock covers one process only. Do not
  share a state directory between processes there. Nothing is removed there,
  because a run cannot see the lock of another process. A streak that is older
  than 30 days counts as empty on every system, also while its file still exists.

## `[stop_rule]`

The stop rule limits how long `IMPORTANT` findings can block one pull request.
When `max_rejections` other heads were rejected in a row, it demotes such
findings to `OPTIONAL`. `demoted_findings` in the result names each demoted
finding. The posted review also lists them, but in a very long review this list can
be cut. When nothing else blocks, the review becomes `APPROVE`.

| Key | Default | Rules |
| --- | --- | --- |
| `enabled` | `false` | Optional boolean. `true` without `state.dir` is `CONFIG_INVALID`. |
| `max_rejections` | `0` | `1..999` when `enabled = true`. |

These are never demoted: a `BLOCKER`, an earlier finding that is `still_present`,
a finding without a path or on a path that is protected or not changed, and any
finding in `tier_protected` or in a run with `--reviewer`. Nothing is demoted when
the reviewer did not prove that it read the whole diff; `codex` and `command` never
give this proof. Only `--post review` counts and demotes. A rejection
counts after the forge confirms the posted review. A posted approval resets the
count; a clean refresh does not change it. Each reviewer identity has its own count.

The stop rule does not run for pull requests from forks, because these write no
receipt: their rejections are not counted, and no finding is demoted.

## `[triggers]`

Configure at most one webhook secret source (setting both returns
`CONFIG_INVALID`):

| Key | Rules |
| --- | --- |
| `webhook_secret_env` | Env var name matching `^[A-Z][A-Z0-9_]{0,127}$`; no inline key material. |
| `webhook_secret_file` | Absolute path without `..`; private file checks apply at runtime. |
| `skip_labels` | Optional list of up to 20 exact-match hold labels (1-50 chars, no surrounding whitespace, control chars, duplicates, or overlap with `triggers.label`). Enforced by both `poll` and `serve`: skips or cancels in-flight runs only when a listed label is applied by an authorized requester (`allowed_requesters`) other than the pull request author (author-applied, unauthorized, or ambiguous label events are ignored); `serve` fails closed with HTTP `503` on lookup errors. |
