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
The name must match `^[a-z0-9][a-z0-9._-]{0,63}$`, because results show it.

The file must be a regular file (not a symlink) of at most 64 KiB, without
unknown keys, keys that differ only in case, or fence markers. On Unix it must
not be group- or world-writable and must belong to the current user or root.
Every refusal is `CONFIG_INVALID` and happens at start, before any forge or
model call. `verify` runs no reviewer and does not read the file. The path comes
only from your configuration, never from the pull request or its snapshot.

You cannot configure the security notice, the untrusted-data fences, the output
format, the verdict consistency rules, or the snapshot confinement.

## Implementation status by section

| Section | Status |
| --- | --- |
| `[forge.github]` | **Implemented (M1)** |
| `[forge.forgejo]` | Adapter package **implemented (M4.1)**; CLI wiring pending |
| `[reviewers.<name>]` (`kind = "direct"`) | **Implemented (M1)** (`openai` and `anthropic`; `effort` and `max_tokens` added in **M2.1**) |
| `[reviewers.<name>]` (`pi`, `vibe`, `claude`, `codex`, `command`) | **Implemented (M2.2)** (external CLI adapters with optional Linux `bwrap` sandbox) |
| `[routing]` (`default_reviewer`, `tier_*`, `tier_*_chain`) | **Implemented (M2.1)** (single keys and ordered fallback chains, mutually exclusive) |
| `[policy]` (diff/file limits, budgets, watchdogs, `docs_paths`, `protected_paths`, `docs_forbidden`, `stage1_rejection`, `allow_fork_reviews`, `fork_allowed_reviewers`, `fork_review_repositories`) | **Implemented (M2.1)** |
| `[classifier]` | Schema validated now; escalation classifier **planned for M4** |
| `[stop_rule]` | Schema validated now; stop-rule enforcement **planned for M4** |
| `[triggers]` | Schema validated now; webhook/poller listeners **planned for M3** |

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

## `[forge.forgejo]` *(adapter package implemented in M4.1; CLI wiring pending)*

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
| `api_key_env` | required | Env var name matching `^[A-Z][A-Z0-9_]{0,127}$`. |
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
| `api_key_env` | `""` | Optional env var name passed through the minimal allowlisted environment and scrubbed from outputs and error details. |
| `sandbox` | `""` (`"none"`) | Optional: `""`, `"none"`, or `"bwrap"` (rejected on `kind = "direct"`). `"bwrap"` requires Linux Bubblewrap on `PATH` and fails closed with `REVIEWER_UNAVAILABLE` otherwise. |
| `max_turns` | `0` | Optional integer in `0..100` (`0` uses backend default). Forwarded via `--max-turns` to `claude` and `vibe`; ignored by other CLI adapters. |
| `max_tokens` | `0` | Applies to `kind = "direct"` only. |

`kind = "vibe"` is written for the stream format of Mistral Vibe 3.2.10. Each
run gets a private `VIBE_HOME`, so your own `config.toml` and login are not used.
Set `api_key_env` (normally `MISTRAL_API_KEY`) and use a built-in model alias.
[WHY-012](decisions/WHY-WE-DO-IT.md#why-012-vibe-gets-one-read-tool-and-a-private-configuration)
gives the reasons.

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

## `[classifier]` *(planned for M4)*

| Key | Default | Rules |
| --- | --- | --- |
| `mode` | `""` | `""`, `"off"`, `"shadow"`, or `"escalate_only"`. |
| `primary_url` | — | Required when `shadow`/`escalate_only`. `https://` or loopback `http://`. |
| `threshold` | `0.5` (when active) | Float in `0..1` (no `NaN`/`Inf`). |
| `max_state_chars` | `16384` (when active) | Positive integer. |
| `timeout_seconds` | `10` (when active) | Positive integer. |

## `[stop_rule]` *(planned for M4)*

| Key | Default | Rules |
| --- | --- | --- |
| `enabled` | `false` | Optional boolean. |
| `max_rejections` | `0` | Must be `>= 1` when `enabled = true`. |

## `[triggers]` *(planned for M3)*

Configure at most one webhook secret source (setting both returns
`CONFIG_INVALID`):

| Key | Rules |
| --- | --- |
| `webhook_secret_env` | Env var name matching `^[A-Z][A-Z0-9_]{0,127}$`; no inline key material. |
| `webhook_secret_file` | Absolute path without `..`; private file checks apply at runtime. |
