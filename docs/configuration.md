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

## Implementation status by section

| Section | Status |
| --- | --- |
| `[forge.github]` | **Implemented (M1)** |
| `[forge.forgejo]` | Schema validated now; Forgejo adapter **planned for M4** |
| `[reviewers.<name>]` (`kind = "direct"`) | **Implemented (M1)** (`openai` and `anthropic`) |
| `[reviewers.<name>]` (`pi`, `vibe`, `claude`, `codex`, `command`) | Schema validated now; CLI adapters **planned for M2** |
| `[routing]` (`default_reviewer`) | **Implemented (M1)** |
| `[routing]` (`tier_*`) | Schema validated now; multi-tier routing **planned for M4** |
| `[policy]` (diff limits, timeouts, `allow_fork_reviews`, `fork_allowed_reviewers`) | **Implemented (M1)** |
| `[policy]` (`docs_paths`, `protected_paths`, `docs_forbidden`) | `docs_forbidden` validated at parse time; tier enforcement **planned for M4** |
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

## `[forge.forgejo]` *(adapter planned for M4)*

Schema validation runs when enabled (or when any Forgejo field is set with
`enabled` omitted):

| Key | Rules |
| --- | --- |
| `enabled` | Optional boolean. |
| `base_url` | Required. `https://` or loopback `http://`. |
| `identity` | Required. Matches `^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}(\[bot\])?$`. |
| `token_env` | Exactly one of `token_env` or `token_file`. Env var name, no inline key material. |
| `token_file` | Absolute path without `..`; private file checks apply at runtime. |

## `[reviewers.<name>]`

At least one reviewer is required. Names must match `^[a-z0-9][a-z0-9_-]{0,63}$`
and be unique case-insensitively.

### `kind = "direct"` *(implemented in M1)*

| Key | Default | Rules |
| --- | --- | --- |
| `kind` | required | `"direct"`. |
| `api_family` | required | `"openai"` or `"anthropic"`. |
| `base_url` | required | `https://` or loopback `http://`. Trailing `/`, `/v1`, `/chat/completions`, or `/messages` are normalized. |
| `model` | required | Non-empty model identifier. |
| `api_key_env` | required | Env var name matching `^[A-Z][A-Z0-9_]{0,127}$`. |
| `max_turns` | `20` | Integer in `1..100`. |

`binary` is rejected for `kind = "direct"`.

### `kind = "pi" | "vibe" | "claude" | "codex" | "command"` *(planned for M2)*

Validated statically now, rejected by `review-guard review` in M1:

| Key | Rules |
| --- | --- |
| `binary` | Required for `command`; optional for others. Absolute path without `..` or bare binary name (`^[A-Za-z0-9][A-Za-z0-9._-]*$`); no whitespace, NUL, or shell metacharacters. |
| `args` | Optional string slice; no NUL bytes. |

## `[routing]`

Every non-empty reviewer name referenced in `[routing]` must exist in
`[reviewers]`.

| Key | Status |
| --- | --- |
| `default_reviewer` | **Implemented (M1)** — used by `review-guard review` when `--reviewer` is omitted. |
| `tier_docs` | Validated now; tier routing **planned for M4**. |
| `tier_ordinary` | Validated now; tier routing **planned for M4**. |
| `tier_protected_stage1` | Validated now; tier routing **planned for M4**. |
| `tier_protected_stage2` | Validated now; tier routing **planned for M4**. |

## `[policy]`

| Key | Default | Constraints |
| --- | --- | --- |
| `max_diff_bytes` | `2097152` (`2 MiB`) | Positive integer. Enforced by `verify` and `review`. |
| `ordinary_max_diff_bytes` | `min(524288, max_diff_bytes)` | Positive integer, `<= max_diff_bytes`. |
| `budget_seconds` | `600` | Positive integer (`>= 2` when `fallback_margin_seconds` is omitted). |
| `step_timeout_seconds` | `min(300, budget_seconds)` | Positive integer, `<= budget_seconds`. |
| `fallback_margin_seconds` | `min(60, budget_seconds - 1)` | Positive integer, `< budget_seconds`. |
| `timeout_seconds` | `300` | Positive integer. Wired into `review` reviewer timeout. |
| `first_progress_timeout_seconds` | `min(60, timeout_seconds)` | Positive integer, `<= timeout_seconds`. |
| `idle_timeout_seconds` | `min(120, timeout_seconds)` | Positive integer, `<= timeout_seconds`. |
| `allow_fork_reviews` | `false` | When `false`, fork PRs fail closed with `FORK_HEAD`. |
| `fork_allowed_reviewers` | `[]` | Every entry must exist in `[reviewers]`. Even when `allow_fork_reviews = true`, fork PRs fail closed with `FORK_REVIEWER_REFUSED` if this list is empty or does not include the active reviewer. |
| `docs_paths` | `[]` | Path globs *(multi-tier routing planned for M4)*. |
| `protected_paths` | `[]` | Path globs *(multi-tier routing planned for M4)*. |
| `docs_forbidden` | `[]` | Every entry must exist in `[reviewers]`. Parse fails with `CONFIG_INVALID` if the effective docs reviewer (`routing.tier_docs`, or `routing.default_reviewer` when `tier_docs` is empty) appears in this list. |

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
