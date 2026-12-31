# Quick start

This guide walks a fresh user from building `review-guard` to running a dry-run
and posted exact-head GitHub pull request review using the implemented M1 CLI
and built-in `direct` reviewer.

> **Status:** Nothing is released until a tagged release says so. Tiered
> routing (M2.1), external CLI reviewer adapters with optional Linux `bwrap`
> sandboxing (M2.2), the stdio MCP server/PyPI wheels (M2.3), the composite
> GitHub Action, the `poll` and `serve` commands (M3), review receipts and the
> stop rule (M4.2), and the evaluation runner `eval` (M4.4) are implemented on
> `main`. The Forgejo adapter exists as a package (M4.1), but no command
> contacts Forgejo yet. External classifiers and local `pre-review` (M4.3) are planned.

## Prerequisites

- Go 1.27.5+ (to build from source)
- `git` on `PATH` (used for clean-refresh DAG proofs and checked by `doctor`)
- A GitHub repository where you can install a GitHub App whose identity differs
  from the pull request author
- An API key for an OpenAI-compatible or Anthropic Messages endpoint

## 1. Build or install

To build from source today:

```sh
go build ./cmd/review-guard
```

Once a tagged release is published, you can also install via:

```sh
go install github.com/mikomiel/review-guard/cmd/review-guard@latest
```

## 2. Generate a GitHub App manifest

Generate a least-privilege manifest JSON and setup instructions:

```sh
./review-guard init-app \
  --name my-reviewer \
  --url https://example.test/my-reviewer
```

Use `--format manifest` to emit only the raw GitHub App Manifest JSON object:

```sh
./review-guard init-app \
  --name my-reviewer \
  --url https://example.test/my-reviewer \
  --format manifest
```

Webhooks stay disabled by default (`active: false`, `default_events: []`). Pass
`--webhook-url https://example.test/webhook` only if you want webhook events
enabled in the manifest. See [GitHub App setup](github-app-setup.md) for the
full permission breakdown and URL rules.

## 3. Create the GitHub App and store its private key

1. Register the App on GitHub using the generated manifest.
2. Confirm default permissions stay least-privilege: `contents: read`,
   `pull_requests: write`, `issues: write`, `metadata: read`, and
   `checks: read`.
3. Install the App only on the target repositories (for example
   `example-org/example-repo`).
4. Note the App ID, installation ID, and bot login (`<app-slug>[bot]`, for
   example `my-reviewer[bot]`).
5. Generate an RSA private key (PKCS#1 or PKCS#8, at least 2048 bits) and
   store it **outside** any repository:
   - **File (recommended on Unix):** save with `0600` permissions owned by your
     user, and set `private_key_file` to its absolute path.
   - **Environment variable:** export the PEM contents in a variable such as
     `GITHUB_APP_PRIVATE_KEY`, and set `private_key_env`.
   - **Command:** configure `private_key_cmd` as an argv array (no shell).

Never embed private keys or API tokens inline in `review-guard.toml`.

## 4. Generate and edit the configuration

Write a starter TOML config (refuses to overwrite an existing file unless
`--force` is passed):

```sh
./review-guard config init --output review-guard.toml
```

Use `--tiered` to generate the multi-reviewer example, or `--output -` to print
to `stdout`. Edit `review-guard.toml` with your `app_id`, `installation_id`,
`identity`, key source (`private_key_file`, `private_key_env`, or
`private_key_cmd`), and `[reviewers.primary]` settings (`api_family`,
`base_url`, `model`, `api_key_env`).

Export the reviewer API key referenced by `api_key_env` (never paste the key
into the file):

```sh
export OPENAI_API_KEY="<your-key>"
```

See [Configuration reference](configuration.md) for every field and default.

## 5. Run `doctor --probe`

Validate the TOML schema, private key file permissions, local `git`, App
identity, downscoped token minting (both review and issue-comment write
permissions), and API rate-limit headroom:

```sh
./review-guard doctor --config review-guard.toml --probe
```

On success (`exit 0`), `stdout` contains JSON with `"ok": true`,
`"config_valid": true`, `"git_available": true`, boolean-only
`"api_key_env_set"` entries under `"reviewers"`, and `"probe"` metadata
(`identity`, `permissions`, `core_rate`, `graphql_rate`). No secrets are ever
printed.

## 6. Verify the target pull request

Confirm App identity, pull request SHAs, non-self-author separation
(`IDENTITY_IS_AUTHOR`), and the SHA-addressed compare diff:

```sh
./review-guard verify \
  --config review-guard.toml \
  --repository example-org/example-repo \
  --pull-request 42
```

You can pin exact expected SHAs with `--expected-base <sha>` and
`--expected-head <sha>` (full 40- or 64-character hex SHAs).

## 7. Run a dry-run review (`--post none`)

`--post` defaults to `none`, which runs the full verification, snapshot,
confined tool loop, and verdict validation without posting anything to GitHub:

```sh
./review-guard review \
  --config review-guard.toml \
  --repository example-org/example-repo \
  --pull-request 42 \
  --post none
```

## 8. Run a posted review (`--post review`)

To submit a SHA-anchored GitHub pull request review with canonical markers and
a trailing `Reviewed-Head: <head>` line:

```sh
./review-guard review \
  --config review-guard.toml \
  --repository example-org/example-repo \
  --pull-request 42 \
  --post review
```

Other supported flags on `review`:

- `--post comment` — post a framed conversation comment instead of a review.
- `--reviewer NAME` — select a configured `direct` reviewer (defaults to
  `routing.default_reviewer`).
- `--since-head SHA` — supply a prior reviewed head SHA for the interdiff.
- `--focus TEXT` — narrow focus note (at most 2,000 bytes; disables the
  zero-LLM clean-refresh shortcut).
- `--no-clean-refresh` — disable the zero-LLM clean-refresh shortcut.

## 9. Inspect outputs and exit codes

- **`stdout`:** one deterministic JSON line (`"schema": "review-guard.v1"`),
  emitted on both success and `executeReview`/`executeVerify` refusals. Fields
  include `ok`, `refusal_code`, `refusal_detail`, `base`, `head`, `author`,
  `reviewer_identity`, `interdiff_status`, `diff_sha256`, `diff_bytes`,
  `changed_paths`, `verdict`, `usage`, `posted`, and `seconds`.
- **`stderr`:** diagnostics on error, plus content-free JSON telemetry lines
  during `review` with `"event": "review_step"`, `step`, `status`
  (`ok`, `refusal`, `skipped`, or `error`), `duration_ms`, `repository`,
  `pull_request`, and optional `refusal_code`. Diffs, PR titles/bodies, review
  text, keys, and tokens are never logged.

| Exit code | Meaning |
| --- | --- |
| `0` | Success. |
| `1` | Unexpected error (for example I/O failure or context canceled before command start). |
| `2` | Deterministic refusal (invalid flags, config error, `IDENTITY_IS_AUTHOR`, `REVIEW_EXISTS`, `HEAD_MOVED`, `VERDICT_INCOMPLETE`, `CANCELLED` during command execution, missing `git` in `doctor`, etc.). |

See the [CLI reference](cli.md) for all flags and refusal codes.
