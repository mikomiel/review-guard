# GitHub Actions Integration

`review-guard` provides both a composite GitHub Action (`action.yml`) and a
reusable workflow (`.github/workflows/reusable-review.yml`) for running exact-head
pull request reviews in CI without granting merge authority.

> **Status:** Nothing is released until a tagged release says so. Pin both the
> action/workflow commit SHA and the `version` input to a published release once
> tagged.

## Security model

- **Safe triggers only:** run `review-guard` from a `workflow_run` job triggered
  by a zero-permission `pull_request` relay workflow (see
  [`examples/github-action-review.yml`](../examples/github-action-review.yml)).
  When `workflow_run.pull_requests` is empty (such as some fork PR relays), the
  example skips cleanly rather than guessing from commit history; operators
  reviewing forks should pass a verified originating PR number via a trusted
  relay artifact or invoke `review-guard review` with independently verified PR
  coordinates. **Never** use `pull_request_target`
  to check out untrusted fork code under App or LLM secrets.
- **Trusted config checkout:** `.github/workflows/reusable-review.yml` checks
  out only the caller repository's default branch to read `config`. Pull request
  code is never checked out into the runner workspace; `review-guard` downloads
  the head tarball via API into an isolated read-only snapshot directory.
- **Mandatory integrity checks:** `action.yml` downloads the platform release
  archive over HTTPS (`--proto '=https' --tlsv1.2`) and **always** verifies both:
  1. An exact single `SHA256SUMS` entry (`sha256sum --check --strict` or
     `shasum -a 256 --check --strict`).
  2. GitHub artifact provenance via
     `gh attestation verify <archive> --repo mikomiel/review-guard --source-ref refs/tags/v<VERSION>`.
  There is no input to disable either check.
- **No shell interpolation:** every action input is bound via `env:` and
  validated strictly before invoking `review-guard` with an argv array (never
  `eval` or `sh -c`).
- **Masked secrets:** pass `github-app-private-key` and `reviewer-api-key`
  through GitHub Actions secrets. `reviewer-api-key-env` rejects reserved
  names and prefixes (`PATH`, `HOME`, `TMPDIR`, `TEMP`, `TMP`, `HTTP_PROXY`,
  `HTTPS_PROXY`, `NO_PROXY`, `ALL_PROXY`, `SSL_CERT_FILE`, `SSL_CERT_DIR`,
  `PYTHON*`, `LD_*`, `DYLD_*`, `GIT_*`, `GITHUB_*`, `RUNNER_*`, `ACTIONS_*`,
  `BASH_*`, `IFS`, `ENV`, `SHELL`).
- **Minimal permissions:** `.github/workflows/reusable-review.yml` sets
  `permissions: {}` at top level and grants only `contents: read` and
  `pull-requests: read` to the `review` job.

## Pairing with `merge-guard`

`review-guard` and `merge-guard` have strictly separate responsibilities:

1. `review-guard` runs as a dedicated GitHub App (for example
   `my-reviewer[bot]`) that never matches the PR author (`IDENTITY_IS_AUTHOR`),
   producing a framed review with `<!-- review-guard:<head> -->`,
   `<!-- review-guard-base:<base> -->`, and a trailing `Reviewed-Head: <head>`.
2. `merge-guard` evaluates required checks, exact-head approval from the
   configured reviewer App ID, and merge eligibility, and owns the merge action.

Configure your repository's `review-guard.toml` on the default branch (see
[Configuration reference](configuration.md)) with `allow_fork_reviews = false`
unless you explicitly restrict `fork_allowed_reviewers` to built-in `direct`
reviewers (optional Linux `sandbox = "bwrap"` CLI reviewers are introduced in
M2.2).

## Inputs (`action.yml` and `reusable-review.yml`)

| Input | Required | Default | Description |
| --- | --- | --- | --- |
| `version` | yes | — | Released `MAJOR.MINOR.PATCH` version (no leading `v`). |
| `config` | yes | — | Path to `review-guard.toml` on the trusted default branch. |
| `repository` | yes | — | Target repository in `OWNER/NAME` form. |
| `pull-request` | yes | — | Positive integer pull request number. |
| `post` | no | `"none"` | `"none"` (dry run), `"comment"`, or `"review"`. |
| `reviewer` | no | `""` | Optional configured reviewer name override. |
| `expected-base` | no | `""` | Optional 40-character hex base commit SHA. |
| `expected-head` | no | `""` | Optional 40-character hex head commit SHA. |
| `since-head` | no | `""` | Optional prior reviewed 40-character hex head SHA. |
| `focus` | no | `""` | Optional narrow focus note (at most 2,000 bytes). |
| `no-clean-refresh` | no | `"false"` | `"true"` disables zero-LLM clean-refresh approval. |
| `allow-existing-review` | no | `"false"` | Opt-in idempotency for same-head relays: when `"true"` and `review-guard` exits `2` with `ok: false` and `refusal_code: "REVIEW_EXISTS"`, the step exits `0` while keeping `exit-code=2`, `ok=false`, and `refusal-code=REVIEW_EXISTS` in outputs. Every other refusal or exit `1` still fails. |
| `reviewer-api-key-env` | no | `""` | Env var name matching `api_key_env` in config (default `REVIEWER_API_KEY`). |

Secrets (passed via `secrets:` to `reusable-review.yml` or masked `with:` inputs
to `action.yml`):

- `github-app-private-key`: exported as `GITHUB_APP_PRIVATE_KEY` when set.
- `reviewer-api-key`: exported as `reviewer-api-key-env` (or `REVIEWER_API_KEY`) when set.

## Outputs and exit codes

| Output | Description |
| --- | --- |
| `result` | Deterministic `review-guard.v1` JSON object from `review-guard review` (captured into this output rather than printed raw to workflow logs). |
| `exit-code` | Process exit code (`0`, `1`, or `2`). |
| `ok` | `"true"` on success, `"false"` on refusal or error. |
| `refusal-code` | Closed `RefusalCode` when `ok` is `"false"`. |
| `verdict` | Verdict decision (`APPROVE`, `REQUEST_CHANGES`, `REVIEW_INCOMPLETE`) when present. |

The action preserves the exact exit code returned by `review-guard review`
(`0` success, `1` unexpected error, `2` structured refusal or invalid input),
except when `allow-existing-review` is enabled and `review-guard` returned
`REVIEW_EXISTS` (exit `2`, `ok: false`, `refusal_code: "REVIEW_EXISTS"`), in
which case the action step exits `0` while still exposing `exit-code=2`,
`ok=false`, and `refusal-code=REVIEW_EXISTS`.

## Supported runner platforms

| Runner OS | Runner Arch | Archive |
| --- | --- | --- |
| `Linux` | `X64` | `review-guard_<VERSION>_linux_amd64.tar.gz` |
| `Linux` | `ARM64` | `review-guard_<VERSION>_linux_arm64.tar.gz` |
| `macOS` | `X64` | `review-guard_<VERSION>_darwin_amd64.tar.gz` |
| `macOS` | `ARM64` | `review-guard_<VERSION>_darwin_arm64.tar.gz` |
| `Windows` | `X64` | `review-guard_<VERSION>_windows_amd64.tar.gz` |
