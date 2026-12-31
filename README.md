# review-guard

`review-guard` is a single Apache-2.0 Go 1.27.5 binary for confined, exact-head
code review evidence. It produces structured review verdicts and framed GitHub
reviews without merge authority, completing the AI SDLC triad alongside
`mikomiel/pr-guard` and `mikomiel/merge-guard`.

> **Status:** GitHub CLI (`init-app`, `config init`, `doctor`, `verify`,
> `review`), `direct` and CLI reviewer adapters, tiered routing, review
> receipts and the stop rule, MCP server, poller, webhook server, GitHub Action,
> and the evaluation runner are implemented on `main`. The Forgejo adapter
> exists as a package, but no command contacts Forgejo yet. The classifier is planned.
> Nothing is released until a tagged release says so.

## Install

Once a tagged release is published, install with Go 1.27.5+:

```sh
go install github.com/mikomiel/review-guard/cmd/review-guard@latest
```

To build from source today:

```sh
go build ./cmd/review-guard
```

## Quickstart

Generate a least-privilege GitHub App manifest and a starter configuration:

```sh
./review-guard init-app --name my-reviewer --url https://example.test/my-reviewer
./review-guard config init --output review-guard.toml
```

After creating the GitHub App, storing its private key in a `0600` file (or
environment variable), editing `review-guard.toml`, and exporting your reviewer
API key variable, run health checks, verify the pull request, and run a review:

```sh
./review-guard doctor --config review-guard.toml --probe
./review-guard verify --config review-guard.toml --repository example-org/example-repo --pull-request 42
./review-guard review --config review-guard.toml --repository example-org/example-repo --pull-request 42 --post none
./review-guard review --config review-guard.toml --repository example-org/example-repo --pull-request 42 --post review
```

See the [Quick start](docs/quick-start.md) for the complete walkthrough.

## Security boundaries

- **Evidence only:** produces structured review evidence and never merges pull
  requests or edits existing reviews.
- **No self-approval:** refuses pull requests authored by the reviewer App
  identity with `IDENTITY_IS_AUTHOR` (both in `verify` and before/after
  locking in `review`).
- **Route-specific downscoped tokens:** GitHub App installation tokens are
  limited to the permissions of the step, with `contents` always `read`. They are
  validated before sending and after receiving, and discarded uncached on
  `APP_TOKEN_OVERSCOPED`. The review token also has `pull_requests: write`, and the
  token that posts a comment has `issues: write`.
- **Snapshot confinement:** built-in `direct` enforces pure-Go `os.Root`
  read-only access on all platforms, rejecting symlinks, path traversal, and
  `.git` variants. External CLI adapters (`pi`, `vibe`, `claude`, `codex`,
  `command`) run outside `os.Root` with minimal allowlisted env, read-only tool
  flags, discarded stderr, bounded output, and Unix `Setpgid` process-group
  reaping by default, plus optional Linux Bubblewrap (`sandbox = "bwrap"`) for
  OS-level read-only snapshot confinement.
- **Fail-closed fork policy:** fork pull requests are refused by default
  (`FORK_HEAD`); enabling `allow_fork_reviews` still refuses unless the active
  reviewer is explicitly listed in `fork_allowed_reviewers`
  (`FORK_REVIEWER_REFUSED`). `fork_allowed_reviewers` enforces `kind = "direct"`
  or `sandbox = "bwrap"`, refusing unconfined CLI reviewers fail-closed at config
  load and routing time.
- **No inline secrets & content-free telemetry:** credentials load only from
  `0600` files, environment variables, or commands. `stderr` emits content-free
  `review_step` JSON events without diffs, PR text, verdicts, keys, or tokens.

## Documentation

- [Quick start](docs/quick-start.md) — fresh-user flow from build to first exact-head review.
- [GitHub App setup](docs/github-app-setup.md) — least-privilege manifest, tokens, keys, and `--probe`.
- [Configuration reference](docs/configuration.md) — strict TOML schema, defaults, and planned sections.
- [Self-hosting](docs/self-hosting.md) — webhook server (`serve`), poller (`poll`), Compose, and systemd.
- [CLI reference](docs/cli.md) — commands, flags, exit codes, JSON schema, and refusal codes.
- [Evaluation](docs/evals.md) - test reviewers, models, and stages on your own cases.
- [Your own test set](docs/eval-test-set.md) - collect, prove, freeze, and compare cases from your code.
- [Architecture](docs/architecture.md) — 10-step exact-head lifecycle, confinement, framing, and locking.
- [Why we do it](docs/decisions/WHY-WE-DO-IT.md) and [why we won't do it](docs/decisions/WHY-WE-WONT-DO-IT.md) — design decisions, rejected ideas, and the evidence for both.
- [Releases](docs/releases.md) — release channels, checksums, provenance attestations, and roadmap.

## Policies and links

- [Contributing](CONTRIBUTING.md) — local checks, review and merge policy, and release flow.
- [Security](SECURITY.md) — private vulnerability reporting and trust boundaries.
- [Code of conduct](CODE_OF_CONDUCT.md) — participation standards.
- [License](LICENSE) — Apache-2.0.
- [GitHub Issues](https://github.com/mikomiel/review-guard/issues) — bug reports and feature requests.
