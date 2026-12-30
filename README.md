# review-guard

`review-guard` is a single Apache-2.0 Go 1.27.5 binary for confined, exact-head
code review evidence across GitHub, Forgejo, and local worktrees. It is designed
to run as a CLI, stdio MCP server, GitHub Action, poller, and webhook server,
completing the AI SDLC triad alongside `mikomiel/pr-guard` and
`mikomiel/merge-guard`.

> **Status:** Under active development. Nothing is released until a tagged
> release says so. Only the bootstrap CLI (`--version`, `version`, and
> `--help`) is implemented at this stage.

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

Print version metadata as single-line JSON on `stdout`:

```sh
review-guard --version
```

Print CLI usage:

```sh
review-guard --help
```

## Security boundaries

- **Evidence only:** `review-guard` produces review evidence and never merges
  pull requests or edits existing reviews.
- **No self-approval:** refuses to approve a pull request authored by its own
  reviewer identity.
- **Downscoped tokens:** GitHub App installation tokens are capped at
  `contents: read`.
- **Snapshot confinement:** repository snapshots are accessed through pure-Go
  `os.Root` read-only confinement.
- **No inline secrets:** credentials are loaded from environment variables,
  `0600` files, or configured commands—never inline in config, logs, or output.

## Policies and links

- [Contributing](CONTRIBUTING.md) — local checks, review and merge policy, and release flow.
- [Security](SECURITY.md) — private vulnerability reporting and trust boundaries.
- [Code of conduct](CODE_OF_CONDUCT.md) — participation standards.
- [License](LICENSE) — Apache-2.0.
- [GitHub Issues](https://github.com/mikomiel/review-guard/issues) — bug reports and feature requests.
