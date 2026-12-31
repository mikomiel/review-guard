# Security

Only the latest release and the `main` branch receive security fixes. Report
vulnerabilities in `review-guard` or its repository automation through
[private vulnerability reporting](https://github.com/mikomiel/review-guard/security/advisories/new).
Do not open a public issue or pull request for security reports. Include the
version or commit SHA, impact, and a minimal reproduction using synthetic data.
Never send live credentials, private host names, or unsanitized logs.

## Trust boundaries

- **Evidence-only / no merge authority:** `review-guard` produces structured
  review evidence and does not merge pull requests, alter branch protection, or
  edit existing reviews.
- **Non-self-approval:** the reviewer identity is verified against the pull
  request author and fails closed with `IDENTITY_IS_AUTHOR` when they match.
- **Downscoped installation tokens:** GitHub App installation tokens are
  checked and rejected with `APP_TOKEN_OVERSCOPED` if they carry any permission
  that the step did not request. `contents` is always `read`. The review token
  also has `pull_requests: write`, and the token that posts an issue comment has
  `issues: write`.
- **Snapshot confinement:** the built-in `direct` reviewer inspects repository
  snapshots through pure-Go `os.Root` read-only confinement on all platforms,
  preventing path traversal, symlink escapes, and out-of-tree writes.
- **CLI adapter containment:** external subprocess adapters (`pi`, `vibe`,
  `claude`, `codex`, `command`) run outside `os.Root`. By default they run with
  a minimal allowlisted environment, read-only tool flags, discarded stderr,
  bounded output, and Unix `Setpgid` process-group reaping so child processes
  cannot outlive their run. Set `sandbox = "bwrap"` on Linux for OS-level
  read-only snapshot confinement via Bubblewrap. `fork_allowed_reviewers`
  enforces `kind = "direct"` or `sandbox = "bwrap"`, refusing unconfined CLI
  reviewers fail-closed at config load and routing time.
- **Secret handling:** secrets are read only from environment variables, `0600`
  files, or configured commands. Never pass secrets inline in configuration,
  CLI arguments, logs, or structured output.
- **Synthetic reports:** use synthetic repositories (such as
  `example-org/example-repo`), domains (such as `example.test`), and
  fabricated payloads in all issues, pull requests, and tests.
