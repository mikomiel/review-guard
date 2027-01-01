# MCP Client Setup

`review-guard` exposes a stdio Model Context Protocol (MCP) server via:

```sh
review-guard mcp --config /path/to/review-guard.toml
```

Diagnostic `slog` telemetry is written strictly to `stderr`; `stdout` carries
only MCP protocol frames. See [Configuration reference](configuration.md) for
strict TOML rules and [CLI reference](cli.md) for refusal codes.

## Install

Choose one installation method:

1. **PyPI wheel (once tagged):**

   ```sh
   uv tool install review-guard
   ```

2. **GitHub Release archive (once tagged):** download the archive for your OS
   and architecture, verify `SHA256SUMS` and `gh attestation verify`, and
   extract `review-guard` onto `PATH`. See [Releases](releases.md).

3. **Go install / source build:**

   ```sh
   go install github.com/mikomiel/review-guard/cmd/review-guard@latest
   # or from a checkout:
   go build ./cmd/review-guard
   ```

## Prerequisites

- A validated `review-guard.toml` configured with a least-privilege GitHub App
  (for example `my-reviewer[bot]`) and at least one configured reviewer.
- Private keys and API keys supplied only via `0600` files, environment
  variables, or `private_key_cmd`—never embedded in client JSON/TOML files.
- `git` on `PATH` for clean-refresh DAG proofs.

## Client configurations

Ready-to-copy synthetic templates live under [`examples/mcp/`](../examples/mcp/).
Replace `/path/to/review-guard.toml` and environment variable names with your
own deployment settings.

### Claude Code

Copy [`examples/mcp/claude-code.json`](../examples/mcp/claude-code.json) into
`.mcp.json`, or run:

```sh
claude mcp add review-guard -- review-guard mcp --config /path/to/review-guard.toml
```

### Claude Desktop

Merge [`examples/mcp/claude-desktop.json`](../examples/mcp/claude-desktop.json)
into your Claude Desktop configuration file (`claude_desktop_config.json`),
passing secrets only through environment references.

### Cursor

Copy [`examples/mcp/cursor.json`](../examples/mcp/cursor.json) into
`.cursor/mcp.json` (project) or `~/.cursor/mcp.json` (global).

### VS Code

Copy [`examples/mcp/vscode.json`](../examples/mcp/vscode.json) into
`.vscode/mcp.json`. It uses `${input:...}` secret prompts so no API keys or
private keys are written to disk in the workspace.

### Codex CLI

Merge [`examples/mcp/codex.toml`](../examples/mcp/codex.toml) into
`~/.codex/config.toml`.

### OpenCode

Merge [`examples/mcp/opencode.json`](../examples/mcp/opencode.json) into
`opencode.json`.

## Available MCP tools

| Tool | Read-only | Notes |
| --- | --- | --- |
| `verify_pr` | Yes | Verifies App identity, `IDENTITY_IS_AUTHOR`, optional SHAs, and compare diff. |
| `review_status` | Yes | Summarizes base/head SHAs, own reviews/markers, open change requests, and external vetoes. |
| `review_pr` | When `post = "none"` | Runs exact-head review; `post` defaults to `"none"`, accepts `"comment"` or `"review"`. |
| `pre_review` | Yes (no forge) | Inspects and reviews a local Git worktree inside configured `pre_review.allowed_roots`; never contacts a forge and never skips PR review stages. |

## Agent skill, prompts, and outcome metadata

The MCP server embeds [`skills/review-guard/SKILL.md`](../skills/review-guard/SKILL.md)
as the read-only resource `skill://review-guard/SKILL.md` (`text/markdown`) and
exposes the prompts `review_pull_request` and `check_review_status`.

Every tool response includes `_meta["io.github.mikomiel/review-guard-outcome"]`
with one of the closed outcome values: `ok`, `invalid_request`, `refused`,
`canceled`, or `uncertain`. On `PUBLICATION_UNCERTAIN` (or an unexpected panic)
after a write request, call `review_status` before retrying `review_pr`.
