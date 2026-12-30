# GitHub App setup

`review-guard` authenticates to GitHub as a GitHub App using a pure-Go RS256
JWT signed locally (PKCS#1 or PKCS#8 RSA key, at least 2048 bits;
`iat = now - 60s`, `exp = now + 540s`) and mints short-lived, route-specific
downscoped installation tokens. No third-party GitHub or JWT SDK is used.

## Generating the App Manifest

Use `review-guard init-app` to produce a least-privilege GitHub App Manifest:

```sh
./review-guard init-app \
  --name my-reviewer \
  --url https://example.test/my-reviewer \
  --format manifest
```

Manifest defaults (`internal/initapp/manifest.go`):

| Field | Default | Validation |
| --- | --- | --- |
| `name` | `"review-guard"` | 1–34 printable UTF-8 runes, no surrounding whitespace or control characters. |
| `url` | `"https://example.test/review-guard"` | `https://` only, no userinfo, fragment, whitespace, or control characters. |
| `public` | `false` | Set with `--public`. |
| `redirect_url` | omitted | Optional. `https://` or loopback `http://` (`127.0.0.1`, `localhost`, `::1`), no userinfo or fragment. |
| `hook_attributes` | `{"url":"","active":false}` | Disabled by default. Setting `--webhook-url` requires `https://` (no userinfo or fragment), sets `active: true`, and subscribes to `pull_request` and `issue_comment`. |
| `default_events` | `[]` | Empty when webhooks are disabled; `["pull_request", "issue_comment"]` when `--webhook-url` is set. |

### Least-privilege App permissions

| Permission | Level | Why it is requested |
| --- | --- | --- |
| `contents` | `read` | Fetch SHA-addressed compare diffs, tarballs, and blobless bare history for clean-refresh proofs. Never `write`. |
| `pull_requests` | `write` | Read pull request metadata/reviews/inline comments and post SHA-anchored reviews. |
| `issues` | `write` | Read conversation comments (duplicate and clean-refresh checks) and post `--post comment` replies. |
| `metadata` | `read` | Required by GitHub for repository-scoped installation tokens. |
| `checks` | `read` | Supports read-only CI status inspection (`CIReadTokenPermissions`). |

## Route-specific downscoped installation tokens

`review-guard` does not mint a single broad installation token. Each token is
cached separately by `(app_id, installation_id, sorted permissions)` with a
300-second reuse margin and requests only the permissions needed for the route:

| Route / helper | Requested permissions | Used for |
| --- | --- | --- |
| `ReviewTokenPermissions()` | `contents: read`, `metadata: read`, `pull_requests: write` | PR metadata, reviews, inline review comments, compare diff, tarball download, GraphQL review evidence, `PostReview`, and `/rate_limit` during `Probe`. |
| `IssueCommentReadPermissions()` | `contents: read`, `issues: read`, `metadata: read` | `ListIssueComments`. |
| `IssueCommentWritePermissions()` | `contents: read`, `issues: write`, `metadata: read` | `PostComment` (also validated by `doctor --probe`). |
| `CIReadTokenPermissions()` | `checks: read`, `contents: read`, `metadata: read`, `pull_requests: read` | Read-only CI status inspection helper. |
| `GitFetchOptions()` | `contents: read`, `metadata: read` | Authenticated blobless `git fetch` via HTTP Basic `x-access-token`. |

Every token request enforces two hard guardrails:

1. **Pre-send check:** refuses with `APP_TOKEN_OVERSCOPED` if `contents` is
   missing or not exactly `"read"`, or if any permission key/level is invalid.
2. **Post-receive check:** inspects the permissions returned by GitHub. Any
   unrequested permission, unknown level, level exceeding the request
   (`read < write < admin`), or omitted permissions block fails closed with
   `APP_TOKEN_OVERSCOPED` and discards the token uncached. Omitted or
   under-scoped requested permissions fail closed with `APP_PERMISSION_MISSING`.

The `GET /app` response is fetched once per client (mutex-guarded), verifies
that `id` (when present) matches `app_id` and `<slug>[bot]` matches `identity`
(else `APP_IDENTITY_MISMATCH`), and caches the App permission map.

## Private key storage and loading

Configure **exactly one** key source in `[forge.github]` (zero sources returns
`APP_CONFIG_MISSING`; more than one returns `CONFIG_INVALID`):

- **`private_key_file` (recommended on Unix):** absolute path without `..`
  segments. Checked with `os.Lstat` to ensure it exists, is a regular
  non-symlink file, and (on Unix) is owned by the current UID with no
  group/other permission bits (`mode & 0o077 == 0`, e.g. `0600`). Bounded read
  at `64 KiB + 1`.
- **`private_key_env`:** environment variable name matching
  `^[A-Z][A-Z0-9_]{0,127}$` containing the PEM key. Returns `APP_KEY_MISSING`
  if unset or empty; bounded at `64 KiB`.
- **`private_key_cmd`:** non-empty argv slice executed directly with no shell
  (`exec.CommandContext`), minimal environment (`PATH`, `HOME`, `TMPDIR`,
  `SystemRoot`, `TEMP`, `TMP`), `10s` default timeout, `2s` `WaitDelay`,
  process-group kill on Unix, discarded `stderr`, and `64 KiB + 1` bounded
  `stdout`.

Inline PEM material in any key-source field is rejected with `APP_KEY_INVALID`.
Key bytes are registered with the error redactor and cleared with `clear()`
after RSA parsing.

## Non-self-approval (`IDENTITY_IS_AUTHOR`)

`review-guard` compares the verified `<slug>[bot]` identity (case-insensitively)
against the pull request author:

- In `review-guard verify`: refuses with `IDENTITY_IS_AUTHOR` (exit `2`).
- In `review-guard review`: refuses with `IDENTITY_IS_AUTHOR` both during
  initial `verify_pr` and again inside the posting lock before publishing.

Ensure the reviewing GitHub App is distinct from the identity that opens pull
requests.

## Verifying with `doctor --probe`

Run `doctor --probe` after creating or rotating the App:

```sh
./review-guard doctor --config review-guard.toml --probe
```

`Probe` verifies:

1. `GET /app` identity and App permissions match `review-guard.toml`.
2. Minting a downscoped `ReviewTokenPermissions()` token succeeds and is not
   overscoped.
3. Minting a downscoped `IssueCommentWritePermissions()` token succeeds (so
   missing `issues: write` is caught immediately with `APP_PERMISSION_MISSING`).
4. `GET /rate_limit` returns valid `core` and `graphql` quota fields without
   errors or redirects.

The JSON output includes `identity`, `permissions`, `core_rate`, and
`graphql_rate`, and never prints private keys, JWTs, or installation tokens.
