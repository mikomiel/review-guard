# Self-Hosting Guide

`review-guard` supports two self-hosted GitHub automation modes: an HTTP
webhook server (`review-guard serve`) and a label poller (`review-guard poll`).
Both reuse one shared GitHub client, emit content-free JSON logs on `stderr`,
and leave merge decisions to your forge gate (such as `merge-guard`).

## Choosing `serve` vs `poll`

| Mode | Best fit | Notes |
| --- | --- | --- |
| `review-guard serve` | Low-latency event-driven reviews | Listens on `GET /healthz` and `POST /webhook` behind a TLS-terminating reverse proxy. Supports `pull_request` and optional `issue_comment` commands. |
| `review-guard poll` | Hosts without inbound HTTPS | Runs batched variable-bound GraphQL polling (max `25` repos). Use `--once` with a systemd timer or run continuously without `--once`. |

## `[triggers]` configuration

Defaults and bounds enforced by `internal/config`:

| Key | Default | Notes |
| --- | --- | --- |
| `repositories` | required | Allowlist of `OWNER/NAME` repos (max `25`). Empty fails closed in `serve` and `poll`. |
| `label` | `""` | Label triggering reviews on `pull_request` `labeled` events and polling. |
| `skip_labels` | `[]` | Hold labels enforced in `poll` and `serve` only when live provenance shows an authorized non-author actor from `allowed_requesters` applied the label. In `serve`, matching deliveries cancel in-flight jobs and lookup errors fail closed with HTTP `503`. |
| `allowed_requesters` | `[]` | Required actor allowlist for LLM-triggered reviews (`labeled`, `issue_comment`, and labeled `synchronize`/`reopened`/`ready_for_review` when `auto_refresh_approved = false`). Empty or unauthorized actors fail closed (`403` on webhooks, `refused` in poller). |
| `allow_drafts` | `false` | Skip draft PRs unless `true`. |
| `auto_refresh_approved` | `false` | When `true`, `synchronize`/`reopened`/`ready_for_review` webhooks (including unlabeled PRs or unauthorized senders) and unlabeled polled PRs attempt zero-LLM clean-refresh verification without invoking a reviewer; posting still requires a standing approval, zero external vetoes, and verified Git DAG/diff-tree proof. |
| `remove_label_on_post` | `false` | Remove the trigger label after a posted review succeeds (`issues: write`). |
| `max_reviews_per_pass` | `5` | Poller cap per pass (positive integer). |
| `max_retries_per_head` | `2` | In-memory poller retry cap per head SHA (positive integer; resets on `--once` ticks). |
| `poll_interval_seconds` | `60` | Continuous poller interval (positive integer). |
| `listen_addr` | `"127.0.0.1:8080"` | Bind address (`host:port`, port `1..65535`; CLI `--listen` also allows `:0`). |
| `max_concurrent` | `2` | Concurrent webhook review workers (`1..64`). |
| `webhook_max_body_bytes` | `1048576` (`1 MiB`) | Pre-auth body cap (`1024..10485760` bytes). |
| `dedup_max_entries` | `4096` | Bounded FIFO delivery-ID cache (`64..100000`). |
| `command_prefix` | `""` | Optional first-line `issue_comment` prefix (max `64` chars). |
| `webhook_secret_env` | — | Exactly one secret source required (`serve`). Env var name. |
| `webhook_secret_file` | — | Absolute non-symlink `0600` file owned by the service UID on Unix. |

## GitHub App webhook setup

1. Terminate TLS at a reverse proxy (Caddy, nginx, or Traefik) forwarding to
   loopback `127.0.0.1:8080`. Do not expose `review-guard serve` directly to
   the internet without TLS.
2. Configure the GitHub App webhook URL (for example
   `https://example.test/webhook`), content type `application/json`, and a
   strong random webhook secret stored in `webhook_secret_env` or
   `webhook_secret_file`.
3. Subscribe to `pull_request` (and `issue_comment` only if `command_prefix`
   is set). Every delivery must carry a valid lowercase hex
   `X-Hub-Signature-256` HMAC-SHA256 signature.

## Health checks and graceful drain

- **`GET /healthz`:** returns `200 OK` while accepting deliveries and flips to
  `503 Service Unavailable` once shutdown begins.
- **Graceful shutdown:** on `SIGINT` or `SIGTERM`, `serve` stops accepting new
  deliveries, closes the worker queue safely, and waits up to `30s`
  (`ShutdownTimeout`) for in-flight reviews to finish before returning exit `0`.
  Keep container `stop_grace_period` and systemd `TimeoutStopSec` at `35s`.

## Docker Compose

Use [`examples/docker-compose.yml`](../examples/docker-compose.yml). The image
runs as non-root `65532:65532` with a read-only root filesystem, a `512m`
`noexec,nosuid` `/tmp` tmpfs default, all Linux capabilities dropped, and no
shell. Size `/tmp` to at least `max_concurrent * 256m` (`64 MiB` tarball +
`128 MiB` extracted snapshot + headroom; the default `max_concurrent = 2` needs
`512m`). The compose file mounts `/etc/review-guard:/etc/review-guard:ro` so
`review-guard.toml`, any `private_key_file`, and any `webhook_secret_file` under
`/etc/review-guard/` are available inside the container. Ensure secret files
(`private_key_file` and `webhook_secret_file`) are owned by UID `65532` with
mode `0600` on Unix, and `review-guard.toml` is readable by UID `65532`.

```sh
docker compose -f examples/docker-compose.yml up -d
curl -fsS http://127.0.0.1:8080/healthz
```

Verify the published GHCR image before deploying:

```sh
gh attestation verify oci://ghcr.io/mikomiel/review-guard:X.Y.Z \
  --repo mikomiel/review-guard
```

## systemd

- **Webhook server:** install
  [`examples/systemd/review-guard-webhook.service`](../examples/systemd/review-guard-webhook.service)
  with a dedicated `review-guard` user, `/etc/review-guard/env`, and `0600`
  credential files under `/etc/review-guard/`.
- **Poller:** install
  [`examples/systemd/review-guard-poll.service`](../examples/systemd/review-guard-poll.service)
  and [`examples/systemd/review-guard-poll.timer`](../examples/systemd/review-guard-poll.timer).
  Switch from `DynamicUser=yes` to a dedicated `User=review-guard` (and
  `PrivateTmp=false` or a shared lock root) if you need shared host-local
  `flock` locks or `0600` key-file reads.

## Security invariants

- **Pre-auth guards:** `POST /webhook` enforces `503 shutting_down`, then the
  body-size cap (`413`), then constant-time `X-Hub-Signature-256` verification
  (`401`) before reading delivery headers, parsing JSON, or touching the dedup
  cache.
- **Fail-closed allowlists:** empty `repositories` refuses at `serve` startup
  (`CONFIG_INVALID`); unconfigured repositories return
  `200 {"status":"ignored","reason":"repository not configured"}`. LLM-triggered
  reviews (`labeled`, `issue_comment`, and labeled
  `synchronize`/`reopened`/`ready_for_review` when
  `auto_refresh_approved = false`) fail closed with `403` when
  `allowed_requesters` is empty or omits the sender. When
  `auto_refresh_approved = true`, `synchronize`/`reopened`/`ready_for_review`
  webhooks (and unlabeled polled PRs) bypass `allowed_requesters` **only** for
  zero-LLM clean-refresh verification (never invoking a reviewer, and still
  gated by a standing approval, zero external vetoes, and verified Git
  DAG/diff-tree proof). `issue_comment` triggers never trust comment text for
  commit SHAs or refs.
- **Per-PR serialization:** `synchronize` cancels stale queued/active jobs for
  older heads; `closed` cancels in-flight work even when worker slots are full;
  authorized non-author `skip_labels` cancel in-flight jobs (failing closed with
  `503` if live label provenance cannot be fetched); duplicate deliveries are
  rejected via the bounded FIFO cache.
- **Content-free logs:** `stderr` emits structured JSON events without secrets,
  signatures, diffs, PR titles/bodies, or comment text.
