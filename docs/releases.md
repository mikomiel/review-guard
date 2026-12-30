# Releases and Verification

> **Status:** `review-guard` is under active development. Nothing is released until a tagged GitHub Release says so.

## Planned and Current Release Channels

| Channel | Status | Notes |
|---|---|---|
| Go module (`go install`) | Current release workflow | Available once a `v*.*.*` tag is published. |
| GitHub Release archives (`*.tar.gz`) + checksums + attestations | Current release workflow | Defined in `.github/workflows/release.yml` for 5 targets. |
| PyPI wheels | **Planned (M2.3)** | Not yet published. |
| GHCR OCI image | **Planned (M3.3)** | Not yet published. |
| Composite GitHub Action | **Planned (M3.1)** | Not yet published. |
| Official MCP Registry | Deferred | Not scheduled for M1–M4. |
| Homebrew tap | Deferred | Not scheduled for M1–M4. |

## Installing from a Release

Once a tagged release exists:

### `go install`

```bash
go install github.com/mikomiel/review-guard/cmd/review-guard@latest
review-guard --version
```

Requires the Go toolchain version declared in `go.mod`.

### GitHub Release Archives

Each tagged release builds `.tar.gz` archives with `CGO_ENABLED=0` for five platforms:

| OS | Architecture | Archive Name |
|---|---|---|
| Linux | `amd64` | `review-guard_<VERSION>_linux_amd64.tar.gz` |
| Linux | `arm64` | `review-guard_<VERSION>_linux_arm64.tar.gz` |
| macOS | `amd64` | `review-guard_<VERSION>_darwin_amd64.tar.gz` |
| macOS | `arm64` | `review-guard_<VERSION>_darwin_arm64.tar.gz` |
| Windows | `amd64` | `review-guard_<VERSION>_windows_amd64.tar.gz` |

Release artifacts include `SHA256SUMS` and GitHub artifact attestations published by the release finalization job.

## Verifying a Downloaded Archive

Download the archive and `SHA256SUMS` from the GitHub Release page, then verify both checksum and build provenance before extracting:

```bash
# 1. Verify SHA-256 checksum
sha256sum --ignore-missing -c SHA256SUMS

# 2. Verify GitHub artifact attestation (requires gh CLI)
gh attestation verify review-guard_<VERSION>_linux_amd64.tar.gz \
  --repo mikomiel/review-guard

# 3. Extract and confirm version output
tar -xzf review-guard_<VERSION>_linux_amd64.tar.gz
./review-guard_<VERSION>_linux_amd64/review-guard --version
```

On Windows, verify the archive checksum with `certutil -hashfile <archive> SHA256` (or PowerShell `Get-FileHash`), verify attestation with `gh attestation verify`, extract the archive, and run `review-guard.exe --version`.

## Release Workflow

Releases are automated by `.github/workflows/release.yml` on `push` of `v*.*.*` tags (and `workflow_dispatch` on an existing tag to resume a partially failed release). The workflow runs with empty default permissions (`permissions: {}`) and serializes concurrent runs per ref (`cancel-in-progress: false`).

1. **`verify`** (`ubuntu-24.04`, `contents: read`): validates the release tag and exports `version` via `mikomiel/merge-guard/actions/release-verify`.
2. **`binaries`** (`ubuntu-24.04`, `contents: read`): checks out the tag with full history (`fetch-depth: 0`, `persist-credentials: false`), installs the exact Go toolchain from `go.mod`, builds all five archives via `mikomiel/merge-guard/actions/release-go`, **uploads the `release-binaries` artifact before running the built binary**, and then extracts and executes `review-guard --version` checking `.name == "review-guard"` and `.version == $VERSION`.
3. **`windows`** (`windows-2025`, `permissions: {}`): downloads `release-binaries`, extracts the Windows archive, and runs `review-guard.exe --version` to verify the cross-built Windows executable starts cleanly and reports the exact release version.
4. **`finalize`** (`ubuntu-24.04`, `contents: write`, `id-token: write`, `attestations: write`): waits for `verify`, `binaries`, and `windows`, then publishes the release archives, `SHA256SUMS`, and Sigstore/GitHub artifact attestations via `mikomiel/merge-guard/actions/release-finalize`.

Release versions and tags follow the repository's Release Please workflow as documented in `CONTRIBUTING.md`. All reusable actions in `.github/workflows/release.yml` are pinned by full commit SHA.
