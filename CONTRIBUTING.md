# Contributing to vethead

We welcome reproducible bug reports, documentation fixes, and focused changes
for confined, exact-head code review evidence. Start a
[discussion in an issue](https://github.com/mikomiel/vethead/issues/new/choose)
before adding a new dependency or expanding the runtime trust boundary. Read
[why we do it](docs/decisions/WHY-WE-DO-IT.md) and
[why we won't do it](docs/decisions/WHY-WE-WONT-DO-IT.md) first, and add an entry when
a change makes or reverses a design decision. This is
a volunteer project; review may take time and there is no guaranteed deadline.

## Local checks

Use Go 1.27.5, Python 3.13+, and
[Gitleaks 8.30.1](https://github.com/gitleaks/gitleaks/releases/tag/v8.30.1).
Use a C compiler when running Go's race detector locally (CI always runs
`-race`).

Once `.github/workflows/exactmerge-merge.yml` and `scripts/check_policy.py`
are present, clone the public policy engine at the pinned commit and run the
offline consumer policy checks:

```sh
git clone https://github.com/mikomiel/exactmerge.git .policy-engine
git -C .policy-engine checkout --detach "$(sed -nE 's/.*uses: mikomiel\/exactmerge@([0-9a-f]{40}).*/\1/p' .github/workflows/exactmerge-merge.yml)"
python3 -I scripts/check_policy.py
rm -rf .policy-engine
```

If you keep `.policy-engine` locally between runs, remove it before running
`release-go` so the checkout stays clean.

Run the Go checks and cross-builds:

```sh
gofmt -l .
go mod tidy -diff
go mod verify
go vet ./...
go test -race -shuffle=on -timeout 120s ./...
for target in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64; do
  GOOS="${target%/*}" GOARCH="${target#*/}" CGO_ENABLED=0 go build -trimpath -o /dev/null ./cmd/vethead
done
```

Scan the tree for secrets and private identifiers before pushing:

```sh
gitleaks dir . --redact=100 --no-banner
```

```bash
set -euo pipefail
git ls-files -z | {
  status=0
  while IFS= read -r -d '' file; do
    if ! python3 -I scripts/check_public.py < "$file"; then
      printf '%s: private content match\n' "$file" >&2
      status=1
    fi
  done
  exit "$status"
}
```

Use only synthetic examples (for example `example-org/example-repo` and
`example.test`). Automated scanners do not catch every private name, so read
your diff, commit messages, and PR description before pushing.

## Review and merge

Open one focused pull request against `main`:

- Write the PR title as a [Conventional Commit](https://www.conventionalcommits.org/)
  (for example `feat: ...`, `fix: ...`, or `docs: ...`). Release Please derives
  the version bump and changelog from commit titles on `main`.
- Keep local paths, host names, private IP addresses, credentials, and
  unsanitized logs out of the PR title, description, diff, and commit messages.
  You can test a draft description with
  `python3 -I scripts/check_public.py < draft.md`.

For a first pull request from a fork, GitHub pauses workflow runs until a
maintainer approves them. A pending `review` status means the exact current
commit has not yet been approved by the configured reviewer app.

The required checks are `checks`, `container`, `public-content`,
`dependency-review`, and `review`. Each revision requires an exact-head approval from the configured
Gandalf App (`ecomwizards-gandalf[bot]`, ID `351676210`). A human approval does
not substitute for the App approval, and a historical green status cannot
authorize a merge. If `main` moves, update your branch and obtain a fresh
approval.

After each merge, `exactmerge-advance.yml` updates one approved pull request of
this repository that is behind `main`, so that its checks run again. It never
merges.

Only paths explicitly listed in `.github/exactmerge.toml` (`ordinary`) are
eligible for automatic merge:

- `README.md`
- `CHANGELOG.md`
- `docs/*.md`
- `examples/*.toml`
- `examples/*.json`
- `skills/vethead/SKILL.md`

Everything else requires a human maintainer merge, including
`cmd/vethead/**`, `internal/**`, `scripts/**`, `.github/**`, `go.mod`,
`AGENTS.md`, `CONTRIBUTING.md`, `SECURITY.md`, `CODE_OF_CONDUCT.md`, `LICENSE`,
`release-please*`, every release PR, and every PR from a fork.

If a pull request receives review feedback or a follow-up question and there is
no reply within 48 hours, the maintainer may take over the task to finish it in
a fresh pull request (crediting you) and close the stalled pull request.

## Releases

Release Please collects Conventional Commit titles on `main` into one release
pull request that owns the version and `CHANGELOG.md`. Do not edit either by
hand. The maintainer publishes a release by merging that pull request.

Merging the release PR creates a `vX.Y.Z` tag and a draft GitHub Release. The
tag triggers `.github/workflows/release.yml`, which verifies the tag, builds
the release archives, uploads artifacts, generates `SHA256SUMS`, creates build
provenance attestations, and publishes the immutable release.

To resume a failed release run, re-run the failed jobs or dispatch
`.github/workflows/release.yml` on the tag. Never re-run release-please if a
draft release already exists.

## License

By contributing you agree to the [code of conduct](CODE_OF_CONDUCT.md) and
license your contribution under [Apache-2.0](LICENSE).
