# Working on review-guard

Read [README.md](README.md), [CONTRIBUTING.md](CONTRIBUTING.md), and
[SECURITY.md](SECURITY.md) before editing. Use one branch and one pull request
per change. Run the documented checks and report anything not tested. Use
synthetic data only. Do not copy real logs, credentials, or host settings.

Before a design change, read `docs/decisions/`. If the task conflicts with an
active entry, stop and ask the maintainer.

Keep untrusted repository and pull-request input separate from execution, token,
and snapshot boundaries. Write JSON and protocol output to `stdout`, and write
diagnostics to `stderr`. Never weaken `os.Root` confinement, non-self-approval
checks, token permission caps, or process-group cleanup.

Never self-approve, bypass checks, or merge a pull request as its authoring
agent. The maintainer publishes a release by merging the Release Please pull
request. Do not create a tag, package, or release in another way.
