"""Offline unit tests for action.yml, reusable-review.yml, and example workflow."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
ACTION_PATH = ROOT / "action.yml"
REUSABLE_PATH = ROOT / ".github" / "workflows" / "reusable-review.yml"
EXAMPLE_PATH = ROOT / "examples" / "github-action-review.yml"
PIN_RE = re.compile(r"@[0-9a-f]{40}$")
EXPR_IN_RUN_RE = re.compile(r"\$\{\{\s*(inputs|secrets)\.")


def load_yaml(path: Path) -> dict:
    with path.open("r", encoding="utf-8") as fh:
        data = yaml.safe_load(fh)
    assert isinstance(data, dict), path
    return data


class ActionAndWorkflowTest(unittest.TestCase):
    def test_action_schema_and_security_guards(self) -> None:
        action = load_yaml(ACTION_PATH)
        self.assertEqual(action["runs"]["using"], "composite")
        inputs = action["inputs"]
        for req in ("version", "config", "repository", "pull-request"):
            self.assertTrue(inputs[req]["required"], req)
        for opt in ("post", "reviewer", "expected-base", "expected-head", "since-head", "focus", "no-clean-refresh", "allow-existing-review"):
            self.assertIn(opt, inputs)

        steps = action["runs"]["steps"]
        joined_run = "\n".join(step.get("run", "") for step in steps)
        for step in steps:
            run_body = step.get("run", "")
            self.assertIsNone(
                EXPR_IN_RUN_RE.search(run_body),
                f"unsafe input/secret interpolation in step {step.get('id')}",
            )
            self.assertEqual(step.get("shell"), "bash")

        self.assertIn("SHA256SUMS", joined_run)
        self.assertIn("gh attestation verify", joined_run)
        self.assertIn("--repo mikomiel/review-guard", joined_run)
        self.assertIn('--source-ref "refs/tags/v${RG_VERSION}"', joined_run)
        self.assertIn("trap cleanup_stage EXIT", joined_run)
        self.assertIn("--proto '=https' --tlsv1.2", joined_run)
        self.assertIn('exit "$rc"', joined_run)
        self.assertIn('if [[ "$suppress" == "true" ]]; then', joined_run)

    def test_workflows_pinned_and_safe_triggers(self) -> None:
        for path in (REUSABLE_PATH, EXAMPLE_PATH):
            raw = path.read_text(encoding="utf-8")
            self.assertNotIn("pull_request_target", raw, path.name)
            doc = load_yaml(path)
            self.assertEqual(doc.get("permissions"), {}, path.name)
            jobs = doc["jobs"]
            for job_name, job in jobs.items():
                if "uses" in job:
                    self.assertRegex(job["uses"], PIN_RE, f"{path.name}:{job_name}")
                for step in job.get("steps", []):
                    if "uses" in step:
                        uses = step["uses"]
                        if not uses.startswith("./"):
                            self.assertRegex(uses, PIN_RE, f"{path.name}:{job_name}")
                    run_body = step.get("run", "")
                    self.assertIsNone(EXPR_IN_RUN_RE.search(run_body), f"{path.name}:{job_name}")

        reusable_raw = REUSABLE_PATH.read_text(encoding="utf-8")
        self.assertIn("ref: ${{ job.workflow_sha }}", reusable_raw)
        self.assertNotIn("github.workflow_sha", reusable_raw)
        self.assertNotIn("github.job_workflow_sha", reusable_raw)
        reusable = load_yaml(REUSABLE_PATH)
        self.assertIn("workflow_call", reusable[True] if True in reusable else reusable["on"])
        perms = reusable["jobs"]["review"]["permissions"]
        self.assertEqual(perms, {"contents": "read", "pull-requests": "read"})

        example = load_yaml(EXAMPLE_PATH)
        triggers = example[True] if True in example else example["on"]
        self.assertIn("workflow_run", triggers)
        self.assertNotIn("pull_request", triggers)
        target_if = example["jobs"]["target"]["if"]
        self.assertIn("github.event.workflow_run.event == 'pull_request'", target_if)
        self.assertNotIn("pull_request_review", target_if)
        find_step = next(s for s in example["jobs"]["target"]["steps"] if s.get("id") == "find")
        self.assertNotIn("[0].number", find_step["run"])

    @unittest.skipIf(os.name == "nt" or shutil.which("jq") is None, "runs bash + jq resolver script")
    def test_example_pr_resolver(self) -> None:
        example = load_yaml(EXAMPLE_PATH)
        find_step = next(s for s in example["jobs"]["target"]["steps"] if s.get("id") == "find")
        script = find_step["run"]
        repo = "example-org/example-repo"
        head = "a" * 40
        other_head = "b" * 40
        head_repo = "fork-org/example-repo"
        head_branch = "feat/example"

        def run_resolver(
            event_prs: object,
            gh_responses: dict[str, object],
            *,
            relay_head_repo: str = head_repo,
            relay_head_branch: str = head_branch,
        ) -> tuple[int, str, str]:
            with tempfile.TemporaryDirectory() as td:
                root = Path(td)
                bin_dir = root / "bin"
                bin_dir.mkdir()
                resp_file = root / "responses.json"
                resp_file.write_text(json.dumps(gh_responses), encoding="utf-8")
                gh_shim = bin_dir / "gh"
                gh_shim.write_text(
                    "#!/usr/bin/env python3\n"
                    "import json, os, sys\n"
                    "data = json.load(open(os.environ['FAKE_GH_RESP'], encoding='utf-8'))\n"
                    "endpoint = sys.argv[2]\n"
                    "if endpoint not in data:\n"
                    "    print(f'unexpected endpoint: {endpoint}', file=sys.stderr)\n"
                    "    raise SystemExit(9)\n"
                    "print(json.dumps(data[endpoint]))\n",
                    encoding="utf-8",
                )
                gh_shim.chmod(0o755)
                out_file = root / "github_output"
                env = {
                    "PATH": f"{bin_dir}:{os.environ.get('PATH', '/usr/bin:/bin')}",
                    "GH_TOKEN": "synthetic-token",
                    "FAKE_GH_RESP": str(resp_file),
                    "REPO": repo,
                    "HEAD_SHA": head,
                    "HEAD_REPO": relay_head_repo,
                    "HEAD_BRANCH": relay_head_branch,
                    "EVENT_PRS": json.dumps(event_prs),
                    "GITHUB_OUTPUT": str(out_file),
                }
                res = subprocess.run(["bash", "-c", script], env=env, capture_output=True, text=True, check=False)
                out_text = out_file.read_text(encoding="utf-8") if out_file.exists() else ""
                return res.returncode, out_text, res.stderr

        # (a1) Single matching PR from EVENT_PRS verified via pulls/<n>.
        rc, out, err = run_resolver(
            [{"number": 42, "head": {"sha": head}, "base": {"repo": {"full_name": repo}}}],
            {
                f"repos/{repo}/pulls/42": {
                    "number": 42,
                    "state": "open",
                    "base": {"repo": {"full_name": repo}},
                    "head": {"sha": head, "repo": {"full_name": head_repo}, "ref": head_branch},
                }
            },
        )
        self.assertEqual(rc, 0, err)
        self.assertEqual(out, f"pr=42\nhead={head}\n")

        # (a2) Empty/null EVENT_PRS with single matching open fork PR resolves cleanly.
        rc, out, err = run_resolver(
            None,
            {
                f"repos/{repo}/commits/{head}/pulls": [
                    {
                        "number": 7,
                        "state": "open",
                        "base": {"repo": {"full_name": repo}},
                        "head": {"sha": head, "repo": {"full_name": head_repo}, "ref": head_branch},
                    },
                ],
                f"repos/{repo}/pulls/7": {
                    "number": 7,
                    "state": "open",
                    "base": {"repo": {"full_name": repo}},
                    "head": {"sha": head, "repo": {"full_name": head_repo}, "ref": head_branch},
                },
            },
        )
        self.assertEqual(rc, 0, err)
        self.assertEqual(out, f"pr=7\nhead={head}\n")

        # (a3) Single closed fork PR matching head coordinates skips cleanly (exit 0, empty output).
        rc, out, err = run_resolver(
            [],
            {
                f"repos/{repo}/commits/{head}/pulls": [
                    {
                        "number": 8,
                        "state": "closed",
                        "base": {"repo": {"full_name": repo}},
                        "head": {"sha": head, "repo": {"full_name": head_repo}, "ref": head_branch},
                    },
                ],
                f"repos/{repo}/pulls/8": {
                    "number": 8,
                    "state": "closed",
                    "base": {"repo": {"full_name": repo}},
                    "head": {"sha": head, "repo": {"full_name": head_repo}, "ref": head_branch},
                },
            },
        )
        self.assertEqual(rc, 0, err)
        self.assertEqual(out, "")

        # (a4) Closed originating PR (base: main) + open PR (base: release) sharing identical
        # head coordinates -> fails closed (exit 1, empty output).
        rc, out, err = run_resolver(
            None,
            {
                f"repos/{repo}/commits/{head}/pulls": [
                    {
                        "number": 31,
                        "state": "closed",
                        "base": {"ref": "main", "repo": {"full_name": repo}},
                        "head": {"sha": head, "repo": {"full_name": head_repo}, "ref": head_branch},
                    },
                    {
                        "number": 32,
                        "state": "open",
                        "base": {"ref": "release", "repo": {"full_name": repo}},
                        "head": {"sha": head, "repo": {"full_name": head_repo}, "ref": head_branch},
                    },
                ]
            },
        )
        self.assertEqual(rc, 1)
        self.assertEqual(out, "")
        self.assertIn("ambiguous pull requests sharing head coordinates", err)

        # (b1) EVENT_PRS PR closed/moved on verification -> clean skip (exit 0, empty output).
        rc, out, err = run_resolver(
            [{"number": 42, "head": {"sha": head}, "base": {"repo": {"full_name": repo}}}],
            {
                f"repos/{repo}/pulls/42": {
                    "number": 42,
                    "state": "open",
                    "base": {"repo": {"full_name": repo}},
                    "head": {"sha": other_head, "repo": {"full_name": head_repo}, "ref": head_branch},
                }
            },
        )
        self.assertEqual(rc, 0, err)
        self.assertEqual(out, "")

        # (b2) Wrong-repo fallback PR -> clean skip (exit 0, empty output).
        rc, out, err = run_resolver(
            [],
            {
                f"repos/{repo}/commits/{head}/pulls": [
                    {
                        "number": 9,
                        "state": "open",
                        "base": {"repo": {"full_name": "other-org/other-repo"}},
                        "head": {"sha": head, "repo": {"full_name": head_repo}, "ref": head_branch},
                    }
                ]
            },
        )
        self.assertEqual(rc, 0, err)
        self.assertEqual(out, "")

        # (b3) Closed originating PR + unrelated open PR on different head branch/repo sharing SHA -> skip.
        rc, out, err = run_resolver(
            [],
            {
                f"repos/{repo}/commits/{head}/pulls": [
                    {
                        "number": 21,
                        "state": "closed",
                        "base": {"repo": {"full_name": repo}},
                        "head": {"sha": head, "repo": {"full_name": head_repo}, "ref": head_branch},
                    },
                    {
                        "number": 22,
                        "state": "open",
                        "base": {"repo": {"full_name": repo}},
                        "head": {"sha": head, "repo": {"full_name": "other-fork/example-repo"}, "ref": "other-branch"},
                    },
                ],
                f"repos/{repo}/pulls/21": {
                    "number": 21,
                    "state": "closed",
                    "base": {"repo": {"full_name": repo}},
                    "head": {"sha": head, "repo": {"full_name": head_repo}, "ref": head_branch},
                },
            },
        )
        self.assertEqual(rc, 0, err)
        self.assertEqual(out, "")

        # (b4) Missing HEAD_REPO/HEAD_BRANCH on fallback -> clean skip (exit 0, empty output).
        rc, out, err = run_resolver([], {}, relay_head_repo="", relay_head_branch="")
        self.assertEqual(rc, 0, err)
        self.assertEqual(out, "")

        # (c) Two ambiguous open PRs sharing exact repo/branch/head -> fail closed (exit 1, empty output).
        rc, out, err = run_resolver(
            [],
            {
                f"repos/{repo}/commits/{head}/pulls": [
                    {
                        "number": 11,
                        "state": "open",
                        "base": {"repo": {"full_name": repo}},
                        "head": {"sha": head, "repo": {"full_name": head_repo}, "ref": head_branch},
                    },
                    {
                        "number": 12,
                        "state": "open",
                        "base": {"repo": {"full_name": repo}},
                        "head": {"sha": head, "repo": {"full_name": head_repo}, "ref": head_branch},
                    },
                ]
            },
        )
        self.assertEqual(rc, 1)
        self.assertEqual(out, "")
        self.assertIn("ambiguous", err)

    @unittest.skipIf(os.name == "nt", "runs bash action run step")
    def test_action_run_step_allow_existing_review(self) -> None:
        action = load_yaml(ACTION_PATH)
        run_step = next(s for s in action["runs"]["steps"] if s.get("id") == "run")
        script = run_step["run"]

        def run_action(allow_existing: str, fake_rc: int, payload: str) -> tuple[int, dict[str, str]]:
            with tempfile.TemporaryDirectory() as td:
                root = Path(td)
                cfg = root / "review-guard.toml"
                cfg.write_text("", encoding="utf-8")
                fake_bin = root / "review-guard"
                fake_bin.write_text(
                    "#!/usr/bin/env python3\n"
                    "import os, sys\n"
                    "sys.stdout.write(os.environ['FAKE_RG_OUT'])\n"
                    "raise SystemExit(int(os.environ['FAKE_RG_RC']))\n",
                    encoding="utf-8",
                )
                fake_bin.chmod(0o755)
                out_file = root / "github_output"
                env = {
                    "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                    "RUNNER_TEMP": str(root),
                    "GITHUB_OUTPUT": str(out_file),
                    "FAKE_RG_OUT": payload,
                    "FAKE_RG_RC": str(fake_rc),
                    "RG_BIN": str(fake_bin),
                    "RG_CONFIG": str(cfg),
                    "RG_REPOSITORY": "example-org/example-repo",
                    "RG_PULL_REQUEST": "42",
                    "RG_POST": "review",
                    "RG_REVIEWER": "",
                    "RG_EXPECTED_BASE": "",
                    "RG_EXPECTED_HEAD": "a" * 40,
                    "RG_SINCE_HEAD": "",
                    "RG_FOCUS": "",
                    "RG_NO_CLEAN_REFRESH": "false",
                    "RG_ALLOW_EXISTING_REVIEW": allow_existing,
                    "RG_APP_KEY": "",
                    "RG_API_KEY": "",
                    "RG_API_KEY_ENV": "",
                }
                res = subprocess.run(["bash", "-c", script], env=env, capture_output=True, text=True, check=False)
                kv: dict[str, str] = {}
                for line in out_file.read_text(encoding="utf-8").splitlines():
                    k, v = line.split("=", 1)
                    kv[k] = v
                return res.returncode, kv

        review_exists_json = json.dumps({"schema": "review-guard.v1", "ok": False, "refusal_code": "REVIEW_EXISTS"})
        head_moved_json = json.dumps({"schema": "review-guard.v1", "ok": False, "refusal_code": "HEAD_MOVED"})
        forge_err_json = json.dumps(
            {
                "schema": "review-guard.v1",
                "ok": False,
                "refusal_code": "FORGE_ERROR",
                "refusal_detail": 'clean refresh review returned event "COMMENTED", want APPROVED',
            }
        )

        rc, kv = run_action("true", 2, review_exists_json)
        self.assertEqual(rc, 0)
        self.assertEqual(kv["exit-code"], "2")
        self.assertEqual(kv["ok"], "false")
        self.assertEqual(kv["refusal-code"], "REVIEW_EXISTS")

        rc, kv = run_action("false", 2, review_exists_json)
        self.assertEqual(rc, 2)
        self.assertEqual(kv["refusal-code"], "REVIEW_EXISTS")

        rc, kv = run_action("true", 2, head_moved_json)
        self.assertEqual(rc, 2)
        self.assertEqual(kv["refusal-code"], "HEAD_MOVED")

        rc, kv = run_action("true", 2, forge_err_json)
        self.assertEqual(rc, 2)
        self.assertEqual(kv["refusal-code"], "FORGE_ERROR")

        rc, kv = run_action("true", 1, review_exists_json)
        self.assertEqual(rc, 1)
        self.assertEqual(kv["exit-code"], "1")

    @unittest.skipIf(os.name == "nt", "runs bash validation script")
    def test_validate_step_accepts_good_and_rejects_bad_inputs(self) -> None:
        action = load_yaml(ACTION_PATH)
        validate_step = next(s for s in action["runs"]["steps"] if s.get("id") == "validate")
        script = validate_step["run"]

        base_env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "RG_VERSION": "0.1.0",
            "RG_CONFIG": ".github/review-guard.toml",
            "RG_REPOSITORY": "example-org/example-repo",
            "RG_PULL_REQUEST": "42",
            "RG_POST": "none",
            "RG_REVIEWER": "primary",
            "RG_EXPECTED_BASE": "a" * 40,
            "RG_EXPECTED_HEAD": "b" * 40,
            "RG_SINCE_HEAD": "",
            "RG_FOCUS": "check boundaries",
            "RG_NO_CLEAN_REFRESH": "false",
            "RG_ALLOW_EXISTING_REVIEW": "false",
            "RG_API_KEY_ENV": "OPENAI_API_KEY",
            "RG_RUNNER_OS": "Linux",
            "RG_RUNNER_ARCH": "X64",
        }

        with tempfile.TemporaryDirectory() as td:
            out_file = Path(td) / "out"
            ok_env = dict(base_env, GITHUB_OUTPUT=str(out_file))
            res = subprocess.run(["bash", "-c", script], env=ok_env, capture_output=True, text=True, check=False)
            self.assertEqual(res.returncode, 0, res.stderr)
            out_text = out_file.read_text(encoding="utf-8")
            self.assertIn("archive=review-guard_0.1.0_linux_amd64.tar.gz", out_text)

            bad_cases = [
                ("version-v-prefix", {"RG_VERSION": "v0.1.0"}),
                ("version-injection", {"RG_VERSION": "0.1.0;id"}),
                ("config-leading-dash", {"RG_CONFIG": "--help"}),
                ("repo-dotdot", {"RG_REPOSITORY": "example-org/.."}),
                ("repo-extra-slash", {"RG_REPOSITORY": "a/b/c"}),
                ("pr-zero", {"RG_PULL_REQUEST": "0"}),
                ("pr-non-numeric", {"RG_PULL_REQUEST": "42;id"}),
                ("post-invalid", {"RG_POST": "merge"}),
                ("reviewer-path", {"RG_REVIEWER": "../bin/sh"}),
                ("expected-head-short", {"RG_EXPECTED_HEAD": "deadbeef"}),
                ("focus-too-long", {"RG_FOCUS": "x" * 2001}),
                ("no-clean-refresh-bad", {"RG_NO_CLEAN_REFRESH": "yes"}),
                ("allow-existing-bad", {"RG_ALLOW_EXISTING_REVIEW": "yes"}),
                ("reserved-env-ld", {"RG_API_KEY_ENV": "LD_PRELOAD"}),
                ("reserved-env-path", {"RG_API_KEY_ENV": "PATH"}),
                ("reserved-env-gh", {"RG_API_KEY_ENV": "GITHUB_ENV"}),
                ("reserved-env-proxy", {"RG_API_KEY_ENV": "HTTPS_PROXY"}),
                ("reserved-env-ssl", {"RG_API_KEY_ENV": "SSL_CERT_FILE"}),
                ("reserved-env-python", {"RG_API_KEY_ENV": "PYTHONPATH"}),
                ("reserved-env-temp", {"RG_API_KEY_ENV": "TEMP"}),
                ("reserved-env-tmp", {"RG_API_KEY_ENV": "TMP"}),
                ("unsupported-win-arm", {"RG_RUNNER_OS": "Windows", "RG_RUNNER_ARCH": "ARM64"}),
            ]
            for name, override in bad_cases:
                with self.subTest(name):
                    bad_out = Path(td) / f"out-{name}"
                    env = dict(base_env, GITHUB_OUTPUT=str(bad_out), **override)
                    r = subprocess.run(["bash", "-c", script], env=env, capture_output=True, text=True, check=False)
                    self.assertEqual(r.returncode, 2, f"{name}: rc={r.returncode} stderr={r.stderr}")


if __name__ == "__main__":
    unittest.main()
