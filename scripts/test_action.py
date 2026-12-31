"""Offline unit tests for action.yml, reusable-review.yml, and example workflow."""

from __future__ import annotations

import os
import re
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
        for opt in ("post", "reviewer", "expected-base", "expected-head", "since-head", "focus", "no-clean-refresh"):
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
