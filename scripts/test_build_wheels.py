"""Offline unit tests for scripts/build_wheels.py."""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import os
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

MODULE_PATH = Path(__file__).resolve().with_name("build_wheels.py")
SPEC = importlib.util.spec_from_file_location("build_wheels", MODULE_PATH)
assert SPEC and SPEC.loader
build_wheels = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(build_wheels)


class BuildWheelsTest(unittest.TestCase):
    def test_version_regex(self) -> None:
        for valid in ("0.0.1", "0.13.0", "1.2.3"):
            self.assertIsNotNone(build_wheels.VERSION.fullmatch(valid), valid)
        for invalid in ("v0.13.0", "0.13", "0.13.0-rc1", "01.0.0", ""):
            self.assertIsNone(build_wheels.VERSION.fullmatch(invalid), invalid)

    def test_description_rewrites_relative_links(self) -> None:
        readme = (
            "[CLI](docs/cli.md) "
            "[Log](CHANGELOG.md) "
            "[Web](https://example.test/a) "
            "[Anchor](#section) "
            "[Mail](mailto:a@example.test)"
        )
        got = build_wheels.description(readme, "0.13.0")
        base = "https://github.com/mikomiel/review-guard/blob/v0.13.0"
        self.assertEqual(
            got,
            f"[CLI]({base}/docs/cli.md) "
            f"[Log]({base}/CHANGELOG.md) "
            "[Web](https://example.test/a) "
            "[Anchor](#section) "
            "[Mail](mailto:a@example.test)",
        )

    def test_license_files_matches_and_dedupes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in ("LICENSE", "LICENSE.txt", "COPYING", "NOTICE", "PATENTS", "README.md"):
                (root / name).write_text("x", encoding="utf-8")
            got = [p.name for p in build_wheels.license_files(root)]
            self.assertEqual(got, ["COPYING", "LICENSE", "LICENSE.txt", "NOTICE", "PATENTS"])

    def test_platforms_include_windows_amd64(self) -> None:
        self.assertEqual(build_wheels.PLATFORMS[("windows", "amd64")], "win_amd64")

    def test_windows_wheel_uses_exe_binary_inside_package(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            whl = build_wheels.wheel(
                out, "0.13.0", "win_amd64", b"binary", {"LICENSE": b"Apache-2.0\n"}, "", 0
            )
            with zipfile.ZipFile(whl) as zf:
                names = set(zf.namelist())
            self.assertIn("review_guard/bin/review-guard.exe", names)
            self.assertNotIn("review_guard/bin/review-guard", names)
            self.assertNotIn("review_guard-0.13.0.data/scripts/review-guard.exe", names)

    def test_wheel_is_deterministic_and_valid(self) -> None:
        licenses = {
            "LICENSE": b"Apache-2.0\n",
            "third_party/go/LICENSE": b"BSD-3-Clause\n",
            "third_party/example.test/dep/LICENSE": b"MIT\n",
        }
        platform = "manylinux_2_17_x86_64.musllinux_1_2_x86_64"
        readme = "[CLI](docs/cli.md)\n"
        with tempfile.TemporaryDirectory() as tmp:
            out_a, out_b = Path(tmp) / "a", Path(tmp) / "b"
            out_a.mkdir()
            out_b.mkdir()
            whl_a = build_wheels.wheel(out_a, "0.13.0", platform, b"binary", licenses, readme, 0)
            whl_b = build_wheels.wheel(out_b, "0.13.0", platform, b"binary", licenses, readme, 100)
            self.assertEqual(whl_a.read_bytes(), whl_b.read_bytes())

            info = "review_guard-0.13.0.dist-info"
            binary = "review_guard/bin/review-guard"
            launcher = "review_guard/__init__.py"
            with zipfile.ZipFile(whl_a) as zf:
                bin_info = zf.getinfo(binary)
                self.assertEqual(bin_info.create_system, 3)
                self.assertEqual(bin_info.external_attr >> 16, 0o100755)
                self.assertEqual(bin_info.date_time, (1980, 1, 1, 0, 0, 0))
                self.assertNotIn("review_guard-0.13.0.data/scripts/review-guard", zf.namelist())

                launcher_src = zf.read(launcher).decode()
                compile(launcher_src, launcher, "exec")
                self.assertIn("def main", launcher_src)
                self.assertEqual(zf.getinfo(launcher).external_attr >> 16, 0o100644)

                entry_points = zf.read(f"{info}/entry_points.txt").decode()
                self.assertEqual(entry_points, "[console_scripts]\nreview-guard = review_guard:main\n")
                self.assertEqual(zf.getinfo(f"{info}/entry_points.txt").external_attr >> 16, 0o100644)

                meta = zf.read(f"{info}/METADATA").decode()
                self.assertIn("Name: review-guard\n", meta)
                self.assertIn("Version: 0.13.0\n", meta)
                self.assertIn("License-Expression: Apache-2.0 AND BSD-3-Clause AND MIT\n", meta)
                self.assertIn("https://github.com/mikomiel/review-guard/blob/v0.13.0/docs/cli.md", meta)

                wheel_txt = zf.read(f"{info}/WHEEL").decode()
                self.assertIn("Tag: py3-none-manylinux_2_17_x86_64\n", wheel_txt)
                self.assertIn("Tag: py3-none-musllinux_1_2_x86_64\n", wheel_txt)

                for lic_name, content in licenses.items():
                    self.assertEqual(zf.read(f"{info}/licenses/{lic_name}"), content)

                records = zf.read(f"{info}/RECORD").decode().splitlines()
                self.assertEqual(records[-1], f"{info}/RECORD,,")
                recorded_names = set()
                for line in records[:-1]:
                    name, digest_field, size = line.split(",")
                    recorded_names.add(name)
                    content = zf.read(name)
                    want = base64.urlsafe_b64encode(hashlib.sha256(content).digest()).rstrip(b"=").decode()
                    self.assertEqual(digest_field, f"sha256={want}")
                    self.assertEqual(int(size), len(content))
                self.assertEqual(recorded_names, set(zf.namelist()) - {f"{info}/RECORD"})

    @unittest.skipIf(os.name == "nt", "uses POSIX sh fake executables")
    def test_launcher_resolution_and_forwarding(self) -> None:
        harness = (
            "import importlib.util, sys\n"
            "launcher_path, *args = sys.argv[1:]\n"
            'spec = importlib.util.spec_from_file_location("review_guard", launcher_path)\n'
            "assert spec and spec.loader\n"
            "mod = importlib.util.module_from_spec(spec)\n"
            "spec.loader.exec_module(mod)\n"
            'sys.argv = ["review-guard", *args]\n'
            "mod.main()\n"
        )

        def write_fake(path: Path, body: str) -> Path:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(f"#!/bin/sh\n{body}", encoding="utf-8")
            path.chmod(0o755)
            return path

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            whl = build_wheels.wheel(
                root,
                "0.13.0",
                "manylinux_2_17_x86_64.musllinux_1_2_x86_64",
                b"binary",
                {"LICENSE": b"Apache-2.0\n"},
                "",
                0,
            )
            pkg = root / "site" / "review_guard"
            pkg.mkdir(parents=True)
            launcher = pkg / "__init__.py"
            with zipfile.ZipFile(whl) as zf:
                launcher.write_bytes(zf.read("review_guard/__init__.py"))

            cwd = root / "cwd"
            cwd.mkdir()
            write_fake(cwd / "review-guard", 'printf "cwd-trap\\n"\nexit 99\n')
            write_fake(cwd / "bin" / "review-guard", 'printf "cwd-bin-trap\\n"\nexit 98\n')

            def run_launcher(*args: str) -> subprocess.CompletedProcess[str]:
                return subprocess.run(
                    [sys.executable, "-I", "-B", "-c", harness, str(launcher), *args],
                    cwd=cwd,
                    capture_output=True,
                    text=True,
                    check=False,
                )

            # (a) Missing bundled binary ignores CWD traps and exits 1 with stderr error.
            res = run_launcher("--version")
            self.assertEqual(res.returncode, 1)
            self.assertEqual(res.stdout, "")
            self.assertIn("review-guard: review-guard executable not found", res.stderr)

            # (b) Bundled binary resolves relative to package dir, ignores CWD, forwards args/exit.
            write_fake(
                pkg / "bin" / "review-guard",
                'printf "bundled\\n"\nfor arg in "$@"; do printf "%s\\n" "$arg"; done\nexit 42\n',
            )
            res = run_launcher("--flag", "hello world")
            self.assertEqual(res.returncode, 42)
            self.assertEqual(res.stdout, "bundled\n--flag\nhello world\n")


if __name__ == "__main__":
    unittest.main()
