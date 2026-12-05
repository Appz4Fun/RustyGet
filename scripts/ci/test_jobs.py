#!/usr/bin/env python3
"""Unit tests for scripts/ci/jobs.sh parallelism computation."""

import os
import subprocess
import tempfile
import unittest
from pathlib import Path


SCRIPT = Path(__file__).resolve().parent / "jobs.sh"
GIB = 1024 * 1024 * 1024


class TestCiJobs(unittest.TestCase):
    def run_jobs(self, cpus: int, mem_content: str | None) -> int:
        with tempfile.TemporaryDirectory() as tmp:
            env = os.environ.copy()
            env["CI_NPROC_OVERRIDE"] = str(cpus)
            if mem_content is None:
                env["CGROUP_MEMORY_MAX_FILE"] = os.path.join(tmp, "missing-memory.max")
            else:
                path = Path(tmp) / "memory.max"
                path.write_text(mem_content, encoding="utf-8")
                env["CGROUP_MEMORY_MAX_FILE"] = str(path)
            out = subprocess.check_output(["sh", str(SCRIPT)], env=env, text=True).strip()
            return int(out)

    def test_k8s_8gib_on_12_threads_caps_to_4(self) -> None:
        self.assertEqual(self.run_jobs(12, f"{8 * GIB}\n"), 4)

    def test_8gib_on_2_threads_caps_by_cpus(self) -> None:
        self.assertEqual(self.run_jobs(2, f"{8 * GIB}\n"), 2)

    def test_16gib_on_6_threads_uses_6(self) -> None:
        self.assertEqual(self.run_jobs(6, f"{16 * GIB}\n"), 6)

    def test_floor_below_2_clamps_to_at_least_2(self) -> None:
        self.assertEqual(self.run_jobs(8, f"{3 * GIB}\n"), 2)
        self.assertEqual(self.run_jobs(8, f"{1 * GIB}\n"), 2)

    def test_max_uses_nproc(self) -> None:
        self.assertEqual(self.run_jobs(12, "max\n"), 12)
        self.assertEqual(self.run_jobs(1, "max\n"), 2)

    def test_missing_cgroup_file_uses_nproc(self) -> None:
        self.assertEqual(self.run_jobs(10, None), 10)

    def test_huge_numeric_does_not_overflow(self) -> None:
        self.assertEqual(self.run_jobs(8, "18446744073709551615\n"), 8)

    def test_github_env_export(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            mem = Path(tmp) / "memory.max"
            mem.write_text(f"{8 * GIB}\n", encoding="utf-8")
            gh_env = Path(tmp) / "github_env"
            gh_env.write_text("", encoding="utf-8")
            env = os.environ.copy()
            env["CI_NPROC_OVERRIDE"] = "12"
            env["CGROUP_MEMORY_MAX_FILE"] = str(mem)
            env["GITHUB_ENV"] = str(gh_env)
            out = subprocess.check_output(["sh", str(SCRIPT), "--github-env"], env=env, text=True)
            self.assertIn("CARGO_BUILD_JOBS=4", gh_env.read_text(encoding="utf-8"))
            self.assertIn("CARGO_BUILD_JOBS=4 (cpus=12, memory.max=8589934592)", out)


if __name__ == "__main__":
    unittest.main()
