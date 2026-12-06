#!/usr/bin/env python3
"""Unit tests for site/tools/collect_ci_benchmarks.py."""

from __future__ import annotations

import importlib.util
import json
import sys
import tempfile
import types
import unittest
import urllib.error
from unittest import mock
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import collect_ci_benchmarks as cb


def _sample_cb_metrics(*, p99_ns: int = 8_000_000, valid: bool = True, quiescent: bool = True) -> dict:
    return {
        "version": 1,
        "report_id": 1,
        "boundary": "queuecoord.article_completed",
        "scope": "coordinator_lifetime",
        "quiescent": quiescent,
        "valid": valid,
        "callbacks": 304,
        "p99_lower_ns": max(1, p99_ns - 100_000),
        "p99_upper_ns": p99_ns,
        "percentiles": {
            "p50": [500_000, 600_000],
            "p90": [3_000_000, 3_500_000],
            "p95": [4_000_000, 4_500_000],
            "p99": [max(1, p99_ns - 100_000), p99_ns],
            "max": [p99_ns, p99_ns + 500_000],
        },
        "transport": "log_records_v1",
    }


def _healthy_cases(include_fallback: bool = True, p99_ns: int = 8_000_000, legacy_bug: bool = False) -> dict:
    cases = {
        "ram_part40": {
            "case": "ram_part40",
            "passed": True,
            "status": "SUCCESS/UNPACK",
            "par_status": "SUCCESS",
            "repair_summary": "repaired 1 slice(s) live (1 of 1 recovery blocks)",
            "policy_guard": False,
            "callback_metrics": _sample_cb_metrics(p99_ns=p99_ns),
            "callbacks_expected_min": 304,
            "metrics": [{"event": "repair_complete", "source_bytes_read": 0, "decode_ns": 2_000_000, "repair_call_ns": 4_000_000, "target_write_ns": 500_000}],
        },
        "live_off": {
            "case": "live_off",
            "passed": True,
            "status": "SUCCESS/UNPACK",
            "par_status": "SUCCESS",
            "repair_summary": (
                "not repaired: 0.0 MB of data files failed"
                if legacy_bug
                else "repaired 1 slice(s) after download (1 of 1 recovery blocks)"
            ),
            "policy_guard": False,
            "callback_metrics": _sample_cb_metrics(p99_ns=p99_ns),
            "callbacks_expected_min": 304,
        },
        "manual": {
            "case": "manual",
            "passed": True,
            "status": "WARNING/DAMAGED",
            "par_status": "MANUAL",
            "repair_summary": "not repaired: 0.0 MB of data files failed",
            "policy_guard": True,
            "callback_metrics": _sample_cb_metrics(p99_ns=p99_ns),
            "callbacks_expected_min": 304,
        },
        "repair_off": {
            "case": "repair_off",
            "passed": True,
            "status": "WARNING/REPAIRABLE",
            "par_status": "REPAIR_POSSIBLE",
            "repair_summary": "not repaired: 0.0 MB of data files failed",
            "policy_guard": True,
            "callback_metrics": _sample_cb_metrics(p99_ns=p99_ns),
            "callbacks_expected_min": 304,
        },
    }
    if include_fallback:
        cases["live_fallback"] = {
            "case": "live_fallback",
            "passed": True,
            "status": "SUCCESS/UNPACK",
            "par_status": "SUCCESS",
            "repair_summary": "repaired 1 slice(s) after download (1 of 1 recovery blocks)",
            "policy_guard": False,
            "callback_metrics": _sample_cb_metrics(p99_ns=p99_ns),
            "callbacks_expected_min": 304,
        }
    return cases


def _make_run(run_id: int, *, conclusion: str = "success", leg_overrides: dict | None = None, include_fallback: bool = True, p99_ns: int = 8_000_000, legacy_bug: bool = False) -> dict:
    legs = {}
    for leg_name in cb.EXPECTED_LEGS:
        legs[leg_name] = {
            "conclusion": "success",
            "duration_s": 600,
            "cases": _healthy_cases(include_fallback=include_fallback, p99_ns=p99_ns, legacy_bug=legacy_bug),
        }
    if leg_overrides:
        for k, v in leg_overrides.items():
            legs[k] = v
    run = {
        "run_id": run_id,
        "head_sha": f"{run_id:040x}",
        "head_short": f"{run_id:08x}",
        "head_message": f"commit {run_id}",
        "conclusion": conclusion,
        "created_at": f"2026-12-05T{10 + (run_id % 12):02d}:00:00Z",
        "html_url": f"https://example.invalid/runs/{run_id}",
        "legs": legs,
    }
    run["test_health"] = cb.evaluate_run_health(run)
    return run


class CollectCiBenchmarksTests(unittest.TestCase):
    def test_legacy_zip_parsing_extracts_repair_summary_and_strips_histogram(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            zpath = Path(tmp) / "legacy.zip"
            result_obj = {
                "case": "live_off",
                "passed": True,
                "status": "SUCCESS/UNPACK",
                "par_status": "SUCCESS",
                "callbacks_expected_min": 100,
                "callback_metrics": {
                    "version": 1,
                    "quiescent": True,
                    "valid": True,
                    "callbacks": 100,
                    "p99_lower_ns": 900,
                    "p99_upper_ns": 1000,
                    "histogram": [[100, 200, 50], [900, 1000, 50]],
                },
            }
            with zipfile.ZipFile(zpath, "w") as zf:
                zf.writestr("rustyget-streaming-par-live_off-abc/data/rel.part001.rar", b"RAR" * 1000)
                zf.writestr("rustyget-streaming-par-live_off-abc/result.json", json.dumps(result_obj))
                zf.writestr(
                    "rustyget-streaming-par-live_off-abc/nzbget.log",
                    "INFO Repair summary for StreamingPar-live_off: repaired 1 slice(s) after download (1 of 1 recovery blocks)\n",
                )
            parsed = cb.parse_artifact_zip(zpath, prefer_compact=False)
            self.assertEqual(parsed["source_kind"], "legacy_zip")
            rec = parsed["cases"]["live_off"]
            self.assertEqual(rec["repair_summary"], "repaired 1 slice(s) after download (1 of 1 recovery blocks)")
            self.assertNotIn("histogram", rec["callback_metrics"])
            self.assertEqual(rec["callback_metrics"]["percentiles"]["p50"], [100, 200])
            self.assertEqual(rec["callback_metrics"]["percentiles"]["p99"], [900, 1000])

    def test_compact_summary_zip_parsing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            zpath = Path(tmp) / "metrics.zip"
            compact = {
                "schema_version": 1,
                "platform": "linux",
                "machine": "aarch64",
                "all_passed": True,
                "cases": list(_healthy_cases(include_fallback=True).values()),
            }
            with zipfile.ZipFile(zpath, "w") as zf:
                zf.writestr("rustyget-streaming-par-summary.json", json.dumps(compact))
            parsed = cb.parse_artifact_zip(zpath, prefer_compact=True)
            self.assertEqual(parsed["source_kind"], "compact_summary")
            self.assertIn("live_fallback", parsed["cases"])
            self.assertTrue(parsed["all_passed"])

    def test_legacy_4case_health_and_anomaly_vs_incomplete_and_broken(self) -> None:
        legacy_run = _make_run(100, include_fallback=False, legacy_bug=True)
        self.assertEqual(legacy_run["test_health"]["state"], "healthy")
        self.assertEqual(legacy_run["test_health"]["suite_mode"], "4-case-legacy")
        self.assertEqual(legacy_run["legs"]["ubuntu-24.04"]["cases"]["live_fallback"]["state"], "not_in_suite")
        self.assertTrue(legacy_run["test_health"]["accounting_anomalies"])

        cancelled_run = _make_run(
            101,
            conclusion="cancelled",
            leg_overrides={"macos-15": {"conclusion": "cancelled", "cases": {}}},
        )
        self.assertEqual(cancelled_run["test_health"]["state"], "incomplete_legs")

        bad_metrics_cases = _healthy_cases(include_fallback=True)
        bad_metrics_cases["ram_part40"]["callback_metrics"] = _sample_cb_metrics(valid=False, quiescent=False)
        broken_run = _make_run(
            102,
            leg_overrides={"ubuntu-26.04": {"conclusion": "success", "cases": bad_metrics_cases}},
        )
        self.assertEqual(broken_run["test_health"]["state"], "broken_test")

    def test_platform_drift_thresholds(self) -> None:
        # < 3 prior samples -> baseline_forming
        r1 = _make_run(1, p99_ns=10_000_000)
        r2 = _make_run(2, p99_ns=10_000_000)
        drift_forming = cb.compute_platform_drift([r2, r1])
        self.assertEqual(drift_forming["ubuntu-24.04"]["state"], "baseline_forming")

        # 4 samples (~10ms baseline, +10% -> within_baseline; +50% +5ms -> drift_warning; +90% +9ms -> drastic_regression; -40% -4ms -> faster; >250ms ceiling -> drastic)
        base = [_make_run(i, p99_ns=10_000_000) for i in (1, 2, 3)]
        self.assertEqual(cb.compute_platform_drift([_make_run(4, p99_ns=11_000_000)] + base)["ubuntu-24.04"]["state"], "within_baseline")
        self.assertEqual(cb.compute_platform_drift([_make_run(5, p99_ns=15_000_000)] + base)["ubuntu-24.04"]["state"], "drift_warning")
        self.assertEqual(cb.compute_platform_drift([_make_run(6, p99_ns=19_000_000)] + base)["ubuntu-24.04"]["state"], "drastic_regression")
        self.assertEqual(cb.compute_platform_drift([_make_run(7, p99_ns=6_000_000)] + base)["ubuntu-24.04"]["state"], "faster")
        self.assertEqual(cb.compute_platform_drift([_make_run(8, p99_ns=260_000_000)] + [_make_run(9, p99_ns=240_000_000), _make_run(10, p99_ns=240_000_000), _make_run(11, p99_ns=240_000_000)])["ubuntu-24.04"]["state"], "drastic_regression")

    def test_offline_seed_and_local_summary_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            seed_path = tmp_dir / "seed.json"
            local_path = tmp_dir / "local.json"
            out_path = tmp_dir / "out.json"
            seed_path.write_text(json.dumps({"runs": [_make_run(200)]}), encoding="utf-8")
            local_path.write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "platform": "darwin",
                        "machine": "arm64",
                        "all_passed": True,
                        "cases": list(_healthy_cases(include_fallback=True).values()),
                    }
                ),
                encoding="utf-8",
            )
            rc = cb.main(
                [
                    "--offline",
                    "--seed",
                    str(seed_path),
                    "--local-summary",
                    str(local_path),
                    "--local-sha",
                    "deadbeef",
                    "--out",
                    str(out_path),
                ]
            )
            self.assertEqual(rc, 0)
            payload = json.loads(out_path.read_text(encoding="utf-8"))
            self.assertEqual(len(payload["runs"]), 1)
            self.assertEqual(payload["overall_banner"]["level"], "help")
            self.assertEqual(payload["local_verification"]["commit_short"], "deadbeef")
            self.assertEqual(payload["local_verification"]["suite_mode"], "5-case")

    def test_collect_preserves_failed_run_metadata_on_artifact_api_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            seed_path = Path(tmp) / "seed.json"
            healthy = _make_run(200)
            healthy["created_at"] = "2026-12-05T10:00:00Z"
            seed_path.write_text(json.dumps({"runs": [healthy]}), encoding="utf-8")

            failed_meta = {
                "id": 201,
                "run_number": 201,
                "head_sha": f"{201:040x}",
                "head_commit": {"message": "failing commit"},
                "event": "push",
                "conclusion": "failure",
                "created_at": "2026-12-05T11:00:00Z",
                "updated_at": "2026-12-05T11:10:00Z",
                "html_url": "https://example.invalid/runs/201",
            }
            jobs_payload = {
                "jobs": [
                    {
                        "id": idx + 1,
                        "name": f"test ({leg})",
                        "status": "completed",
                        "conclusion": "failure" if leg == "ubuntu-24.04-arm" else "success",
                        "html_url": f"https://example.invalid/jobs/{idx + 1}",
                        "started_at": "2026-12-05T11:00:00Z",
                        "completed_at": "2026-12-05T11:05:00Z",
                    }
                    for idx, leg in enumerate(cb.EXPECTED_LEGS)
                ]
            }

            def fake_fetch(url: str, token: str | None = None) -> dict:
                if "/actions/workflows/" in url:
                    return {"workflow_runs": [failed_meta]}
                if url.endswith("/jobs?per_page=100"):
                    return jobs_payload
                if url.endswith("/artifacts?per_page=100"):
                    raise urllib.error.URLError("502 Bad Gateway")
                raise AssertionError(f"unexpected url: {url}")

            with mock.patch.object(cb, "_fetch_json", side_effect=fake_fetch):
                payload = cb.collect(
                    repo="Appz4Fun/RustyGet",
                    branch="main",
                    workflow="build.yml",
                    limit=10,
                    seed=seed_path,
                    local_summary=None,
                    local_label="local",
                    local_sha=None,
                    offline=False,
                    token=None,
                )

            self.assertEqual(payload["runs"][0]["run_id"], 201)
            self.assertEqual(payload["runs"][0]["conclusion"], "failure")
            self.assertEqual(payload["runs"][0]["test_health"]["state"], "broken_test")
            self.assertEqual(payload["collection_status"]["state"], "degraded")
            self.assertTrue(payload["collection_status"]["errors"])
            self.assertEqual(payload["overall_banner"]["level"], "caution")

    def test_collect_marks_banner_warning_when_runs_api_fails_over_healthy_seed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            seed_path = Path(tmp) / "seed.json"
            seed_path.write_text(json.dumps({"runs": [_make_run(200)]}), encoding="utf-8")

            with mock.patch.object(
                cb, "_fetch_json", side_effect=urllib.error.URLError("API rate limit")
            ):
                payload = cb.collect(
                    repo="Appz4Fun/RustyGet",
                    branch="main",
                    workflow="build.yml",
                    limit=10,
                    seed=seed_path,
                    local_summary=None,
                    local_label="local",
                    local_sha=None,
                    offline=False,
                    token=None,
                )

            self.assertEqual(payload["collection_status"]["state"], "degraded")
            self.assertTrue(payload["collection_status"]["errors"])
            self.assertEqual(payload["overall_banner"]["level"], "warning")

    def test_charts_never_use_state_tokens_for_platform_series(self) -> None:
        build_path = Path(__file__).resolve().parents[1] / "build.py"
        stubs: dict[str, types.ModuleType] = {}
        for mod_name in (
            "jinja2",
            "markdown_it",
            "markdown_it.token",
            "mdit_py_plugins",
            "mdit_py_plugins.deflist",
            "mdit_py_plugins.tasklists",
        ):
            if mod_name in sys.modules:
                continue
            mod = types.ModuleType(mod_name)
            mod.Environment = object
            mod.FileSystemLoader = object
            mod.StrictUndefined = object
            mod.MarkdownIt = object
            mod.Token = object
            mod.deflist_plugin = object
            mod.tasklists_plugin = object
            stubs[mod_name] = mod

        with mock.patch.dict(sys.modules, stubs):
            spec = importlib.util.spec_from_file_location("site_build_under_test", build_path)
            assert spec and spec.loader
            build_mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(build_mod)

        trend_svg = build_mod._trend_chart_svg([_make_run(301), _make_run(300)], list(cb.EXPECTED_LEGS))
        import re

        polylines = re.findall(r"<polyline\b[^>]*>", trend_svg)
        self.assertEqual(len(polylines), len(cb.EXPECTED_LEGS))
        for pl in polylines:
            self.assertNotIn("var(--patina)", pl)
            self.assertNotIn("var(--amber)", pl)
            self.assertNotIn("var(--ember)", pl)

        drift_forming = cb.compute_platform_drift([_make_run(301)])
        bar_svg = build_mod._platform_bar_svg(drift_forming, list(cb.EXPECTED_LEGS))
        self.assertIn('fill="var(--steel)" fill-opacity="0.88"', bar_svg)
        self.assertNotIn('fill="var(--rust)" fill-opacity="0.88"', bar_svg)


if __name__ == "__main__":
    unittest.main()
