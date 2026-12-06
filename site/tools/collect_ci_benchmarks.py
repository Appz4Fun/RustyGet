#!/usr/bin/env python3
"""Collect streaming PAR2 & DirectUnpack CI benchmarks and health into JSON.

Uses only the Python standard library so GitHub Pages workflows can run it
alongside locked site-build dependencies without extra packages.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import io
import json
import math
import os
import re
import statistics
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from datetime import datetime, timezone
from pathlib import Path

SCHEMA_VERSION = 1

EXPECTED_LEGS: tuple[str, ...] = (
    "ubuntu-24.04",
    "ubuntu-26.04",
    "ubuntu-24.04-arm",
    "ubuntu-26.04-arm",
    "macos-15",
)

SUITE_CASES: tuple[str, ...] = (
    "ram_part40",
    "live_fallback",
    "live_off",
    "manual",
    "repair_off",
)

LEGACY_CASES: tuple[str, ...] = (
    "ram_part40",
    "live_off",
    "manual",
    "repair_off",
)

CASE_META: dict[str, dict] = {
    "ram_part40": {
        "title": "Live PAR RAM repair + DirectUnpack patch",
        "policy_guard": False,
        "expected_status": "SUCCESS/UNPACK",
        "summary": (
            "Live PAR repairs the damaged volume in RAM while downloading, "
            "releases the DirectUnpack hold, and verifies zero disk reads."
        ),
    },
    "live_fallback": {
        "title": "Live PAR failure fallback -> post-download PAR + DirectUnpack resume",
        "policy_guard": False,
        "expected_status": "SUCCESS/UNPACK",
        "summary": (
            "Live PAR starts with a corrupt primary recovery volume, DirectUnpack pauses, "
            "post-download ParChecker unpauses zzz_fallback.vol1+1.par2 to heal part040, "
            "and DirectUnpack resumes."
        ),
    },
    "live_off": {
        "title": "LiveParRepair=no -> post-download PAR + DirectUnpack resume",
        "policy_guard": False,
        "expected_status": "SUCCESS/UNPACK",
        "summary": (
            "With LiveParRepair=no, DirectUnpack pauses for damage, post-download ParChecker "
            "repairs part040, DirectUnpack resumes and refills the hole, and Repair summary logs post slices."
        ),
    },
    "manual": {
        "title": "Policy guard: ParCheck=manual",
        "policy_guard": True,
        "expected_status": "WARNING/DAMAGED",
        "summary": (
            "Intentional policy guard: ParCheck=manual fetches all parity files without "
            "running repair and leaves damaged volumes untouched."
        ),
    },
    "repair_off": {
        "title": "Policy guard: ParRepair=no",
        "policy_guard": True,
        "expected_status": "WARNING/REPAIRABLE",
        "summary": (
            "Intentional policy guard: ParRepair=no verifies repairability without writing "
            "repairs and skips DirectUnpack resume."
        ),
    },
}

DEFAULT_HEADLINE_CASE = "ram_part40"
MAX_P99_CEILING_MS = 250.0
_COLLECT_ERRS = (
    urllib.error.URLError,
    TimeoutError,
    json.JSONDecodeError,
    OSError,
    zipfile.BadZipFile,
)


class _CrossHostAuthStripRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Strip GitHub bearer auth when redirecting to Azure Blob artifact storage."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        redirected = super().redirect_request(req, fp, code, msg, headers, newurl)
        if redirected is None:
            return None
        old_host = urllib.parse.urlsplit(req.full_url).netloc.lower()
        new_host = urllib.parse.urlsplit(newurl).netloc.lower()
        if old_host != new_host:
            redirected.remove_header("Authorization")
            redirected.remove_header("authorization")
        return redirected


_OPENER = urllib.request.build_opener(_CrossHostAuthStripRedirectHandler())


def histogram_percentiles(
    histogram: list[list[int]], total_callbacks: int | None = None
) -> dict[str, list[int]]:
    """Compute exact log-linear bucket [lower_ns, upper_ns] bounds for key percentiles."""
    observed = sum(row[2] for row in histogram)
    total = total_callbacks if total_callbacks is not None else observed
    if not histogram or observed <= 0 or total != observed:
        return {}
    targets = {
        "p50": max(1, math.ceil(total * 0.50)),
        "p90": max(1, math.ceil(total * 0.90)),
        "p95": max(1, math.ceil(total * 0.95)),
        "p99": max(1, math.ceil(total * 0.99)),
        "max": total,
    }
    remaining = dict(targets)
    out: dict[str, list[int]] = {}
    cumulative = 0
    for lower_ns, upper_ns, count in histogram:
        cumulative += count
        for label in list(remaining):
            if cumulative >= remaining[label]:
                out[label] = [int(lower_ns), int(upper_ns)]
                del remaining[label]
    return out


def _strip_histogram(cb: dict | None) -> dict | None:
    if not isinstance(cb, dict):
        return None
    out = dict(cb)
    hist = out.pop("histogram", None)
    if "percentiles" not in out and isinstance(hist, list):
        pct = histogram_percentiles(hist, out.get("callbacks"))
        if pct:
            out["percentiles"] = pct
    return out


def _compact_metrics(metrics: list[dict] | None) -> list[dict]:
    """Retain compact live-repair timing events for dashboard display."""
    if not isinstance(metrics, list):
        return []
    keep_keys = (
        "event",
        "nzb_id",
        "generation",
        "captured_articles",
        "captured_bytes",
        "ram_bytes_verified",
        "source_bytes_read",
        "backfill_bytes_read",
        "recovery_bytes_read",
        "target_verification_bytes_read",
        "ready_recovery",
        "verified_slices",
        "total_slices",
        "writer_wait_ns",
        "operation_wait_ns",
        "repair_attempts",
        "repair_completed_calls",
        "target_bytes_written",
        "matrix_ns",
        "decode_ns",
        "target_write_ns",
        "target_sync_ns",
        "target_verification_ns",
        "repair_call_ns",
        "count_ready_to_handoff_ns",
    )
    compacted = []
    for item in metrics:
        if not isinstance(item, dict):
            continue
        if item.get("event") in ("repair_complete", "disposed"):
            compacted.append({k: item[k] for k in keep_keys if k in item})
    return compacted


def normalize_case_record(raw: dict) -> dict:
    """Normalize a single case outcome from either compact summary or result.json."""
    case = str(raw.get("case") or "")
    meta = dict(CASE_META.get(case, {}))
    raw_meta = raw.get("case_meta")
    if isinstance(raw_meta, dict) and raw_meta:
        meta.update(raw_meta)
    cb = _strip_histogram(raw.get("callback_metrics"))
    policy_guard = bool(raw.get("policy_guard", meta.get("policy_guard", False)))
    rec_reqs = raw.get("recovery_requests_count")
    if rec_reqs is None and isinstance(raw.get("recovery_requests"), list):
        rec_reqs = len(raw["recovery_requests"])
    record: dict = {
        "case": case,
        "state": "recorded",
        "passed": bool(raw.get("passed")),
        "status": raw.get("status"),
        "par_status": raw.get("par_status"),
        "repair_summary": raw.get("repair_summary"),
        "policy_guard": policy_guard,
        "case_meta": meta,
        "graceful_daemon_exit": raw.get("graceful_daemon_exit"),
        "binary_sha256": raw.get("binary_sha256"),
        "recovery_requests_count": int(rec_reqs or 0),
        "metrics": _compact_metrics(raw.get("metrics")),
        "callback_metrics": cb,
        "callbacks_expected_min": raw.get("callbacks_expected_min"),
        "error": raw.get("error"),
    }
    if raw.get("accounting_anomaly"):
        record["accounting_anomaly"] = raw["accounting_anomaly"]
    return record


def parse_compact_summary_bytes(data: bytes) -> dict:
    """Parse rustyget-streaming-par-summary.json bytes and strip any raw histograms."""
    payload = json.loads(data.decode("utf-8"))
    cases = [normalize_case_record(c) for c in payload.get("cases", [])]
    return {
        "schema_version": int(payload.get("schema_version") or 1),
        "source_kind": "compact_summary",
        "platform": payload.get("platform"),
        "machine": payload.get("machine"),
        "all_passed": bool(payload.get("all_passed")),
        "cases": {c["case"]: c for c in cases if c.get("case")},
    }


def _extract_repair_summary_from_log(log_bytes: bytes, case: str) -> str | None:
    text = log_bytes.decode("utf-8", errors="replace")
    target = f"Repair summary for StreamingPar-{case}: "
    matches = re.findall(re.escape(target) + r"([^\r\n]+)", text)
    return matches[-1].strip() if matches else None


def parse_artifact_zip(zip_path: Path, prefer_compact: bool) -> dict:
    """Extract only summary/result JSON and Repair summary log lines from an artifact zip."""
    with zipfile.ZipFile(zip_path, "r") as zf:
        names = zf.namelist()
        compact_name = next(
            (n for n in names if n.endswith("rustyget-streaming-par-summary.json")),
            None,
        )
        if compact_name is not None:
            parsed = parse_compact_summary_bytes(zf.read(compact_name))
            if not prefer_compact:
                parsed["source_kind"] = "legacy_zip_with_compact_summary"
            return parsed

        result_names = sorted(n for n in names if n.endswith("/result.json") or n == "result.json")
        name_set = set(names)
        cases: dict[str, dict] = {}
        for res_name in result_names:
            raw = json.loads(zf.read(res_name).decode("utf-8"))
            case = raw.get("case")
            if not case:
                continue
            if not raw.get("repair_summary"):
                log_name = (
                    res_name[: -len("result.json")] + "nzbget.log"
                    if res_name.endswith("result.json")
                    else ""
                )
                if log_name in name_set:
                    raw["repair_summary"] = _extract_repair_summary_from_log(
                        zf.read(log_name), case
                    )
            norm = normalize_case_record(raw)
            cases[norm["case"]] = norm

        return {
            "schema_version": 1,
            "source_kind": "legacy_zip",
            "platform": None,
            "machine": None,
            "all_passed": bool(cases) and all(c.get("passed") for c in cases.values()),
            "cases": cases,
        }


def _iso_duration_s(started: str | None, completed: str | None) -> int | None:
    if not started or not completed:
        return None
    try:
        t0 = datetime.fromisoformat(started.replace("Z", "+00:00"))
        t1 = datetime.fromisoformat(completed.replace("Z", "+00:00"))
        return max(0, int((t1 - t0).total_seconds()))
    except ValueError:
        return None


def _api_headers(token: str | None) -> dict[str, str]:
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "RustyGet-CI-Benchmark-Collector/1.0",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def _fetch_json(url: str, token: str | None) -> dict:
    req = urllib.request.Request(url, headers=_api_headers(token))
    with _OPENER.open(req, timeout=60) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _download_to_temp(url: str, token: str | None, tmp_dir: Path, filename: str) -> Path:
    dest = tmp_dir / filename
    req = urllib.request.Request(url, headers=_api_headers(token))
    with _OPENER.open(req, timeout=180) as resp, open(dest, "wb") as out:
        while True:
            chunk = resp.read(256 * 1024)
            if not chunk:
                break
            out.write(chunk)
    return dest


def _case_expected_status_ok(case: str, rec: dict) -> tuple[bool, str | None]:
    status = rec.get("status") or ""
    par_status = rec.get("par_status") or ""
    if case in ("ram_part40", "live_fallback", "live_off"):
        if not status.startswith("SUCCESS"):
            return False, f"{case}: expected SUCCESS status, got {status or 'missing'}"
        return True, None
    if case == "manual":
        if par_status != "MANUAL":
            return False, f"manual: expected ParStatus MANUAL, got {par_status or 'missing'}"
        return True, None
    if case == "repair_off":
        if status != "WARNING/REPAIRABLE":
            return False, f"repair_off: expected WARNING/REPAIRABLE, got {status or 'missing'}"
        return True, None
    return True, None


def _short_err(err: object, limit: int = 140) -> str:
    txt = str(err or "failed").strip()
    if len(txt) <= limit:
        return txt
    return txt[: limit - 3].rstrip() + "..."


def evaluate_run_health(run: dict) -> dict:
    """Evaluate per-case & per-leg integrity and return structured test_health."""
    legs = run.get("legs") or {}
    has_live_fallback = any(
        isinstance(leg.get("cases"), dict) and "live_fallback" in leg["cases"]
        and leg["cases"]["live_fallback"].get("state") != "not_in_suite"
        for leg in legs.values()
        if isinstance(leg, dict)
    )
    required_cases = SUITE_CASES if has_live_fallback else LEGACY_CASES
    suite_mode = "5-case" if has_live_fallback else "4-case-legacy"

    broken_reasons: list[str] = []
    warning_reasons: list[str] = []
    anomalies: list[str] = []
    run_collection_errors = [
        str(e) for e in (run.get("collection_errors") or []) if str(e).strip()
    ]

    run_conclusion = (run.get("conclusion") or "").lower()
    if run_conclusion in ("failure", "timed_out", "startup_failure", "action_required"):
        broken_reasons.append(f"workflow run concluded {run_conclusion}")

    succeeded_with_metrics = 0
    for leg_name in EXPECTED_LEGS:
        leg = legs.get(leg_name)
        if not isinstance(leg, dict):
            leg = {"conclusion": "missing", "cases": {}}
            legs[leg_name] = leg
        conclusion = (leg.get("conclusion") or "missing").lower()
        cases = leg.get("cases")
        if not isinstance(cases, dict):
            cases = {}
            leg["cases"] = cases

        if not has_live_fallback and "live_fallback" not in cases:
            cases["live_fallback"] = {
                "case": "live_fallback",
                "state": "not_in_suite",
                "policy_guard": False,
                "case_meta": CASE_META["live_fallback"],
            }

        if conclusion in ("failure", "timed_out"):
            broken_reasons.append(f"{leg_name}: job {conclusion}")
        elif conclusion in ("cancelled", "skipped", "missing", "neutral"):
            warning_reasons.append(f"{leg_name}: job {conclusion}")

        if conclusion == "success":
            if not cases:
                col_err = leg.get("collection_error") or (
                    run_collection_errors[0] if run_collection_errors else None
                )
                if col_err:
                    warning_reasons.append(f"{leg_name}: {col_err}")
                else:
                    broken_reasons.append(f"{leg_name}: succeeded without streaming PAR artifact")
                continue
            leg_ok = True
            for case in required_cases:
                rec = cases.get(case)
                if not isinstance(rec, dict) or rec.get("state") == "not_in_suite":
                    broken_reasons.append(f"{leg_name}/{case}: missing case output")
                    leg_ok = False
                    continue
                if not rec.get("passed"):
                    err = _short_err(rec.get("error"))
                    broken_reasons.append(f"{leg_name}/{case}: passed=false ({err})")
                    leg_ok = False
                ok_status, status_msg = _case_expected_status_ok(case, rec)
                if not ok_status and status_msg:
                    broken_reasons.append(f"{leg_name}/{status_msg}")
                    leg_ok = False
                cb = rec.get("callback_metrics")
                if not isinstance(cb, dict):
                    broken_reasons.append(f"{leg_name}/{case}: missing callback_metrics")
                    leg_ok = False
                else:
                    if cb.get("valid") is not True:
                        broken_reasons.append(f"{leg_name}/{case}: callback_metrics.valid != true")
                        leg_ok = False
                    if cb.get("quiescent") is not True:
                        broken_reasons.append(f"{leg_name}/{case}: callback_metrics.quiescent != true")
                        leg_ok = False
                    exp_min = rec.get("callbacks_expected_min")
                    if isinstance(exp_min, int) and isinstance(cb.get("callbacks"), int):
                        if cb["callbacks"] < exp_min:
                            broken_reasons.append(
                                f"{leg_name}/{case}: callbacks {cb['callbacks']} < min {exp_min}"
                            )
                            leg_ok = False
                if case == "live_off":
                    rs = rec.get("repair_summary") or ""
                    if rs.startswith("not repaired:"):
                        msg = (
                            "legacy post-download Repair summary accounting bug "
                            "(logged 'not repaired: 0.0 MB' despite SUCCESS/UNPACK)"
                        )
                        rec["accounting_anomaly"] = msg
                        if has_live_fallback:
                            broken_reasons.append(f"{leg_name}/live_off: {rs}")
                            leg_ok = False
                        else:
                            anomalies.append(f"{leg_name}/live_off: {msg}")
            if leg_ok:
                succeeded_with_metrics += 1
        elif cases:
            # Failed/cancelled leg may still have partial artifacts (always-uploaded evidence).
            for case, rec in cases.items():
                if not isinstance(rec, dict) or rec.get("state") == "not_in_suite":
                    continue
                if rec.get("passed") is False:
                    err = _short_err(rec.get("error"))
                    broken_reasons.append(f"{leg_name}/{case}: {err}")

    if broken_reasons:
        state = "broken_test"
        severity = "caution"
    elif warning_reasons or run_conclusion == "cancelled" or run_collection_errors:
        for err in run_collection_errors:
            if err not in warning_reasons:
                warning_reasons.append(err)
        if succeeded_with_metrics == 0 and not run_collection_errors:
            state = "broken_test"
            severity = "caution"
            broken_reasons.append("no runner leg completed with valid benchmark metrics")
        else:
            state = "incomplete_legs"
            severity = "warning"
    else:
        state = "healthy"
        severity = "ok"

    return {
        "state": state,
        "severity": severity,
        "suite_mode": suite_mode,
        "legs_total": len(EXPECTED_LEGS),
        "legs_succeeded": sum(
            1
            for name in EXPECTED_LEGS
            if (legs.get(name) or {}).get("conclusion") == "success"
        ),
        "legs_cancelled": sum(
            1
            for name in EXPECTED_LEGS
            if (legs.get(name) or {}).get("conclusion") == "cancelled"
        ),
        "legs_failed": sum(
            1
            for name in EXPECTED_LEGS
            if (legs.get(name) or {}).get("conclusion") in ("failure", "timed_out")
        ),
        "broken_reasons": broken_reasons,
        "warning_reasons": warning_reasons,
        "accounting_anomalies": anomalies,
    }


def _extract_p99_ns(rec: dict | None) -> int | None:
    if not isinstance(rec, dict):
        return None
    cb = rec.get("callback_metrics")
    if not isinstance(cb, dict):
        return None
    if cb.get("valid") is not True or cb.get("quiescent") is not True:
        return None
    val = cb.get("p99_upper_ns")
    return int(val) if isinstance(val, int) and val > 0 else None


def _extract_p50_ns(rec: dict | None) -> int | None:
    if not isinstance(rec, dict):
        return None
    cb = rec.get("callback_metrics")
    if not isinstance(cb, dict):
        return None
    pct = cb.get("percentiles")
    if isinstance(pct, dict) and isinstance(pct.get("p50"), list) and len(pct["p50"]) == 2:
        return int(pct["p50"][1])
    return None


def _extract_p95_ns(rec: dict | None) -> int | None:
    if not isinstance(rec, dict):
        return None
    cb = rec.get("callback_metrics")
    if not isinstance(cb, dict):
        return None
    pct = cb.get("percentiles")
    if isinstance(pct, dict) and isinstance(pct.get("p95"), list) and len(pct["p95"]) == 2:
        return int(pct["p95"][1])
    return None


def compute_platform_drift(runs: list[dict], headline_case: str = DEFAULT_HEADLINE_CASE) -> dict[str, dict]:
    """Compare each OS leg's latest valid callback p99 against prior valid baseline runs."""
    drift_by_leg: dict[str, dict] = {}
    for leg_name in EXPECTED_LEGS:
        samples: list[dict] = []
        for run in runs:
            leg = (run.get("legs") or {}).get(leg_name) or {}
            rec = (leg.get("cases") or {}).get(headline_case)
            if not isinstance(rec, dict) or not rec.get("passed"):
                continue
            p99_ns = _extract_p99_ns(rec)
            if p99_ns is None:
                continue
            live_events = [
                m for m in (rec.get("metrics") or []) if m.get("event") in ("repair_complete", "disposed")
            ]
            latest_ev = live_events[-1] if live_events else {}
            samples.append(
                {
                    "run_id": run.get("run_id"),
                    "head_sha": run.get("head_sha"),
                    "created_at": run.get("created_at"),
                    "p50_upper_ns": _extract_p50_ns(rec),
                    "p95_upper_ns": _extract_p95_ns(rec),
                    "p99_upper_ns": p99_ns,
                    "source_bytes_read": latest_ev.get("source_bytes_read"),
                    "decode_ns": latest_ev.get("decode_ns"),
                    "repair_call_ns": latest_ev.get("repair_call_ns"),
                    "target_write_ns": latest_ev.get("target_write_ns"),
                }
            )

        if not samples:
            drift_by_leg[leg_name] = {
                "leg": leg_name,
                "state": "no_data",
                "severity": "warning",
                "sample_count": 0,
                "latest": None,
                "baseline_p99_ns": None,
                "delta_ns": None,
                "delta_pct": None,
                "reason": "No passing valid samples recorded yet.",
            }
            continue

        latest = samples[0]
        latest_ns = latest["p99_upper_ns"]
        latest_ms = latest_ns / 1_000_000.0
        prior_ns = [s["p99_upper_ns"] for s in samples[1:]]

        if latest_ms > MAX_P99_CEILING_MS:
            baseline_ns = int(statistics.median(prior_ns)) if prior_ns else None
            delta_ns = latest_ns - baseline_ns if baseline_ns else None
            delta_pct = (
                round((delta_ns / baseline_ns) * 100.0, 1)
                if baseline_ns and delta_ns is not None
                else None
            )
            drift_by_leg[leg_name] = {
                "leg": leg_name,
                "state": "drastic_regression",
                "severity": "caution",
                "sample_count": len(samples),
                "latest": latest,
                "baseline_p99_ns": baseline_ns,
                "delta_ns": delta_ns,
                "delta_pct": delta_pct,
                "reason": (
                    f"Callback p99 {latest_ms:.2f} ms exceeds {MAX_P99_CEILING_MS:.0f} ms ceiling."
                ),
            }
            continue

        if len(prior_ns) < 3:
            baseline_ns = int(statistics.median(prior_ns)) if prior_ns else None
            drift_by_leg[leg_name] = {
                "leg": leg_name,
                "state": "baseline_forming",
                "severity": "ok",
                "sample_count": len(samples),
                "latest": latest,
                "baseline_p99_ns": baseline_ns,
                "delta_ns": (latest_ns - baseline_ns) if baseline_ns else None,
                "delta_pct": (
                    round(((latest_ns - baseline_ns) / baseline_ns) * 100.0, 1)
                    if baseline_ns
                    else None
                ),
                "reason": f"Baseline forming ({len(prior_ns)}/3 prior valid runs).",
            }
            continue

        baseline_ns = int(statistics.median(prior_ns))
        delta_ns = latest_ns - baseline_ns
        delta_ms = delta_ns / 1_000_000.0
        delta_pct = round((delta_ns / baseline_ns) * 100.0, 1) if baseline_ns > 0 else 0.0

        if delta_pct > 75.0 and delta_ms > 2.0:
            state = "drastic_regression"
            severity = "caution"
            reason = (
                f"p99 jumped +{delta_ms:.2f} ms (+{delta_pct:.1f}%) above "
                f"{baseline_ns / 1_000_000.0:.2f} ms median."
            )
        elif delta_pct > 35.0 and delta_ms > 0.5:
            state = "drift_warning"
            severity = "warning"
            reason = (
                f"p99 drifted +{delta_ms:.2f} ms (+{delta_pct:.1f}%) above "
                f"{baseline_ns / 1_000_000.0:.2f} ms median."
            )
        elif delta_pct < -25.0 and delta_ms < -0.5:
            state = "faster"
            severity = "ok"
            reason = (
                f"p99 improved by {abs(delta_ms):.2f} ms ({delta_pct:.1f}%) vs "
                f"{baseline_ns / 1_000_000.0:.2f} ms median."
            )
        else:
            state = "within_baseline"
            severity = "ok"
            reason = (
                f"p99 {latest_ms:.2f} ms tracks {baseline_ns / 1_000_000.0:.2f} ms "
                f"baseline ({delta_pct:+.1f}%)."
            )

        drift_by_leg[leg_name] = {
            "leg": leg_name,
            "state": state,
            "severity": severity,
            "sample_count": len(samples),
            "latest": latest,
            "baseline_p99_ns": baseline_ns,
            "delta_ns": delta_ns,
            "delta_pct": delta_pct,
            "reason": reason,
        }
    return drift_by_leg


def build_overall_banner(
    runs: list[dict], drift: dict[str, dict], collection_status: dict | None = None
) -> dict:
    """Summarize whether tests or callback latencies need human attention."""
    degraded_errors = (
        [str(e) for e in (collection_status.get("errors") or []) if str(e).strip()]
        if isinstance(collection_status, dict) and collection_status.get("state") == "degraded"
        else []
    )
    if not runs:
        summary = "No completed main-branch build runs were available to summarize."
        if degraded_errors:
            summary += f" Live GitHub API collection failed ({'; '.join(degraded_errors[:2])})."
        return {
            "level": "warning",
            "title": "No completed CI runs loaded",
            "summary": summary,
        }
    latest = runs[0]
    th = latest.get("test_health") or {}
    short_sha = latest.get("head_short") or str(latest.get("head_sha") or "")[:8]
    run_id = latest.get("run_id")

    drastic = [d for d in drift.values() if d.get("state") == "drastic_regression"]
    warnings = [d for d in drift.values() if d.get("state") == "drift_warning"]

    if th.get("state") == "broken_test" or drastic:
        parts = []
        if th.get("state") == "broken_test":
            reasons = "; ".join(th.get("broken_reasons") or ["check failed"])
            parts.append(f"Latest main run {run_id} ({short_sha}) failed health checks: {reasons}.")
        if drastic:
            legs_txt = ", ".join(f"{d['leg']} ({d['reason']})" for d in drastic)
            parts.append(f"Drastic callback latency regression on {legs_txt}.")
        if degraded_errors:
            parts.append(f"Live API collection also degraded ({'; '.join(degraded_errors[:2])}).")
        return {
            "level": "caution",
            "title": "CI test failure or drastic latency regression detected",
            "summary": " ".join(parts),
        }

    if th.get("state") == "incomplete_legs" or warnings or degraded_errors:
        parts = []
        if th.get("state") == "incomplete_legs":
            reasons = "; ".join(th.get("warning_reasons") or ["incomplete legs"])
            parts.append(
                f"Latest main run {run_id} ({short_sha}) completed with incomplete legs: {reasons}."
            )
        if warnings:
            legs_txt = ", ".join(f"{d['leg']} ({d['reason']})" for d in warnings)
            parts.append(f"Callback latency drift warning on {legs_txt}.")
        if degraded_errors:
            parts.append(
                f"Live GitHub API collection failed ({'; '.join(degraded_errors[:2])}); showing partial or cached seed data."
            )
        title = (
            "Live CI benchmark collection degraded"
            if degraded_errors and th.get("state") != "incomplete_legs" and not warnings
            else "CI runner legs incomplete, collection degraded, or latency drift warning"
        )
        return {
            "level": "warning",
            "title": title,
            "summary": " ".join(parts),
        }

    return {
        "level": "help",
        "title": "All CI legs healthy and callback latency within baseline",
        "summary": (
            f"Run {run_id} ({short_sha}) passed all {th.get('legs_succeeded', 0)}/"
            f"{th.get('legs_total', len(EXPECTED_LEGS))} runner legs with quiescent callback metrics."
        ),
    }


def _collect_run_from_api(
    repo: str, run_meta: dict, token: str | None, tmp_dir: Path
) -> dict:
    run_id = int(run_meta["id"])
    run_errors: list[str] = []
    legs: dict[str, dict] = {name: {"conclusion": "missing", "cases": {}} for name in EXPECTED_LEGS}
    try:
        jobs_data = _fetch_json(
            f"https://api.github.com/repos/{repo}/actions/runs/{run_id}/jobs?per_page=100",
            token,
        )
    except _COLLECT_ERRS as exc:
        jobs_data = {}
        run_errors.append(f"jobs list failed: {_short_err(exc)}")

    for job in jobs_data.get("jobs", []):
        name = str(job.get("name") or "")
        m = re.fullmatch(r"test \(([^)]+)\)", name)
        if not m:
            continue
        leg_name = m.group(1)
        legs[leg_name] = {
            "job_id": job.get("id"),
            "status": job.get("status"),
            "conclusion": job.get("conclusion"),
            "html_url": job.get("html_url"),
            "started_at": job.get("started_at"),
            "completed_at": job.get("completed_at"),
            "duration_s": _iso_duration_s(job.get("started_at"), job.get("completed_at")),
            "cases": {},
        }

    try:
        artifacts_data: dict | None = _fetch_json(
            f"https://api.github.com/repos/{repo}/actions/runs/{run_id}/artifacts?per_page=100",
            token,
        )
    except _COLLECT_ERRS as exc:
        artifacts_data = None
        run_errors.append(f"artifacts list failed: {_short_err(exc)}")

    if artifacts_data is not None:
        by_name = {
            str(a.get("name") or ""): a
            for a in artifacts_data.get("artifacts", [])
            if not a.get("expired")
        }

        def _download_leg(leg_name: str, chosen: dict, prefer_compact: bool) -> tuple[str, dict, dict]:
            safe_leg = re.sub(r"[^A-Za-z0-9._-]+", "_", leg_name)
            zip_path = _download_to_temp(
                chosen["archive_download_url"],
                token,
                tmp_dir,
                f"run-{run_id}-{safe_leg}.zip",
            )
            try:
                parsed = parse_artifact_zip(zip_path, prefer_compact=prefer_compact)
                return leg_name, chosen, parsed
            finally:
                try:
                    zip_path.unlink()
                except OSError:
                    pass

        futures: dict[concurrent.futures.Future, str] = {}
        with concurrent.futures.ThreadPoolExecutor(max_workers=5) as pool:
            for leg_name in EXPECTED_LEGS:
                compact_art = by_name.get(f"streaming-par-metrics-{leg_name}")
                full_art = by_name.get(f"streaming-par-{leg_name}")
                chosen = compact_art or full_art
                if not chosen or not chosen.get("archive_download_url"):
                    continue
                fut = pool.submit(_download_leg, leg_name, chosen, chosen is compact_art)
                futures[fut] = leg_name
            for fut in concurrent.futures.as_completed(futures):
                leg_name = futures[fut]
                try:
                    _, chosen, parsed = fut.result()
                except _COLLECT_ERRS as exc:
                    err_msg = f"artifact download failed: {_short_err(exc)}"
                    legs[leg_name]["collection_error"] = err_msg
                    run_errors.append(f"{leg_name}: {err_msg}")
                    continue
                legs[leg_name]["artifact_name"] = chosen["name"]
                legs[leg_name]["artifact_size_bytes"] = chosen.get("size_in_bytes")
                legs[leg_name]["source_kind"] = parsed.get("source_kind")
                legs[leg_name]["cases"] = parsed.get("cases", {})

    head_sha = str(run_meta.get("head_sha") or "")
    commit_msg = str(
        (run_meta.get("head_commit") or {}).get("message")
        or run_meta.get("display_title")
        or ""
    ).splitlines()[0]
    run_obj: dict = {
        "run_id": run_id,
        "run_number": run_meta.get("run_number"),
        "head_sha": head_sha,
        "head_short": head_sha[:8],
        "head_message": commit_msg,
        "event": run_meta.get("event"),
        "conclusion": run_meta.get("conclusion"),
        "created_at": run_meta.get("created_at"),
        "updated_at": run_meta.get("updated_at"),
        "html_url": run_meta.get("html_url"),
        "legs": legs,
    }
    if run_errors:
        run_obj["collection_errors"] = run_errors
    run_obj["test_health"] = evaluate_run_health(run_obj)
    return run_obj


def _normalize_existing_run(run: dict) -> dict:
    """Re-normalize and re-evaluate a cached seed run."""
    legs = {}
    for leg_name in EXPECTED_LEGS:
        src_leg = (run.get("legs") or {}).get(leg_name) or {}
        norm_cases = {}
        for cname, cdata in (src_leg.get("cases") or {}).items():
            if isinstance(cdata, dict) and cdata.get("state") == "not_in_suite":
                norm_cases[cname] = cdata
            elif isinstance(cdata, dict):
                norm_cases[cname] = normalize_case_record(cdata)
        legs[leg_name] = {**src_leg, "cases": norm_cases}
    out = {**run, "legs": legs}
    out["test_health"] = evaluate_run_health(out)
    return out


def _detect_git_short_sha(repo_root: Path) -> str | None:
    try:
        return (
            subprocess.run(
                ["git", "rev-parse", "--short=8", "HEAD"],
                cwd=repo_root,
                capture_output=True,
                text=True,
                check=True,
            ).stdout.strip()
            or None
        )
    except (OSError, subprocess.CalledProcessError):
        return None


def _load_local_verification(
    path: Path, label: str, sha: str | None
) -> dict:
    parsed = parse_compact_summary_bytes(path.read_bytes())
    cases = parsed["cases"]
    sha_val = sha or _detect_git_short_sha(Path.cwd())
    return {
        "label": label,
        "commit_short": sha_val,
        "platform": parsed.get("platform"),
        "machine": parsed.get("machine"),
        "all_passed": parsed.get("all_passed"),
        "recorded_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "suite_mode": "5-case" if "live_fallback" in cases else "4-case-legacy",
        "cases": cases,
    }


def collect(
    *,
    repo: str,
    branch: str,
    workflow: str,
    limit: int,
    seed: Path | None,
    local_summary: Path | None,
    local_label: str,
    local_sha: str | None,
    offline: bool,
    token: str | None,
) -> dict:
    """Collect CI runs, merge optional seed & local verification, compute drift and banner."""
    seed_runs: dict[int, dict] = {}
    seed_local: dict | None = None
    if seed and seed.is_file():
        seed_payload = json.loads(seed.read_text(encoding="utf-8"))
        for r in seed_payload.get("runs", []):
            if isinstance(r, dict) and r.get("run_id"):
                seed_runs[int(r["run_id"])] = _normalize_existing_run(r)
        if isinstance(seed_payload.get("local_verification"), dict):
            seed_local = seed_payload["local_verification"]

    fetched: dict[int, dict] = {}
    collection_errors: list[str] = []
    if not offline:
        try:
            url = (
                f"https://api.github.com/repos/{repo}/actions/workflows/{workflow}/runs"
                f"?branch={urllib.parse.quote(branch)}&status=completed&per_page={max(limit * 2, 20)}"
            )
            runs_meta = _fetch_json(url, token).get("workflow_runs", [])
            with tempfile.TemporaryDirectory(prefix="rg-ci-bench-") as tmp:
                tmp_dir = Path(tmp)
                for rm in runs_meta[:limit]:
                    rid = int(rm["id"])
                    cached = seed_runs.get(rid)
                    cached_clean = (
                        cached is not None
                        and cached.get("updated_at") == rm.get("updated_at")
                        and not cached.get("collection_errors")
                        and not any(
                            isinstance(lg, dict) and lg.get("collection_error")
                            for lg in (cached.get("legs") or {}).values()
                        )
                    )
                    if cached_clean:
                        fetched[rid] = cached
                    else:
                        run_obj = _collect_run_from_api(repo, rm, token, tmp_dir)
                        fetched[rid] = run_obj
                        for err in run_obj.get("collection_errors") or []:
                            collection_errors.append(f"run {rid}: {err}")
        except _COLLECT_ERRS as exc:
            err_msg = f"workflow_runs list failed: {_short_err(exc)}"
            collection_errors.append(err_msg)
            print(
                f"warning: GitHub API collection failed ({exc}); using partial/seed data",
                file=sys.stderr,
            )

    combined = dict(seed_runs)
    combined.update(fetched)
    ordered_runs = sorted(
        combined.values(),
        key=lambda r: (str(r.get("created_at") or ""), int(r.get("run_id") or 0)),
        reverse=True,
    )[:limit]

    collection_status = {
        "state": "offline" if offline else ("degraded" if collection_errors else "ok"),
        "errors": collection_errors,
    }
    drift = compute_platform_drift(ordered_runs)
    banner = build_overall_banner(ordered_runs, drift, collection_status=collection_status)

    local_ver = (
        _load_local_verification(local_summary, local_label, local_sha)
        if local_summary and local_summary.is_file()
        else seed_local
    )

    return {
        "schema_version": SCHEMA_VERSION,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "repo": repo,
        "branch": branch,
        "workflow": workflow,
        "expected_legs": list(EXPECTED_LEGS),
        "suite_cases": list(SUITE_CASES),
        "case_meta": CASE_META,
        "collection_status": collection_status,
        "overall_banner": banner,
        "platform_drift": drift,
        "local_verification": local_ver,
        "runs": ordered_runs,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", default="Appz4Fun/RustyGet")
    parser.add_argument("--branch", default="main")
    parser.add_argument("--workflow", default="build.yml")
    parser.add_argument("--limit", type=int, default=10)
    parser.add_argument("--seed", type=Path, default=None)
    parser.add_argument("--local-summary", type=Path, default=None)
    parser.add_argument("--local-label", default="macOS arm64 (local verification)")
    parser.add_argument("--local-sha", default=None)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--offline", action="store_true")
    args = parser.parse_args(argv)

    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    payload = collect(
        repo=args.repo,
        branch=args.branch,
        workflow=args.workflow,
        limit=args.limit,
        seed=args.seed,
        local_summary=args.local_summary,
        local_label=args.local_label,
        local_sha=args.local_sha,
        offline=args.offline,
        token=token,
    )
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(
        f"wrote {len(payload['runs'])} CI run(s) to {args.out} "
        f"(banner: {payload['overall_banner']['level']})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
