#!/usr/bin/env python3
"""Evaluate ProtoLens ablation runs with unified queue-only gcov coverage and non-parametric statistics.

Computes per-(target, variant) medians/IQR/means, time-aligned branch/line coverage AUC,
two-sided Mann-Whitney U p-values with Holm-Bonferroni correction, Vargha-Delaney A12
effect sizes, Phase 3 seed-family lineage attribution, Monitor conversion funnels, and
per-stage LLM token breakdowns. Exports JSON, Markdown, CSV curves, and a booktabs LaTeX table.
"""
from __future__ import annotations

from argparse import ArgumentParser
from collections import defaultdict
from datetime import datetime
from pathlib import Path
import csv
import json
import math
import statistics
import subprocess
import sys
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))


VARIANT_ORDER = (
    "vanilla",
    "v1_naive_llm",
    "v2_no_spec_diff",
    "v3_no_asr",
    "v4_no_calib_synth",
    "v5_no_monitor",
    "v6_monitor_no_gcov",
    "v7_local_llm",
    "full",
)

VARIANT_LABELS = {
    "vanilla": "Vanilla AFLNet",
    "v1_naive_llm": "V1: Naive-LLM",
    "v2_no_spec_diff": "V2: w/o SpecDiff",
    "v3_no_asr": "V3: w/o ASR",
    "v4_no_calib_synth": "V4: w/o CalibSynth",
    "v5_no_monitor": "V5: w/o Monitor",
    "v6_monitor_no_gcov": "V6: Monitor (No-gcov)",
    "v7_local_llm": "V7: Local-LLM (Qwen4-35B)",
    "full": "ProtoLens (Full)",
    "micro_single_agent": "Micro: Single-Agent",
    "micro_no_defender": "Micro: w/o Defender",
}


# ---------------------------------------------------------------------------
# Non-parametric statistics (Vargha-Delaney A12, Mann-Whitney U, Holm-Bonferroni)
# ---------------------------------------------------------------------------

def vargha_delaney_a12(xs: list[float], ys: list[float]) -> float | None:
    """Return A12 = P(X > Y) + 0.5 * P(X == Y)."""
    if not xs or not ys:
        return None
    wins = 0.0
    for x in xs:
        for y in ys:
            if x > y:
                wins += 1.0
            elif x == y:
                wins += 0.5
    return wins / (len(xs) * len(ys))


def a12_magnitude(a12: float | None) -> str:
    if a12 is None:
        return "n/a"
    diff = abs(a12 - 0.5)
    if diff < 0.06:
        return "negligible"
    if diff < 0.14:
        return "small"
    if diff < 0.21:
        return "medium"
    return "large"


def _exact_mann_whitney_u_cdf(n1: int, n2: int, u_max: int) -> float:
    """Exact probability P(U <= u_max) when there are no ties using DP."""
    # dp[i][u] = number of binary sequences with i ones and (k-i) zeros having U == u.
    total_combos = math.comb(n1 + n2, n1)
    dp = [[0] * (u_max + 1) for _ in range(n1 + 1)]
    dp[0][0] = 1
    for step in range(1, n1 + n2 + 1):
        new_dp = [[0] * (u_max + 1) for _ in range(n1 + 1)]
        max_ones = min(step, n1)
        for ones in range(max_ones + 1):
            zeros = step - ones
            # Place a zero (item from group 2) -> does not increase inversions wrt previous ones?
            # Wait: let U = number of (x in group 1, y in group 2) with x > y.
            # Processing sorted items from smallest to largest:
            # - Adding a group-2 item (y) adds 0 to U.
            # - Adding a group-1 item (x) is larger than all `zeros` group-2 items placed so far -> adds `zeros` to U.
            if zeros > 0 and zeros <= n2:
                prev = dp[ones]
                cur = new_dp[ones]
                for u in range(u_max + 1):
                    cur[u] += prev[u]
            if ones > 0 and zeros <= n2:
                prev = dp[ones - 1]
                cur = new_dp[ones]
                shift = zeros
                for u in range(u_max + 1 - shift):
                    cur[u + shift] += prev[u]
        dp = new_dp
    return sum(dp[n1]) / total_combos


def mann_whitney_u_pvalue(xs: list[float], ys: list[float]) -> tuple[float | None, float | None]:
    """Return (U_statistic_for_xs, two_sided_p_value)."""
    n1, n2 = len(xs), len(ys)
    if n1 == 0 or n2 == 0:
        return None, None
    try:
        from scipy.stats import mannwhitneyu  # type: ignore[import-not-found]

        res = mannwhitneyu(xs, ys, alternative="two-sided")
        return float(res.statistic), float(res.pvalue)
    except Exception:
        pass

    combined = [(val, 0) for val in xs] + [(val, 1) for val in ys]
    combined.sort(key=lambda item: item[0])
    ranks = [0.0] * len(combined)
    tie_sizes: list[int] = []
    idx = 0
    while idx < len(combined):
        end = idx + 1
        while end < len(combined) and combined[end][0] == combined[idx][0]:
            end += 1
        avg_rank = 0.5 * ((idx + 1) + end)
        for pos in range(idx, end):
            ranks[pos] = avg_rank
        if end - idx > 1:
            tie_sizes.append(end - idx)
        idx = end

    r1 = sum(ranks[i] for i, (_, grp) in enumerate(combined) if grp == 0)
    u1 = r1 - n1 * (n1 + 1) / 2.0
    u2 = n1 * n2 - u1
    u_min = min(u1, u2)

    if not tie_sizes and (n1 + n2) <= 24:
        cdf = _exact_mann_whitney_u_cdf(n1, n2, int(round(u_min)))
        return float(u1), float(min(1.0, 2.0 * cdf))

    n = n1 + n2
    tie_term = sum(t**3 - t for t in tie_sizes)
    denom_var = (n1 * n2 / 12.0) * ((n + 1.0) - (tie_term / (n * (n - 1.0)) if n > 1 else 0.0))
    if denom_var <= 0.0:
        return float(u1), 1.0
    mean_u = 0.5 * n1 * n2
    z = (abs(u1 - mean_u) - 0.5) / math.sqrt(denom_var)
    z = max(0.0, z)
    p = math.erfc(z / math.sqrt(2.0))
    return float(u1), float(min(1.0, max(0.0, p)))


def holm_bonferroni(pvalues: dict[str, float | None]) -> dict[str, float | None]:
    """Apply Holm-Bonferroni step-down adjustment across a family of p-values."""
    valid = [(key, p) for key, p in pvalues.items() if p is not None]
    valid.sort(key=lambda item: item[1])
    m = len(valid)
    adjusted: dict[str, float | None] = {key: None for key in pvalues}
    running_max = 0.0
    for rank, (key, p) in enumerate(valid):
        val = min(1.0, p * (m - rank))
        running_max = max(running_max, val)
        adjusted[key] = running_max
    return adjusted


# ---------------------------------------------------------------------------
# Artifact readers
# ---------------------------------------------------------------------------

def _read_json(path: Path) -> Any:
    if not path.is_file():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def _parse_fuzzer_stats(path: Path) -> dict[str, str]:
    if not path.is_file():
        return {}
    result: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if ":" not in line:
            continue
        key, val = line.split(":", 1)
        result[key.strip()] = val.strip()
    return result


def _as_float(value: Any, default: float = 0.0) -> float:
    try:
        text = str(value).strip().rstrip("%")
        return float(text)
    except (TypeError, ValueError):
        return default


def _as_int(value: Any, default: int = 0) -> int:
    try:
        return int(float(str(value).strip()))
    except (TypeError, ValueError):
        return default


def _campaign_start_epoch(run_dir: Path, output_dir: Path, stats: dict[str, str]) -> float | None:
    meta = _read_json(run_dir / "campaign_meta.json")
    if isinstance(meta, dict) and meta.get("start_epoch") is not None:
        return _as_float(meta["start_epoch"], 0.0) or None
    if stats.get("start_time"):
        val = _as_float(stats["start_time"], 0.0)
        if val > 0:
            return val
    fuzz_result = _read_json(run_dir / "fuzz_result.json")
    if isinstance(fuzz_result, dict) and fuzz_result.get("started_at"):
        try:
            dt = datetime.fromisoformat(str(fuzz_result["started_at"]).replace("Z", "+00:00"))
            return dt.timestamp()
        except ValueError:
            pass
    queue_dir = output_dir / "queue"
    if queue_dir.is_dir():
        mtimes = [p.stat().st_mtime for p in queue_dir.iterdir() if p.is_file() and not p.name.startswith(".")]
        if mtimes:
            return min(mtimes)
    return None


def _extract_llm_tokens(run_dir: Path) -> dict[str, dict[str, int]]:
    findings_dir = run_dir / "findings"
    by_stage: dict[str, dict[str, int]] = {}
    if not findings_dir.is_dir():
        return by_stage
    for path in sorted(findings_dir.glob("*.llm.jsonl")):
        stage = path.name[:-len(".llm.jsonl")]
        stage_totals = {"calls": 0, "prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for line in lines:
            line = line.strip()
            if not line:
                continue
            try:
                entry = json.loads(line)
            except ValueError:
                continue
            if not isinstance(entry, dict):
                continue
            usage = entry.get("usage")
            if not isinstance(usage, dict):
                resp = entry.get("response")
                raw = resp.get("raw") if isinstance(resp, dict) else None
                usage = raw.get("usage") if isinstance(raw, dict) else None
            if isinstance(usage, dict):
                prompt = _as_int(usage.get("prompt_tokens", usage.get("input_tokens", 0)))
                completion = _as_int(usage.get("completion_tokens", usage.get("output_tokens", 0)))
                total = _as_int(usage.get("total_tokens", prompt + completion)) or (prompt + completion)
                stage_totals["calls"] += 1
                stage_totals["prompt_tokens"] += prompt
                stage_totals["completion_tokens"] += completion
                stage_totals["total_tokens"] += total
        if stage_totals["calls"] > 0 or stage_totals["total_tokens"] > 0:
            by_stage[stage] = stage_totals
    return by_stage


def _compute_curve_and_auc(
    history: list[dict[str, Any]],
    *,
    start_epoch: float | None,
    duration_seconds: int,
    step_seconds: int,
) -> dict[str, Any]:
    points: list[tuple[float, int, float, int, float]] = []
    for item in history:
        if item.get("status") != "collected":
            continue
        summary = item.get("summary") or {}
        br = summary.get("branches") or {}
        ln = summary.get("lines") or {}
        mtime = item.get("source_mtime")
        if mtime is not None and start_epoch is not None:
            t_sec = max(0.0, float(mtime) - start_epoch)
        else:
            t_sec = float(item.get("sequence", len(points) + 1))
        points.append((
            t_sec,
            _as_int(br.get("hit", 0)),
            _as_float(br.get("percent", 0.0)),
            _as_int(ln.get("hit", 0)),
            _as_float(ln.get("percent", 0.0)),
        ))
    points.sort(key=lambda item: item[0])
    if not points:
        return {"grid": [], "branch_auc": None, "line_auc": None}

    horizon = max(1, duration_seconds)
    grid_times = list(range(0, horizon + 1, max(1, step_seconds)))
    if grid_times[-1] != horizon:
        grid_times.append(horizon)

    grid: list[dict[str, Any]] = []
    cur_bh, cur_bp, cur_lh, cur_lp = 0, 0.0, 0, 0.0
    p_idx = 0
    for t in grid_times:
        while p_idx < len(points) and points[p_idx][0] <= t:
            _, bh, bp, lh, lp = points[p_idx]
            cur_bh = max(cur_bh, bh)
            cur_bp = max(cur_bp, bp)
            cur_lh = max(cur_lh, lh)
            cur_lp = max(cur_lp, lp)
            p_idx += 1
        grid.append({
            "t_seconds": t,
            "branch_hit": cur_bh,
            "branch_percent": round(cur_bp, 3),
            "line_hit": cur_lh,
            "line_percent": round(cur_lp, 3),
        })

    # Right-continuous step-function AUC normalized by horizon duration.
    branch_area = 0.0
    line_area = 0.0
    for idx in range(len(grid) - 1):
        dt = grid[idx + 1]["t_seconds"] - grid[idx]["t_seconds"]
        branch_area += grid[idx]["branch_percent"] * dt
        line_area += grid[idx]["line_percent"] * dt
    return {
        "grid": grid,
        "branch_auc": round(branch_area / horizon, 4),
        "line_auc": round(line_area / horizon, 4),
    }


def _resolve_existing_dir(job: dict[str, Any], host_key: str, container_key: str) -> Path:
    host_val = job.get(host_key)
    if host_val and Path(host_val).exists():
        return Path(host_val)
    return Path(job[container_key])


def collect_trial_metrics(
    job: dict[str, Any],
    *,
    duration_seconds: int,
    step_seconds: int,
    allow_online_gcov_fallback: bool = False,
) -> dict[str, Any]:
    run_dir = _resolve_existing_dir(job, "host_run_dir", "run_dir")
    output_dir = _resolve_existing_dir(job, "host_output_dir", "output_dir")
    stats = _parse_fuzzer_stats(output_dir / "fuzzer_stats")
    start_epoch = _campaign_start_epoch(run_dir, output_dir, stats)

    # Strictly prefer queue-only gcov checkpoint to guarantee fair comparison across variants.
    q_cov_path = run_dir / "source_coverage_queue_only" / "checkpoint.json"
    cov_source = "queue_only"
    cov_checkpoint = _read_json(q_cov_path)
    if cov_checkpoint is None and allow_online_gcov_fallback:
        cov_checkpoint = _read_json(run_dir / "source_coverage" / "checkpoint.json")
        cov_source = "online_fallback_unfair_warning" if cov_checkpoint is not None else "missing"
    elif cov_checkpoint is None:
        cov_source = "missing"

    branch_hit = branch_total = line_hit = line_total = None
    branch_pct = line_pct = None
    curve_data: dict[str, Any] = {"grid": [], "branch_auc": None, "line_auc": None}
    if isinstance(cov_checkpoint, dict):
        history = cov_checkpoint.get("history") or []
        collected = [item for item in history if isinstance(item, dict) and item.get("status") == "collected"]
        if collected:
            final_summary = collected[-1].get("summary") or {}
            br = final_summary.get("branches") or {}
            ln = final_summary.get("lines") or {}
            branch_hit = _as_int(br.get("hit", 0))
            branch_total = _as_int(br.get("total", 0))
            branch_pct = _as_float(br.get("percent", 0.0))
            line_hit = _as_int(ln.get("hit", 0))
            line_total = _as_int(ln.get("total", 0))
            line_pct = _as_float(ln.get("percent", 0.0))
            curve_data = _compute_curve_and_auc(
                collected,
                start_epoch=start_epoch,
                duration_seconds=duration_seconds,
                step_seconds=step_seconds,
            )

    # Crashes and Time-to-First-Crash (TTE)
    crash_dir = output_dir / "replayable-crashes"
    if not crash_dir.is_dir():
        crash_dir = output_dir / "crashes"
    raw_crashes = (
        sorted(p for p in crash_dir.iterdir() if p.is_file() and not p.name.startswith((".", "README")))
        if crash_dir.is_dir()
        else []
    )
    first_crash_tte: float | None = None
    if raw_crashes and start_epoch is not None:
        first_crash_tte = round(max(0.0, min(p.stat().st_mtime for p in raw_crashes) - start_epoch), 2)

    crash_replay = _read_json(run_dir / "crash_replay.json")
    confirmed_crashes = (
        sum(1 for item in crash_replay.get("items", []) if isinstance(item, dict) and item.get("confirmed"))
        if isinstance(crash_replay, dict)
        else None
    )

    # Causal mechanism artifacts
    calib = _read_json(run_dir / "path_calibration.json")
    calib_summary = (
        {"probe_count": calib.get("probe_count", 0), "status_counts": calib.get("status_counts", {})}
        if isinstance(calib, dict)
        else None
    )

    seed_fb = _read_json(run_dir / "seed_feedback.json")
    seed_variants = seed_fb.get("by_variant", []) if isinstance(seed_fb, dict) else []

    monitor_manifest = _read_json(run_dir / "monitor_seed_manifest.json")
    monitor_funnel = None
    if isinstance(monitor_manifest, dict):
        seeds = monitor_manifest.get("seeds", [])
        if isinstance(seeds, list):
            submitted = len(seeds)
            executed = sum(
                1
                for s in seeds
                if isinstance(s, dict)
                and isinstance(s.get("execution_receipt"), dict)
                and s["execution_receipt"].get("executed") is True
            )
            saved = sum(
                1
                for s in seeds
                if isinstance(s, dict)
                and isinstance(s.get("execution_receipt"), dict)
                and s["execution_receipt"].get("outcome") == "saved_interesting"
            )
            monitor_funnel = {
                "submitted": submitted,
                "executed": executed,
                "saved_interesting": saved,
                "conversion_rate": round(saved / executed, 4) if executed > 0 else 0.0,
            }

    conflicts = _read_json(run_dir / "conflicts.json")
    conflict_ref = _read_json(run_dir / "conflict_reference_report.json")
    llm_tokens = _extract_llm_tokens(run_dir)
    total_tokens = sum(v["total_tokens"] for v in llm_tokens.values())

    return {
        "target": job["target"],
        "protocol": job.get("protocol", ""),
        "variant": job["variant"],
        "trial": job["trial"],
        "is_micro": bool(job.get("is_micro", False)),
        "coverage_source": cov_source,
        "branch_hit": branch_hit,
        "branch_total": branch_total,
        "branch_percent": branch_pct,
        "branch_auc": curve_data["branch_auc"],
        "line_hit": line_hit,
        "line_total": line_total,
        "line_percent": line_pct,
        "line_auc": curve_data["line_auc"],
        "curve": curve_data["grid"],
        "execs_done": _as_int(stats.get("execs_done", 0)) if stats else None,
        "execs_per_sec": _as_float(stats.get("execs_per_sec", 0.0)) if stats else None,
        "paths_total": _as_int(stats.get("paths_total", 0)) if stats else None,
        "raw_crash_count": len(raw_crashes),
        "confirmed_crash_count": confirmed_crashes,
        "first_crash_tte_seconds": first_crash_tte,
        "calibration": calib_summary,
        "seed_variants": seed_variants,
        "monitor_funnel": monitor_funnel,
        "conflict_count": len(conflicts) if isinstance(conflicts, list) else None,
        "conflict_reference": (
            {
                "accepted_count": conflict_ref.get("accepted_count", 0),
                "rejected_count": conflict_ref.get("rejected_count", 0),
            }
            if isinstance(conflict_ref, dict)
            else None
        ),
        "llm_tokens_by_stage": llm_tokens,
        "llm_total_tokens": total_tokens,
    }


def _quantile_summary(values: list[float]) -> dict[str, float | int | None]:
    if not values:
        return {"n": 0, "median": None, "mean": None, "sd": None, "q25": None, "q75": None, "iqr": None}
    s = sorted(values)
    med = statistics.median(s)
    mean = statistics.mean(s)
    sd = statistics.stdev(s) if len(s) >= 2 else 0.0
    if len(s) >= 2:
        qs = statistics.quantiles(s, n=4, method="inclusive")
        q25, q75 = qs[0], qs[2]
    else:
        q25 = q75 = s[0]
    return {
        "n": len(s),
        "median": round(med, 3),
        "mean": round(mean, 3),
        "sd": round(sd, 3),
        "q25": round(q25, 3),
        "q75": round(q75, 3),
        "iqr": round(q75 - q25, 3),
    }


def evaluate_ablation(
    manifest: dict[str, Any],
    *,
    run_missing_gcov: bool = False,
    allow_online_gcov_fallback: bool = False,
    step_seconds: int = 3600,
    baseline_variant: str = "full",
) -> dict[str, Any]:
    duration_seconds = int(manifest.get("duration_seconds") or 86400)
    jobs = manifest.get("jobs", [])

    if run_missing_gcov:
        for job in jobs:
            if job.get("is_micro") or not job.get("eval_coverage_script"):
                continue
            q_dir = Path(job["output_dir"]) / "queue"
            q_ckpt = Path(job["run_dir"]) / "source_coverage_queue_only" / "checkpoint.json"
            if q_dir.is_dir() and not q_ckpt.is_file():
                subprocess.run([job["eval_coverage_script"]], check=False)

    trial_records = [
        collect_trial_metrics(
            job,
            duration_seconds=duration_seconds,
            step_seconds=step_seconds,
            allow_online_gcov_fallback=allow_online_gcov_fallback,
        )
        for job in jobs
    ]

    grouped: dict[str, dict[str, list[dict[str, Any]]]] = defaultdict(lambda: defaultdict(list))
    micro_grouped: dict[str, dict[str, list[dict[str, Any]]]] = defaultdict(lambda: defaultdict(list))
    for rec in trial_records:
        if rec["is_micro"]:
            micro_grouped[rec["target"]][rec["variant"]].append(rec)
        else:
            grouped[rec["target"]][rec["variant"]].append(rec)

    by_target: dict[str, Any] = {}
    curve_rows: list[dict[str, Any]] = []

    for target in manifest.get("targets", sorted(grouped.keys())):
        variants_map = grouped.get(target, {})
        base_trials = variants_map.get(baseline_variant, [])
        base_branch_vals = [float(t["branch_percent"]) for t in base_trials if t["branch_percent"] is not None]
        base_branch_med = statistics.median(base_branch_vals) if base_branch_vals else None

        raw_pvalues: dict[str, float | None] = {}
        variant_stats: dict[str, Any] = {}
        ordered_variants = [v for v in VARIANT_ORDER if v in variants_map] + [
            v for v in sorted(variants_map) if v not in VARIANT_ORDER
        ]

        for variant in ordered_variants:
            trials = variants_map[variant]
            b_pcts = [float(t["branch_percent"]) for t in trials if t["branch_percent"] is not None]
            b_hits = [float(t["branch_hit"]) for t in trials if t["branch_hit"] is not None]
            l_pcts = [float(t["line_percent"]) for t in trials if t["line_percent"] is not None]
            b_aucs = [float(t["branch_auc"]) for t in trials if t["branch_auc"] is not None]
            exec_rates = [float(t["execs_per_sec"]) for t in trials if t["execs_per_sec"] is not None]
            ttes = [float(t["first_crash_tte_seconds"]) for t in trials if t["first_crash_tte_seconds"] is not None]
            tokens = [float(t["llm_total_tokens"]) for t in trials]

            b_sum = _quantile_summary(b_pcts)
            delta_vs_base = None
            if base_branch_med is not None and b_sum["median"] is not None and base_branch_med > 0:
                delta_vs_base = round(100.0 * (float(b_sum["median"]) - base_branch_med) / base_branch_med, 2)

            if variant == baseline_variant:
                u_stat, p_val, a12 = None, None, None
            else:
                u_stat, p_val = mann_whitney_u_pvalue(base_branch_vals, b_pcts)
                a12 = vargha_delaney_a12(base_branch_vals, b_pcts)
                raw_pvalues[variant] = p_val

            # Aggregate seed family lineage and monitor conversion across trials.
            family_agg: dict[str, dict[str, int]] = defaultdict(
                lambda: {"seed_count": 0, "observed_count": 0, "queue_matches": 0, "crash_matches": 0}
            )
            for t in trials:
                for item in t.get("seed_variants", []):
                    if not isinstance(item, dict) or not item.get("variant"):
                        continue
                    slot = family_agg[str(item["variant"])]
                    slot["seed_count"] += _as_int(item.get("seed_count", 0))
                    slot["observed_count"] += _as_int(item.get("observed_count", 0))
                    slot["queue_matches"] += _as_int(item.get("queue_matches", 0))
                    slot["crash_matches"] += _as_int(item.get("crash_matches", 0))

            mon_sub = sum(t["monitor_funnel"]["submitted"] for t in trials if t.get("monitor_funnel"))
            mon_exe = sum(t["monitor_funnel"]["executed"] for t in trials if t.get("monitor_funnel"))
            mon_sav = sum(t["monitor_funnel"]["saved_interesting"] for t in trials if t.get("monitor_funnel"))

            variant_stats[variant] = {
                "label": VARIANT_LABELS.get(variant, variant),
                "trials_total": len(trials),
                "branch_percent": b_sum,
                "branch_hit": _quantile_summary(b_hits),
                "line_percent": _quantile_summary(l_pcts),
                "branch_auc": _quantile_summary(b_aucs),
                "execs_per_sec": _quantile_summary(exec_rates),
                "first_crash_tte_seconds": _quantile_summary(ttes),
                "crashes_confirmed_sum": sum(t["confirmed_crash_count"] or 0 for t in trials),
                "crashes_raw_sum": sum(t["raw_crash_count"] or 0 for t in trials),
                "llm_total_tokens": _quantile_summary(tokens),
                "delta_branch_pct_vs_baseline": delta_vs_base,
                "mann_whitney_u_vs_baseline": round(u_stat, 4) if u_stat is not None else None,
                "p_value_raw": round(p_val, 6) if p_val is not None else None,
                "p_value_holm": None,
                "vargha_delaney_a12": round(a12, 4) if a12 is not None else None,
                "a12_magnitude": a12_magnitude(a12),
                "seed_family_totals": dict(family_agg),
                "monitor_funnel_totals": (
                    {
                        "submitted": mon_sub,
                        "executed": mon_exe,
                        "saved_interesting": mon_sav,
                        "conversion_rate": round(mon_sav / mon_exe, 4) if mon_exe > 0 else 0.0,
                    }
                    if mon_sub > 0
                    else None
                ),
            }

            # Build time-aligned median/IQR curve rows across trials.
            by_time: dict[int, list[float]] = defaultdict(list)
            by_time_line: dict[int, list[float]] = defaultdict(list)
            for t in trials:
                for pt in t.get("curve", []):
                    by_time[int(pt["t_seconds"])].append(float(pt["branch_percent"]))
                    by_time_line[int(pt["t_seconds"])].append(float(pt["line_percent"]))
            for ts in sorted(by_time):
                bs = _quantile_summary(by_time[ts])
                ls = _quantile_summary(by_time_line[ts])
                curve_rows.append({
                    "target": target,
                    "variant": variant,
                    "t_seconds": ts,
                    "t_hours": round(ts / 3600.0, 3),
                    "n": bs["n"],
                    "branch_median": bs["median"],
                    "branch_q25": bs["q25"],
                    "branch_q75": bs["q75"],
                    "line_median": ls["median"],
                })

        adjusted = holm_bonferroni(raw_pvalues)
        for variant, adj_p in adjusted.items():
            if variant in variant_stats and adj_p is not None:
                variant_stats[variant]["p_value_holm"] = round(adj_p, 6)

        by_target[target] = {
            "baseline_variant": baseline_variant,
            "variants": variant_stats,
            "micro_ablations": {
                mv: {
                    "label": VARIANT_LABELS.get(mv, mv),
                    "conflict_count": items[0]["conflict_count"] if items else None,
                    "conflict_reference": items[0]["conflict_reference"] if items else None,
                    "llm_total_tokens": items[0]["llm_total_tokens"] if items else None,
                }
                for mv, items in sorted(micro_grouped.get(target, {}).items())
            },
        }

    return {
        "format": "protolens.ablation_evaluation.v1",
        "baseline_variant": baseline_variant,
        "duration_seconds": duration_seconds,
        "step_seconds": step_seconds,
        "targets": list(by_target.keys()),
        "by_target": by_target,
        "trials": [{k: v for k, v in rec.items() if k != "curve"} for rec in trial_records],
        "curve_rows": curve_rows,
    }


def _sig_stars(p: float | None) -> str:
    if p is None:
        return ""
    if p < 0.01:
        return "**"
    if p < 0.05:
        return "*"
    return ""


def render_latex_table(report: dict[str, Any]) -> str:
    targets = report["targets"]
    all_variants: list[str] = []
    for target in targets:
        for v in report["by_target"][target]["variants"]:
            if v not in all_variants:
                all_variants.append(v)
    ordered = [v for v in VARIANT_ORDER if v in all_variants] + [v for v in all_variants if v not in VARIANT_ORDER]

    col_spec = "l" + "rr" * len(targets)
    lines = [
        r"\begin{table*}[t]",
        r"\centering",
        r"\caption{Ablation study across 4 representative ProFuzzBench targets (24h $\times$ 5 trials, unified queue-only gcov branch coverage). "
        r"Med.: median branch coverage (\%); $\hat{A}_{12}$: Vargha-Delaney effect size of Full over the variant; "
        r"$^{*}p_{\text{adj}}<0.05$, $^{**}p_{\text{adj}}<0.01$ (two-sided Mann-Whitney U with Holm-Bonferroni correction).}",
        r"\label{tab:ablation}",
        r"\small",
        f"\\begin{{tabular}}{{{col_spec}}}",
        r"\toprule",
    ]
    header_top = ["Variant"]
    cmidrules: list[str] = []
    header_sub = [""]
    for idx, target in enumerate(targets):
        c1 = 2 + idx * 2
        c2 = c1 + 1
        header_top.append(f"\\multicolumn{{2}}{{c}}{{\\textbf{{{target}}}}}")
        cmidrules.append(f"\\cmidrule(lr){{{c1}-{c2}}}")
        header_sub.extend([r"Med. (\%)", r"$\hat{A}_{12}$"])
    lines.append(" & ".join(header_top) + r" \\")
    lines.append(" ".join(cmidrules))
    lines.append(" & ".join(header_sub) + r" \\")
    lines.append(r"\midrule")

    for variant in ordered:
        label = VARIANT_LABELS.get(variant, variant).replace("_", r"\_")
        row = [f"\\textbf{{{label}}}" if variant == "full" else label]
        for target in targets:
            vdata = report["by_target"][target]["variants"].get(variant)
            if not vdata or vdata["branch_percent"]["median"] is None:
                row.extend(["--", "--"])
                continue
            med = f"{vdata['branch_percent']['median']:.2f}"
            if variant == "full":
                row.extend([f"\\textbf{{{med}}}", "--"])
            else:
                stars = _sig_stars(vdata.get("p_value_holm"))
                a12_val = vdata.get("vargha_delaney_a12")
                a12_str = f"{a12_val:.2f}{stars}" if a12_val is not None else "--"
                row.extend([med, a12_str])
        lines.append(" & ".join(row) + r" \\")

    lines.extend([
        r"\bottomrule",
        r"\end{tabular}",
        r"\end{table*}",
        "",
    ])
    return "\n".join(lines)


def render_markdown_report(report: dict[str, Any]) -> str:
    lines = [
        "# ProtoLens Ablation Evaluation Report",
        "",
        f"- Baseline variant: `{report['baseline_variant']}`",
        f"- Campaign horizon: `{report['duration_seconds']}s`",
        f"- Targets: `{', '.join(report['targets'])}`",
        "",
    ]
    for target in report["targets"]:
        tdata = report["by_target"][target]
        lines.extend([
            f"## Target: {target}",
            "",
            "| Variant | Trials | Branch Med (%) | IQR | Line Med (%) | Branch AUC | Delta vs Full (%) | p (raw) | p (Holm) | A12 | Confirmed Crashes |",
            "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
        ])
        for variant, vdata in tdata["variants"].items():
            bp = vdata["branch_percent"]
            lp = vdata["line_percent"]
            auc = vdata["branch_auc"]
            fmt = lambda x: "--" if x is None else f"{x}"
            lines.append(
                f"| {vdata['label']} | {bp['n']}/{vdata['trials_total']} | {fmt(bp['median'])} | "
                f"{fmt(bp['iqr'])} | {fmt(lp['median'])} | {fmt(auc['median'])} | "
                f"{fmt(vdata['delta_branch_pct_vs_baseline'])} | {fmt(vdata['p_value_raw'])} | "
                f"{fmt(vdata['p_value_holm'])} | {fmt(vdata['vargha_delaney_a12'])} ({vdata['a12_magnitude']}) | "
                f"{vdata['crashes_confirmed_sum']} |"
            )
        lines.append("")
        if tdata["micro_ablations"]:
            lines.extend([
                "### Offline ASR Micro-Ablations (0h Fuzz)",
                "",
                "| Micro Variant | Conflicts | Accepted Refs | Rejected Refs | Total LLM Tokens |",
                "| --- | ---: | ---: | ---: | ---: |",
            ])
            for _, mdata in tdata["micro_ablations"].items():
                ref = mdata.get("conflict_reference") or {}
                lines.append(
                    f"| {mdata['label']} | {mdata.get('conflict_count')} | "
                    f"{ref.get('accepted_count', '--')} | {ref.get('rejected_count', '--')} | "
                    f"{mdata.get('llm_total_tokens', 0)} |"
                )
            lines.append("")
    return "\n".join(lines)


def write_outputs(report: dict[str, Any], out_dir: Path) -> dict[str, str]:
    out_dir.mkdir(parents=True, exist_ok=True)
    json_path = out_dir / "ablation_summary.json"
    md_path = out_dir / "ablation_report.md"
    tex_path = out_dir / "ablation_table.tex"
    csv_path = out_dir / "coverage_curves.csv"

    json_path.write_text(
        json.dumps({k: v for k, v in report.items() if k != "curve_rows"}, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    md_path.write_text(render_markdown_report(report), encoding="utf-8")
    tex_path.write_text(render_latex_table(report), encoding="utf-8")

    fieldnames = ["target", "variant", "t_seconds", "t_hours", "n", "branch_median", "branch_q25", "branch_q75", "line_median"]
    with csv_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        for row in report.get("curve_rows", []):
            writer.writerow(row)

    return {
        "summary_json": str(json_path),
        "report_md": str(md_path),
        "latex_table": str(tex_path),
        "curves_csv": str(csv_path),
    }


def main(argv: list[str] | None = None) -> int:
    parser = ArgumentParser(description="Evaluate ProtoLens ablation results with unified queue-only gcov and non-parametric tests.")
    parser.add_argument("--manifest", required=True, help="Path to manifest.json generated by scripts/ablation_prepare.py")
    parser.add_argument("--out-dir", help="Destination directory for reports (defaults to <manifest_dir>/evaluation)")
    parser.add_argument("--run-missing-gcov", action="store_true", help="Invoke eval_coverage.sh for trials missing queue-only gcov data")
    parser.add_argument(
        "--allow-online-gcov-fallback",
        action="store_true",
        help="Fallback to online source_coverage/checkpoint.json when queue-only data is missing (not recommended for final paper tables)",
    )
    parser.add_argument("--step-seconds", type=int, default=3600, help="Time grid interval for coverage curves and AUC (default: 3600)")
    parser.add_argument("--baseline", default="full", help="Reference variant for statistical comparisons (default: full)")
    args = parser.parse_args(argv)

    manifest_path = Path(args.manifest).expanduser().resolve()
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    out_dir = Path(args.out_dir).expanduser().resolve() if args.out_dir else (manifest_path.parent / "evaluation")

    report = evaluate_ablation(
        manifest,
        run_missing_gcov=args.run_missing_gcov,
        allow_online_gcov_fallback=args.allow_online_gcov_fallback,
        step_seconds=args.step_seconds,
        baseline_variant=args.baseline,
    )
    outputs = write_outputs(report, out_dir)
    print(json.dumps(outputs, ensure_ascii=False, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
