#!/usr/bin/env python3
"""Prepare isolated configs, frozen-artifact copies, and run scripts for ProtoLens ablations.

Locked benchmark suite (4 orthogonal ProFuzzBench targets):
  - live555  (RTSP / TCP / stateful session binding + CVEs)
  - lightftp (FTP  / TCP / auth + control/data channels)
  - exim     (SMTP / TCP / large industrial C codebase + RFC extensions)
  - tinydtls (DTLS 1.2 / UDP / binary + cryptographic handshake)

Minimal ablation variants:
  - vanilla            : Unmodified AFLNet baseline (isolated corpus/dict, no schedule/monitor)
  - full               : Full ProtoLens (FSM + ASR + PathCalib + SeedFamilies + Schedule + Monitor + gcov)
  - v1_naive_llm       : Same LLM budget directly generating initial AFLNet seeds (no FSM/ASR/Monitor)
  - v2_no_spec_diff    : Impl-FSM only (ablation.skip_spec_fsm=true, no Spec-FSM/Divergence)
  - v3_no_asr          : Pure FSM Divergence (ablation.enabled_agents=[])
  - v4_no_calib_synth  : No PathCalibrator, no 7 Seed Family variants, no AFLNET_PROTO_SCHEDULE
  - v5_no_monitor      : No runtime MonitorAgent (static phase only)
  - v6_monitor_no_gcov : MonitorAgent enabled without online gcov feedback (recommended on live555 + lightftp)

Optional 0-fuzz-hour offline micro-ablation variants:
  - micro_single_agent : Unified SingleReasoningAgent vs 3-agent ASR
  - micro_no_defender  : Attacker + CrossLayer without DefenderAgent (high-confidence attacker preserved)
"""
from __future__ import annotations

from argparse import ArgumentParser
from copy import deepcopy
from pathlib import Path
import json
import shlex
import shutil
import stat
import sys
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))


TARGET_BENCHMARKS: dict[str, Path] = {
    "live555": REPO_ROOT / "benchmarks" / "rtsp_live555_openai.json",
    "lightftp": REPO_ROOT / "benchmarks" / "ftp_lightftp_openai.json",
    "exim": REPO_ROOT / "benchmarks" / "smtp_exim_openai.json",
    "tinydtls": REPO_ROOT / "benchmarks" / "dtls_tinydtls_openai.json",
}

CORE_ABLATION_VARIANTS = (
    "v1_naive_llm",
    "v2_no_spec_diff",
    "v3_no_asr",
    "v4_no_calib_synth",
    "v5_no_monitor",
)
V6_DEFAULT_TARGETS = ("live555", "lightftp")
MICRO_VARIANTS = ("micro_single_agent", "micro_no_defender")
ALL_VARIANTS = (
    "vanilla",
    "full",
    *CORE_ABLATION_VARIANTS,
    "v6_monitor_no_gcov",
    *MICRO_VARIANTS,
)


def _rewrite_flag_value(cmd: list[str], flag: str, new_value: str) -> tuple[list[str], str | None]:
    updated = list(cmd)
    cutoff = updated.index("--") if "--" in updated else len(updated)
    old_value: str | None = None
    for idx in range(cutoff):
        if updated[idx] == flag and idx + 1 < cutoff:
            old_value = updated[idx + 1]
            updated[idx + 1] = new_value
            return updated, old_value
    return updated, None


def _rewrite_target_flag_value(cmd: list[str], flag: str, new_value: str) -> tuple[list[str], str | None]:
    updated = list(cmd)
    start = updated.index("--") + 1 if "--" in updated else 0
    for idx in range(start, len(updated)):
        if updated[idx] == flag and idx + 1 < len(updated):
            old_value = updated[idx + 1]
            updated[idx + 1] = new_value
            return updated, old_value
    return updated, None


def hydrate_impl_fsm(impl_fsm_path: Path, evidence_table_path: Path) -> dict[str, Any]:
    """Hydrate reference-only impl_fsm.json into a standalone unified_fsm.json for V2."""
    artifact = json.loads(impl_fsm_path.read_text(encoding="utf-8"))
    evidence_table = json.loads(evidence_table_path.read_text(encoding="utf-8"))
    entries = evidence_table.get("entries", {})
    if not isinstance(artifact, dict) or not isinstance(entries, dict):
        raise ValueError("invalid impl_fsm.json or implementation_evidence_table.json")
    hydrated = deepcopy(artifact)
    transitions: list[dict[str, Any]] = []
    for raw_transition in artifact.get("transitions", []):
        transition = dict(raw_transition)
        evidence_ids = transition.pop("evidence_ids", None)
        if isinstance(evidence_ids, list) and evidence_ids:
            transition["evidence"] = [entries[str(eid)] for eid in evidence_ids if str(eid) in entries]
        transitions.append(transition)
    hydrated["transitions"] = transitions
    metadata = dict(hydrated.get("metadata", {}))
    metadata["input_initial_states"] = {"impl": hydrated.get("initial_state", "START")}
    metadata["ablation_mode"] = "impl_only"
    metadata.pop("evidence_storage", None)
    hydrated["metadata"] = metadata
    return hydrated


def _copy_clean_corpus(src_dir: Path, dst_dir: Path) -> bool:
    if not src_dir.is_dir():
        return False
    dst_dir.mkdir(parents=True, exist_ok=True)
    for item in sorted(src_dir.iterdir()):
        if not item.is_file() or item.name.startswith("."):
            continue
        # Strip any prior ProtoLens-generated files to avoid cross-variant contamination.
        if item.name.startswith("id_") and item.name.endswith(".raw"):
            continue
        shutil.copy2(item, dst_dir / item.name)
    return True


def _copy_clean_dict(src_file: Path, dst_file: Path) -> bool:
    if not src_file.is_file():
        return False
    dst_file.parent.mkdir(parents=True, exist_ok=True)
    lines = [
        line
        for line in src_file.read_text(encoding="utf-8", errors="replace").splitlines()
        if not line.lstrip().startswith("protolens_tok_")
    ]
    dst_file.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
    return True


def _seed_frozen_artifacts(variant: str, frozen_dir: Path | None, run_dir: Path) -> dict[str, Any]:
    info: dict[str, Any] = {"frozen_source": str(frozen_dir) if frozen_dir else None, "mode": "none", "files": []}
    if frozen_dir is None or not frozen_dir.is_dir():
        return info
    run_dir.mkdir(parents=True, exist_ok=True)

    if variant == "v2_no_spec_diff":
        impl_fsm = frozen_dir / "impl_fsm.json"
        evidence_table = frozen_dir / "implementation_evidence_table.json"
        if impl_fsm.is_file() and evidence_table.is_file():
            hydrated = hydrate_impl_fsm(impl_fsm, evidence_table)
            (run_dir / "unified_fsm.json").write_text(
                json.dumps(hydrated, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )
            (run_dir / "divergences.json").write_text("[]\n", encoding="utf-8")
            info["mode"] = "frozen_impl_fsm"
            info["files"] = ["unified_fsm.json", "divergences.json"]
        return info

    if variant in {"v3_no_asr", "micro_single_agent", "micro_no_defender"}:
        needed = ("unified_fsm.json", "divergences.json")
        if all((frozen_dir / name).is_file() for name in needed):
            for name in needed:
                shutil.copy2(frozen_dir / name, run_dir / name)
            info["mode"] = "frozen_unified_fsm"
            info["files"] = list(needed)
        return info

    if variant in {"v4_no_calib_synth", "v5_no_monitor", "v6_monitor_no_gcov"}:
        needed = ("unified_fsm.json", "divergences.json", "conflicts.json")
        if all((frozen_dir / name).is_file() for name in needed):
            for name in needed:
                shutil.copy2(frozen_dir / name, run_dir / name)
            info["mode"] = "frozen_conflicts"
            info["files"] = list(needed)
        return info

    return info


def build_variant_config(
    base_data: dict[str, Any],
    *,
    target: str,
    variant: str,
    trial_dir: Path,
    duration_seconds: int,
    disable_http: bool = True,
) -> tuple[dict[str, Any], dict[str, str | None]]:
    cfg = deepcopy(base_data)
    run_dir = trial_dir / "run"
    output_dir = run_dir / "output"
    corpus_dir = trial_dir / "corpus"
    dict_copy = trial_dir / "protocol.dict"

    cfg["target_name"] = f"{base_data.get('target_name', target)}-{variant}"
    cfg["run_dir"] = str(run_dir)

    aflnet = cfg.setdefault("aflnet", {})
    aflnet["duration_seconds"] = duration_seconds
    aflnet["dry_run"] = False

    cmd = list(aflnet.get("cmd", []))
    cmd, orig_corpus = _rewrite_flag_value(cmd, "-i", str(corpus_dir))
    cmd, orig_output = _rewrite_flag_value(cmd, "-o", str(output_dir))
    cmd, orig_dict = _rewrite_flag_value(cmd, "-x", str(dict_copy))
    # Isolate Exim PID files when running multiple variants/trials.
    cmd, _ = _rewrite_target_flag_value(cmd, "-oP", str(trial_dir / "exim.pid"))
    aflnet["cmd"] = cmd

    source_cov = cfg.setdefault("source_coverage", {})
    if disable_http:
        source_cov["http_port"] = 0
    cov_cmd = list(source_cov.get("target_cmd", []))
    if cov_cmd:
        cov_cmd, _ = _rewrite_target_flag_value(cov_cmd, "-oP", str(trial_dir / "exim-coverage.pid"))
        source_cov["target_cmd"] = cov_cmd

    path_calib = cfg.setdefault(
        "path_calibration",
        {
            "enabled": True,
            "max_candidates": 3,
            "max_depth": 16,
            "max_expansions": 2000,
            "timeout_seconds": 2.0,
            "startup_seconds": 3.0,
            "max_probes": 30,
        },
    )
    monitor = cfg.setdefault(
        "monitor_agent",
        {
            "enabled": True,
            "interval_seconds": 30.0,
            "stagnation_seconds": 300.0,
            "min_exec_delta": 1000,
            "max_seed_batch": 8,
            "max_llm_calls_per_stagnation_signature": 1,
            "max_llm_failures_per_stagnation_signature": 3,
            "frontier_failure_threshold": 3,
            "llm_failure_backoff_seconds": 120.0,
            "import_dir": None,
        },
    )
    ablation = {
        "enabled_agents": ["attacker", "defender", "cross_layer"],
        "single_agent_mode": False,
        "skip_spec_fsm": False,
        "enable_seed_families": True,
        "enable_proto_schedule": True,
    }

    if variant == "full":
        path_calib["enabled"] = True
        monitor["enabled"] = True
        source_cov["enabled"] = True
    elif variant == "vanilla":
        path_calib["enabled"] = False
        monitor["enabled"] = False
        source_cov["enabled"] = False
        ablation["enable_seed_families"] = False
        ablation["enable_proto_schedule"] = False
    elif variant == "v1_naive_llm":
        path_calib["enabled"] = False
        monitor["enabled"] = False
        source_cov["enabled"] = False
        ablation["enable_seed_families"] = False
        ablation["enable_proto_schedule"] = False
    elif variant == "v2_no_spec_diff":
        path_calib["enabled"] = True
        monitor["enabled"] = True
        source_cov["enabled"] = True
        ablation["skip_spec_fsm"] = True
    elif variant == "v3_no_asr":
        path_calib["enabled"] = True
        monitor["enabled"] = True
        source_cov["enabled"] = True
        ablation["enabled_agents"] = []
    elif variant == "v4_no_calib_synth":
        path_calib["enabled"] = False
        monitor["enabled"] = True
        source_cov["enabled"] = True
        ablation["enable_seed_families"] = False
        ablation["enable_proto_schedule"] = False
    elif variant == "v5_no_monitor":
        path_calib["enabled"] = True
        monitor["enabled"] = False
        source_cov["enabled"] = False
    elif variant == "v6_monitor_no_gcov":
        path_calib["enabled"] = True
        monitor["enabled"] = True
        source_cov["enabled"] = False
    elif variant == "micro_single_agent":
        path_calib["enabled"] = False
        monitor["enabled"] = False
        source_cov["enabled"] = False
        ablation["single_agent_mode"] = True
    elif variant == "micro_no_defender":
        path_calib["enabled"] = False
        monitor["enabled"] = False
        source_cov["enabled"] = False
        ablation["enabled_agents"] = ["attacker", "cross_layer"]
    else:
        raise ValueError(f"unsupported ablation variant: {variant}")

    cfg["ablation"] = ablation
    orig_paths = {
        "orig_corpus": orig_corpus,
        "orig_output": orig_output,
        "orig_dict": orig_dict,
        "corpus_dir": str(corpus_dir),
        "output_dir": str(output_dir),
        "dict_path": str(dict_copy) if orig_dict else None,
        "run_dir": str(run_dir),
    }
    return cfg, orig_paths


def _render_run_script(
    *,
    variant: str,
    config_path: Path,
    cfg: dict[str, Any],
    paths: dict[str, str | None],
    frozen_info: dict[str, Any],
    repo_root: Path,
    duration_seconds: int,
    naive_target_seeds: int,
    full_seed_manifest: Path | None,
) -> str:
    lines = [
        "#!/usr/bin/env bash",
        "set -euo pipefail",
        f'REPO_ROOT="${{PROTOLENS_REPO_ROOT:-{repo_root}}}"',
        f'CONFIG_PATH={shlex.quote(str(config_path))}',
        f'RUN_DIR={shlex.quote(str(paths["run_dir"]))}',
        f'CORPUS_DIR={shlex.quote(str(paths["corpus_dir"]))}',
        f'OUTPUT_DIR={shlex.quote(str(paths["output_dir"]))}',
        'export PYTHONPATH="${REPO_ROOT}:${PYTHONPATH:-}"',
        'mkdir -p "${RUN_DIR}" "${CORPUS_DIR}"',
        "",
        "# Ensure clean, isolated copies of baseline corpus and dictionary before starting.",
    ]
    if paths["orig_corpus"]:
        lines.extend([
            f'ORIG_CORPUS={shlex.quote(paths["orig_corpus"])}',
            'if [ -d "${ORIG_CORPUS}" ] && [ -z "$(ls -A "${CORPUS_DIR}" 2>/dev/null)" ]; then',
            '  for f in "${ORIG_CORPUS}"/*; do',
            '    [ -f "$f" ] || continue',
            '    base="$(basename "$f")"',
            '    case "$base" in .*|id_*.raw) continue ;; esac',
            '    cp -p "$f" "${CORPUS_DIR}/${base}"',
            "  done",
            "fi",
        ])
    if paths["orig_dict"] and paths["dict_path"]:
        lines.extend([
            f'ORIG_DICT={shlex.quote(paths["orig_dict"])}',
            f'DICT_COPY={shlex.quote(paths["dict_path"])}',
            'if [ -f "${ORIG_DICT}" ] && [ ! -f "${DICT_COPY}" ]; then',
            '  grep -vE "^[[:space:]]*protolens_tok_" "${ORIG_DICT}" > "${DICT_COPY}" || true',
            "fi",
        ])

    lines.extend([
        "",
        'STARTED_AT="$(date -u +%Y-%m-%dT%H:%M:%SZ)"',
        'START_EPOCH="$(date +%s)"',
    ])

    if variant in {"vanilla", "v1_naive_llm"}:
        if variant == "v1_naive_llm":
            match_arg = (
                f' --match-full-manifest {shlex.quote(str(full_seed_manifest))}'
                if full_seed_manifest is not None
                else ""
            )
            lines.append(
                f'python3 "${{REPO_ROOT}}/scripts/naive_llm_seed_gen.py" '
                f'--config "${{CONFIG_PATH}}" --corpus-dir "${{CORPUS_DIR}}" '
                f'--target-seeds {int(naive_target_seeds)}{match_arg}'
            )
        cwd = cfg.get("aflnet", {}).get("cwd") or cfg.get("source_root") or "."
        env_exports = [
            f'export {k}={shlex.quote(str(v))}'
            for k, v in (cfg.get("aflnet", {}).get("env") or {}).items()
        ]
        lines.extend([
            "unset AFLNET_PROTO_SCHEDULE AFLNET_PROTOLENS_IMPORT_DIR",
            *env_exports,
            f"cd {shlex.quote(str(cwd))}",
            "set +e",
        ])
        cmd_str = " ".join(shlex.quote(part) for part in cfg["aflnet"]["cmd"])
        if duration_seconds > 0:
            lines.append(f"timeout --signal=SIGTERM --kill-after=15s {int(duration_seconds)}s {cmd_str}")
        else:
            lines.append(cmd_str)
        lines.extend([
            "EXIT_CODE=$?",
            "set -e",
        ])
    elif variant in MICRO_VARIANTS:
        lines.extend([
            'python3 -m protolens.main reason --config "${CONFIG_PATH}" '
            '--fsm "${RUN_DIR}/unified_fsm.json" --divergences "${RUN_DIR}/divergences.json"',
            "EXIT_CODE=$?",
        ])
    elif frozen_info.get("mode") == "frozen_conflicts":
        lines.extend([
            'python3 -m protolens.main fuzz --config "${CONFIG_PATH}" '
            '--fsm "${RUN_DIR}/unified_fsm.json" '
            '--divergences "${RUN_DIR}/divergences.json" '
            '--conflicts "${RUN_DIR}/conflicts.json"',
            "EXIT_CODE=$?",
        ])
    elif frozen_info.get("mode") in {"frozen_unified_fsm", "frozen_impl_fsm"}:
        lines.extend([
            'python3 -m protolens.main reason --config "${CONFIG_PATH}" '
            '--fsm "${RUN_DIR}/unified_fsm.json" --divergences "${RUN_DIR}/divergences.json"',
            'python3 -m protolens.main fuzz --config "${CONFIG_PATH}" '
            '--fsm "${RUN_DIR}/unified_fsm.json" '
            '--divergences "${RUN_DIR}/divergences.json" '
            '--conflicts "${RUN_DIR}/conflicts.json"',
            "EXIT_CODE=$?",
        ])
    else:
        lines.extend([
            'python3 -m protolens.main run --config "${CONFIG_PATH}"',
            "EXIT_CODE=$?",
        ])

    lines.extend([
        'COMPLETED_AT="$(date -u +%Y-%m-%dT%H:%M:%SZ)"',
        'END_EPOCH="$(date +%s)"',
        'cat > "${RUN_DIR}/campaign_meta.json" <<EOF',
        "{",
        f'  "variant": "{variant}",',
        '  "started_at": "${STARTED_AT}",',
        '  "completed_at": "${COMPLETED_AT}",',
        '  "start_epoch": ${START_EPOCH},',
        '  "end_epoch": ${END_EPOCH},',
        f'  "duration_seconds": {int(duration_seconds)},',
        '  "exit_code": ${EXIT_CODE}',
        "}",
        "EOF",
        "",
    ])
    return "\n".join(lines)


def _render_eval_coverage_script(config_path: Path, output_dir: str, repo_root: Path) -> str:
    return "\n".join([
        "#!/usr/bin/env bash",
        "set -euo pipefail",
        f'REPO_ROOT="${{PROTOLENS_REPO_ROOT:-{repo_root}}}"',
        'export PYTHONPATH="${REPO_ROOT}:${PYTHONPATH:-}"',
        f'python3 -m protolens.main coverage --config {shlex.quote(str(config_path))} '
        f'--output-dir {shlex.quote(output_dir)} --once --queue-only',
        "",
    ])


def _make_executable(path: Path) -> None:
    mode = path.stat().st_mode
    path.chmod(mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def prepare_ablation_suite(
    *,
    out_root: Path,
    targets: list[str],
    variants: list[str] | None,
    preset: str,
    trials: int,
    duration_seconds: int,
    frozen_dirs: dict[str, Path],
    benchmark_overrides: dict[str, Path],
    include_micro: bool = False,
    naive_target_seeds: int = 24,
    copy_existing_inputs: bool = True,
    repo_root: Path | None = None,
) -> dict[str, Any]:
    out_root = out_root.expanduser().resolve()
    out_root.mkdir(parents=True, exist_ok=True)
    effective_repo_root = (repo_root or REPO_ROOT).expanduser().resolve()
    jobs: list[dict[str, Any]] = []

    for target in targets:
        bench_path = benchmark_overrides.get(target) or TARGET_BENCHMARKS.get(target)
        if bench_path is None or not bench_path.is_file():
            raise ValueError(f"benchmark JSON not found for target {target!r}: {bench_path}")
        base_data = json.loads(bench_path.read_text(encoding="utf-8"))

        if variants is not None:
            target_variants = list(variants)
        elif preset == "minimal":
            target_variants = ["vanilla", "full", *CORE_ABLATION_VARIANTS]
            if target in V6_DEFAULT_TARGETS:
                target_variants.append("v6_monitor_no_gcov")
        elif preset == "ablations-only":
            target_variants = list(CORE_ABLATION_VARIANTS)
            if target in V6_DEFAULT_TARGETS:
                target_variants.append("v6_monitor_no_gcov")
        else:
            target_variants = ["vanilla", "full", *CORE_ABLATION_VARIANTS, "v6_monitor_no_gcov"]

        if include_micro:
            for mv in MICRO_VARIANTS:
                if mv not in target_variants:
                    target_variants.append(mv)

        frozen_dir = frozen_dirs.get(target)
        full_seed_manifest = (frozen_dir / "seed_manifest.json") if frozen_dir else None

        for variant in target_variants:
            variant_trials = 1 if variant in MICRO_VARIANTS else trials
            for trial_idx in range(1, variant_trials + 1):
                trial_dir = out_root / target / variant / f"trial_{trial_idx:02d}"
                trial_dir.mkdir(parents=True, exist_ok=True)
                cfg, paths = build_variant_config(
                    base_data,
                    target=target,
                    variant=variant,
                    trial_dir=trial_dir,
                    duration_seconds=duration_seconds,
                )
                run_dir = Path(paths["run_dir"])  # type: ignore[arg-type]
                run_dir.mkdir(parents=True, exist_ok=True)

                copied_corpus = False
                copied_dict = False
                if copy_existing_inputs:
                    if paths["orig_corpus"]:
                        copied_corpus = _copy_clean_corpus(Path(paths["orig_corpus"]), Path(paths["corpus_dir"]))  # type: ignore[arg-type]
                    if paths["orig_dict"] and paths["dict_path"]:
                        copied_dict = _copy_clean_dict(Path(paths["orig_dict"]), Path(paths["dict_path"]))

                frozen_info = _seed_frozen_artifacts(variant, frozen_dir, run_dir)
                config_path = trial_dir / "config.json"
                config_path.write_text(
                    json.dumps(cfg, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
                    encoding="utf-8",
                )

                run_sh = trial_dir / "run.sh"
                run_sh.write_text(
                    _render_run_script(
                        variant=variant,
                        config_path=config_path,
                        cfg=cfg,
                        paths=paths,
                        frozen_info=frozen_info,
                        repo_root=effective_repo_root,
                        duration_seconds=duration_seconds,
                        naive_target_seeds=naive_target_seeds,
                        full_seed_manifest=full_seed_manifest,
                    ),
                    encoding="utf-8",
                )
                _make_executable(run_sh)

                eval_sh: Path | None = None
                if variant not in MICRO_VARIANTS:
                    eval_sh = trial_dir / "eval_coverage.sh"
                    eval_sh.write_text(
                        _render_eval_coverage_script(config_path, str(paths["output_dir"]), effective_repo_root),
                        encoding="utf-8",
                    )
                    _make_executable(eval_sh)

                jobs.append(
                    {
                        "target": target,
                        "protocol": cfg["protocol"],
                        "variant": variant,
                        "trial": trial_idx,
                        "is_micro": variant in MICRO_VARIANTS,
                        "trial_dir": str(trial_dir),
                        "run_dir": str(run_dir),
                        "output_dir": str(paths["output_dir"]),
                        "corpus_dir": str(paths["corpus_dir"]),
                        "config_path": str(config_path),
                        "run_script": str(run_sh),
                        "eval_coverage_script": str(eval_sh) if eval_sh else None,
                        "copied_corpus_now": copied_corpus,
                        "copied_dict_now": copied_dict,
                        "frozen": frozen_info,
                    }
                )

    manifest = {
        "format": "protolens.ablation_manifest.v1",
        "out_root": str(out_root),
        "targets": list(targets),
        "preset": preset,
        "trials": trials,
        "duration_seconds": duration_seconds,
        "job_count": len(jobs),
        "jobs": jobs,
    }
    (out_root / "manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )

    eval_all = out_root / "eval_all_queue_coverage.sh"
    eval_lines = ["#!/usr/bin/env bash", "set -euo pipefail"]
    for job in jobs:
        if job["eval_coverage_script"]:
            eval_lines.append(
                f'if [ -d {shlex.quote(job["output_dir"])}/queue ]; then '
                f'{shlex.quote(job["eval_coverage_script"])}; fi'
            )
    eval_all.write_text("\n".join(eval_lines) + "\n", encoding="utf-8")
    _make_executable(eval_all)
    return manifest


def _parse_kv_paths(items: list[str] | None) -> dict[str, Path]:
    result: dict[str, Path] = {}
    for raw in items or []:
        if "=" not in raw:
            raise ValueError(f"expected target=path, got {raw!r}")
        key, val = raw.split("=", 1)
        result[key.strip().lower()] = Path(val.strip()).expanduser().resolve()
    return result


def main(argv: list[str] | None = None) -> int:
    parser = ArgumentParser(description="Prepare isolated ProtoLens ablation experiments (4 targets x minimal variants).")
    parser.add_argument("--out", required=True, help="Output root directory for generated ablation trials")
    parser.add_argument(
        "--targets",
        nargs="+",
        default=list(TARGET_BENCHMARKS.keys()),
        help="Target names (default: live555 lightftp exim tinydtls)",
    )
    parser.add_argument(
        "--preset",
        choices=("minimal", "ablations-only", "all"),
        default="minimal",
        help="minimal = vanilla + full + V1..V5 (+ V6 on live555/lightftp); ablations-only = V1..V5 (+ V6 on 2 targets)",
    )
    parser.add_argument("--variants", nargs="+", choices=ALL_VARIANTS, help="Explicit variant list (overrides --preset)")
    parser.add_argument("--include-micro", action="store_true", help="Also generate 0-fuzz-hour offline ASR micro-ablations")
    parser.add_argument("--trials", type=int, default=5, help="Independent trials per target/variant (default: 5)")
    parser.add_argument("--duration-seconds", type=int, default=86400, help="Campaign duration in seconds (default: 86400 = 24h)")
    parser.add_argument(
        "--frozen-dir",
        action="append",
        help="Reuse frozen Phase 1/2 artifacts from a completed Full run: target=/abs/path/to/full_run_dir",
    )
    parser.add_argument(
        "--benchmark-override",
        action="append",
        help="Override benchmark JSON path for a target: target=/abs/path/to/benchmark.json",
    )
    parser.add_argument("--naive-target-seeds", type=int, default=24, help="Default seed budget for V1 Naive-LLM")
    parser.add_argument(
        "--repo-root",
        help="ProtoLens repo path inside the execution container (e.g. /home/ubuntu/protolens)",
    )
    args = parser.parse_args(argv)

    manifest = prepare_ablation_suite(
        out_root=Path(args.out),
        targets=[item.strip().lower() for item in args.targets],
        variants=args.variants,
        preset=args.preset,
        trials=args.trials,
        duration_seconds=args.duration_seconds,
        frozen_dirs=_parse_kv_paths(args.frozen_dir),
        benchmark_overrides=_parse_kv_paths(args.benchmark_override),
        include_micro=args.include_micro,
        naive_target_seeds=args.naive_target_seeds,
        repo_root=Path(args.repo_root) if args.repo_root else None,
    )
    print(
        json.dumps(
            {
                "manifest": str(Path(args.out).expanduser().resolve() / "manifest.json"),
                "targets": manifest["targets"],
                "preset": manifest["preset"],
                "trials": manifest["trials"],
                "duration_seconds": manifest["duration_seconds"],
                "job_count": manifest["job_count"],
            },
            ensure_ascii=False,
            indent=2,
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
