#!/usr/bin/env python3
"""Prepare isolated Docker-ready configs and scripts for ProtoLens ablation experiments.

Locked 4-target suite & Docker images:
  - live555  -> live555:protolens_ds   (RTSP / TCP / session binding + CVEs)
  - lightftp -> lightftp:protolens_ds  (FTP  / TCP / auth + control/data channels)
  - exim     -> exim:protolens_ds      (SMTP / TCP / large industrial C + RFC extensions)
  - tinydtls -> tinydtls:protolens     (DTLS 1.2 / UDP / binary + crypto handshake)

Key features for cost-minimal, reproducible execution:
  1. Syncs the container repository via `git pull` before running any stage.
  2. Automatically discovers and reuses each image's precomputed pre-fuzz artifacts
     (Phase 1 FSM + Phase 2 conflicts/findings), reducing LLM cost to the minimum:
     - vanilla / v5_no_monitor / micro_no_defender : 0 LLM calls
     - full / v3_no_asr / v4_no_calib_synth        : 0 Phase-1/2 LLM calls (Monitor only)
     - v2_no_spec_diff                             : 0 Phase-1 calls; 1 shared Phase-2 reason per target
     - v1_naive_llm                                : 1 shared seed batch per target (reused by all trials)
     - micro_single_agent                          : 1 offline reason pass per target (0h fuzz)
  3. Supports separate host output path (--out) and container mount path (--container-out).
"""
from __future__ import annotations

from argparse import ArgumentParser
from copy import deepcopy
from pathlib import Path
import json
import shlex
import stat
import sys
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts.ablation_runtime_helper import DEFAULT_PRECOMPUTED_CANDIDATES


TARGET_BENCHMARKS: dict[str, Path] = {
    "live555": REPO_ROOT / "benchmarks" / "rtsp_live555_openai.json",
    "lightftp": REPO_ROOT / "benchmarks" / "ftp_lightftp_openai.json",
    "exim": REPO_ROOT / "benchmarks" / "smtp_exim_openai.json",
    "tinydtls": REPO_ROOT / "benchmarks" / "dtls_tinydtls_openai.json",
}

TARGET_DOCKER_IMAGES: dict[str, str] = {
    "live555": "live555:protolens_ds",
    "lightftp": "lightftp:protolens_ds",
    "exim": "exim:protolens_ds",
    "tinydtls": "tinydtls:protolens",
}

DEFAULT_CONTAINER_REPO_ROOT = "/home/ubuntu/protolens"
DEFAULT_LOCAL_LLM_BASE_URL = "http://172.25.70.165:8787/v1"
DEFAULT_LOCAL_LLM_MODEL = "qwen4-35b-a3b-ud-q8_k_xl"
DEFAULT_LOCAL_LLM_API_KEY_ENV = "LOCAL_LLM_API_KEY"
DEFAULT_LOCAL_LLM_TIMEOUT_SECONDS = 300

CORE_ABLATION_VARIANTS = (
    "v1_naive_llm",
    "v2_no_spec_diff",
    "v3_no_asr",
    "v4_no_calib_synth",
    "v5_no_monitor",
)
MICRO_VARIANTS = ("micro_single_agent", "micro_no_defender")
ALL_VARIANTS = (
    "vanilla",
    "full",
    *CORE_ABLATION_VARIANTS,
    "v7_local_llm",
    *MICRO_VARIANTS,
)


def _rewrite_flag_value(cmd: list[str], flag: str, new_value: str) -> tuple[list[str], str | None]:
    updated = list(cmd)
    cutoff = updated.index("--") if "--" in updated else len(updated)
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


def build_variant_config(
    base_data: dict[str, Any],
    *,
    target: str,
    variant: str,
    container_trial_dir: Path,
    duration_seconds: int,
    disable_http: bool = True,
    local_llm_base_url: str = DEFAULT_LOCAL_LLM_BASE_URL,
    local_llm_model: str = DEFAULT_LOCAL_LLM_MODEL,
    local_llm_api_key_env: str = DEFAULT_LOCAL_LLM_API_KEY_ENV,
    local_llm_timeout_seconds: int = DEFAULT_LOCAL_LLM_TIMEOUT_SECONDS,
) -> tuple[dict[str, Any], dict[str, str | None]]:
    cfg = deepcopy(base_data)
    run_dir = container_trial_dir / "run"
    output_dir = run_dir / "output"
    corpus_dir = container_trial_dir / "corpus"
    dict_copy = container_trial_dir / "protocol.dict"

    cfg["target_name"] = f"{base_data.get('target_name', target)}-{variant}"
    cfg["run_dir"] = str(run_dir)

    aflnet = cfg.setdefault("aflnet", {})
    aflnet["duration_seconds"] = duration_seconds
    aflnet["dry_run"] = False

    cmd = list(aflnet.get("cmd", []))
    cmd, orig_corpus = _rewrite_flag_value(cmd, "-i", str(corpus_dir))
    cmd, orig_output = _rewrite_flag_value(cmd, "-o", str(output_dir))
    cmd, orig_dict = _rewrite_flag_value(cmd, "-x", str(dict_copy))
    # Isolate Exim PID files per trial.
    cmd, _ = _rewrite_target_flag_value(cmd, "-oP", str(container_trial_dir / "exim.pid"))
    aflnet["cmd"] = cmd

    source_cov = cfg.setdefault("source_coverage", {})
    if disable_http:
        source_cov["http_port"] = 0
    cov_cmd = list(source_cov.get("target_cmd", []))
    if cov_cmd:
        cov_cmd, _ = _rewrite_target_flag_value(cov_cmd, "-oP", str(container_trial_dir / "exim-coverage.pid"))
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
    elif variant in {"vanilla", "v1_naive_llm"}:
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
    elif variant == "v7_local_llm":
        path_calib["enabled"] = True
        monitor["enabled"] = True
        source_cov["enabled"] = True
        llm_cfg = deepcopy(cfg.get("llm", {}))
        llm_cfg.update(
            {
                "provider": "openai-compatible",
                "base_url": local_llm_base_url,
                "model": local_llm_model,
                "api_key_env": local_llm_api_key_env,
                "temperature": 0.0,
                "timeout_seconds": int(local_llm_timeout_seconds),
                "response_format": "json_object",
                "max_tokens": int(llm_cfg.get("max_tokens", 24000)),
                "retries": max(3, int(llm_cfg.get("retries", 2))),
            }
        )
        cfg["llm"] = llm_cfg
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
    paths = {
        "orig_corpus": orig_corpus,
        "orig_output": orig_output,
        "orig_dict": orig_dict,
        "corpus_dir": str(corpus_dir),
        "output_dir": str(output_dir),
        "dict_path": str(dict_copy) if orig_dict else None,
        "run_dir": str(run_dir),
    }
    return cfg, paths


def _git_sync_block(git_pull: bool, git_branch: str | None) -> list[str]:
    default_flag = "1" if git_pull else "0"
    branch_expr = shlex.quote(git_branch) if git_branch else '""'
    return [
        f'PROTOLENS_GIT_SYNC="${{PROTOLENS_GIT_SYNC:-{default_flag}}}"',
        f'PROTOLENS_GIT_BRANCH="${{PROTOLENS_GIT_BRANCH:-{branch_expr}}}"',
        'if [ "${PROTOLENS_GIT_SYNC}" = "1" ] && [ -d "${REPO_ROOT}/.git" ]; then',
        '  echo "[protolens-ablation] syncing repository in ${REPO_ROOT} via git pull..."',
        '  if [ -n "${PROTOLENS_GIT_BRANCH}" ]; then',
        '    git -C "${REPO_ROOT}" fetch origin "${PROTOLENS_GIT_BRANCH}"',
        '    git -C "${REPO_ROOT}" checkout "${PROTOLENS_GIT_BRANCH}"',
        '    git -C "${REPO_ROOT}" pull --ff-only origin "${PROTOLENS_GIT_BRANCH}"',
        "  else",
        '    git -C "${REPO_ROOT}" pull --ff-only',
        "  fi",
        "fi",
        'GIT_HEAD="$(git -C "${REPO_ROOT}" rev-parse --short HEAD 2>/dev/null || echo unknown)"',
    ]


def _render_sync_helper_cmd(
    *,
    target: str,
    protocol: str,
    variant: str,
    paths: dict[str, str | None],
    shared_dir: str | None,
    explicit_precomputed: str | None,
    candidates: list[str],
    allow_missing_precomputed: bool,
    state_out_expr: str,
) -> str:
    parts = [
        'python3 "${REPO_ROOT}/scripts/ablation_runtime_helper.py" sync',
        f"--target {shlex.quote(target)}",
        f"--protocol {shlex.quote(protocol)}",
        f"--variant {shlex.quote(variant)}",
        '--run-dir "${RUN_DIR}"',
        '--corpus-dir "${CORPUS_DIR}"',
        f"--state-out {state_out_expr}",
    ]
    if paths["orig_corpus"]:
        parts.append(f"--orig-corpus {shlex.quote(paths['orig_corpus'])}")
    if paths["orig_dict"] and paths["dict_path"]:
        parts.append(f"--orig-dict {shlex.quote(paths['orig_dict'])}")
        parts.append(f"--dict-copy {shlex.quote(paths['dict_path'])}")
    if shared_dir:
        parts.append(f"--shared-dir {shlex.quote(shared_dir)}")
    if explicit_precomputed:
        parts.append(f"--precomputed-dir {shlex.quote(explicit_precomputed)}")
    for cand in candidates:
        parts.append(f"--candidate-dir {shlex.quote(cand)}")
    if allow_missing_precomputed:
        parts.append("--allow-missing-precomputed")
    return " \\\n  ".join(parts)


def _render_run_script(
    *,
    target: str,
    protocol: str,
    variant: str,
    container_config_path: Path,
    cfg: dict[str, Any],
    paths: dict[str, str | None],
    shared_dir: str | None,
    explicit_precomputed: str | None,
    candidates: list[str],
    repo_root: str,
    git_pull: bool,
    git_branch: str | None,
    duration_seconds: int,
    naive_target_seeds: int,
    allow_missing_precomputed: bool,
) -> str:
    lines = [
        "#!/usr/bin/env bash",
        "set -euo pipefail",
        f'REPO_ROOT="${{PROTOLENS_REPO_ROOT:-{repo_root}}}"',
        f'CONFIG_PATH={shlex.quote(str(container_config_path))}',
        f'RUN_DIR={shlex.quote(str(paths["run_dir"]))}',
        f'CORPUS_DIR={shlex.quote(str(paths["corpus_dir"]))}',
        f'OUTPUT_DIR={shlex.quote(str(paths["output_dir"]))}',
        'export PYTHONPATH="${REPO_ROOT}:${PYTHONPATH:-}"',
        'mkdir -p "${RUN_DIR}" "${CORPUS_DIR}"',
        "",
        *_git_sync_block(git_pull, git_branch),
        "",
        'SYNC_STATE="${RUN_DIR}/ablation_sync_state.json"',
        _render_sync_helper_cmd(
            target=target,
            protocol=protocol,
            variant=variant,
            paths=paths,
            shared_dir=shared_dir,
            explicit_precomputed=explicit_precomputed,
            candidates=candidates,
            allow_missing_precomputed=allow_missing_precomputed,
            state_out_expr='"${SYNC_STATE}"',
        ),
        'READY_STAGE="$(python3 -c \'import json,sys; print(json.load(open(sys.argv[1]))["ready_stage"])\' "${SYNC_STATE}")"',
        'PRECOMPUTED_DIR="$(python3 -c \'import json,sys; print(json.load(open(sys.argv[1])).get("precomputed_dir") or "")\' "${SYNC_STATE}")"',
        'SEED_MATCH_MANIFEST="$(python3 -c \'import json,sys; print(json.load(open(sys.argv[1])).get("seed_manifest_for_match") or "")\' "${SYNC_STATE}")"',
        "",
        'STARTED_AT="$(date -u +%Y-%m-%dT%H:%M:%SZ)"',
        'START_EPOCH="$(date +%s)"',
        "EXIT_CODE=0",
    ]

    if variant in {"vanilla", "v1_naive_llm"}:
        if variant == "v1_naive_llm":
            lines.extend([
                'if [ "${READY_STAGE}" = "needs_naive_seed_gen" ]; then',
                '  MATCH_ARGS=()',
                '  if [ -n "${SEED_MATCH_MANIFEST}" ] && [ -f "${SEED_MATCH_MANIFEST}" ]; then',
                '    MATCH_ARGS=(--match-full-manifest "${SEED_MATCH_MANIFEST}")',
                "  fi",
                f'  python3 "${{REPO_ROOT}}/scripts/naive_llm_seed_gen.py" '
                f'--config "${{CONFIG_PATH}}" --corpus-dir "${{CORPUS_DIR}}" '
                f'--target-seeds {int(naive_target_seeds)} ${{MATCH_ARGS[@]+"${{MATCH_ARGS[@]}}"}}',
            ])
            if shared_dir:
                lines.append(
                    f'  python3 "${{REPO_ROOT}}/scripts/ablation_runtime_helper.py" save-shared '
                    f'--variant v1_naive_llm --run-dir "${{RUN_DIR}}" --corpus-dir "${{CORPUS_DIR}}" '
                    f'--shared-dir {shlex.quote(shared_dir)}'
                )
            lines.append("fi")

        cwd = cfg.get("aflnet", {}).get("cwd") or cfg.get("source_root") or "."
        env_exports = [
            f"export {k}={shlex.quote(str(v))}"
            for k, v in (cfg.get("aflnet", {}).get("env") or {}).items()
        ]
        cmd_str = " ".join(shlex.quote(part) for part in cfg["aflnet"]["cmd"])
        lines.extend([
            "unset AFLNET_PROTO_SCHEDULE AFLNET_PROTOLENS_IMPORT_DIR",
            *env_exports,
            f"cd {shlex.quote(str(cwd))}",
            "set +e",
            (
                f"timeout --signal=SIGTERM --kill-after=15s {int(duration_seconds)}s {cmd_str}"
                if duration_seconds > 0
                else cmd_str
            ),
            "EXIT_CODE=$?",
            "set -e",
        ])
    elif variant in MICRO_VARIANTS:
        lines.extend([
            'if [ "${READY_STAGE}" = "micro_complete_zero_llm" ]; then',
            '  echo "[protolens-ablation] reused precomputed findings (0 LLM calls)"',
            "else",
            '  python3 -m protolens.main reason --config "${CONFIG_PATH}" '
            '--fsm "${RUN_DIR}/unified_fsm.json" --divergences "${RUN_DIR}/divergences.json"',
            "  EXIT_CODE=$?",
            "fi",
        ])
    else:
        lines.extend([
            'if [ "${READY_STAGE}" = "fuzz_ready" ]; then',
            '  python3 -m protolens.main fuzz --config "${CONFIG_PATH}" '
            '--fsm "${RUN_DIR}/unified_fsm.json" '
            '--divergences "${RUN_DIR}/divergences.json" '
            '--conflicts "${RUN_DIR}/conflicts.json"',
            "  EXIT_CODE=$?",
            'elif [ "${READY_STAGE}" = "reason_then_fuzz" ]; then',
            '  python3 -m protolens.main reason --config "${CONFIG_PATH}" '
            '--fsm "${RUN_DIR}/unified_fsm.json" --divergences "${RUN_DIR}/divergences.json"',
        ])
        if variant in {"v2_no_spec_diff", "v7_local_llm"} and shared_dir:
            lines.append(
                f'  python3 "${{REPO_ROOT}}/scripts/ablation_runtime_helper.py" save-shared '
                f'--variant {shlex.quote(variant)} --run-dir "${{RUN_DIR}}" --corpus-dir "${{CORPUS_DIR}}" '
                f'--shared-dir {shlex.quote(shared_dir)}'
            )
        lines.extend([
            '  python3 -m protolens.main fuzz --config "${CONFIG_PATH}" '
            '--fsm "${RUN_DIR}/unified_fsm.json" '
            '--divergences "${RUN_DIR}/divergences.json" '
            '--conflicts "${RUN_DIR}/conflicts.json"',
            "  EXIT_CODE=$?",
            "else",
            '  python3 -m protolens.main run --config "${CONFIG_PATH}"',
            "  EXIT_CODE=$?",
            "fi",
        ])

    lines.extend([
        'COMPLETED_AT="$(date -u +%Y-%m-%dT%H:%M:%SZ)"',
        'END_EPOCH="$(date +%s)"',
        'cat > "${RUN_DIR}/campaign_meta.json" <<EOF',
        "{",
        f'  "target": "{target}",',
        f'  "variant": "{variant}",',
        '  "git_head": "${GIT_HEAD}",',
        '  "precomputed_dir": "${PRECOMPUTED_DIR}",',
        '  "ready_stage": "${READY_STAGE}",',
        '  "started_at": "${STARTED_AT}",',
        '  "completed_at": "${COMPLETED_AT}",',
        '  "start_epoch": ${START_EPOCH},',
        '  "end_epoch": ${END_EPOCH},',
        f'  "duration_seconds": {int(duration_seconds)},',
        '  "exit_code": ${EXIT_CODE}',
        "}",
        "EOF",
        'chmod -R a+rX "${RUN_DIR}" "${CORPUS_DIR}" 2>/dev/null || true',
        "",
    ])
    return "\n".join(lines)


def _render_prepare_shared_script(
    *,
    target: str,
    protocol: str,
    container_target_dir: Path,
    v1_config: Path | None,
    v2_config: Path | None,
    v7_config: Path | None,
    micro_scripts: list[Path],
    orig_corpus: str | None,
    explicit_precomputed: str | None,
    candidates: list[str],
    repo_root: str,
    git_pull: bool,
    git_branch: str | None,
    naive_target_seeds: int,
    allow_missing_precomputed: bool,
) -> str:
    """Warm per-target V1/V2/V7 shared caches (1 LLM pass per target) & run offline micro-ablations."""
    shared_root = container_target_dir / "shared"
    lines = [
        "#!/usr/bin/env bash",
        "set -euo pipefail",
        f'REPO_ROOT="${{PROTOLENS_REPO_ROOT:-{repo_root}}}"',
        'export PYTHONPATH="${REPO_ROOT}:${PYTHONPATH:-}"',
        "",
        *_git_sync_block(git_pull, git_branch),
        "",
        f'echo "[protolens-ablation] warming shared V1/V2/V7 caches for target={target}..."',
    ]

    if v1_config is not None:
        v1_shared = shared_root / "v1_naive_llm"
        v1_tmp_run = v1_shared / "_warm_run"
        v1_tmp_corpus = v1_shared / "_warm_corpus"
        lines.extend([
            f'if [ ! -f {shlex.quote(str(v1_shared / "naive_llm_manifest.json"))} ]; then',
            f'  RUN_DIR={shlex.quote(str(v1_tmp_run))}',
            f'  CORPUS_DIR={shlex.quote(str(v1_tmp_corpus))}',
            '  mkdir -p "${RUN_DIR}" "${CORPUS_DIR}"',
            '  SYNC_STATE="${RUN_DIR}/sync_state.json"',
            "  " + _render_sync_helper_cmd(
                target=target,
                protocol=protocol,
                variant="v1_naive_llm",
                paths={"orig_corpus": orig_corpus, "orig_dict": None, "dict_path": None},
                shared_dir=str(v1_shared),
                explicit_precomputed=explicit_precomputed,
                candidates=candidates,
                allow_missing_precomputed=allow_missing_precomputed,
                state_out_expr='"${SYNC_STATE}"',
            ).replace("\n", "\n  "),
            '  SEED_MATCH_MANIFEST="$(python3 -c \'import json,sys; print(json.load(open(sys.argv[1])).get("seed_manifest_for_match") or "")\' "${SYNC_STATE}")"',
            '  MATCH_ARGS=()',
            '  if [ -n "${SEED_MATCH_MANIFEST}" ] && [ -f "${SEED_MATCH_MANIFEST}" ]; then',
            '    MATCH_ARGS=(--match-full-manifest "${SEED_MATCH_MANIFEST}")',
            "  fi",
            f'  python3 "${{REPO_ROOT}}/scripts/naive_llm_seed_gen.py" '
            f'--config {shlex.quote(str(v1_config))} --corpus-dir "${{CORPUS_DIR}}" '
            f'--target-seeds {int(naive_target_seeds)} ${{MATCH_ARGS[@]+"${{MATCH_ARGS[@]}}"}}',
            f'  python3 "${{REPO_ROOT}}/scripts/ablation_runtime_helper.py" save-shared '
            f'--variant v1_naive_llm --run-dir {shlex.quote(str(v1_config.parent / "run"))} '
            f'--corpus-dir "${{CORPUS_DIR}}" --shared-dir {shlex.quote(str(v1_shared))}',
            "fi",
        ])

    if v2_config is not None:
        v2_shared = shared_root / "v2_no_spec_diff"
        v2_run = v2_config.parent / "run"
        v2_corpus = v2_config.parent / "corpus"
        lines.extend([
            f'if [ ! -f {shlex.quote(str(v2_shared / "conflicts.json"))} ]; then',
            f'  RUN_DIR={shlex.quote(str(v2_run))}',
            f'  CORPUS_DIR={shlex.quote(str(v2_corpus))}',
            '  mkdir -p "${RUN_DIR}" "${CORPUS_DIR}"',
            '  SYNC_STATE="${RUN_DIR}/sync_state.json"',
            "  " + _render_sync_helper_cmd(
                target=target,
                protocol=protocol,
                variant="v2_no_spec_diff",
                paths={"orig_corpus": orig_corpus, "orig_dict": None, "dict_path": None},
                shared_dir=str(v2_shared),
                explicit_precomputed=explicit_precomputed,
                candidates=candidates,
                allow_missing_precomputed=allow_missing_precomputed,
                state_out_expr='"${SYNC_STATE}"',
            ).replace("\n", "\n  "),
            f'  python3 -m protolens.main reason --config {shlex.quote(str(v2_config))} '
            '--fsm "${RUN_DIR}/unified_fsm.json" --divergences "${RUN_DIR}/divergences.json"',
            f'  python3 "${{REPO_ROOT}}/scripts/ablation_runtime_helper.py" save-shared '
            f'--variant v2_no_spec_diff --run-dir "${{RUN_DIR}}" --corpus-dir "${{CORPUS_DIR}}" '
            f'--shared-dir {shlex.quote(str(v2_shared))}',
            "fi",
        ])

    if v7_config is not None:
        v7_shared = shared_root / "v7_local_llm"
        v7_run = v7_config.parent / "run"
        v7_corpus = v7_config.parent / "corpus"
        lines.extend([
            f'if [ ! -f {shlex.quote(str(v7_shared / "conflicts.json"))} ]; then',
            f'  RUN_DIR={shlex.quote(str(v7_run))}',
            f'  CORPUS_DIR={shlex.quote(str(v7_corpus))}',
            '  mkdir -p "${RUN_DIR}" "${CORPUS_DIR}"',
            '  SYNC_STATE="${RUN_DIR}/sync_state.json"',
            "  " + _render_sync_helper_cmd(
                target=target,
                protocol=protocol,
                variant="v7_local_llm",
                paths={"orig_corpus": orig_corpus, "orig_dict": None, "dict_path": None},
                shared_dir=str(v7_shared),
                explicit_precomputed=explicit_precomputed,
                candidates=candidates,
                allow_missing_precomputed=allow_missing_precomputed,
                state_out_expr='"${SYNC_STATE}"',
            ).replace("\n", "\n  "),
            f'  python3 -m protolens.main reason --config {shlex.quote(str(v7_config))} '
            '--fsm "${RUN_DIR}/unified_fsm.json" --divergences "${RUN_DIR}/divergences.json"',
            f'  python3 "${{REPO_ROOT}}/scripts/ablation_runtime_helper.py" save-shared '
            f'--variant v7_local_llm --run-dir "${{RUN_DIR}}" --corpus-dir "${{CORPUS_DIR}}" '
            f'--shared-dir {shlex.quote(str(v7_shared))}',
            "fi",
        ])

    for mscript in micro_scripts:
        m_run_dir = mscript.parent / "run"
        m_conflicts = m_run_dir / "conflicts.json"
        m_meta = m_run_dir / "campaign_meta.json"
        lines.extend([
            f'if [ ! -f {shlex.quote(str(m_conflicts))} ] || [ ! -f {shlex.quote(str(m_meta))} ]; then',
            f'  PROTOLENS_GIT_SYNC=0 bash {shlex.quote(str(mscript))}',
            "fi",
        ])

    lines.append(f'chmod -R a+rX {shlex.quote(str(container_target_dir))} 2>/dev/null || true')
    lines.append(f'echo "[protolens-ablation] shared preparation done for {target}."')
    lines.append("")
    return "\n".join(lines)


def _render_eval_coverage_script(
    *,
    container_config_path: Path,
    container_output_dir: str,
    repo_root: str,
    git_pull: bool,
    git_branch: str | None,
) -> str:
    return "\n".join([
        "#!/usr/bin/env bash",
        "set -euo pipefail",
        f'REPO_ROOT="${{PROTOLENS_REPO_ROOT:-{repo_root}}}"',
        'export PYTHONPATH="${REPO_ROOT}:${PYTHONPATH:-}"',
        *_git_sync_block(git_pull, git_branch),
        f'python3 -m protolens.main coverage --config {shlex.quote(str(container_config_path))} '
        f'--output-dir {shlex.quote(container_output_dir)} --once --queue-only',
        f'chmod -R a+rX {shlex.quote(str(Path(container_output_dir).parent))} 2>/dev/null || true',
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
    precomputed_dirs: dict[str, str],
    benchmark_overrides: dict[str, Path],
    docker_image_overrides: dict[str, str] | None = None,
    include_micro: bool = False,
    include_local_llm: bool = False,
    local_llm_base_url: str = DEFAULT_LOCAL_LLM_BASE_URL,
    local_llm_model: str = DEFAULT_LOCAL_LLM_MODEL,
    local_llm_api_key_env: str = DEFAULT_LOCAL_LLM_API_KEY_ENV,
    local_llm_timeout_seconds: int = DEFAULT_LOCAL_LLM_TIMEOUT_SECONDS,
    naive_target_seeds: int = 24,
    container_out_root: Path | None = None,
    repo_root: str = DEFAULT_CONTAINER_REPO_ROOT,
    git_pull: bool = True,
    git_branch: str | None = None,
    allow_missing_precomputed: bool = False,
) -> dict[str, Any]:
    host_out = out_root.expanduser().resolve()
    host_out.mkdir(parents=True, exist_ok=True)
    container_out = (container_out_root or host_out).expanduser()
    image_overrides = docker_image_overrides or {}

    jobs: list[dict[str, Any]] = []
    target_summaries: dict[str, dict[str, Any]] = {}

    for target in targets:
        bench_path = benchmark_overrides.get(target) or TARGET_BENCHMARKS.get(target)
        if bench_path is None or not bench_path.is_file():
            raise ValueError(f"benchmark JSON not found for target {target!r}: {bench_path}")
        base_data = json.loads(bench_path.read_text(encoding="utf-8"))
        docker_image = image_overrides.get(target) or TARGET_DOCKER_IMAGES.get(target, f"{target}:protolens")
        explicit_precomputed = precomputed_dirs.get(target)
        candidates = list(DEFAULT_PRECOMPUTED_CANDIDATES.get(target, []))
        base_run_dir = str(base_data.get("run_dir", "")).strip()
        if base_run_dir and base_run_dir not in candidates:
            candidates.insert(0, base_run_dir)

        if variants is not None:
            target_variants = list(variants)
        elif preset == "minimal":
            target_variants = ["vanilla", "full", *CORE_ABLATION_VARIANTS]
        elif preset == "ablations-only":
            target_variants = list(CORE_ABLATION_VARIANTS)
        else:
            target_variants = ["vanilla", "full", *CORE_ABLATION_VARIANTS, "v7_local_llm"]

        if include_local_llm and "v7_local_llm" not in target_variants:
            target_variants.append("v7_local_llm")
        if include_micro:
            for mv in MICRO_VARIANTS:
                if mv not in target_variants:
                    target_variants.append(mv)

        host_target_dir = host_out / target
        container_target_dir = container_out / target
        host_target_dir.mkdir(parents=True, exist_ok=True)

        v1_first_cfg: Path | None = None
        v2_first_cfg: Path | None = None
        v7_first_cfg: Path | None = None
        micro_container_scripts: list[Path] = []
        orig_corpus_for_target: str | None = None

        for variant in target_variants:
            variant_trials = 1 if variant in MICRO_VARIANTS else trials
            shared_dir_str: str | None = None
            if variant in {"v1_naive_llm", "v2_no_spec_diff", "v7_local_llm"}:
                shared_dir_str = str(container_target_dir / "shared" / variant)

            for trial_idx in range(1, variant_trials + 1):
                host_trial_dir = host_target_dir / variant / f"trial_{trial_idx:02d}"
                container_trial_dir = container_target_dir / variant / f"trial_{trial_idx:02d}"
                host_trial_dir.mkdir(parents=True, exist_ok=True)
                (host_trial_dir / "run").mkdir(parents=True, exist_ok=True)

                cfg, paths = build_variant_config(
                    base_data,
                    target=target,
                    variant=variant,
                    container_trial_dir=container_trial_dir,
                    duration_seconds=duration_seconds,
                    local_llm_base_url=local_llm_base_url,
                    local_llm_model=local_llm_model,
                    local_llm_api_key_env=local_llm_api_key_env,
                    local_llm_timeout_seconds=local_llm_timeout_seconds,
                )
                if orig_corpus_for_target is None and paths["orig_corpus"]:
                    orig_corpus_for_target = paths["orig_corpus"]

                host_cfg_path = host_trial_dir / "config.json"
                container_cfg_path = container_trial_dir / "config.json"
                host_cfg_path.write_text(
                    json.dumps(cfg, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
                    encoding="utf-8",
                )
                if variant == "v1_naive_llm" and trial_idx == 1:
                    v1_first_cfg = container_cfg_path
                if variant == "v2_no_spec_diff" and trial_idx == 1:
                    v2_first_cfg = container_cfg_path
                if variant == "v7_local_llm" and trial_idx == 1:
                    v7_first_cfg = container_cfg_path

                host_run_sh = host_trial_dir / "run.sh"
                container_run_sh = container_trial_dir / "run.sh"
                host_run_sh.write_text(
                    _render_run_script(
                        target=target,
                        protocol=cfg["protocol"],
                        variant=variant,
                        container_config_path=container_cfg_path,
                        cfg=cfg,
                        paths=paths,
                        shared_dir=shared_dir_str,
                        explicit_precomputed=explicit_precomputed,
                        candidates=candidates,
                        repo_root=repo_root,
                        git_pull=git_pull,
                        git_branch=git_branch,
                        duration_seconds=duration_seconds,
                        naive_target_seeds=naive_target_seeds,
                        allow_missing_precomputed=allow_missing_precomputed,
                    ),
                    encoding="utf-8",
                )
                _make_executable(host_run_sh)

                if variant in MICRO_VARIANTS:
                    micro_container_scripts.append(container_run_sh)

                host_eval_sh: Path | None = None
                container_eval_sh: Path | None = None
                if variant not in MICRO_VARIANTS:
                    host_eval_sh = host_trial_dir / "eval_coverage.sh"
                    container_eval_sh = container_trial_dir / "eval_coverage.sh"
                    host_eval_sh.write_text(
                        _render_eval_coverage_script(
                            container_config_path=container_cfg_path,
                            container_output_dir=str(paths["output_dir"]),
                            repo_root=repo_root,
                            git_pull=git_pull,
                            git_branch=git_branch,
                        ),
                        encoding="utf-8",
                    )
                    _make_executable(host_eval_sh)

                jobs.append(
                    {
                        "target": target,
                        "protocol": cfg["protocol"],
                        "docker_image": docker_image,
                        "variant": variant,
                        "trial": trial_idx,
                        "is_micro": variant in MICRO_VARIANTS,
                        "uses_local_llm": variant == "v7_local_llm",
                        "local_llm_api_key_env": local_llm_api_key_env if variant == "v7_local_llm" else None,
                        "host_trial_dir": str(host_trial_dir),
                        "host_run_dir": str(host_trial_dir / "run"),
                        "host_output_dir": str(host_trial_dir / "run" / "output"),
                        "trial_dir": str(container_trial_dir),
                        "run_dir": str(paths["run_dir"]),
                        "output_dir": str(paths["output_dir"]),
                        "corpus_dir": str(paths["corpus_dir"]),
                        "config_path": str(container_cfg_path),
                        "run_script": str(container_run_sh),
                        "eval_coverage_script": str(container_eval_sh) if container_eval_sh else None,
                        "shared_dir": shared_dir_str,
                        "precomputed_candidates": candidates,
                    }
                )

        host_prep_shared = host_target_dir / "prepare_shared.sh"
        container_prep_shared = container_target_dir / "prepare_shared.sh"
        host_prep_shared.write_text(
            _render_prepare_shared_script(
                target=target,
                protocol=base_data["protocol"],
                container_target_dir=container_target_dir,
                v1_config=v1_first_cfg,
                v2_config=v2_first_cfg,
                v7_config=v7_first_cfg,
                micro_scripts=micro_container_scripts,
                orig_corpus=orig_corpus_for_target,
                explicit_precomputed=explicit_precomputed,
                candidates=candidates,
                repo_root=repo_root,
                git_pull=git_pull,
                git_branch=git_branch,
                naive_target_seeds=naive_target_seeds,
                allow_missing_precomputed=allow_missing_precomputed,
            ),
            encoding="utf-8",
        )
        _make_executable(host_prep_shared)

        target_summaries[target] = {
            "protocol": base_data["protocol"],
            "docker_image": docker_image,
            "precomputed_dir": explicit_precomputed,
            "precomputed_candidates": candidates,
            "host_prepare_shared_script": str(host_prep_shared),
            "prepare_shared_script": str(container_prep_shared),
        }

    manifest = {
        "format": "protolens.ablation_manifest.v2",
        "host_out_root": str(host_out),
        "out_root": str(container_out),
        "repo_root": repo_root,
        "git_pull": git_pull,
        "git_branch": git_branch,
        "targets": list(targets),
        "target_info": target_summaries,
        "preset": preset,
        "trials": trials,
        "duration_seconds": duration_seconds,
        "job_count": len(jobs),
        "jobs": jobs,
    }
    (host_out / "manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )

    eval_all = host_out / "eval_all_queue_coverage.sh"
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


def _parse_kv_strings(items: list[str] | None) -> dict[str, str]:
    result: dict[str, str] = {}
    for raw in items or []:
        if "=" not in raw:
            raise ValueError(f"expected target=value, got {raw!r}")
        key, val = raw.split("=", 1)
        result[key.strip().lower()] = val.strip()
    return result


def _parse_kv_paths(items: list[str] | None) -> dict[str, Path]:
    return {k: Path(v).expanduser().resolve() for k, v in _parse_kv_strings(items).items()}


def main(argv: list[str] | None = None) -> int:
    parser = ArgumentParser(
        description="Prepare Docker-ready ProtoLens ablation runs reusing precomputed pre-fuzz image artifacts."
    )
    parser.add_argument("--out", required=True, help="Host output directory for generated ablation trials")
    parser.add_argument(
        "--container-out",
        help="Mount path of --out inside Docker containers (defaults to --out)",
    )
    parser.add_argument(
        "--repo-root",
        default=DEFAULT_CONTAINER_REPO_ROOT,
        help=f"ProtoLens git repo path inside containers (default: {DEFAULT_CONTAINER_REPO_ROOT})",
    )
    parser.add_argument("--no-git-pull", action="store_true", help="Disable automatic `git pull` at container startup")
    parser.add_argument("--git-branch", help="Optional git branch to checkout and pull inside containers")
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
        help="minimal = vanilla + full + V1..V5; ablations-only = V1..V5; all = minimal + v7_local_llm",
    )
    parser.add_argument("--variants", nargs="+", choices=ALL_VARIANTS, help="Explicit variant list (overrides --preset)")
    parser.add_argument("--include-micro", action="store_true", help="Include 0-fuzz-hour offline ASR micro-ablations")
    parser.add_argument(
        "--include-local-llm",
        action="store_true",
        help="Include v7_local_llm (local OpenAI-compatible LLM backbone ablation)",
    )
    parser.add_argument(
        "--local-llm-base-url",
        default=DEFAULT_LOCAL_LLM_BASE_URL,
        help=f"Base URL for v7_local_llm (default: {DEFAULT_LOCAL_LLM_BASE_URL})",
    )
    parser.add_argument(
        "--local-llm-model",
        default=DEFAULT_LOCAL_LLM_MODEL,
        help=f"Model name for v7_local_llm (default: {DEFAULT_LOCAL_LLM_MODEL})",
    )
    parser.add_argument(
        "--local-llm-api-key-env",
        default=DEFAULT_LOCAL_LLM_API_KEY_ENV,
        help=f"Env var holding the local LLM API key (default: {DEFAULT_LOCAL_LLM_API_KEY_ENV})",
    )
    parser.add_argument(
        "--local-llm-timeout",
        type=int,
        default=DEFAULT_LOCAL_LLM_TIMEOUT_SECONDS,
        help=f"Request timeout seconds for v7_local_llm (default: {DEFAULT_LOCAL_LLM_TIMEOUT_SECONDS})",
    )
    parser.add_argument("--trials", type=int, default=5, help="Independent trials per target/variant (default: 5)")
    parser.add_argument("--duration-seconds", type=int, default=86400, help="Campaign duration in seconds (default: 86400 = 24h)")
    parser.add_argument(
        "--precomputed-dir",
        "--frozen-dir",
        dest="precomputed_dir",
        action="append",
        help="Override container path to precomputed pre-fuzz run dir: target=/home/ubuntu/experiments/runs/...",
    )
    parser.add_argument(
        "--docker-image",
        action="append",
        help="Override Docker image for a target: target=image:tag",
    )
    parser.add_argument(
        "--benchmark-override",
        action="append",
        help="Override benchmark JSON path for a target: target=/abs/path/to/benchmark.json",
    )
    parser.add_argument("--naive-target-seeds", type=int, default=24, help="Fallback seed budget for V1 Naive-LLM")
    parser.add_argument(
        "--allow-missing-precomputed",
        action="store_true",
        help="Allow rebuilding FSM from scratch if precomputed artifacts are absent (off by default to prevent accidental LLM spend)",
    )
    args = parser.parse_args(argv)

    manifest = prepare_ablation_suite(
        out_root=Path(args.out),
        container_out_root=Path(args.container_out) if args.container_out else None,
        repo_root=args.repo_root,
        git_pull=not args.no_git_pull,
        git_branch=args.git_branch,
        targets=[item.strip().lower() for item in args.targets],
        variants=args.variants,
        preset=args.preset,
        trials=args.trials,
        duration_seconds=args.duration_seconds,
        precomputed_dirs=_parse_kv_strings(args.precomputed_dir),
        docker_image_overrides=_parse_kv_strings(args.docker_image),
        benchmark_overrides=_parse_kv_paths(args.benchmark_override),
        include_micro=args.include_micro,
        include_local_llm=args.include_local_llm,
        local_llm_base_url=args.local_llm_base_url,
        local_llm_model=args.local_llm_model,
        local_llm_api_key_env=args.local_llm_api_key_env,
        local_llm_timeout_seconds=args.local_llm_timeout,
        naive_target_seeds=args.naive_target_seeds,
        allow_missing_precomputed=args.allow_missing_precomputed,
    )
    print(
        json.dumps(
            {
                "manifest": str(Path(args.out).expanduser().resolve() / "manifest.json"),
                "host_out_root": manifest["host_out_root"],
                "container_out_root": manifest["out_root"],
                "repo_root": manifest["repo_root"],
                "git_pull": manifest["git_pull"],
                "targets": {t: info["docker_image"] for t, info in manifest["target_info"].items()},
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
