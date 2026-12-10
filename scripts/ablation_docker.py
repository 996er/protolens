#!/usr/bin/env python3
"""Host-side Docker orchestrator for ProtoLens ablation experiments.

Reads `manifest.json` produced by `scripts/ablation_prepare.py` and runs jobs inside
their target Docker images (`live555:protolens_ds`, `lightftp:protolens_ds`,
`exim:protolens_ds`, `tinydtls:protolens`) with:
  - Per-slot non-overlapping `--cpuset-cpus` pinning
  - Automatic volume mount `<host_out_root>:<container_out_root>`
  - Automatic passthrough of LLM / proxy env vars or `--env-file`
  - Resume support (skips already completed trials) and `--dry-run` preview
"""
from __future__ import annotations

from argparse import ArgumentParser
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from queue import Queue
import json
import os
import shlex
import subprocess
import sys
import threading
import time
from typing import Any


DEFAULT_LOCAL_LLM_STAGGER_SECONDS = 3600

PASSTHROUGH_ENV_VARS = (
    "OPENAI_API_KEY",
    "OPENAI_BASE_URL",
    "LOCAL_LLM_API_KEY",
    "DEEPSEEK_API_KEY",
    "ANTHROPIC_API_KEY",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "no_proxy",
    "SSL_CERT_FILE",
    "PROTOLENS_GIT_SYNC",
    "PROTOLENS_GIT_BRANCH",
    "PROTOLENS_PRECOMPUTED_DIR",
)


def _cpu_slot_spec(slot_index: int, cpus_per_job: int, cpu_start: int) -> str:
    lo = cpu_start + slot_index * cpus_per_job
    hi = lo + cpus_per_job - 1
    return str(lo) if lo == hi else f"{lo}-{hi}"


def build_docker_command(
    *,
    image: str,
    container_name: str,
    host_out_root: str,
    container_out_root: str,
    script_in_container: str,
    cpuset: str | None = None,
    env_file: str | None = None,
    extra_envs: list[str] | None = None,
    extra_docker_args: list[str] | None = None,
) -> list[str]:
    cmd = [
        "docker",
        "run",
        "--rm",
        "--name",
        container_name,
        "--cap-add=SYS_PTRACE",
        "-v",
        f"{host_out_root}:{container_out_root}",
    ]
    if cpuset:
        cmd.extend(["--cpuset-cpus", cpuset])
    if env_file:
        cmd.extend(["--env-file", env_file])
    for var in PASSTHROUGH_ENV_VARS:
        val = os.environ.get(var)
        if val:
            cmd.extend(["-e", f"{var}={val}"])
    for item in extra_envs or []:
        cmd.extend(["-e", item])
    for arg in extra_docker_args or []:
        cmd.extend(shlex.split(arg))
    cmd.extend([image, "bash", script_in_container])
    return cmd


def _is_trial_completed(job: dict[str, Any]) -> bool:
    run_dir = Path(job.get("host_run_dir") or job["run_dir"])
    meta_path = run_dir / "campaign_meta.json"
    if not meta_path.is_file():
        return False
    try:
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    if not isinstance(meta, dict) or not meta.get("completed_at"):
        return False
    # For timeout-driven vanilla/v1 AFLNet runs, exit code 124 (SIGTERM timeout) is normal completion.
    code = int(meta.get("exit_code", 1))
    return code in {0, 124, 143}


def _is_gcov_completed(job: dict[str, Any]) -> bool:
    run_dir = Path(job.get("host_run_dir") or job["run_dir"])
    return (run_dir / "source_coverage_queue_only" / "checkpoint.json").is_file()


def _run_docker_task(
    *,
    label: str,
    cmd: list[str],
    log_path: Path,
    dry_run: bool,
    planned_offset_seconds: int = 0,
) -> dict[str, Any]:
    cmd_str = " ".join(shlex.quote(p) for p in cmd)
    if dry_run:
        offset_tag = f" (+{planned_offset_seconds}s)" if planned_offset_seconds > 0 else " (+0s)"
        print(f"[DRY-RUN{offset_tag}] {label}: {cmd_str}")
        return {
            "label": label,
            "status": "dry-run",
            "returncode": 0,
            "planned_offset_seconds": planned_offset_seconds,
            "command": cmd,
        }
    log_path.parent.mkdir(parents=True, exist_ok=True)
    started = time.monotonic()
    print(f"[START] {label} -> log: {log_path}", flush=True)
    with log_path.open("w", encoding="utf-8") as log_handle:
        log_handle.write(f"# Command: {cmd_str}\n\n")
        log_handle.flush()
        proc = subprocess.run(cmd, stdout=log_handle, stderr=subprocess.STDOUT, check=False)
    elapsed = round(time.monotonic() - started, 2)
    status = "ok" if proc.returncode in {0, 124, 143} else "failed"
    print(f"[{status.upper()}] {label} (rc={proc.returncode}, {elapsed}s)", flush=True)
    return {
        "label": label,
        "status": status,
        "returncode": proc.returncode,
        "elapsed_seconds": elapsed,
        "log": str(log_path),
    }


def validate_required_api_keys(
    tasks: list[dict[str, Any]],
    *,
    env_file: str | None,
    extra_envs: list[str] | None,
    environ: dict[str, str] | None = None,
) -> list[str]:
    """Return missing API key env var names required by scheduled local-LLM tasks."""
    if env_file:
        return []
    env_map = os.environ if environ is None else environ
    explicit_keys: set[str] = set()
    for item in extra_envs or []:
        if "=" in item:
            k, v = item.split("=", 1)
            if v.strip():
                explicit_keys.add(k.strip())
    missing: list[str] = []
    seen: set[str] = set()
    for task in tasks:
        if not task.get("uses_local_llm"):
            continue
        key_env = str(task.get("local_llm_api_key_env") or "LOCAL_LLM_API_KEY").strip()
        if not key_env or key_env in seen:
            continue
        seen.add(key_env)
        if not env_map.get(key_env, "").strip() and key_env not in explicit_keys:
            missing.append(key_env)
    return missing


def _filter_jobs(
    manifest: dict[str, Any],
    *,
    targets: list[str] | None,
    variants: list[str] | None,
    trials: list[int] | None,
    include_micro: bool = False,
) -> list[dict[str, Any]]:
    want_targets = {t.lower() for t in targets} if targets else None
    want_variants = set(variants) if variants else None
    want_trials = set(trials) if trials else None
    selected: list[dict[str, Any]] = []
    for job in manifest.get("jobs", []):
        if not include_micro and job.get("is_micro"):
            continue
        if want_targets and job["target"].lower() not in want_targets:
            continue
        if want_variants and job["variant"] not in want_variants:
            continue
        if want_trials and int(job["trial"]) not in want_trials:
            continue
        selected.append(job)
    return selected


def run_parallel_tasks(
    tasks: list[dict[str, Any]],
    *,
    max_parallel: int,
    cpus_per_job: int,
    cpu_start: int,
    pin_cpus: bool,
    dry_run: bool,
    stagger_seconds: int = 0,
) -> list[dict[str, Any]]:
    if not tasks:
        return []
    slots: Queue[int] = Queue()
    for idx in range(max_parallel):
        slots.put(idx)

    launch_lock = threading.Lock()
    next_launch_at: float | None = None
    launch_index = 0

    def _reserve_launch(label: str) -> tuple[int, float]:
        nonlocal next_launch_at, launch_index
        with launch_lock:
            idx = launch_index
            launch_index += 1
            if dry_run or stagger_seconds <= 0:
                return idx, 0.0
            now = time.monotonic()
            target_time = now if next_launch_at is None else max(now, next_launch_at)
            next_launch_at = target_time + float(stagger_seconds)
            wait_s = max(0.0, target_time - now)
        if wait_s > 0:
            print(
                f"[STAGGER] {label} waiting {int(round(wait_s))}s before container launch "
                f"(stagger={stagger_seconds}s, order=#{idx + 1})",
                flush=True,
            )
            time.sleep(wait_s)
        return idx, wait_s

    def _worker(task: dict[str, Any]) -> dict[str, Any]:
        slot = slots.get()
        try:
            idx, _ = _reserve_launch(task["label"])
            cpuset = _cpu_slot_spec(slot, cpus_per_job, cpu_start) if pin_cpus else None
            extra_envs = list(task.get("extra_envs") or [])
            custom_key_env = task.get("local_llm_api_key_env")
            if custom_key_env and custom_key_env not in PASSTHROUGH_ENV_VARS:
                val = os.environ.get(custom_key_env)
                if val and not any(e.startswith(f"{custom_key_env}=") for e in extra_envs):
                    extra_envs.append(f"{custom_key_env}={val}")
            cmd = build_docker_command(
                image=task["image"],
                container_name=task["container_name"],
                host_out_root=task["host_out_root"],
                container_out_root=task["container_out_root"],
                script_in_container=task["script"],
                cpuset=cpuset,
                env_file=task.get("env_file"),
                extra_envs=extra_envs,
                extra_docker_args=task.get("extra_docker_args"),
            )
            return _run_docker_task(
                label=task["label"],
                cmd=cmd,
                log_path=Path(task["log_path"]),
                dry_run=dry_run,
                planned_offset_seconds=idx * max(0, int(stagger_seconds)),
            )
        finally:
            slots.put(slot)

    results: list[dict[str, Any]] = []
    if dry_run or max_parallel <= 1:
        for task in tasks:
            results.append(_worker(task))
        return results

    with ThreadPoolExecutor(max_workers=max_parallel) as pool:
        futs = [pool.submit(_worker, task) for task in tasks]
        for fut in as_completed(futs):
            results.append(fut.result())
    return results


def main(argv: list[str] | None = None) -> int:
    parser = ArgumentParser(description="Orchestrate ProtoLens ablation runs inside target Docker containers.")
    sub = parser.add_subparsers(dest="action", required=True)

    def _add_common(p: ArgumentParser) -> None:
        p.add_argument("--manifest", required=True, help="Path to manifest.json from scripts/ablation_prepare.py")
        p.add_argument("--targets", nargs="+", help="Subset of targets (e.g. live555 lightftp)")
        p.add_argument("--max-parallel", type=int, default=4, help="Max concurrent Docker containers (default: 4)")
        p.add_argument("--cpus-per-job", type=int, default=2, help="Pinned CPUs per container (default: 2)")
        p.add_argument("--cpu-start", type=int, default=0, help="Starting host CPU core index for pinning (default: 0)")
        p.add_argument("--no-cpu-pin", action="store_true", help="Disable --cpuset-cpus pinning")
        p.add_argument("--env-file", help="Path to Docker --env-file containing LLM API keys/base URLs")
        p.add_argument("-e", "--env", dest="extra_envs", action="append", help="Extra KEY=VALUE passed to docker run")
        p.add_argument("--extra-docker-arg", dest="extra_docker_args", action="append", help="Extra arguments passed to `docker run`")
        p.add_argument(
            "--stagger-seconds",
            type=int,
            default=None,
            help=(
                "Arithmetic launch interval in seconds between consecutive containers "
                f"(defaults to {DEFAULT_LOCAL_LLM_STAGGER_SECONDS}s when scheduling v7_local_llm, else 0)"
            ),
        )
        p.add_argument(
            "--skip-key-check",
            action="store_true",
            help="Skip fail-fast validation of LOCAL_LLM_API_KEY before launching v7_local_llm containers",
        )
        p.add_argument("--dry-run", action="store_true", help="Print docker run commands without executing")

    prep_p = sub.add_parser(
        "prepare-shared",
        help="Git-pull inside each target image, warm V1/V2 shared caches (1 LLM call/target), and run offline micro-ablations",
    )
    _add_common(prep_p)

    run_p = sub.add_parser("run", help="Run fuzzing ablation trials across target Docker images")
    _add_common(run_p)
    run_p.add_argument("--variants", nargs="+", help="Subset of variants (e.g. vanilla v1_naive_llm v5_no_monitor)")
    run_p.add_argument("--trials", nargs="+", type=int, help="Subset of trial indices (e.g. 1 2 3)")
    run_p.add_argument("--force", action="store_true", help="Re-run even if campaign_meta.json marks the trial complete")

    eval_p = sub.add_parser("eval-gcov", help="Run unified queue-only gcov replay inside each target image")
    _add_common(eval_p)
    eval_p.add_argument("--variants", nargs="+", help="Subset of variants")
    eval_p.add_argument("--trials", nargs="+", type=int, help="Subset of trial indices")
    eval_p.add_argument("--force", action="store_true", help="Re-run even if queue-only checkpoint.json already exists")

    args = parser.parse_args(argv)
    manifest_path = Path(args.manifest).expanduser().resolve()
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    host_out_root = manifest["host_out_root"]
    container_out_root = manifest["out_root"]

    tasks: list[dict[str, Any]] = []
    if args.action == "prepare-shared":
        want_targets = {t.lower() for t in args.targets} if args.targets else None
        local_llm_by_target: dict[str, str] = {}
        for job in manifest.get("jobs", []):
            if job.get("uses_local_llm") or job.get("variant") == "v7_local_llm":
                local_llm_by_target[job["target"].lower()] = str(
                    job.get("local_llm_api_key_env") or "LOCAL_LLM_API_KEY"
                )
        for target, info in manifest.get("target_info", {}).items():
            if want_targets and target.lower() not in want_targets:
                continue
            key_env = local_llm_by_target.get(target.lower())
            tasks.append({
                "label": f"{target}/prepare-shared",
                "image": info["docker_image"],
                "container_name": f"pl-ablation-{target}-shared",
                "host_out_root": host_out_root,
                "container_out_root": container_out_root,
                "script": info["prepare_shared_script"],
                "log_path": str(Path(host_out_root) / target / "prepare_shared.docker.log"),
                "env_file": args.env_file,
                "extra_envs": args.extra_envs,
                "extra_docker_args": args.extra_docker_args,
                "uses_local_llm": key_env is not None,
                "local_llm_api_key_env": key_env,
            })
    elif args.action == "run":
        jobs = _filter_jobs(
            manifest,
            targets=args.targets,
            variants=args.variants,
            trials=args.trials,
            include_micro=False,
        )
        for job in jobs:
            if not args.force and _is_trial_completed(job):
                print(f"[SKIP] {job['target']}/{job['variant']}/trial_{job['trial']:02d} already completed")
                continue
            tasks.append({
                "label": f"{job['target']}/{job['variant']}/trial_{job['trial']:02d}",
                "image": job["docker_image"],
                "container_name": f"pl-abl-{job['target']}-{job['variant']}-t{job['trial']:02d}".replace("_", "-"),
                "host_out_root": host_out_root,
                "container_out_root": container_out_root,
                "script": job["run_script"],
                "log_path": str(Path(job["host_trial_dir"]) / "docker.log"),
                "env_file": args.env_file,
                "extra_envs": args.extra_envs,
                "extra_docker_args": args.extra_docker_args,
                "uses_local_llm": bool(job.get("uses_local_llm") or job["variant"] == "v7_local_llm"),
                "local_llm_api_key_env": job.get("local_llm_api_key_env"),
            })
    elif args.action == "eval-gcov":
        jobs = _filter_jobs(
            manifest,
            targets=args.targets,
            variants=args.variants,
            trials=args.trials,
            include_micro=False,
        )
        for job in jobs:
            if not job.get("eval_coverage_script"):
                continue
            out_dir = Path(job.get("host_output_dir") or job["output_dir"])
            if not (out_dir / "queue").is_dir():
                print(f"[SKIP] {job['target']}/{job['variant']}/trial_{job['trial']:02d} has no output/queue yet")
                continue
            if not args.force and _is_gcov_completed(job):
                print(f"[SKIP] {job['target']}/{job['variant']}/trial_{job['trial']:02d} queue-only gcov already done")
                continue
            tasks.append({
                "label": f"{job['target']}/{job['variant']}/trial_{job['trial']:02d}/gcov",
                "image": job["docker_image"],
                "container_name": f"pl-gcov-{job['target']}-{job['variant']}-t{job['trial']:02d}".replace("_", "-"),
                "host_out_root": host_out_root,
                "container_out_root": container_out_root,
                "script": job["eval_coverage_script"],
                "log_path": str(Path(job["host_trial_dir"]) / "eval_gcov.docker.log"),
                "env_file": args.env_file,
                "extra_envs": args.extra_envs,
                "extra_docker_args": args.extra_docker_args,
            })

    missing_keys = validate_required_api_keys(
        tasks,
        env_file=args.env_file,
        extra_envs=args.extra_envs,
    )
    if missing_keys and not args.skip_key_check:
        msg = (
            f"Missing required local LLM API key env var(s) {missing_keys} for v7_local_llm. "
            f"Set `export {missing_keys[0]}=...` or pass `--env-file` (or `--skip-key-check` to bypass)."
        )
        if args.dry_run:
            print(f"[WARN] {msg}", file=sys.stderr)
        else:
            print(f"[ERROR] {msg}", file=sys.stderr)
            return 1

    has_local_llm_task = any(task.get("uses_local_llm") for task in tasks)
    if args.stagger_seconds is not None:
        effective_stagger = max(0, int(args.stagger_seconds))
    elif args.action == "run" and has_local_llm_task:
        effective_stagger = DEFAULT_LOCAL_LLM_STAGGER_SECONDS
        print(
            f"[INFO] v7_local_llm detected: enabling {effective_stagger}s (1h) arithmetic staggered container launch "
            "(override with --stagger-seconds).",
            file=sys.stderr,
        )
    else:
        effective_stagger = 0

    results = run_parallel_tasks(
        tasks,
        max_parallel=max(1, args.max_parallel),
        cpus_per_job=max(1, args.cpus_per_job),
        cpu_start=max(0, args.cpu_start),
        pin_cpus=not args.no_cpu_pin,
        dry_run=args.dry_run,
        stagger_seconds=effective_stagger,
    )
    summary = {
        "action": args.action,
        "stagger_seconds": effective_stagger,
        "scheduled": len(tasks),
        "failed": sum(1 for r in results if r["status"] == "failed"),
        "results": results,
    }
    print(json.dumps(summary, ensure_ascii=False, indent=2, sort_keys=True))
    return 1 if summary["failed"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
