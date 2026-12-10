#!/usr/bin/env python3
"""Container-side runtime helper for ProtoLens ablation experiments.

Runs inside each target Docker container right after `git pull`:
1. Discovers the image's precomputed pre-fuzz ProtoLens run directory (Phase 1 & Phase 2).
2. Copies clean baseline corpus/dictionary into isolated per-trial paths (stripping any
   prior ProtoLens generated seeds or protolens_tok_* entries).
3. Maximally reuses precomputed FSM / Divergence / Conflict / Finding artifacts across
   variants and shared per-target caches to minimize LLM API cost:
   - full / v4 / v5       : 0 Phase-1/2 LLM calls (reuse unified_fsm, divergences, conflicts)
   - v3_no_asr            : 0 Phase-1/2 LLM calls (reuse unified_fsm, divergences; reason runs with [])
   - v2_no_spec_diff      : 0 Phase-1 LLM calls (hydrate impl_fsm -> unified_fsm + empty divergences;
                            share single Phase-2 reason across all trials)
   - v1_naive_llm         : share single Naive-LLM seed batch across all trials (matching Full seed count)
   - micro_no_defender    : 0 LLM calls when precomputed findings/{attacker,cross_layer}.jsonl exist
   - micro_single_agent   : reuse unified_fsm + divergences (single reason pass, 0h fuzz)
"""
from __future__ import annotations

from argparse import ArgumentParser
from copy import deepcopy
from pathlib import Path
import json
import os
import shutil
import sys
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from protolens.agents.conflict_detector import ConflictDetector
from protolens.fsm.fsm_model import Divergence, ProtocolFSM, ReasoningFinding


DEFAULT_PRECOMPUTED_CANDIDATES: dict[str, list[str]] = {
    "live555": ["/home/ubuntu/experiments/runs/rtsp-live555-openai"],
    "lightftp": [
        "/home/ubuntu/experiments/runs/ftp-lightftp-openai",
        "/home/ubuntu/experiments/runs/ftp-fftp-openai",
    ],
    "exim": ["/home/ubuntu/experiments/runs/smtp-exim-openai"],
    "tinydtls": ["/home/ubuntu/experiments/runs/dtls-tinydtls-openai"],
}


def _read_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def _is_valid_precomputed_dir(path: Path, *, need_impl: bool = False, protocol: str | None = None) -> bool:
    if not path.is_dir():
        return False
    required = ("impl_fsm.json", "implementation_evidence_table.json") if need_impl else ("unified_fsm.json", "divergences.json")
    if not all((path / name).is_file() for name in required):
        return False
    if protocol:
        probe_file = path / ("impl_fsm.json" if need_impl else "unified_fsm.json")
        data = _read_json(probe_file)
        if isinstance(data, dict) and data.get("protocol"):
            found_proto = str(data["protocol"]).strip().lower()
            want_proto = protocol.strip().lower()
            aliases = {
                "dtls": {"dtls", "dtls12"},
                "dtls12": {"dtls", "dtls12"},
                "daap-http": {"daap", "daap-http", "http"},
            }
            accepted = aliases.get(want_proto, {want_proto})
            if found_proto not in accepted:
                return False
    return True


def discover_precomputed_dir(
    *,
    target: str,
    protocol: str,
    explicit_dir: str | None = None,
    candidates: list[str] | None = None,
    need_impl: bool = False,
    scan_root: Path = Path("/home/ubuntu/experiments/runs"),
) -> Path | None:
    checked: list[Path] = []
    env_dir = os.environ.get("PROTOLENS_PRECOMPUTED_DIR", "").strip()
    ordered_raw: list[str] = []
    if env_dir:
        ordered_raw.append(env_dir)
    if explicit_dir:
        ordered_raw.append(explicit_dir)
    if candidates:
        ordered_raw.extend(candidates)
    ordered_raw.extend(DEFAULT_PRECOMPUTED_CANDIDATES.get(target.lower(), []))

    seen: set[str] = set()
    for raw in ordered_raw:
        if not raw or raw in seen:
            continue
        seen.add(raw)
        path = Path(raw).expanduser()
        checked.append(path)
        if _is_valid_precomputed_dir(path, need_impl=need_impl, protocol=protocol):
            return path.resolve()

    if scan_root.is_dir():
        for child in sorted(scan_root.iterdir()):
            if str(child) in seen or not child.is_dir():
                continue
            if _is_valid_precomputed_dir(child, need_impl=need_impl, protocol=protocol):
                return child.resolve()
    return None


def hydrate_impl_fsm(impl_fsm_path: Path, evidence_table_path: Path) -> dict[str, Any]:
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


def copy_clean_corpus(src_dir: Path, dst_dir: Path, *, precomputed_dir: Path | None = None) -> int:
    dst_dir.mkdir(parents=True, exist_ok=True)
    if not src_dir.is_dir():
        return 0
    # Exclude files previously generated by ProtoLens in-place (if any).
    generated_names: set[str] = set()
    manifest_candidates = [src_dir / "aflnet_corpus_manifest.json"]
    if precomputed_dir is not None:
        manifest_candidates.append(precomputed_dir / "aflnet_corpus_manifest.json")
    for manifest_path in manifest_candidates:
        data = _read_json(manifest_path)
        if isinstance(data, dict):
            for item in data.get("generated_files", []):
                generated_names.add(Path(str(item)).name)

    copied = 0
    for item in sorted(src_dir.iterdir()):
        if not item.is_file() or item.name.startswith("."):
            continue
        if item.name in generated_names:
            continue
        if item.name.startswith("id_") and item.name.endswith(".raw"):
            continue
        target_file = dst_dir / item.name
        if not target_file.exists():
            shutil.copy2(item, target_file)
            copied += 1
    return copied


def copy_clean_dict(src_file: Path, dst_file: Path) -> bool:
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


def _snapshot_precomputed_logs(precomputed_dir: Path, run_dir: Path) -> None:
    src_findings = precomputed_dir / "findings"
    if not src_findings.is_dir():
        return
    dst = run_dir / "precomputed_findings"
    dst.mkdir(parents=True, exist_ok=True)
    for item in sorted(src_findings.glob("*.llm.jsonl")):
        shutil.copy2(item, dst / item.name)


def _read_jsonl_findings(path: Path) -> list[ReasoningFinding]:
    if not path.is_file():
        return []
    findings: list[ReasoningFinding] = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            data = json.loads(line)
        except ValueError:
            continue
        if isinstance(data, dict):
            findings.append(ReasoningFinding.from_dict(data))
    return findings


def build_zero_llm_no_defender_conflicts(precomputed_dir: Path, run_dir: Path) -> dict[str, Any] | None:
    """Recompute micro_no_defender conflicts directly from precomputed attacker/cross_layer findings."""
    unified_path = precomputed_dir / "unified_fsm.json"
    div_path = precomputed_dir / "divergences.json"
    attacker_path = precomputed_dir / "findings" / "attacker.jsonl"
    if not (unified_path.is_file() and div_path.is_file() and attacker_path.is_file()):
        return None
    fsm = ProtocolFSM.from_dict(json.loads(unified_path.read_text(encoding="utf-8")))
    divergences = [Divergence.from_dict(item) for item in json.loads(div_path.read_text(encoding="utf-8"))]
    findings = _read_jsonl_findings(attacker_path) + _read_jsonl_findings(
        precomputed_dir / "findings" / "cross_layer.jsonl"
    )
    detector = ConflictDetector()
    conflicts = detector.detect(divergences, findings, fsm=fsm, defender_enabled=False)

    run_dir.mkdir(parents=True, exist_ok=True)
    shutil.copy2(unified_path, run_dir / "unified_fsm.json")
    shutil.copy2(div_path, run_dir / "divergences.json")
    (run_dir / "conflicts.json").write_text(
        json.dumps([item.__dict__ for item in conflicts], ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    (run_dir / "conflict_reference_report.json").write_text(
        json.dumps(detector.reference_report, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    findings_out = run_dir / "findings"
    findings_out.mkdir(parents=True, exist_ok=True)
    for name in ("attacker.jsonl", "cross_layer.jsonl"):
        src = precomputed_dir / "findings" / name
        if src.is_file():
            shutil.copy2(src, findings_out / name)
    return {
        "mode": "reused_precomputed_findings_zero_llm",
        "findings_count": len(findings),
        "conflict_count": len(conflicts),
    }


def sync_variant_inputs(
    *,
    target: str,
    protocol: str,
    variant: str,
    run_dir: Path,
    corpus_dir: Path,
    orig_corpus: Path | None = None,
    orig_dict: Path | None = None,
    dict_copy: Path | None = None,
    shared_dir: Path | None = None,
    explicit_precomputed: str | None = None,
    candidates: list[str] | None = None,
    allow_missing_precomputed: bool = False,
) -> dict[str, Any]:
    run_dir.mkdir(parents=True, exist_ok=True)
    need_impl = variant == "v2_no_spec_diff"
    precomputed = discover_precomputed_dir(
        target=target,
        protocol=protocol,
        explicit_dir=explicit_precomputed,
        candidates=candidates,
        need_impl=need_impl,
    )
    if precomputed is None and variant not in {"vanilla", "v1_naive_llm"}:
        # Also allow discovering general precomputed dir for v1 seed count matching without failing.
        if not allow_missing_precomputed:
            raise RuntimeError(
                f"No precomputed pre-fuzz artifacts found inside container for target={target!r} "
                f"(variant={variant!r}). Set PROTOLENS_PRECOMPUTED_DIR or pass --allow-missing-precomputed."
            )

    copied_corpus = 0
    if orig_corpus is not None:
        copied_corpus = copy_clean_corpus(orig_corpus, corpus_dir, precomputed_dir=precomputed)
    copied_dict = False
    if orig_dict is not None and dict_copy is not None:
        copied_dict = copy_clean_dict(orig_dict, dict_copy)

    result: dict[str, Any] = {
        "target": target,
        "variant": variant,
        "precomputed_dir": str(precomputed) if precomputed else None,
        "copied_clean_corpus_files": copied_corpus,
        "copied_clean_dict": copied_dict,
        "ready_stage": "none",
        "shared_cache_hit": False,
        "seed_manifest_for_match": None,
    }
    if precomputed is not None:
        _snapshot_precomputed_logs(precomputed, run_dir)
        sm = precomputed / "seed_manifest.json"
        if sm.is_file():
            result["seed_manifest_for_match"] = str(sm)

    if variant == "vanilla":
        result["ready_stage"] = "vanilla_aflnet"
        return result

    if variant == "v1_naive_llm":
        if shared_dir is not None:
            shared_seeds = shared_dir / "seeds"
            shared_manifest = shared_dir / "naive_llm_manifest.json"
            if shared_seeds.is_dir() and shared_manifest.is_file():
                count = 0
                for item in sorted(shared_seeds.iterdir()):
                    if item.is_file() and not item.name.startswith("."):
                        shutil.copy2(item, corpus_dir / item.name)
                        count += 1
                shutil.copy2(shared_manifest, run_dir / "naive_llm_manifest.json")
                for optional_name in ("seed_manifest.json", "aflnet_corpus_manifest.json"):
                    src_opt = shared_dir / optional_name
                    if src_opt.is_file():
                        shutil.copy2(src_opt, run_dir / optional_name)
                shared_findings = shared_dir / "findings"
                if shared_findings.is_dir():
                    dst_findings = run_dir / "findings"
                    dst_findings.mkdir(parents=True, exist_ok=True)
                    for log_file in sorted(shared_findings.glob("*.llm.jsonl")):
                        shutil.copy2(log_file, dst_findings / log_file.name)
                result["shared_cache_hit"] = True
                result["shared_seeds_copied"] = count
                result["ready_stage"] = "naive_seeds_ready"
                return result
        result["ready_stage"] = "needs_naive_seed_gen"
        return result

    if variant in {"full", "v4_no_calib_synth", "v5_no_monitor"}:
        if precomputed is not None:
            needed = ("unified_fsm.json", "divergences.json", "conflicts.json")
            missing = [n for n in needed if not (precomputed / n).is_file()]
            if not missing:
                for n in needed:
                    shutil.copy2(precomputed / n, run_dir / n)
                result["ready_stage"] = "fuzz_ready"
                return result
            if all((precomputed / n).is_file() for n in ("unified_fsm.json", "divergences.json")):
                for n in ("unified_fsm.json", "divergences.json"):
                    shutil.copy2(precomputed / n, run_dir / n)
                result["ready_stage"] = "reason_then_fuzz"
                return result
        result["ready_stage"] = "full_pipeline"
        return result

    if variant == "v3_no_asr":
        if precomputed is not None and all((precomputed / n).is_file() for n in ("unified_fsm.json", "divergences.json")):
            shutil.copy2(precomputed / "unified_fsm.json", run_dir / "unified_fsm.json")
            shutil.copy2(precomputed / "divergences.json", run_dir / "divergences.json")
            result["ready_stage"] = "reason_then_fuzz"
            return result
        result["ready_stage"] = "full_pipeline"
        return result

    if variant == "v2_no_spec_diff":
        if shared_dir is not None and all(
            (shared_dir / n).is_file() for n in ("unified_fsm.json", "divergences.json", "conflicts.json")
        ):
            for n in ("unified_fsm.json", "divergences.json", "conflicts.json"):
                shutil.copy2(shared_dir / n, run_dir / n)
            shared_findings = shared_dir / "findings"
            if shared_findings.is_dir():
                dst_findings = run_dir / "findings"
                dst_findings.mkdir(parents=True, exist_ok=True)
                for log_file in sorted(shared_findings.glob("*.llm.jsonl")):
                    shutil.copy2(log_file, dst_findings / log_file.name)
            result["shared_cache_hit"] = True
            result["ready_stage"] = "fuzz_ready"
            return result
        if precomputed is not None:
            hydrated = hydrate_impl_fsm(
                precomputed / "impl_fsm.json",
                precomputed / "implementation_evidence_table.json",
            )
            (run_dir / "unified_fsm.json").write_text(
                json.dumps(hydrated, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )
            (run_dir / "divergences.json").write_text("[]\n", encoding="utf-8")
            result["ready_stage"] = "reason_then_fuzz"
            return result
        result["ready_stage"] = "full_pipeline"
        return result

    if variant == "v7_local_llm":
        if shared_dir is not None and all(
            (shared_dir / n).is_file() for n in ("unified_fsm.json", "divergences.json", "conflicts.json")
        ):
            for n in ("unified_fsm.json", "divergences.json", "conflicts.json"):
                shutil.copy2(shared_dir / n, run_dir / n)
            shared_findings = shared_dir / "findings"
            if shared_findings.is_dir():
                dst_findings = run_dir / "findings"
                dst_findings.mkdir(parents=True, exist_ok=True)
                for log_file in sorted(shared_findings.glob("*.llm.jsonl")):
                    shutil.copy2(log_file, dst_findings / log_file.name)
            result["shared_cache_hit"] = True
            result["ready_stage"] = "fuzz_ready"
            return result
        if precomputed is not None and all((precomputed / n).is_file() for n in ("unified_fsm.json", "divergences.json")):
            shutil.copy2(precomputed / "unified_fsm.json", run_dir / "unified_fsm.json")
            shutil.copy2(precomputed / "divergences.json", run_dir / "divergences.json")
            result["ready_stage"] = "reason_then_fuzz"
            return result
        result["ready_stage"] = "full_pipeline"
        return result

    if variant == "micro_no_defender":
        if precomputed is not None:
            zero_llm = build_zero_llm_no_defender_conflicts(precomputed, run_dir)
            if zero_llm is not None:
                result.update(zero_llm)
                result["ready_stage"] = "micro_complete_zero_llm"
                return result
            if all((precomputed / n).is_file() for n in ("unified_fsm.json", "divergences.json")):
                shutil.copy2(precomputed / "unified_fsm.json", run_dir / "unified_fsm.json")
                shutil.copy2(precomputed / "divergences.json", run_dir / "divergences.json")
                result["ready_stage"] = "reason_only"
                return result
        result["ready_stage"] = "reason_only"
        return result

    if variant == "micro_single_agent":
        if precomputed is not None and all((precomputed / n).is_file() for n in ("unified_fsm.json", "divergences.json")):
            shutil.copy2(precomputed / "unified_fsm.json", run_dir / "unified_fsm.json")
            shutil.copy2(precomputed / "divergences.json", run_dir / "divergences.json")
        result["ready_stage"] = "reason_only"
        return result

    raise ValueError(f"unsupported variant: {variant}")


def _copy_world_readable(src: Path, dst: Path) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    tmp = dst.parent / f".{dst.name}.tmp.{os.getpid()}"
    try:
        shutil.copyfile(src, tmp)
        os.chmod(tmp, 0o644)
        tmp.replace(dst)
    finally:
        if tmp.exists():
            tmp.unlink(missing_ok=True)


def _check_shared_llm_logs_healthy(variant: str, run_dir: Path) -> None:
    """Reject persisting shared caches when all LLM calls failed and fell back to rules."""
    findings_dir = run_dir / "findings"
    if not findings_dir.is_dir():
        return
    llm_logs = sorted(findings_dir.glob("*.llm.jsonl"))
    if not llm_logs:
        return
    fallback_events = 0
    succeeded_calls = 0
    sample_error = ""
    for log_path in llm_logs:
        for line in log_path.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                entry = json.loads(line)
            except ValueError:
                continue
            if not isinstance(entry, dict):
                continue
            if entry.get("final_status") == "llm_failed_rule_fallback_required":
                fallback_events += 1
                err = entry.get("error")
                if isinstance(err, dict) and not sample_error:
                    sample_error = f"{err.get('type', 'Error')}: {err.get('message', '')}"
            elif "parsed_findings" in entry or "accepted_candidates" in entry:
                succeeded_calls += 1
    if fallback_events > 0 and succeeded_calls == 0:
        raise RuntimeError(
            f"Refusing to save shared cache for {variant}: all LLM calls fell back to rules "
            f"(fallback_events={fallback_events}, error={sample_error!r}). "
            "Check API key / base_url environment variables before retrying."
        )


def save_shared_cache(*, variant: str, run_dir: Path, corpus_dir: Path, shared_dir: Path) -> dict[str, Any]:
    _check_shared_llm_logs_healthy(variant, run_dir)
    shared_dir.mkdir(parents=True, exist_ok=True)
    saved: list[str] = []
    if variant in {"v2_no_spec_diff", "v7_local_llm"}:
        for name in ("unified_fsm.json", "divergences.json", "conflicts.json", "conflict_reference_report.json"):
            src = run_dir / name
            if src.is_file():
                _copy_world_readable(src, shared_dir / name)
                saved.append(name)
        src_findings = run_dir / "findings"
        if src_findings.is_dir():
            dst_findings = shared_dir / "findings"
            dst_findings.mkdir(parents=True, exist_ok=True)
            for log_file in sorted(src_findings.glob("*.llm.jsonl")):
                _copy_world_readable(log_file, dst_findings / log_file.name)
                saved.append(f"findings/{log_file.name}")
    elif variant == "v1_naive_llm":
        seeds_dir = shared_dir / "seeds"
        seeds_dir.mkdir(parents=True, exist_ok=True)
        manifest = _read_json(run_dir / "aflnet_corpus_manifest.json")
        gen_files = manifest.get("generated_files", []) if isinstance(manifest, dict) else []
        for item in gen_files:
            src = Path(str(item))
            if not src.is_file():
                src = corpus_dir / src.name
            if src.is_file():
                _copy_world_readable(src, seeds_dir / src.name)
                saved.append(f"seeds/{src.name}")
        for name in ("naive_llm_manifest.json", "seed_manifest.json", "aflnet_corpus_manifest.json"):
            src = run_dir / name
            if src.is_file():
                _copy_world_readable(src, shared_dir / name)
                saved.append(name)
        src_findings = run_dir / "findings"
        if src_findings.is_dir():
            dst_findings = shared_dir / "findings"
            dst_findings.mkdir(parents=True, exist_ok=True)
            for log_file in sorted(src_findings.glob("*.llm.jsonl")):
                _copy_world_readable(log_file, dst_findings / log_file.name)
                saved.append(f"findings/{log_file.name}")
    return {"variant": variant, "shared_dir": str(shared_dir), "saved_files": saved}


def main(argv: list[str] | None = None) -> int:
    parser = ArgumentParser(description="Container-side helper for ProtoLens ablation artifact reuse.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    sync_p = sub.add_parser("sync", help="Discover precomputed artifacts, isolate corpus/dict, and populate run_dir")
    sync_p.add_argument("--target", required=True)
    sync_p.add_argument("--protocol", required=True)
    sync_p.add_argument("--variant", required=True)
    sync_p.add_argument("--run-dir", required=True)
    sync_p.add_argument("--corpus-dir", required=True)
    sync_p.add_argument("--orig-corpus")
    sync_p.add_argument("--orig-dict")
    sync_p.add_argument("--dict-copy")
    sync_p.add_argument("--shared-dir")
    sync_p.add_argument("--precomputed-dir")
    sync_p.add_argument("--candidate-dir", action="append")
    sync_p.add_argument("--allow-missing-precomputed", action="store_true")
    sync_p.add_argument("--state-out", help="Write JSON status file for run.sh")

    save_p = sub.add_parser("save-shared", help="Persist V1/V2 shared artifacts for subsequent trials")
    save_p.add_argument("--variant", required=True)
    save_p.add_argument("--run-dir", required=True)
    save_p.add_argument("--corpus-dir", required=True)
    save_p.add_argument("--shared-dir", required=True)

    args = parser.parse_args(argv)
    if args.cmd == "sync":
        res = sync_variant_inputs(
            target=args.target,
            protocol=args.protocol,
            variant=args.variant,
            run_dir=Path(args.run_dir),
            corpus_dir=Path(args.corpus_dir),
            orig_corpus=Path(args.orig_corpus) if args.orig_corpus else None,
            orig_dict=Path(args.orig_dict) if args.orig_dict else None,
            dict_copy=Path(args.dict_copy) if args.dict_copy else None,
            shared_dir=Path(args.shared_dir) if args.shared_dir else None,
            explicit_precomputed=args.precomputed_dir,
            candidates=args.candidate_dir,
            allow_missing_precomputed=args.allow_missing_precomputed,
        )
        if args.state_out:
            Path(args.state_out).write_text(
                json.dumps(res, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )
        print(json.dumps(res, ensure_ascii=False, indent=2, sort_keys=True))
        return 0

    res = save_shared_cache(
        variant=args.variant,
        run_dir=Path(args.run_dir),
        corpus_dir=Path(args.corpus_dir),
        shared_dir=Path(args.shared_dir),
    )
    print(json.dumps(res, ensure_ascii=False, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
