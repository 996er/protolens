from __future__ import annotations

from protolens.protocols import seed_message_contract, protocol_profile
from protolens.tools.wire_protocols import split_wire_messages, wire_method

from dataclasses import dataclass
from pathlib import Path
from typing import Any
import hashlib
import json
import re
import time

from protolens.config import ProtoLensConfig
from protolens.fsm.fsm_model import Conflict, FuzzResult, PlannedStatePath, stable_id
from protolens.tools.corpus_encoder import CorpusEncoder, extract_corpus_context
from protolens.utils.client_messages import client_seed_message
from protolens.utils.llm_client import LLMClient


@dataclass
class _CoveragePoint:
    signature: tuple[Any, ...]
    execs_done: int
    observed_at: float


class MonitorAgent:
    """Runtime coverage-stagnation monitor for a live AFLNet campaign."""

    name = "monitor_agent"

    def __init__(self, llm_client: LLMClient | None = None, encoder: CorpusEncoder | None = None) -> None:
        self.llm_client = llm_client or LLMClient()
        self.encoder = encoder or CorpusEncoder()
        self._last_check_at = 0.0
        self._last_improvement: _CoveragePoint | None = None
        self._event_counter = 0
        self._generated_keys: set[str] = set()
        self._generated_payload_hashes: set[str] = set()
        self._coverage_llm_calls: dict[str, int] = {}
        self._coverage_llm_failures: dict[str, int] = {}
        self._coverage_llm_retry_after: dict[str, float] = {}
        self._coverage_llm_last_call_at: dict[str, float] = {}
        self._last_any_llm_call_at = 0.0
        self._last_periodic_branches = 0
        self._campaign_started_at = 0.0
        self._consecutive_zero_yield_rounds = 0
        self._last_round_seed_hashes: list[str] = []
        self._last_round_evaluated = True
        self._queue_hash_cache: dict[str, tuple[int, int, str]] = {}
        self._manifest_seeds: list[dict[str, Any]] = []
        self._manifest_loaded = False
        self._decisions: list[dict[str, Any]] = []
        self._llm_conversations: list[dict[str, Any]] = []

    def import_dir(self, config: ProtoLensConfig) -> Path:
        return config.monitor_agent.import_dir or (config.run_dir / "monitor_import_queue")

    def manifest_path(self, config: ProtoLensConfig) -> Path:
        return config.run_dir / "monitor_seed_manifest.json"

    def observe(
        self,
        config: ProtoLensConfig,
        fuzz_result: FuzzResult,
        dynamic: dict[str, Any],
        planned_paths: list[PlannedStatePath],
        conflicts: list[Conflict],
        *,
        force: bool = False,
        seed_feedback: dict[str, Any] | None = None,
    ) -> dict[str, Any] | None:
        now = time.monotonic()
        monitor_config = config.monitor_agent
        if not monitor_config.enabled:
            return self._record({"status": "disabled", "reason": "monitor_agent.enabled is false"})
        if config.aflnet.dry_run or fuzz_result.mode not in {"running", "timed-out", "executed"}:
            return self._record(
                {
                    "status": "inactive",
                    "reason": f"campaign phase is {fuzz_result.mode}; live monitoring requires a running AFLNet campaign",
                }
            )
        if not force and now - self._last_check_at < monitor_config.interval_seconds:
            return None
        self._last_check_at = now

        snapshot = _coverage_snapshot(dynamic)
        if not snapshot["stats_present"]:
            return self._record(
                {
                    "status": "waiting_for_stats",
                    "reason": "AFLNet fuzzer_stats is not present yet",
                    "coverage_snapshot": snapshot,
                }
            )

        signature = _coverage_signature(snapshot)
        execs_done = int(snapshot["execs_done"])
        if self._campaign_started_at <= 0.0:
            self._campaign_started_at = now
        periodic_due = False
        if monitor_config.periodic_trigger_seconds > 0:
            since_last_call = now - (self._last_any_llm_call_at or self._campaign_started_at)
            cur_branches = int(snapshot.get("source_covered_branches", 0))
            branch_growth = cur_branches - self._last_periodic_branches
            min_growth = max(3, int(round(self._last_periodic_branches * 0.005)))
            if since_last_call >= monitor_config.periodic_trigger_seconds and branch_growth < min_growth:
                periodic_due = True

        if not periodic_due and (self._last_improvement is None or signature != self._last_improvement.signature):
            self._last_improvement = _CoveragePoint(signature=signature, execs_done=execs_done, observed_at=now)
            self._consecutive_zero_yield_rounds = 0
            return self._record(
                {
                    "status": "improving",
                    "reason": "coverage or AFLNet state signature changed since the previous monitor sample",
                    "coverage_snapshot": snapshot,
                }
            )
        if self._last_improvement is None:
            self._last_improvement = _CoveragePoint(signature=signature, execs_done=execs_done, observed_at=now)

        stagnant_for = now - self._last_improvement.observed_at
        exec_delta = max(0, execs_done - self._last_improvement.execs_done)
        if not periodic_due and stagnant_for < monitor_config.stagnation_seconds:
            return self._record(
                {
                    "status": "not_stagnant",
                    "reason": "coverage signature is stable but the stagnation window has not elapsed",
                    "coverage_snapshot": snapshot,
                    "stagnant_for_seconds": round(stagnant_for, 3),
                }
            )
        if not periodic_due and exec_delta < monitor_config.min_exec_delta and _as_float(snapshot["execs_per_sec"]) > 0:
            return self._record(
                {
                    "status": "warming_up",
                    "reason": "coverage is stable, but too few executions have run since the last improvement",
                    "coverage_snapshot": snapshot,
                    "exec_delta_since_improvement": exec_delta,
                }
            )

        self._load_seed_manifest(config)
        self._refresh_seed_receipts(config, dynamic)
        self._update_yield_tracker()
        signature_key = _signature_key(signature)
        if monitor_config.skip_when_pending_imports and not force:
            pending_imports = self._pending_import_count(config)
            if pending_imports > 0:
                self._write_seed_manifest(config)
                return self._record(
                    {
                        "status": "awaiting_import_receipts",
                        "reason": "previous monitor breakthrough seeds are still pending execution by AFLNet",
                        "coverage_snapshot": snapshot,
                        "coverage_signature_key": signature_key,
                        "pending_import_count": pending_imports,
                    }
                )
        if (
            monitor_config.max_zero_yield_consecutive_rounds > 0
            and self._consecutive_zero_yield_rounds >= monitor_config.max_zero_yield_consecutive_rounds
        ):
            self._write_seed_manifest(config)
            return self._record(
                {
                    "status": "stagnant_yield_suppressed",
                    "reason": "consecutive zero-yield monitor rounds reached limit; pausing monitor LLM until coverage improves",
                    "coverage_snapshot": snapshot,
                    "coverage_signature_key": signature_key,
                    "consecutive_zero_yield_rounds": self._consecutive_zero_yield_rounds,
                    "generated_seeds": [],
                }
            )
        if (
            self._consecutive_zero_yield_rounds > 0
            and monitor_config.yield_backoff_factor > 1.0
            and self._last_any_llm_call_at > 0.0
        ):
            base_cooldown = (
                monitor_config.signature_cooldown_seconds
                if monitor_config.signature_cooldown_seconds > 0
                else monitor_config.stagnation_seconds
            )
            if base_cooldown > 0:
                backoff_seconds = min(
                    monitor_config.max_yield_backoff_seconds,
                    base_cooldown * (monitor_config.yield_backoff_factor ** self._consecutive_zero_yield_rounds),
                )
                if now - self._last_any_llm_call_at < backoff_seconds:
                    self._write_seed_manifest(config)
                    return self._record(
                        {
                            "status": "stagnant_yield_backoff",
                            "reason": "backing off monitor LLM after consecutive zero-yield breakthrough rounds",
                            "coverage_snapshot": snapshot,
                            "coverage_signature_key": signature_key,
                            "consecutive_zero_yield_rounds": self._consecutive_zero_yield_rounds,
                            "yield_backoff_seconds": round(backoff_seconds, 3),
                            "generated_seeds": [],
                        }
                    )
        if (
            self._coverage_llm_calls.get(signature_key, 0)
            >= monitor_config.max_llm_calls_per_stagnation_signature
        ):
            return self._record(
                {
                    "status": "stagnant_llm_suppressed",
                    "reason": "coverage signature is unchanged and this stagnation signature already reached its LLM-call budget",
                    "coverage_snapshot": snapshot,
                    "coverage_signature_key": signature_key,
                    "stagnant_for_seconds": round(stagnant_for, 3),
                    "exec_delta_since_improvement": exec_delta,
                    "import_dir": str(self.import_dir(config)),
                    "generated_seeds": [],
                    "bottleneck": _bottleneck(dynamic, planned_paths),
                    "llm_calls_for_signature": self._coverage_llm_calls.get(signature_key, 0),
                }
            )
        if (
            not periodic_due
            and monitor_config.signature_cooldown_seconds > 0
            and signature_key in self._coverage_llm_last_call_at
            and now - self._coverage_llm_last_call_at[signature_key] < monitor_config.signature_cooldown_seconds
        ):
            return self._record(
                {
                    "status": "not_stagnant",
                    "reason": "awaiting signature cooldown before issuing another monitor LLM call for this signature",
                    "coverage_snapshot": snapshot,
                    "coverage_signature_key": signature_key,
                    "stagnant_for_seconds": round(stagnant_for, 3),
                }
            )
        retry_after = self._coverage_llm_retry_after.get(signature_key, 0.0)
        if retry_after > now:
            return self._record(
                {
                    "status": "stagnant_llm_backoff",
                    "reason": "previous monitor LLM analysis failed; retry is delayed by backoff",
                    "coverage_snapshot": snapshot,
                    "coverage_signature_key": signature_key,
                    "stagnant_for_seconds": round(stagnant_for, 3),
                    "exec_delta_since_improvement": exec_delta,
                    "import_dir": str(self.import_dir(config)),
                    "generated_seeds": [],
                    "bottleneck": _bottleneck(dynamic, planned_paths),
                    "llm_failures_for_signature": self._coverage_llm_failures.get(signature_key, 0),
                    "retry_after_monotonic": round(retry_after, 6),
                }
            )
        if (
            self._coverage_llm_failures.get(signature_key, 0)
            >= monitor_config.max_llm_failures_per_stagnation_signature
        ):
            return self._record(
                {
                    "status": "stagnant_llm_failure_suppressed",
                    "reason": "this stagnation signature reached its monitor LLM failure retry budget",
                    "coverage_snapshot": snapshot,
                    "coverage_signature_key": signature_key,
                    "stagnant_for_seconds": round(stagnant_for, 3),
                    "exec_delta_since_improvement": exec_delta,
                    "import_dir": str(self.import_dir(config)),
                    "generated_seeds": [],
                    "bottleneck": _bottleneck(dynamic, planned_paths),
                    "llm_failures_for_signature": self._coverage_llm_failures.get(signature_key, 0),
                }
            )
        self._write_seed_manifest(config)
        effective_batch = max(1, monitor_config.max_seed_batch - self._consecutive_zero_yield_rounds)

        analysis = self._analyze_bottleneck_with_llm(
            config,
            fuzz_result,
            dynamic,
            planned_paths,
            conflicts,
            seed_feedback,
            max_candidates=effective_batch,
        )
        if not analysis.get("ok"):
            failures = self._coverage_llm_failures.get(signature_key, 0) + 1
            self._coverage_llm_failures[signature_key] = failures
            self._coverage_llm_retry_after[signature_key] = now + monitor_config.llm_failure_backoff_seconds * (2 ** (failures - 1))
            self._write_seed_manifest(config)
            return self._record(
                {
                    "status": "llm_failed",
                    "reason": "coverage is stagnant, but monitor LLM analysis failed",
                    "coverage_snapshot": snapshot,
                    "coverage_signature_key": signature_key,
                    "stagnant_for_seconds": round(stagnant_for, 3),
                    "exec_delta_since_improvement": exec_delta,
                    "import_dir": str(self.import_dir(config)),
                    "generated_seeds": [],
                    "bottleneck": _bottleneck(dynamic, planned_paths),
                    "llm_error": analysis.get("error", "unknown LLM failure"),
                    "llm_failures_for_signature": failures,
                    "retry_after_monotonic": round(self._coverage_llm_retry_after[signature_key], 6),
                }
            )

        self._coverage_llm_calls[signature_key] = self._coverage_llm_calls.get(signature_key, 0) + 1
        self._coverage_llm_last_call_at[signature_key] = now
        self._last_any_llm_call_at = now
        self._last_periodic_branches = int(snapshot.get("source_covered_branches", 0))
        self._coverage_llm_failures.pop(signature_key, None)
        self._coverage_llm_retry_after.pop(signature_key, None)
        seeds, skipped = self._write_llm_breakthrough_seeds(
            config,
            planned_paths,
            conflicts,
            analysis,
            dynamic,
            corpus_dir=Path(fuzz_result.corpus_dir) if fuzz_result.corpus_dir else None,
            output_dir=Path(fuzz_result.output_dir) if fuzz_result.output_dir else None,
            max_batch=effective_batch,
        )
        if seeds:
            self._last_round_seed_hashes = [str(item.get("payload_sha256", "")) for item in seeds if item.get("payload_sha256")]
            self._last_round_evaluated = False
        else:
            self._consecutive_zero_yield_rounds += 1
            self._last_round_seed_hashes = []
            self._last_round_evaluated = True
        self._write_seed_manifest(config)
        decision = {
            "status": "stagnant" if seeds else "stagnant_no_seed",
            "reason": (
                "coverage signature is stagnant; LLM generated breakthrough seeds for AFLNet live import"
                if seeds
                else "coverage signature is stagnant, but the monitor LLM returned no non-duplicate valid seed candidates"
            ),
            "coverage_snapshot": snapshot,
            "coverage_signature_key": signature_key,
            "stagnant_for_seconds": round(stagnant_for, 3),
            "exec_delta_since_improvement": exec_delta,
            "effective_seed_batch": effective_batch,
            "consecutive_zero_yield_rounds": self._consecutive_zero_yield_rounds,
            "import_dir": str(self.import_dir(config)),
            "generated_seeds": seeds,
            "skipped_candidates": skipped,
            "bottleneck": _bottleneck(dynamic, planned_paths),
            "llm_analysis": {
                "provider": analysis.get("provider", ""),
                "model": analysis.get("model", ""),
                "bottleneck_summary": analysis.get("bottleneck_summary", ""),
                "candidate_count": len(analysis.get("seed_candidates", [])),
            },
        }
        if seeds:
            self._last_improvement = _CoveragePoint(signature=signature, execs_done=execs_done, observed_at=now)
        return self._record(decision)

    def _update_yield_tracker(self) -> None:
        if self._last_round_evaluated or not self._last_round_seed_hashes:
            return
        by_hash = {
            str(seed.get("payload_sha256", "")): seed
            for seed in self._manifest_seeds
            if isinstance(seed, dict) and seed.get("payload_sha256")
        }
        round_seeds = [by_hash[h] for h in self._last_round_seed_hashes if h in by_hash]
        if not round_seeds:
            self._last_round_evaluated = True
            return
        receipts = [
            seed.get("execution_receipt") if isinstance(seed.get("execution_receipt"), dict) else {}
            for seed in round_seeds
        ]
        if any(bool(r.get("saved_interesting")) for r in receipts):
            self._consecutive_zero_yield_rounds = 0
            self._last_round_evaluated = True
        elif all(bool(r.get("processed")) for r in receipts):
            self._consecutive_zero_yield_rounds += 1
            self._last_round_evaluated = True

    def _pending_import_count(self, config: ProtoLensConfig) -> int:
        import_dir = self.import_dir(config)
        processed_dir = import_dir / ".processed"
        pending = 0
        for seed in self._manifest_seeds:
            if not isinstance(seed, dict):
                continue
            receipt = seed.get("execution_receipt") if isinstance(seed.get("execution_receipt"), dict) else {}
            if receipt.get("processed"):
                continue
            seed_path = Path(str(seed.get("path", "")))
            if seed_path.is_file() and not (processed_dir / seed_path.name).is_file():
                pending += 1
        return pending

    def _existing_queue_hashes(self, output_dir: Path | None) -> set[str]:
        if output_dir is None:
            return set()
        queue_dir = output_dir / "queue"
        if not queue_dir.is_dir():
            return set()
        hashes: set[str] = set()
        seen_names: set[str] = set()
        for entry in queue_dir.iterdir():
            if not entry.is_file() or entry.name.startswith("."):
                continue
            seen_names.add(entry.name)
            try:
                st = entry.stat()
            except OSError:
                continue
            cached = self._queue_hash_cache.get(entry.name)
            if cached and cached[0] == st.st_size and cached[1] == st.st_mtime_ns:
                hashes.add(cached[2])
                continue
            try:
                digest = hashlib.sha256(entry.read_bytes()).hexdigest()
            except OSError:
                continue
            self._queue_hash_cache[entry.name] = (st.st_size, st.st_mtime_ns, digest)
            hashes.add(digest)
        if len(self._queue_hash_cache) > len(seen_names) + 256:
            self._queue_hash_cache = {k: v for k, v in self._queue_hash_cache.items() if k in seen_names}
        return hashes

    def report(self) -> dict[str, Any]:
        return {
            "format": "protolens.monitor_agent_report.v1",
            "decisions": list(self._decisions[-200:]),
        }

    def refresh_feedback(self, config: ProtoLensConfig, dynamic: dict[str, Any] | None = None) -> None:
        """Persist import outcomes even while coverage improves or LLM calls are suppressed."""
        self._load_seed_manifest(config)
        if self._manifest_seeds:
            self._refresh_seed_receipts(config, dynamic)
            self._write_seed_manifest(config)

    def drain_llm_conversations(self) -> list[dict[str, Any]]:
        conversations = list(self._llm_conversations)
        self._llm_conversations.clear()
        return conversations

    def _record(self, decision: dict[str, Any]) -> dict[str, Any]:
        item = {
            "format": "protolens.monitor_agent_decision.v1",
            "agent": self.name,
            "event_index": len(self._decisions),
            "observed_at_monotonic": round(time.monotonic(), 6),
            **decision,
        }
        self._decisions.append(item)
        return item

    def _analyze_bottleneck_with_llm(
        self,
        config: ProtoLensConfig,
        fuzz_result: FuzzResult,
        dynamic: dict[str, Any],
        planned_paths: list[PlannedStatePath],
        conflicts: list[Conflict],
        seed_feedback: dict[str, Any] | None = None,
        *,
        max_candidates: int | None = None,
    ) -> dict[str, Any]:
        if self.llm_client.is_offline:
            return {"ok": False, "error": "monitor_agent requires an online LLM provider for stagnant coverage analysis"}

        manifest = self._load_seed_manifest(config)
        region_feedback = _region_feedback_context(manifest, config.monitor_agent.region_failure_threshold)
        suppressed_region_ids = set(region_feedback.get("suppressed_region_ids", []))
        all_uncovered_regions = _uncovered_region_context(dynamic.get("source_coverage"))
        unsuppressed_regions = [r for r in all_uncovered_regions if r.get("id") not in suppressed_region_ids]
        uncovered_regions = (unsuppressed_regions or all_uncovered_regions)[:8]
        target_batch = max(1, max_candidates or config.monitor_agent.max_seed_batch)
        payload = {
            "task": (
                "Analyze why the AFLNet campaign is coverage-stagnant and return at most max_seed_candidates "
                "high-precision, orthogonal protocol seed candidates likely to break strong state guards. "
                "Prefer minimal counterfactual deltas on a verified execution_frontier prefix: keep the "
                "verified prefix intact and change only the field/message needed to flip the exact "
                "PARTIAL BRANCH GUARD shown in uncovered_regions[].source_excerpt. Use only client-sendable "
                "protocol messages. Do not include transport actions such as TCP reset, half-close, or TLS "
                "renegotiation. Top-level source_coverage is global cumulative coverage across all collected "
                "gcov replays. When uncovered_regions is non-empty, every candidate must target a DIFFERENT "
                "available target_uncovered_region_id (never repeat a region within the same batch and never "
                "retry region_feedback.suppressed_region_ids), name the source file and line in "
                "expected_new_coverage, and explain the exact branch condition being flipped. "
                "Use monitor_seed_feedback execution_path to inspect the actual response-state sequence "
                "and why prior discarded seeds were rejected. Avoid repeating low-yield strategies or "
                "suppressed frontier buckets."
            ),
            "protocol": config.protocol,
            "max_seed_candidates": target_batch,
            "seed_message_contract": seed_message_contract(config.protocol),
            "target_name": config.target_name,
            "fuzz_result": {
                "mode": fuzz_result.mode,
                "output_dir": fuzz_result.output_dir,
                "crashes": fuzz_result.crashes[:20],
                "hangs": fuzz_result.hangs[:20],
            },
            "dynamic_feedback": _compact_dynamic(dynamic),
            "source_coverage": _compact_source_coverage(dynamic.get("source_coverage", {"present": False})),
            "uncovered_regions": uncovered_regions,
            "region_feedback": region_feedback,
            "execution_frontier": _execution_frontier_context(dynamic),
            "planned_paths": _planned_path_context(planned_paths, config.protocol),
            "conflicts": _conflict_context(conflicts),
            "seed_feedback": _seed_feedback_context(seed_feedback),
            "monitor_seed_feedback": _monitor_seed_feedback_context(manifest),
            "frontier_feedback": _frontier_feedback_context(
                manifest,
                config.monitor_agent.frontier_failure_threshold,
            ),
            "heuristic_seed_templates": _heuristic_seed_templates(planned_paths, config.protocol),
            "previous_monitor_seeds": _previous_seed_context(manifest),
            "required_output": {
                "bottleneck_summary": "short explanation grounded in the dynamic feedback",
                "seed_candidates": [
                    {
                        "conflict_id": "id from planned_paths",
                        "candidate_id": "candidate_id from planned_paths; prefer this over conflict_id when present",
                        "frontier_queue_id": "queue_id from execution_frontier.candidates when available",
                        "target_uncovered_region_id": "id from uncovered_regions; required when uncovered_regions is non-empty",
                        "messages": ["small mutation of a verified execution_frontier command sequence"],
                        "rationale": "why this sequence may reach a stronger guarded state",
                        "expected_new_coverage": "state/guard/branch expected to be exercised",
                    }
                ],
                "raw_payloads": (
                    "For FTP, use raw:<escaped bytes> or raw-b64:<base64 bytes> when the test requires missing "
                    "arguments, unusual whitespace, command fragmentation, or binary prefixes. Plain FTP command "
                    "messages may be normalized by ProtoLens."
                ),
            },
        }
        system = (
            "You are ProtoLens MonitorAgent. You analyze live AFLNet feedback for stateful protocol fuzzing. "
            "Return strict JSON only. Seed candidates must be executable AFLNet client seed streams after "
            "ProtoLens encodes each message; do not claim coverage is achieved until AFLNet observes it."
        )
        user = json.dumps(payload, ensure_ascii=False, sort_keys=True)
        conversation: dict[str, Any] = {
            "agent": self.name,
            "provider": getattr(self.llm_client, "provider", ""),
            "model": getattr(self.llm_client, "model", ""),
            "system": system,
            "user": user,
            "schema_name": "protolens_monitor_seed_candidates",
            "json_schema": MONITOR_ANALYSIS_SCHEMA,
        }
        try:
            response = self.llm_client.chat_json(
                system=system,
                user=user,
                response_schema=MONITOR_ANALYSIS_SCHEMA,
                schema_name="protolens_monitor_seed_candidates",
            )
            conversation["response"] = {
                "text": response.text,
                "provider": response.provider,
                "model": response.model,
                "raw": response.raw,
            }
            data = _load_json_object(response.text)
            analysis = _validate_monitor_analysis(data, uncovered_regions)
            conversation["parsed_candidates"] = len(analysis["seed_candidates"])
            self._llm_conversations.append(conversation)
            return {
                "ok": True,
                "provider": response.provider,
                "model": response.model,
                **analysis,
            }
        except Exception as exc:
            conversation["error"] = {"type": type(exc).__name__, "message": str(exc)}
            self._llm_conversations.append(conversation)
            return {"ok": False, "error": str(exc)}

    def _write_llm_breakthrough_seeds(
        self,
        config: ProtoLensConfig,
        planned_paths: list[PlannedStatePath],
        conflicts: list[Conflict],
        analysis: dict[str, Any],
        dynamic: dict[str, Any] | None = None,
        *,
        corpus_dir: Path | None = None,
        output_dir: Path | None = None,
        max_batch: int | None = None,
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        self._load_seed_manifest(config)
        import_dir = self.import_dir(config)
        import_dir.mkdir(parents=True, exist_ok=True)
        (import_dir / ".processed").mkdir(exist_ok=True)
        protocol_context = extract_corpus_context(corpus_dir, config.protocol)
        existing_queue_hashes = self._existing_queue_hashes(output_dir)
        region_feedback = _region_feedback_context(
            {"seeds": self._manifest_seeds},
            config.monitor_agent.region_failure_threshold,
        )
        suppressed_regions = set(region_feedback.get("suppressed_region_ids", []))
        batch_limit = max(1, max_batch or config.monitor_agent.max_seed_batch)
        conflict_index = {conflict.id: conflict for conflict in conflicts}
        regions_by_id = {
            str(region.get("id", "")): region
            for region in analysis.get("uncovered_regions", [])
            if isinstance(region, dict) and region.get("id")
        }
        path_by_candidate = {path.candidate_id: path for path in planned_paths if path.candidate_id}
        paths_by_conflict: dict[str, list[PlannedStatePath]] = {}
        for path in planned_paths:
            paths_by_conflict.setdefault(path.conflict_id, []).append(path)
        has_any_reachable_path = any(path.reachable and path.messages for path in planned_paths)
        used_regions_in_batch: set[str] = set()
        written: list[dict[str, Any]] = []
        skipped: list[dict[str, Any]] = []
        for candidate in analysis.get("seed_candidates", []):
            conflict_id = str(candidate["conflict_id"])
            candidate_id = str(candidate.get("candidate_id", "")).strip()
            target_region_id = str(candidate.get("target_uncovered_region_id", "")).strip()
            target_region = regions_by_id.get(target_region_id, {})
            if target_region_id and target_region_id in suppressed_regions:
                skipped.append(
                    {
                        "conflict_id": conflict_id,
                        "candidate_id": candidate_id,
                        "target_uncovered_region_id": target_region_id,
                        "reason": "region_bucket_suppressed",
                    }
                )
                continue
            if target_region_id and target_region_id in used_regions_in_batch and len(regions_by_id) > 1:
                skipped.append(
                    {
                        "conflict_id": conflict_id,
                        "candidate_id": candidate_id,
                        "target_uncovered_region_id": target_region_id,
                        "reason": "duplicate_target_region_in_batch",
                    }
                )
                continue
            path = _select_candidate_path(candidate_id, conflict_id, path_by_candidate, paths_by_conflict)
            coverage_guided_fallback = False
            if path is None:
                if target_region or not has_any_reachable_path:
                    # Allow gcov-targeted breakthrough candidates (or fallback when static FSM had
                    # zero reachable paths, e.g. TinyDTLS) instead of dropping 100% of LLM seeds.
                    coverage_guided_fallback = True
                    path = PlannedStatePath(
                        conflict_id=conflict_id or f"cov_region.{target_region_id or 'monitor'}",
                        states=[],
                        messages=[],
                        required_guards=[],
                        mutation_points=[],
                        reachable=True,
                        reason="coverage-guided monitor candidate without matching static planned path",
                        candidate_id=candidate_id or f"cov_monitor_{target_region_id or 'fallback'}",
                    )
                else:
                    skipped.append(
                        {
                            "conflict_id": conflict_id,
                            "candidate_id": candidate_id,
                            "reason": "unknown, ambiguous, or unreachable candidate path",
                        }
                    )
                    continue
            messages = [_candidate_message_text(item) for item in candidate["messages"]]
            messages = [message for message in (_client_seed_message(message, config.protocol) for message in messages) if message]
            if not messages:
                skipped.append({"conflict_id": conflict_id, "candidate_id": candidate_id, "reason": "empty client-sendable message sequence"})
                continue
            frontier_match = _frontier_match(messages, dynamic, config.protocol)
            bypass_frontier_for_coverage = bool(
                target_region and (coverage_guided_fallback or any(_is_raw_seed_message(m) or "\n" in m for m in messages))
            )
            if frontier_match is not None and not frontier_match.get("matched") and not bypass_frontier_for_coverage:
                skipped.append(
                    {
                        "conflict_id": conflict_id,
                        "candidate_id": candidate_id,
                        "reason": "outside_verified_execution_frontier",
                        "candidate_commands": frontier_match.get("candidate_commands", []),
                        "required_frontier_examples": frontier_match.get("frontier_examples", []),
                    }
                )
                continue
            frontier_key = _candidate_frontier_key(candidate, messages, frontier_match)
            bucket = _frontier_bucket_status(
                self._manifest_seeds,
                frontier_key,
                config.monitor_agent.frontier_failure_threshold,
            )
            if bucket.get("suppressed"):
                skipped.append(
                    {
                        "conflict_id": conflict_id,
                        "candidate_id": candidate_id,
                        "reason": "frontier_bucket_suppressed",
                        "frontier_key": frontier_key,
                        "failed_without_new_coverage": bucket.get("failed_without_new_coverage", 0),
                        "failure_threshold": bucket.get("failure_threshold", 0),
                    }
                )
                continue
            canonical_key = _candidate_key(path.candidate_id or conflict_id, messages)
            payload_path = PlannedStatePath(
                conflict_id=f"{conflict_id}.monitor",
                states=list(path.states),
                messages=messages,
                required_guards=list(path.required_guards),
                mutation_points=list(path.mutation_points),
                reachable=True,
                reason=str(candidate.get("rationale", "")),
            )
            try:
                payload, _ = self.encoder._payload_and_ranges(
                    payload_path.messages,
                    config.protocol,
                    payload_path.mutation_points,
                    context=protocol_context,
                )
            except (ValueError, OverflowError) as exc:
                skipped.append(
                    {
                        "conflict_id": conflict_id,
                        "candidate_id": candidate_id,
                        "reason": f"protocol encoder error: {exc}",
                    }
                )
                continue
            if not payload:
                skipped.append({"conflict_id": conflict_id, "candidate_id": candidate_id, "reason": "protocol encoder produced an empty payload"})
                continue
            if len(payload) > 65536 or (
                protocol_profile(config.protocol).binary and not split_wire_messages(payload, config.protocol)
            ):
                skipped.append({"conflict_id": conflict_id, "candidate_id": candidate_id, "reason": "malformed_or_oversized_wire_payload"})
                continue
            payload_sha256 = hashlib.sha256(payload).hexdigest()
            if payload_sha256 in existing_queue_hashes:
                skipped.append(
                    {
                        "conflict_id": conflict_id,
                        "candidate_id": candidate_id,
                        "reason": "duplicate_of_existing_queue_seed",
                        "payload_sha256": payload_sha256,
                    }
                )
                continue
            if canonical_key in self._generated_keys or payload_sha256 in self._generated_payload_hashes:
                skipped.append(
                    {
                        "conflict_id": conflict_id,
                        "candidate_id": candidate_id,
                        "reason": "duplicate_monitor_seed",
                        "canonical_key": canonical_key,
                        "payload_sha256": payload_sha256,
                    }
                )
                continue
            self._event_counter += 1
            name = f"id:{self._event_counter:06d},src:protolens_monitor,{canonical_key[:60]}"
            seed_path = import_dir / name
            tmp_path = import_dir / f".{name}.tmp"
            tmp_path.write_bytes(payload)
            tmp_path.replace(seed_path)
            self._generated_keys.add(canonical_key)
            self._generated_payload_hashes.add(payload_sha256)
            conflict = conflict_index.get(conflict_id)
            seed_record = {
                "path": str(seed_path),
                "bytes": len(payload),
                "payload_sha256": payload_sha256,
                "canonical_key": canonical_key,
                "conflict_id": conflict_id,
                "source_candidate_id": path.candidate_id,
                "frontier_key": frontier_key,
                "frontier_queue_id": str(candidate.get("frontier_queue_id", "")).strip(),
                "target_uncovered_region_id": target_region_id,
                "target_uncovered_region": target_region,
                "frontier_commands": frontier_match.get("frontier_commands", []) if isinstance(frontier_match, dict) else [],
                "priority": conflict.priority if conflict else "P2",
                "states": path.states,
                "messages": messages,
                "required_guards": path.required_guards,
                "mutation_points": path.mutation_points,
                "reason": str(candidate.get("rationale", "")),
                "expected_new_coverage": str(candidate.get("expected_new_coverage", "")),
                "source": "llm_monitor_analysis",
                "execution_receipt": {"processed": False, "outcome": "pending_import"},
                "coverage_semantics": (
                    "imported as a candidate; AFLNet save_if_interesting decides whether it produced real new coverage"
                ),
            }
            written.append(seed_record)
            if target_region_id:
                used_regions_in_batch.add(target_region_id)
            self._manifest_seeds.append(seed_record)
            self._manifest_seeds = _dedupe_seed_records(self._manifest_seeds)
            self._write_seed_manifest(config)
            if len(written) >= batch_limit:
                return written, skipped
        self._write_seed_manifest(config)
        return written, skipped

    def _load_seed_manifest(self, config: ProtoLensConfig) -> dict[str, Any]:
        if self._manifest_loaded:
            return self._seed_manifest(config)
        path = self.manifest_path(config)
        if path.is_file():
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                data = {}
            raw_seeds = data.get("seeds", []) if isinstance(data, dict) else []
            self._manifest_seeds = [item for item in raw_seeds if isinstance(item, dict)]
            for item in self._manifest_seeds:
                if not isinstance(item, dict):
                    continue
                canonical_key = str(item.get("canonical_key", "")).strip()
                payload_sha256 = str(item.get("payload_sha256", "")).strip()
                if canonical_key:
                    self._generated_keys.add(canonical_key)
                if payload_sha256:
                    self._generated_payload_hashes.add(payload_sha256)
                self._event_counter = max(self._event_counter, _event_index_from_path(item.get("path")))
            calls = data.get("coverage_llm_calls", {}) if isinstance(data, dict) else {}
            if isinstance(calls, dict):
                self._coverage_llm_calls.update({str(key): _as_int(value) for key, value in calls.items()})
            failures = data.get("coverage_llm_failures", {}) if isinstance(data, dict) else {}
            if isinstance(failures, dict):
                self._coverage_llm_failures.update({str(key): _as_int(value) for key, value in failures.items()})
            retry_after = data.get("coverage_llm_retry_after", {}) if isinstance(data, dict) else {}
            if isinstance(retry_after, dict):
                self._coverage_llm_retry_after.update({str(key): _as_float(value) for key, value in retry_after.items()})
            if isinstance(data, dict) and "consecutive_zero_yield_rounds" in data:
                self._consecutive_zero_yield_rounds = max(0, _as_int(data.get("consecutive_zero_yield_rounds")))
        self._manifest_loaded = True
        self._scan_existing_import_seeds(config)
        return self._seed_manifest(config)

    def _seed_manifest(self, config: ProtoLensConfig) -> dict[str, Any]:
        self._refresh_seed_receipts(config, None)
        return {
            "format": "protolens.monitor_seed_manifest.v1",
            "seed_count": len(self._manifest_seeds),
            "canonical_keys": sorted(self._generated_keys),
            "payload_sha256s": sorted(self._generated_payload_hashes),
            "coverage_llm_calls": dict(sorted(self._coverage_llm_calls.items())),
            "coverage_llm_failures": dict(sorted(self._coverage_llm_failures.items())),
            "coverage_llm_retry_after": dict(sorted(self._coverage_llm_retry_after.items())),
            "consecutive_zero_yield_rounds": self._consecutive_zero_yield_rounds,
            "seeds": list(self._manifest_seeds),
        }

    def _write_seed_manifest(self, config: ProtoLensConfig) -> None:
        self._refresh_seed_receipts(config, None)
        path = self.manifest_path(config)
        path.parent.mkdir(parents=True, exist_ok=True)
        seed_by_hash = {
            str(item.get("payload_sha256")): item
            for item in self._manifest_seeds
            if isinstance(item, dict) and item.get("payload_sha256")
        }
        for seed_path in sorted(self.import_dir(config).glob("id:*src:protolens_monitor*")):
            if not seed_path.is_file():
                continue
            try:
                payload_sha256 = hashlib.sha256(seed_path.read_bytes()).hexdigest()
            except OSError:
                continue
            canonical_key = _canonical_key_from_seed_name(seed_path.name)
            if canonical_key:
                self._generated_keys.add(canonical_key)
            self._generated_payload_hashes.add(payload_sha256)
            self._event_counter = max(self._event_counter, _event_index_from_path(seed_path.name))
            seed_by_hash.setdefault(
                payload_sha256,
                {
                    "path": str(seed_path),
                    "payload_sha256": payload_sha256,
                    "canonical_key": canonical_key,
                    "source": "existing_monitor_import_queue",
                },
            )
        manifest = {
            "format": "protolens.monitor_seed_manifest.v1",
            "seed_count": len(seed_by_hash),
            "canonical_keys": sorted(self._generated_keys),
            "payload_sha256s": sorted(self._generated_payload_hashes),
            "coverage_llm_calls": dict(sorted(self._coverage_llm_calls.items())),
            "coverage_llm_failures": dict(sorted(self._coverage_llm_failures.items())),
            "coverage_llm_retry_after": dict(sorted(self._coverage_llm_retry_after.items())),
            "consecutive_zero_yield_rounds": self._consecutive_zero_yield_rounds,
            "seeds": sorted(seed_by_hash.values(), key=lambda item: str(item.get("path", ""))),
        }
        self._manifest_seeds = list(manifest["seeds"])
        tmp_path = path.with_name(f".{path.name}.tmp")
        tmp_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        tmp_path.replace(path)

    def _refresh_seed_receipts(self, config: ProtoLensConfig, dynamic: dict[str, Any] | None) -> None:
        if not self._manifest_seeds:
            return
        import_dir = self.import_dir(config)
        processed_dir = import_dir / ".processed"
        queue_files = [str(item) for item in dynamic.get("queue_files", [])] if isinstance(dynamic, dict) else []
        for seed in self._manifest_seeds:
            if not isinstance(seed, dict):
                continue
            seed_name = Path(str(seed.get("path", ""))).name
            if not seed_name:
                continue
            receipt = dict(seed.get("execution_receipt", {})) if isinstance(seed.get("execution_receipt"), dict) else {}
            marker = processed_dir / seed_name
            if marker.is_file():
                receipt.update(_read_processed_receipt(marker))
                receipt["processed"] = True
            else:
                receipt.setdefault("processed", False)
            queue_matches = _monitor_queue_matches(seed, queue_files)
            if queue_matches:
                receipt["queue_files"] = queue_matches[:10]
            saved = bool(receipt.get("saved_interesting")) or bool(queue_matches)
            receipt["saved_interesting"] = saved
            receipt["outcome"] = _receipt_outcome(receipt)
            trace_path = import_dir / ".traces" / seed_name
            if receipt.get("execution_trace_written"):
                try:
                    trace = json.loads(trace_path.read_text())
                    bitmap = trace["bitmap"]
                    receipt["execution_path"] = {
                        "status": "recorded", "basis": trace["basis"], "artifact": str(trace_path),
                        "state_sequence": trace["state_sequence"], "messages": trace["messages"],
                        "response_codes": trace.get("response_codes", []),
                        "bitmap": {key: value for key, value in bitmap.items() if key != "entries"},
                    }
                except (OSError, ValueError, KeyError, TypeError, AttributeError):
                    receipt["execution_path"] = {"status": "unavailable", "artifact": str(trace_path)}
            else:
                receipt["execution_path"] = {
                    "status": "unavailable" if receipt.get("processed") else "pending_import",
                }
            source_record = config.run_dir / "source_coverage" / "monitor" / f"{seed_name}.json"
            if config.source_coverage.enabled:
                try:
                    coverage = json.loads(source_record.read_text())
                    # Do not associate a stale replay with a changed seed payload.
                    if coverage["payload_sha256"] != seed.get("payload_sha256"):
                        raise ValueError("source coverage payload mismatch")
                    # Older runs may still have snapshot links in receipt files.
                    # Only summaries are part of the global-coverage contract.
                    for field in ("report", "case_coverage", "case_summary"):
                        coverage.pop(field, None)
                    receipt["source_coverage"] = {**coverage, "artifact": str(source_record)}
                except (OSError, ValueError, KeyError, TypeError):
                    if (
                        receipt.get("processed")
                        and receipt.get("saved_interesting") is False
                        and not config.source_coverage.replay_discarded_monitor_imports
                    ):
                        receipt["source_coverage"] = {"status": "skipped_discarded_by_aflnet"}
                    else:
                        receipt["source_coverage"] = {
                            "status": "pending_replay" if receipt.get("executed") else "pending_import"
                        }
            else:
                receipt["source_coverage"] = {"status": "disabled"}
            seed["execution_receipt"] = receipt

    def _scan_existing_import_seeds(self, config: ProtoLensConfig) -> None:
        import_dir = self.import_dir(config)
        if not import_dir.exists():
            self._manifest_seeds = _dedupe_seed_records(self._manifest_seeds)
            return
        known_hashes = {
            str(item.get("payload_sha256"))
            for item in self._manifest_seeds
            if isinstance(item, dict) and item.get("payload_sha256")
        }
        for seed_path in sorted(import_dir.glob("id:*src:protolens_monitor*")):
            if not seed_path.is_file():
                continue
            try:
                payload_sha256 = hashlib.sha256(seed_path.read_bytes()).hexdigest()
            except OSError:
                continue
            canonical_key = _canonical_key_from_seed_name(seed_path.name)
            if canonical_key:
                self._generated_keys.add(canonical_key)
            self._generated_payload_hashes.add(payload_sha256)
            self._event_counter = max(self._event_counter, _event_index_from_path(seed_path.name))
            if payload_sha256 in known_hashes:
                continue
            known_hashes.add(payload_sha256)
            self._manifest_seeds.append(
                {
                    "path": str(seed_path),
                    "payload_sha256": payload_sha256,
                    "canonical_key": canonical_key,
                    "source": "existing_monitor_import_queue",
                }
            )
        self._manifest_seeds = _dedupe_seed_records(self._manifest_seeds)


MONITOR_ANALYSIS_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "required": ["bottleneck_summary", "seed_candidates"],
    "properties": {
        "bottleneck_summary": {"type": "string", "minLength": 1},
        "seed_candidates": {
            "type": "array",
            "maxItems": 16,
            "items": {
                "type": "object",
                "additionalProperties": False,
                "required": ["conflict_id", "messages", "rationale", "expected_new_coverage"],
                "properties": {
                    "conflict_id": {"type": "string", "minLength": 1},
                    "candidate_id": {"type": "string"},
                    "frontier_queue_id": {"type": "string"},
                    "target_uncovered_region_id": {"type": "string"},
                    "messages": {
                        "type": "array",
                        "minItems": 1,
                        "maxItems": 32,
                        "items": {"type": "string", "minLength": 1},
                    },
                    "rationale": {"type": "string", "minLength": 1},
                    "expected_new_coverage": {"type": "string", "minLength": 1},
                },
            },
        },
    },
}


def _load_json_object(text: str) -> dict[str, Any]:
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        match = re.search(r"\{.*\}", text, flags=re.DOTALL)
        if not match:
            raise
        data = json.loads(match.group(0))
    if not isinstance(data, dict):
        raise ValueError("monitor LLM output must be a JSON object")
    return data


def _validate_monitor_analysis(
    data: dict[str, Any],
    uncovered_regions: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    summary = str(data.get("bottleneck_summary", "")).strip()
    if not summary:
        raise ValueError("monitor LLM output requires bottleneck_summary")
    raw_candidates = data.get("seed_candidates")
    if not isinstance(raw_candidates, list):
        raise ValueError("monitor LLM output requires seed_candidates array")
    region_ids = {
        str(region.get("id", "")) for region in uncovered_regions or []
        if isinstance(region, dict) and region.get("id")
    }
    candidates: list[dict[str, Any]] = []
    for item in raw_candidates[:16]:
        if not isinstance(item, dict):
            raise ValueError("monitor seed candidate must be an object")
        conflict_id = str(item.get("conflict_id", "")).strip()
        messages = [_candidate_message_text(value) for value in item.get("messages", [])]
        messages = [message for message in messages if message]
        rationale = str(item.get("rationale", "")).strip()
        expected = str(item.get("expected_new_coverage", "")).strip()
        target_region_id = str(item.get("target_uncovered_region_id", "")).strip()
        if not conflict_id or not messages or not rationale or not expected:
            raise ValueError("monitor seed candidate requires conflict_id, messages, rationale, and expected_new_coverage")
        if region_ids and target_region_id not in region_ids:
            raise ValueError("monitor seed candidate must target an available uncovered region")
        if any(_looks_like_transport_action(message) for message in messages):
            raise ValueError("monitor seed candidate contains a transport action that AFLNet seed cannot encode")
        candidates.append(
            {
                "conflict_id": conflict_id,
                "candidate_id": str(item.get("candidate_id", "")).strip(),
                "frontier_queue_id": str(item.get("frontier_queue_id", "")).strip(),
                "target_uncovered_region_id": target_region_id,
                "messages": messages[:32],
                "rationale": rationale,
                "expected_new_coverage": expected,
            }
        )
    return {
        "bottleneck_summary": summary,
        "seed_candidates": candidates,
        "uncovered_regions": uncovered_regions or [],
    }


def _uncovered_region_context(source_coverage: Any) -> list[dict[str, Any]]:
    if not isinstance(source_coverage, dict) or not source_coverage.get("present"):
        return []
    regions = source_coverage.get("uncovered_regions", [])
    if not isinstance(regions, list):
        return []
    context: list[dict[str, Any]] = []
    for region in regions:
        if not isinstance(region, dict):
            continue
        file_name = str(region.get("file", "")).strip()
        if not file_name:
            continue
        lines = sorted({_as_int(line) for line in region.get("uncovered_lines", []) if _as_int(line) > 0})
        branches = sorted({_as_int(line) for line in region.get("uncovered_branch_lines", []) if _as_int(line) > 0})
        functions = [
            str(item).strip()
            for item in region.get("uncovered_functions", [])
            if str(item).strip()
        ][:10]
        identity = json.dumps(
            {
                "file": file_name,
                "anchor_line": _as_int(region.get("anchor_line", 0)),
                "lines": lines[:40],
                "branches": branches[:40],
                "functions": functions,
            },
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        )
        partial_lines = sorted(
            {_as_int(line) for line in region.get("partial_branch_lines", []) if _as_int(line) > 0}
        )
        context.append(
            {
                "id": "cov_" + hashlib.sha256(identity.encode("utf-8")).hexdigest()[:16],
                "file": file_name,
                "region_kind": str(region.get("region_kind", "uncovered_file")),
                "anchor_line": _as_int(region.get("anchor_line", lines[0] if lines else (branches[0] if branches else 0))),
                "enclosing_function": str(region.get("enclosing_function", "")),
                "file_covered_lines": _as_int(region.get("file_covered_lines", 0)),
                "partial_branch_lines": partial_lines[:20],
                "uncovered_lines": lines[:30],
                "uncovered_branch_lines": branches[:30],
                "uncovered_functions": functions,
                "missing_count": _as_int(region.get("missing_count", len(set(lines + branches)))),
                "source_excerpt": str(region.get("source_excerpt", ""))[:4000],
            }
        )
    return context


def _compact_source_coverage(source_coverage: Any) -> dict[str, Any]:
    if not isinstance(source_coverage, dict) or not source_coverage.get("present"):
        return {"present": False}
    return {
        "present": True,
        "scope": source_coverage.get("scope", "global"),
        "summary": source_coverage.get("summary", {}),
        "processed_count": source_coverage.get("processed_count", 0),
        "failed_count": source_coverage.get("failed_count", 0),
        "recent_cases": list(source_coverage.get("recent_cases", []))[-8:],
    }


def _region_feedback_context(manifest: dict[str, Any], failure_threshold: int) -> dict[str, Any]:
    seeds = [seed for seed in manifest.get("seeds", []) if isinstance(seed, dict)] if isinstance(manifest, dict) else []
    buckets: dict[str, dict[str, Any]] = {}
    for seed in seeds:
        region_id = str(seed.get("target_uncovered_region_id", "") or "").strip()
        if not region_id:
            continue
        bucket = buckets.setdefault(
            region_id,
            {
                "region_id": region_id,
                "seed_count": 0,
                "processed_count": 0,
                "saved_interesting_count": 0,
                "failed_without_new_coverage": 0,
                "suppressed": False,
            },
        )
        bucket["seed_count"] += 1
        receipt = seed.get("execution_receipt") if isinstance(seed.get("execution_receipt"), dict) else {}
        if receipt.get("processed"):
            bucket["processed_count"] += 1
            if receipt.get("saved_interesting"):
                bucket["saved_interesting_count"] += 1
            else:
                bucket["failed_without_new_coverage"] += 1
    for bucket in buckets.values():
        bucket["suppressed"] = (
            bucket["saved_interesting_count"] == 0
            and bucket["failed_without_new_coverage"] >= failure_threshold
        )
    ordered = sorted(
        buckets.values(),
        key=lambda item: (not bool(item["suppressed"]), -int(item["failed_without_new_coverage"]), str(item["region_id"])),
    )
    return {
        "present": bool(ordered),
        "failure_threshold": failure_threshold,
        "suppressed_region_ids": [item["region_id"] for item in ordered if item["suppressed"]],
        "buckets": ordered[:30],
    }


def _compact_dynamic(dynamic: dict[str, Any]) -> dict[str, Any]:
    return {
        "stats_present": dynamic.get("stats_present", False),
        "fuzzer_stats": dynamic.get("fuzzer_stats", {}),
        "latest_plot": dynamic.get("latest_plot", {}),
        "ipsm": dynamic.get("ipsm", {}),
        "execution_fsm": _execution_fsm_summary(dynamic.get("execution_fsm", {})),
        "queue_count": dynamic.get("queue_count", 0),
        "queue_files": list(dynamic.get("queue_files", []))[:50],
        "crash_count": dynamic.get("crash_count", 0),
        "hang_count": dynamic.get("hang_count", 0),
        "health_signals": list(dynamic.get("health_signals", [])),
    }


def _execution_fsm_summary(execution_fsm: Any) -> dict[str, Any]:
    if not isinstance(execution_fsm, dict):
        return {"present": False}
    frontier = execution_fsm.get("frontier", {}) if isinstance(execution_fsm.get("frontier"), dict) else {}
    return {
        "present": bool(execution_fsm.get("states") or frontier.get("candidates")),
        "format": execution_fsm.get("format", ""),
        "source": execution_fsm.get("source", ""),
        "state_count": execution_fsm.get("state_count", 0),
        "edge_count": execution_fsm.get("edge_count", 0),
        "frontier_candidate_count": frontier.get("candidate_count", 0),
    }


def _execution_frontier_context(dynamic: dict[str, Any]) -> dict[str, Any]:
    execution_fsm = dynamic.get("execution_fsm", {}) if isinstance(dynamic, dict) else {}
    if not isinstance(execution_fsm, dict):
        return {"present": False, "candidates": [], "verified_prefixes": []}
    frontier = execution_fsm.get("frontier", {}) if isinstance(execution_fsm.get("frontier"), dict) else {}
    raw_candidates = [c for c in frontier.get("candidates", []) if isinstance(c, dict)]
    raw_candidates.sort(
        key=lambda c: (
            not bool(c.get("has_new_coverage", False)),
            -len(c.get("command_sequence", [])),
            str(c.get("queue_id", "")),
        )
    )
    candidates = []
    for candidate in raw_candidates[:16]:
        candidates.append(
            {
                "queue_id": candidate.get("queue_id", ""),
                "queue_file": candidate.get("queue_file", ""),
                "has_new_coverage": candidate.get("has_new_coverage", False),
                "command_sequence": list(candidate.get("command_sequence", []))[:24],
                "messages": list(candidate.get("messages", []))[:12],
                "mutation_scope": candidate.get("mutation_scope", "small_local_mutation_on_verified_prefix"),
            }
        )
    return {
        "present": bool(candidates),
        "policy": frontier.get("policy", "mutate only verified queue prefixes"),
        "verified_prefixes": list(frontier.get("verified_prefixes", []))[:32],
        "candidates": candidates,
    }


def _planned_path_context(planned_paths: list[PlannedStatePath], protocol: str) -> list[dict[str, Any]]:
    ranked = sorted(
        planned_paths,
        key=lambda p: (
            not (p.reachable and bool(p.messages)),
            -len(p.required_guards),
            len(p.messages),
            p.candidate_id,
        ),
    )
    context: list[dict[str, Any]] = []
    for path in ranked[:24]:
        client_messages = [message for message in (_client_seed_message(message, protocol) for message in path.messages) if message]
        filtered = [message for message in path.messages if not _client_message(message, protocol)]
        context.append(
            {
                "conflict_id": path.conflict_id,
                "candidate_id": path.candidate_id,
                "states": path.states,
                "messages": client_messages,
                "filtered_non_client_messages": filtered,
                "transition_ids": path.transition_ids,
                "required_guards": path.required_guards,
                "mutation_points": path.mutation_points,
                "reachable": path.reachable and bool(client_messages),
                "reason": path.reason,
                "calibration": path.calibration,
            }
        )
    return context


def _conflict_context(conflicts: list[Conflict]) -> list[dict[str, Any]]:
    prio = {"P0": 0, "P1": 1, "P2": 2}
    ranked = sorted(conflicts, key=lambda c: (prio.get(c.priority, 3), -float(c.risk_score or 0.0), c.id))
    return [
        {
            "id": conflict.id,
            "kind": conflict.kind,
            "priority": conflict.priority,
            "state": conflict.state,
            "transition": conflict.transition,
            "description": conflict.description,
            "expected_path": conflict.expected_path,
            "fuzzing_strategy": conflict.fuzzing_strategy,
            "risk_score": conflict.risk_score,
        }
        for conflict in ranked[:24]
    ]


def _heuristic_seed_templates(planned_paths: list[PlannedStatePath], protocol: str) -> list[dict[str, Any]]:
    templates: list[dict[str, Any]] = []
    for path in planned_paths:
        if not path.reachable or not path.messages:
            continue
        for variant in _path_variants(path, protocol):
            templates.append(
                {
                    "conflict_id": path.conflict_id,
                    "candidate_id": path.candidate_id,
                    "messages": variant["messages"],
                    "reason": variant["reason"],
                    "required_guards": path.required_guards,
                    "mutation_points": path.mutation_points,
                }
            )
            if len(templates) >= 16:
                return templates
    return templates


def _looks_like_transport_action(message: str) -> bool:
    normalized = re.sub(r"[^a-z0-9]+", "_", message.lower()).strip("_")
    return any(
        token in normalized
        for token in (
            "tcp_reset",
            "rst",
            "half_close",
            "shutdown_wr",
            "tls_renegotiation",
            "renegotiate_tls",
            "close_socket",
        )
    )


def _signature_key(signature: tuple[Any, ...]) -> str:
    payload = json.dumps(list(signature), ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return "sig_" + hashlib.sha256(payload.encode("utf-8")).hexdigest()[:20]


def _candidate_key(conflict_id: str, messages: list[str]) -> str:
    normalized_messages = [_normalize_seed_message(message) for message in messages]
    payload = json.dumps(
        {"conflict_id": conflict_id.strip(), "messages": normalized_messages},
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    )
    digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]
    label = "_".join(message.split()[0].upper() for message in normalized_messages if message.split())
    return stable_id(f"seed_{digest}", conflict_id, label)


def _select_candidate_path(
    candidate_id: str,
    conflict_id: str,
    path_by_candidate: dict[str, PlannedStatePath],
    paths_by_conflict: dict[str, list[PlannedStatePath]],
) -> PlannedStatePath | None:
    if candidate_id:
        path = path_by_candidate.get(candidate_id)
        return path if path is not None and path.reachable else None
    reachable = [path for path in paths_by_conflict.get(conflict_id, []) if path.reachable]
    if len(reachable) == 1:
        return reachable[0]
    return None


def _normalize_seed_message(message: str) -> str:
    if _is_raw_seed_message(message):
        return str(message)
    normalized = " ".join(str(message).strip().split())
    if not normalized:
        return ""
    parts = normalized.split(" ", 1)
    command = parts[0].upper()
    return command if len(parts) == 1 else f"{command} {parts[1]}"


def _candidate_message_text(value: Any) -> str:
    text = str(value)
    return text if _is_raw_seed_message(text) else text.strip()


def _is_raw_seed_message(message: str) -> bool:
    lowered = str(message).lower()
    return lowered.startswith("raw:") or lowered.startswith("raw-b64:") or lowered.startswith("base64:")


def _previous_seed_context(manifest: dict[str, Any]) -> list[dict[str, Any]]:
    seeds = manifest.get("seeds", []) if isinstance(manifest, dict) else []
    context: list[dict[str, Any]] = []
    for seed in seeds[-20:]:
        if not isinstance(seed, dict):
            continue
        context.append(
            {
                "conflict_id": seed.get("conflict_id", ""),
                "source_candidate_id": seed.get("source_candidate_id", ""),
                "target_uncovered_region_id": seed.get("target_uncovered_region_id", ""),
                "canonical_key": seed.get("canonical_key", ""),
                "payload_sha256": seed.get("payload_sha256", ""),
                "messages": list(seed.get("messages", []))[:16] if isinstance(seed.get("messages"), list) else [],
                "expected_new_coverage": seed.get("expected_new_coverage", ""),
                "execution_receipt": _compact_receipt(seed.get("execution_receipt")),
            }
        )
    return context


def _monitor_seed_feedback_context(manifest: dict[str, Any]) -> dict[str, Any]:
    seeds = [seed for seed in manifest.get("seeds", []) if isinstance(seed, dict)] if isinstance(manifest, dict) else []
    processed = [seed for seed in seeds if isinstance(seed.get("execution_receipt"), dict) and seed["execution_receipt"].get("processed")]
    saved = [seed for seed in seeds if isinstance(seed.get("execution_receipt"), dict) and seed["execution_receipt"].get("saved_interesting")]
    pending = [seed for seed in seeds if seed not in processed]
    failed = [
        seed
        for seed in processed
        if isinstance(seed.get("execution_receipt"), dict) and not seed["execution_receipt"].get("saved_interesting")
    ]
    return {
        "present": bool(seeds),
        "seed_count": len(seeds),
        "processed_count": len(processed),
        "saved_interesting_count": len(saved),
        "pending_count": len(pending),
        "recent_saved": [_monitor_seed_sample(seed) for seed in saved[-12:]],
        "recent_processed_without_new_coverage": [_monitor_seed_sample(seed) for seed in failed[-12:]],
        "recent_pending": [_monitor_seed_sample(seed) for seed in pending[-12:]],
    }


def _frontier_feedback_context(manifest: dict[str, Any], failure_threshold: int) -> dict[str, Any]:
    seeds = [seed for seed in manifest.get("seeds", []) if isinstance(seed, dict)] if isinstance(manifest, dict) else []
    buckets: dict[str, dict[str, Any]] = {}
    for seed in seeds:
        key = str(seed.get("frontier_key", "") or "").strip()
        if not key:
            messages = list(seed.get("messages", [])) if isinstance(seed.get("messages"), list) else []
            key = _frontier_key_from_messages(messages)
        if not key:
            continue
        bucket = buckets.setdefault(
            key,
            {
                "frontier_key": key,
                "seed_count": 0,
                "processed_count": 0,
                "saved_interesting_count": 0,
                "failed_without_new_coverage": 0,
                "pending_count": 0,
                "suppressed": False,
                "failure_threshold": failure_threshold,
                "recent_messages": [],
            },
        )
        bucket["seed_count"] += 1
        receipt = seed.get("execution_receipt") if isinstance(seed.get("execution_receipt"), dict) else {}
        if receipt.get("processed"):
            bucket["processed_count"] += 1
            if receipt.get("saved_interesting"):
                bucket["saved_interesting_count"] += 1
            else:
                bucket["failed_without_new_coverage"] += 1
        else:
            bucket["pending_count"] += 1
        messages = list(seed.get("messages", []))[:12] if isinstance(seed.get("messages"), list) else []
        if messages:
            bucket["recent_messages"] = messages
    for bucket in buckets.values():
        bucket["suppressed"] = (
            bucket["saved_interesting_count"] == 0
            and bucket["failed_without_new_coverage"] >= failure_threshold
        )
    ordered = sorted(
        buckets.values(),
        key=lambda item: (
            not bool(item["suppressed"]),
            -int(item["failed_without_new_coverage"]),
            str(item["frontier_key"]),
        ),
    )
    return {
        "present": bool(ordered),
        "failure_threshold": failure_threshold,
        "bucket_count": len(ordered),
        "suppressed_count": sum(1 for item in ordered if item["suppressed"]),
        "buckets": ordered[:40],
        "policy": "do not generate more seeds for a frontier bucket after repeated processed_no_new_coverage receipts",
    }


def _monitor_seed_sample(seed: dict[str, Any]) -> dict[str, Any]:
    return {
        "conflict_id": seed.get("conflict_id", ""),
        "source_candidate_id": seed.get("source_candidate_id", ""),
        "frontier_key": seed.get("frontier_key", ""),
        "target_uncovered_region_id": seed.get("target_uncovered_region_id", ""),
        "canonical_key": seed.get("canonical_key", ""),
        "messages": list(seed.get("messages", []))[:12] if isinstance(seed.get("messages"), list) else [],
        "expected_new_coverage": seed.get("expected_new_coverage", ""),
        "execution_receipt": _compact_receipt(seed.get("execution_receipt")),
    }


def _compact_receipt(receipt: Any) -> dict[str, Any]:
    if not isinstance(receipt, dict):
        return {"processed": False, "outcome": "pending_import"}
    keys = (
        "processed",
        "executed",
        "saved_interesting",
        "outcome",
        "fault",
        "queued_before",
        "queued_after",
        "region_count",
        "messages_sent",
        "queue_files",
        "source_coverage",
    )
    compact = {key: receipt[key] for key in keys if key in receipt}
    path = receipt.get("execution_path")
    if isinstance(path, dict):
        states = path.get("state_sequence", [])
        messages = path.get("messages", [])
        compact["execution_path"] = {
            **path, "state_sequence": states[:128], "response_codes": path.get("response_codes", [])[:128],
            "messages": [{**message, "state_sequence": message.get("state_sequence", [])[:128],
                          "response_codes": message.get("response_codes", [])[:128]}
                         for message in messages[:32]],
            "truncated": len(states) > 128 or len(messages) > 32
                         or any(len(message.get("state_sequence", [])) > 128 for message in messages[:32]),
        }
    return compact


def _frontier_bucket_status(seeds: list[dict[str, Any]], frontier_key: str, failure_threshold: int) -> dict[str, Any]:
    if not frontier_key:
        return {"frontier_key": "", "suppressed": False, "failure_threshold": failure_threshold}
    manifest = {"seeds": seeds}
    for bucket in _frontier_feedback_context(manifest, failure_threshold).get("buckets", []):
        if bucket.get("frontier_key") == frontier_key:
            return bucket
    return {
        "frontier_key": frontier_key,
        "seed_count": 0,
        "processed_count": 0,
        "saved_interesting_count": 0,
        "failed_without_new_coverage": 0,
        "pending_count": 0,
        "suppressed": False,
        "failure_threshold": failure_threshold,
    }


def _candidate_frontier_key(candidate: dict[str, Any], messages: list[str], frontier_match: dict[str, Any] | None) -> str:
    queue_id = str(candidate.get("frontier_queue_id", "") or "").strip()
    if queue_id:
        return "queue:" + queue_id
    if isinstance(frontier_match, dict):
        commands = [str(item).upper() for item in frontier_match.get("frontier_commands", []) if str(item)]
        if commands:
            return "cmd:" + "/".join(commands[:6])
    return _frontier_key_from_messages(messages)


def _frontier_key_from_messages(messages: list[str]) -> str:
    commands = [_message_method(message) for message in messages]
    commands = [command for command in commands if command]
    if not commands:
        return ""
    return "cmd:" + "/".join(commands[:6])


def _seed_feedback_context(seed_feedback: dict[str, Any] | None) -> dict[str, Any]:
    if not isinstance(seed_feedback, dict):
        return {"present": False}
    items = [item for item in seed_feedback.get("items", []) if isinstance(item, dict)]
    unobserved = [
        {
            "seed_id": item.get("seed_id", ""),
            "conflict_id": item.get("conflict_id", ""),
            "variant": item.get("variant", ""),
            "objective": item.get("objective", ""),
        }
        for item in items
        if item.get("status") == "unobserved"
    ][:40]
    observed = [
        {
            "seed_id": item.get("seed_id", ""),
            "conflict_id": item.get("conflict_id", ""),
            "variant": item.get("variant", ""),
            "status": item.get("status", ""),
        }
        for item in items
        if item.get("status") != "unobserved"
    ][:40]
    return {
        "present": bool(seed_feedback.get("seed_manifest_present")),
        "seed_count": seed_feedback.get("seed_count", 0),
        "observed_count": seed_feedback.get("observed_count", 0),
        "by_variant": seed_feedback.get("by_variant", [])[:20],
        "by_conflict": seed_feedback.get("by_conflict", [])[:20],
        "observed_seed_samples": observed,
        "unobserved_seed_samples": unobserved,
    }


def _canonical_key_from_seed_name(name: str) -> str:
    marker = "src:protolens_monitor,"
    if marker not in name:
        return ""
    return name.split(marker, 1)[1].strip()


def _event_index_from_path(path: Any) -> int:
    match = re.search(r"id:(\d+)", str(path))
    return int(match.group(1)) if match else 0


def _read_processed_receipt(marker: Path) -> dict[str, Any]:
    try:
        text = marker.read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return {"processed": True}
    if not text:
        return {"processed": True}
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return {"processed": True, "raw_marker": text[:200]}
    if not isinstance(data, dict):
        return {"processed": True}
    data["processed"] = True
    return data


def _monitor_queue_matches(seed: dict[str, Any], queue_files: list[str]) -> list[str]:
    if not queue_files:
        return []
    seed_path = Path(str(seed.get("path", ""))).name
    event_index = _event_index_from_path(seed_path)
    tokens = {
        str(seed.get("payload_sha256", ""))[:16],
        str(seed.get("canonical_key", ""))[:32],
    }
    if event_index:
        tokens.add(f"sync:protolens_monitor,src:{event_index:06d}")
    if seed_path:
        tokens.add(seed_path)
    tokens = {token for token in tokens if token}
    return [name for name in queue_files if any(token in name for token in tokens)]


def _receipt_outcome(receipt: dict[str, Any]) -> str:
    if receipt.get("saved_interesting"):
        return "saved_interesting"
    if not receipt.get("processed"):
        return "pending_import"
    if not receipt.get("executed", True):
        return "processed_not_executed"
    fault = receipt.get("fault")
    if fault not in (None, 0, "0"):
        return f"executed_fault_{fault}_no_new_coverage"
    return "executed_no_new_coverage"


def _dedupe_seed_records(seeds: list[dict[str, Any]]) -> list[dict[str, Any]]:
    result: list[dict[str, Any]] = []
    seen_hashes: set[str] = set()
    seen_keys: set[str] = set()
    for seed in seeds:
        if not isinstance(seed, dict):
            continue
        payload_sha256 = str(seed.get("payload_sha256", "")).strip()
        canonical_key = str(seed.get("canonical_key", "")).strip()
        if payload_sha256 and payload_sha256 in seen_hashes:
            continue
        if not payload_sha256 and canonical_key and canonical_key in seen_keys:
            continue
        if payload_sha256:
            seen_hashes.add(payload_sha256)
        if canonical_key:
            seen_keys.add(canonical_key)
        result.append(seed)
    return result


def _coverage_snapshot(dynamic: dict[str, Any]) -> dict[str, Any]:
    stats = dynamic.get("fuzzer_stats", {}) if isinstance(dynamic.get("fuzzer_stats"), dict) else {}
    latest = dynamic.get("latest_plot", {}) if isinstance(dynamic.get("latest_plot"), dict) else {}
    ipsm = dynamic.get("ipsm", {}) if isinstance(dynamic.get("ipsm"), dict) else {}
    source = dynamic.get("source_coverage", {})
    source_summary = source.get("summary", {}) if isinstance(source, dict) else {}
    return {
        "stats_present": bool(dynamic.get("stats_present") or stats),
        "execs_done": _as_int(stats.get("execs_done") or latest.get("total_execs") or 0),
        "execs_per_sec": str(stats.get("execs_per_sec") or latest.get("execs_per_sec") or ""),
        "paths_total": _as_int(stats.get("paths_total") or latest.get("paths_total") or dynamic.get("queue_count") or 0),
        "last_path": _as_int(stats.get("last_path") or 0),
        "bitmap_cvg": str(stats.get("bitmap_cvg") or latest.get("bitmap_cvg") or ""),
        "ipsm_nodes": _as_int(ipsm.get("nodes") or latest.get("ipsm_nodes") or 0),
        "ipsm_edges": _as_int(ipsm.get("edges") or latest.get("ipsm_edges") or 0),
        "queue_count": _as_int(dynamic.get("queue_count") or 0),
        "crash_count": _as_int(dynamic.get("crash_count") or 0),
        "hang_count": _as_int(dynamic.get("hang_count") or 0),
        "health_signals": list(dynamic.get("health_signals", [])),
        "source_covered_lines": _as_int(source_summary.get("lines", {}).get("hit", 0)),
        "source_covered_branches": _as_int(source_summary.get("branches", {}).get("hit", 0)),
    }


def _coverage_signature(snapshot: dict[str, Any]) -> tuple[Any, ...]:
    source_branches = snapshot.get("source_covered_branches", 0)
    # Exclude volatile queue_count / last_path / hang_count churn so large-queue targets
    # (e.g. Kamailio) still trigger stagnation when real branch/bitmap/IPSM coverage plateaus.
    if source_branches > 0:
        return (
            snapshot["bitmap_cvg"],
            snapshot["ipsm_nodes"],
            snapshot["ipsm_edges"],
            snapshot["crash_count"],
            source_branches,
        )
    return (
        snapshot["paths_total"],
        snapshot["bitmap_cvg"],
        snapshot["ipsm_nodes"],
        snapshot["ipsm_edges"],
        snapshot["crash_count"],
        0,
    )


def _path_priority(path: PlannedStatePath, conflict: Conflict | None, dynamic: dict[str, Any]) -> int:
    priority = {"P0": 400, "P1": 250, "P2": 100}.get(conflict.priority if conflict else "P2", 100)
    score = priority + 50 * len(path.required_guards) + 35 * len(set(path.mutation_points))
    queue_names = " ".join(str(item) for item in dynamic.get("queue_files", []))
    if path.conflict_id[:24] not in queue_names:
        score += 80
    return score


def _path_variants(path: PlannedStatePath, protocol: str) -> list[dict[str, Any]]:
    messages = [message for message in (_client_seed_message(message, protocol) for message in path.messages) if message]
    if not messages:
        return []
    guards = " ".join(path.required_guards).lower()
    variants: list[dict[str, Any]] = []
    prefix = _guard_prefix(protocol, guards)
    if prefix:
        variants.append(
            {
                "messages": _dedupe_sequence(prefix + messages),
                "reason": "prepend protocol prerequisites derived from required_guards",
            }
        )
    for command in _guard_commands(protocol, guards):
        index = path.mutation_points[-1] if path.mutation_points else len(messages) - 1
        index = max(0, min(index, len(messages) - 1))
        mutated = list(messages)
        mutated[index] = command
        variants.append(
            {
                "messages": _dedupe_sequence((prefix or []) + mutated),
                "reason": f"replace guarded mutation point with {command!r}",
            }
        )
        variants.append(
            {
                "messages": _dedupe_sequence((prefix or []) + messages[: index + 1] + [command] + messages[index + 1 :]),
                "reason": f"insert guard-derived command {command!r} at mutation point",
            }
        )
    if not variants and path.required_guards:
        variants.append({"messages": messages, "reason": "retry reachable guarded path without structural mutation"})
    unique: list[dict[str, Any]] = []
    seen: set[tuple[str, ...]] = set()
    for variant in variants:
        key = tuple(variant["messages"])
        if key in seen:
            continue
        seen.add(key)
        unique.append(variant)
    return unique


def _guard_prefix(protocol: str, guards: str) -> list[str]:
    proto = protocol.lower()
    if proto == "ftp":
        prefix: list[str] = []
        if any(token in guards for token in ("auth", "login", "authenticated", "user", "password")):
            prefix.extend(["USER", "PASS"])
        if any(token in guards for token in ("tls", "ssl", "secure", "encrypted", "pbsz", "prot")):
            prefix.extend(["AUTH", "PBSZ", "PROT"])
        if any(token in guards for token in ("data", "passive", "active", "transfer", "retr", "stor", "list")):
            prefix.extend(["TYPE", "PORT"])
        return prefix
    if proto == "rtsp":
        prefix = ["OPTIONS"]
        if any(token in guards for token in ("session", "setup", "transport")):
            prefix.append("SETUP")
        return prefix
    if proto == "smtp":
        prefix = ["EHLO"]
        if any(token in guards for token in ("mail", "sender", "recipient", "data")):
            prefix.extend(["MAIL", "RCPT"])
        return prefix
    if proto in {"daap-http", "http"}:
        if any(token in guards for token in ("session", "login", "auth", "database", "playlist")):
            return ["GET /api/config", "GET /api/outputs"]
        return ["GET /api/config"]
    if proto == "sip":
        if any(token in guards for token in ("dialog", "invite", "ack", "bye", "cancel")):
            return ["REGISTER", "INVITE"]
        return ["REGISTER"]
    if proto in {"tls", "dtls"}:
        prefix = ["CLIENT_HELLO"]
        if any(token in guards for token in ("finished", "cipher", "encrypt", "appdata", "key")):
            prefix.extend(["CLIENT_KEY_EXCHANGE", "CHANGE_CIPHER_SPEC"])
        return prefix
    if proto == "ssh":
        prefix = ["IDENTIFICATION", "SSH_MSG_KEXINIT"]
        if any(token in guards for token in ("auth", "user", "session", "channel")):
            prefix.extend(["SSH_MSG_KEXDH_INIT", "SSH_MSG_NEWKEYS", "SSH_MSG_SERVICE_REQUEST"])
        return prefix
    return []


def _guard_commands(protocol: str, guards: str) -> list[str]:
    protocol_commands = {
        "ftp": ["USER", "PASS", "AUTH", "PBSZ", "PROT", "TYPE", "PORT", "PASV", "LIST", "RETR", "STOR", "CWD"],
        "rtsp": ["OPTIONS", "DESCRIBE", "SETUP", "PLAY", "PAUSE", "TEARDOWN", "GET_PARAMETER"],
        "smtp": ["EHLO", "MAIL", "RCPT", "DATA", "RSET", "QUIT"],
        "http": ["GET", "HEAD", "POST", "PUT", "DELETE", "OPTIONS"],
        "daap-http": ["GET", "POST", "PUT", "DELETE", "OPTIONS"],
        "sip": ["REGISTER", "INVITE", "ACK", "BYE", "CANCEL", "OPTIONS", "SUBSCRIBE", "NOTIFY", "MESSAGE"],
        "tls": ["CLIENT_HELLO", "CLIENT_KEY_EXCHANGE", "CERTIFICATE", "CHANGE_CIPHER_SPEC", "FINISHED", "ALERT", "CLOSE_NOTIFY"],
        "dtls": ["CLIENT_HELLO", "CLIENT_KEY_EXCHANGE", "CERTIFICATE", "CERTIFICATE_VERIFY", "CHANGE_CIPHER_SPEC", "FINISHED", "ALERT", "CLOSE_NOTIFY"],
        "ssh": [
            "IDENTIFICATION", "SSH_MSG_KEXINIT", "SSH_MSG_KEXDH_INIT", "SSH_MSG_NEWKEYS",
            "SSH_MSG_SERVICE_REQUEST", "SSH_MSG_USERAUTH_REQUEST",
            "SSH_MSG_CHANNEL_OPEN", "SSH_MSG_CHANNEL_REQUEST", "SSH_MSG_CHANNEL_DATA", "SSH_MSG_CHANNEL_CLOSE",
        ],
    }
    commands = protocol_commands.get(protocol.lower(), [])
    selected = [command for command in commands if command.lower() in guards]
    for token in re.findall(r"\b[A-Z][A-Z0-9_-]{1,15}\b", guards.upper()):
        if token not in selected:
            selected.append(token)
    return selected[:8]


def _client_message(message: str, protocol: str) -> bool:
    return _client_seed_message(message, protocol) is not None


def _client_seed_message(message: str, protocol: str) -> str | None:
    return client_seed_message(message, protocol)


def _frontier_match(messages: list[str], dynamic: dict[str, Any] | None, protocol: str = "") -> dict[str, Any] | None:
    if not isinstance(dynamic, dict):
        return None
    execution_fsm = dynamic.get("execution_fsm", {})
    if not isinstance(execution_fsm, dict):
        return None
    frontier = execution_fsm.get("frontier", {})
    if not isinstance(frontier, dict):
        return None
    frontier_sequences = _frontier_command_sequences(frontier)
    if not frontier_sequences:
        return None
    candidate_commands = [_message_method(message, protocol) for message in messages]
    candidate_commands = [command for command in candidate_commands if command]
    if not candidate_commands:
        return {
            "matched": False,
            "candidate_commands": [],
            "frontier_examples": frontier_sequences[:5],
        }
    for sequence in frontier_sequences:
        required = min(2, len(sequence), len(candidate_commands))
        if required <= 0:
            continue
        if candidate_commands[:required] == sequence[:required]:
            return {
                "matched": True,
                "candidate_commands": candidate_commands,
                "frontier_commands": sequence,
                "matched_prefix_length": required,
            }
    return {
        "matched": False,
        "candidate_commands": candidate_commands,
        "frontier_examples": frontier_sequences[:5],
    }


def _frontier_command_sequences(frontier: dict[str, Any]) -> list[list[str]]:
    sequences: list[list[str]] = []
    for candidate in frontier.get("candidates", []):
        if not isinstance(candidate, dict):
            continue
        commands = [str(item).upper() for item in candidate.get("command_sequence", []) if str(item)]
        if commands:
            sequences.append(commands)
    for prefix in frontier.get("verified_prefixes", []):
        if not isinstance(prefix, dict):
            continue
        commands = [str(item).upper() for item in prefix.get("commands", []) if str(item)]
        if commands:
            sequences.append(commands)
    unique: list[list[str]] = []
    seen: set[tuple[str, ...]] = set()
    for sequence in sequences:
        key = tuple(sequence)
        if key in seen:
            continue
        seen.add(key)
        unique.append(sequence)
    return unique


def _message_method(message: str, protocol: str = "") -> str:
    text = str(message).strip()
    if not text:
        return ""
    if protocol_profile(protocol).binary:
        try:
            return wire_method(CorpusEncoder()._encode_message(message, protocol, 1), protocol)
        except (ValueError, OverflowError):
            return "RAW"
    if text.lower().startswith(("raw:", "raw-b64:", "base64:")):
        return "RAW"
    return text.split()[0].upper().rstrip(":") if text.split() else ""


def _dedupe_sequence(messages: list[str]) -> list[str]:
    result: list[str] = []
    for message in messages:
        if result and result[-1].split()[0].upper() == message.split()[0].upper():
            continue
        result.append(message)
    return result


def _bottleneck(dynamic: dict[str, Any], planned_paths: list[PlannedStatePath]) -> dict[str, Any]:
    guarded = [path for path in planned_paths if path.reachable and path.required_guards]
    queue_files = " ".join(str(item) for item in dynamic.get("queue_files", []))
    unobserved = [
        path.conflict_id
        for path in guarded
        if path.conflict_id[:24] not in queue_files
    ]
    return {
        "guarded_reachable_paths": len(guarded),
        "unobserved_guarded_conflicts": unobserved[:50],
        "health_signals": list(dynamic.get("health_signals", [])),
    }


def _as_int(value: Any) -> int:
    try:
        return int(float(str(value).strip().strip("%")))
    except (TypeError, ValueError):
        return 0


def _as_float(value: Any) -> float:
    try:
        return float(str(value).strip().strip("%"))
    except (TypeError, ValueError):
        return 0.0
