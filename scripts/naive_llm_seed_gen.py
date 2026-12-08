#!/usr/bin/env python3
"""V1 Naive-LLM baseline seed generator for ProtoLens ablation studies.

Generates protocol client message sequences directly from target source entrypoints
and RFC scope hints using the same LLM configuration and CorpusEncoder as ProtoLens,
without FSM construction, spec-impl diffing, multi-agent reasoning, path calibration,
or runtime monitoring.
"""
from __future__ import annotations

from argparse import ArgumentParser
from datetime import datetime, timezone
from pathlib import Path
import json
import sys
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from protolens.config import ProtoLensConfig
from protolens.fsm.fsm_model import SeedIntent, stable_id
from protolens.protocols import seed_message_contract
from protolens.tools.corpus_encoder import CorpusEncoder
from protolens.utils.client_messages import client_seed_message
from protolens.utils.json_output import load_json_object
from protolens.utils.llm_client import LLMClient


NAIVE_SEED_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "required": ["seed_candidates"],
    "properties": {
        "seed_candidates": {
            "type": "array",
            "maxItems": 32,
            "items": {
                "type": "object",
                "additionalProperties": False,
                "required": ["messages", "rationale"],
                "properties": {
                    "messages": {
                        "type": "array",
                        "minItems": 1,
                        "maxItems": 16,
                        "items": {"type": "string"},
                    },
                    "rationale": {"type": "string"},
                },
            },
        }
    },
}


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _extract_usage(raw: dict[str, Any] | None) -> dict[str, int]:
    if not isinstance(raw, dict):
        return {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}
    usage = raw.get("usage")
    if not isinstance(usage, dict):
        return {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}
    prompt = int(usage.get("prompt_tokens", usage.get("input_tokens", 0)) or 0)
    completion = int(usage.get("completion_tokens", usage.get("output_tokens", 0)) or 0)
    total = int(usage.get("total_tokens", prompt + completion) or (prompt + completion))
    return {"prompt_tokens": prompt, "completion_tokens": completion, "total_tokens": total}


def _collect_source_excerpts(config: ProtoLensConfig, max_chars: int) -> list[dict[str, str]]:
    excerpts: list[dict[str, str]] = []
    remaining = max(0, max_chars)
    candidates: list[Path] = []
    for rel in config.entrypoints:
        path = (config.source_root / rel).resolve()
        if path.is_file():
            candidates.append(path)
    if not candidates and config.source_root.is_dir():
        exts = set(config.fsm_build.source_extensions)
        ignored = set(config.fsm_build.ignore_directories)
        for path in sorted(config.source_root.rglob("*")):
            if any(part in ignored for part in path.parts):
                continue
            if path.is_file() and path.suffix.lower() in exts:
                candidates.append(path)
                if len(candidates) >= 8:
                    break
    for path in candidates:
        if remaining <= 0:
            break
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        snippet = text[: min(len(text), remaining, 8000)]
        remaining -= len(snippet)
        try:
            label = str(path.relative_to(config.source_root))
        except ValueError:
            label = path.name
        excerpts.append({"file": label, "excerpt": snippet})
    return excerpts


def _offline_fallback_candidates(protocol: str) -> list[dict[str, Any]]:
    proto = protocol.lower()
    templates: dict[str, list[list[str]]] = {
        "rtsp": [
            ["OPTIONS", "DESCRIBE", "SETUP", "PLAY", "TEARDOWN"],
            ["PLAY", "PAUSE", "TEARDOWN"],
            ["SETUP", "SETUP", "PLAY"],
        ],
        "ftp": [
            ["USER anonymous", "PASS test", "PWD", "QUIT"],
            ["USER anonymous", "PASS test", "PASV", "LIST"],
            ["RETR protolens.txt", "QUIT"],
        ],
        "smtp": [
            ["EHLO localhost", "MAIL FROM:<a@example.com>", "RCPT TO:<b@example.com>", "DATA", "QUIT"],
            ["MAIL FROM:<a@example.com>", "RSET", "QUIT"],
        ],
        "dtls": [
            ["CLIENT_HELLO", "CHANGE_CIPHER_SPEC", "CLOSE_NOTIFY"],
            ["CHANGE_CIPHER_SPEC", "CLIENT_HELLO"],
        ],
        "dtls12": [
            ["CLIENT_HELLO", "CHANGE_CIPHER_SPEC", "CLOSE_NOTIFY"],
            ["CHANGE_CIPHER_SPEC", "CLIENT_HELLO"],
        ],
    }
    sequences = templates.get(proto, [["OPTIONS"]])
    return [
        {"messages": seq, "rationale": "offline naive baseline seed template"}
        for seq in sequences
    ]


def generate_naive_seeds(
    config: ProtoLensConfig,
    corpus_dir: Path,
    *,
    target_seeds: int = 24,
    max_calls: int = 3,
    max_source_chars: int = 24000,
    llm_client: LLMClient | None = None,
) -> dict[str, Any]:
    client = llm_client or LLMClient.from_config(config.llm)
    encoder = CorpusEncoder()
    source_excerpts = _collect_source_excerpts(config, max_source_chars)
    contract = seed_message_contract(config.protocol)

    intents: list[SeedIntent] = []
    seen_sequences: set[tuple[str, ...]] = set()
    conversations: list[dict[str, Any]] = []
    total_usage = {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}
    calls_made = 0

    system_prompt = (
        "You are a network protocol fuzzing seed generator. Without building a formal FSM or "
        "running multi-agent analysis, directly propose diverse, high-value client message "
        "sequences to seed AFLNet for stateful protocol fuzzing. Cover normal multi-step "
        "sessions, authentication/authorization edge cases, out-of-order commands, stale/missing "
        "session fields, repeated commands, and error recovery. Return only valid JSON matching "
        "the requested schema."
    )

    if client.is_offline:
        raw_candidates = _offline_fallback_candidates(config.protocol)
        for item in raw_candidates:
            cleaned = [m for msg in item["messages"] for m in [client_seed_message(msg, config.protocol)] if m]
            key = tuple(cleaned)
            if cleaned and key not in seen_sequences:
                seen_sequences.add(key)
                idx = len(intents) + 1
                intents.append(
                    SeedIntent(
                        seed_id=stable_id("naive", config.protocol, f"{idx:03d}"),
                        conflict_id="naive_llm_baseline",
                        family_id="naive_llm",
                        variant="naive_llm_direct",
                        objective=str(item.get("rationale", "naive direct seed")),
                        states=[],
                        messages=cleaned,
                        mutation_points=[max(0, len(cleaned) - 1)],
                        required_guards=[],
                        expected_feedback=[],
                        priority=100,
                        reachable=True,
                        reason="naive_llm_offline_fallback",
                    )
                )
    else:
        for round_index in range(1, max_calls + 1):
            remaining = target_seeds - len(intents)
            if remaining <= 0:
                break
            batch_target = min(remaining, 12)
            payload = {
                "task": (
                    f"Generate {batch_target} distinct client-to-server {config.protocol.upper()} "
                    f"message sequences for fuzzing {config.target_name}. Avoid duplicating any "
                    "sequence already listed in previous_sequences."
                ),
                "protocol": config.protocol,
                "target_name": config.target_name,
                "rfc_queries": config.fsm_build.rfc_queries,
                "analysis_scope": config.fsm_build.effective_analysis_scope,
                "seed_message_contract": contract,
                "source_excerpts": source_excerpts,
                "previous_sequences": [list(seq) for seq in sorted(seen_sequences)[:40]],
                "required_output": {"seed_candidates": [{"messages": ["..."], "rationale": "..."}]},
            }
            user_prompt = json.dumps(payload, ensure_ascii=False, sort_keys=True)
            calls_made += 1
            record: dict[str, Any] = {
                "agent": "naive_llm",
                "round": round_index,
                "started_at": _utc_now(),
                "provider": getattr(client, "provider", config.llm.provider),
                "model": getattr(client, "model", config.llm.model),
                "system": system_prompt,
                "user": user_prompt,
            }
            try:
                response = client.chat_json(
                    system=system_prompt,
                    user=user_prompt,
                    response_schema=NAIVE_SEED_SCHEMA,
                    schema_name="protolens_naive_llm_seeds",
                )
                usage = _extract_usage(response.raw)
                for k in total_usage:
                    total_usage[k] += usage[k]
                record["response"] = {
                    "text": response.text,
                    "provider": response.provider,
                    "model": response.model,
                    "raw": response.raw,
                }
                record["usage"] = usage
                parsed = load_json_object(response.text)
                candidates = parsed.get("seed_candidates", []) if isinstance(parsed, dict) else []
                added = 0
                for item in candidates:
                    if not isinstance(item, dict) or not isinstance(item.get("messages"), list):
                        continue
                    cleaned = [
                        m
                        for raw_msg in item["messages"]
                        for m in [client_seed_message(str(raw_msg), config.protocol)]
                        if m
                    ]
                    if not cleaned:
                        continue
                    key = tuple(cleaned)
                    if key in seen_sequences:
                        continue
                    seen_sequences.add(key)
                    idx = len(intents) + 1
                    intents.append(
                        SeedIntent(
                            seed_id=stable_id("naive", config.protocol, f"{idx:03d}"),
                            conflict_id="naive_llm_baseline",
                            family_id="naive_llm",
                            variant="naive_llm_direct",
                            objective=str(item.get("rationale", "naive direct seed")).strip() or "naive direct seed",
                            states=[],
                            messages=cleaned,
                            mutation_points=[max(0, len(cleaned) - 1)],
                            required_guards=[],
                            expected_feedback=[],
                            priority=100,
                            reachable=True,
                            reason=f"naive_llm_round_{round_index}",
                        )
                    )
                    added += 1
                    if len(intents) >= target_seeds:
                        break
                record["accepted_candidates"] = added
            except Exception as exc:
                record["error"] = {"type": type(exc).__name__, "message": str(exc)}
            conversations.append(record)

    config.run_dir.mkdir(parents=True, exist_ok=True)
    findings_dir = config.run_dir / "findings"
    findings_dir.mkdir(parents=True, exist_ok=True)
    llm_log = findings_dir / "naive_llm.llm.jsonl"
    with llm_log.open("w", encoding="utf-8") as handle:
        for conv in conversations:
            handle.write(json.dumps(conv, ensure_ascii=False, sort_keys=True) + "\n")

    seed_manifest = encoder.write_seed_intents(
        intents,
        corpus_dir,
        config.protocol,
        managed_manifest=config.run_dir / "aflnet_corpus_manifest.json",
        seed_manifest_path=config.run_dir / "seed_manifest.json",
    )
    summary = {
        "format": "protolens.naive_llm_manifest.v1",
        "generated_at": _utc_now(),
        "protocol": config.protocol,
        "target_name": config.target_name,
        "corpus_dir": str(corpus_dir.resolve()),
        "target_seed_budget": target_seeds,
        "max_calls": max_calls,
        "llm_calls": calls_made,
        "usage": total_usage,
        "intent_count": len(intents),
        "written_seed_count": seed_manifest.get("seed_count", 0),
        "deduplicated_count": seed_manifest.get("deduplicated_count", 0),
        "llm_log": str(llm_log),
    }
    (config.run_dir / "naive_llm_manifest.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return summary


def main(argv: list[str] | None = None) -> int:
    parser = ArgumentParser(description="Generate V1 Naive-LLM baseline seeds for AFLNet.")
    parser.add_argument("--config", required=True, help="Path to ProtoLens config JSON")
    parser.add_argument("--corpus-dir", help="Override target corpus directory (defaults to aflnet.cmd -i)")
    parser.add_argument("--target-seeds", type=int, default=24, help="Maximum distinct seed sequences to generate")
    parser.add_argument(
        "--match-full-manifest",
        help="Optional path to Full run's seed_manifest.json to match its physical seed count",
    )
    parser.add_argument("--max-calls", type=int, default=3, help="Maximum LLM generation rounds")
    parser.add_argument("--max-source-chars", type=int, default=24000, help="Source excerpt budget in characters")
    args = parser.parse_args(argv)

    config = ProtoLensConfig.load(args.config)
    target_seeds = args.target_seeds
    if args.match_full_manifest:
        manifest_path = Path(args.match_full_manifest).expanduser().resolve()
        if manifest_path.is_file():
            data = json.loads(manifest_path.read_text(encoding="utf-8"))
            count = int(data.get("seed_count", 0) or 0)
            if count > 0:
                target_seeds = count

    if args.corpus_dir:
        corpus_dir = Path(args.corpus_dir).expanduser().resolve()
    else:
        cmd = config.aflnet.cmd
        corpus_dir = config.run_dir / "corpus"
        if "-i" in cmd:
            idx = cmd.index("-i")
            if idx + 1 < len(cmd):
                corpus_dir = Path(cmd[idx + 1]).expanduser().resolve()

    summary = generate_naive_seeds(
        config,
        corpus_dir,
        target_seeds=target_seeds,
        max_calls=args.max_calls,
        max_source_chars=args.max_source_chars,
    )
    print(json.dumps(summary, ensure_ascii=False, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
