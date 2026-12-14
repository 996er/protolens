from __future__ import annotations

from collections import defaultdict
from typing import Any

from protolens.fsm.fsm_model import Conflict, PlannedStatePath, ProtocolFSM, SeedIntent, StateTransition, stable_id
from protolens.utils.client_messages import client_seed_message, transition_client_seed_message


class StateAwareTestSynthesizer:
    """Expand shortest FSM paths into auditable seed families."""

    def synthesize(
        self,
        planned_paths: list[PlannedStatePath],
        conflicts: list[Conflict],
        protocol: str,
        fsm: ProtocolFSM | None = None,
        *,
        enable_seed_families: bool = True,
        base_seed_prefixes: list[list[str]] | None = None,
    ) -> list[SeedIntent]:
        conflict_index = {conflict.id: conflict for conflict in conflicts}
        counters: dict[str, int] = defaultdict(int)
        intents: list[SeedIntent] = []
        seen: set[tuple[str, tuple[str, ...]]] = set()
        for path_index, path in enumerate(planned_paths):
            if not path.reachable or not path.messages:
                continue
            conflict = conflict_index.get(path.conflict_id)
            family_id = stable_id("family", path.conflict_id)
            for variant in _variants_for_path(
                path,
                conflict,
                protocol,
                fsm,
                enable_seed_families=enable_seed_families,
            ):
                messages = _clean_messages(variant["messages"], protocol)
                if not messages:
                    continue
                key = (path.conflict_id, tuple(_canonical_message(item) for item in messages))
                if key in seen:
                    continue
                seen.add(key)
                counters[path.conflict_id] += 1
                variant_name = str(variant["variant"])
                seed_id = stable_id("seed", path.conflict_id, f"{counters[path.conflict_id]:03d}", variant_name)
                intents.append(
                    SeedIntent(
                        seed_id=seed_id,
                        conflict_id=path.conflict_id,
                        family_id=family_id,
                        variant=variant_name,
                        objective=str(variant["objective"]),
                        states=list(path.states),
                        messages=messages,
                        mutation_points=list(variant.get("mutation_points", path.mutation_points)),
                        required_guards=list(path.required_guards),
                        expected_feedback=list(variant.get("expected_feedback", [])),
                        priority=_priority(conflict, path, variant_name),
                        reachable=True,
                        reason=str(variant.get("reason", "")),
                        source_path_index=path_index,
                        source_candidate_id=path.candidate_id,
                    )
                )
        if enable_seed_families and base_seed_prefixes:
            intents.extend(
                _synthesize_seed_anchored_intents(
                    planned_paths,
                    conflicts,
                    protocol,
                    base_seed_prefixes,
                    seen=seen,
                )
            )
        return intents


def _variants_for_path(
    path: PlannedStatePath,
    conflict: Conflict | None,
    protocol: str,
    fsm: ProtocolFSM | None = None,
    *,
    enable_seed_families: bool = True,
) -> list[dict[str, Any]]:
    messages = _clean_messages(path.messages, protocol)
    variants: list[dict[str, Any]] = [
        {
            "variant": "baseline_valid_prefix",
            "objective": "Probe the selected candidate sequence; response acceptance does not prove hidden state.",
            "messages": messages,
            "mutation_points": path.mutation_points,
            "expected_feedback": ["queue_match", "ipsm_state_match"],
            "reason": "baseline calibration: " + str(path.calibration.get("status", "candidate")),
        }
    ]
    if not messages or not enable_seed_families:
        return variants

    last_index = _last_mutation_index(path, messages)
    guards = " ".join(path.required_guards + ([conflict.description] if conflict else [])).lower()

    direct = _direct_trigger_messages(path, conflict, messages, protocol, fsm)
    if direct:
        variants.append(
            {
                "variant": "direct_divergent_trigger",
                "objective": "Exercise the disputed transition as early as possible.",
                "messages": direct,
                "mutation_points": [max(0, len(direct) - 1)],
                "expected_feedback": ["new_path_or_rejection_boundary"],
                "reason": "direct transition probe derived from conflict label",
            }
        )

    missing_guard = _missing_guard_messages(messages, guards, protocol, last_index)
    if missing_guard:
        variants.append(
            {
                "variant": "missing_guard_material",
                "objective": "Reach the boundary while omitting guard material expected by the specification.",
                "messages": missing_guard,
                "mutation_points": list(range(max(0, len(missing_guard) - 2), len(missing_guard))),
                "expected_feedback": ["guard_rejection", "unexpected_state_advance"],
                "reason": "remove authentication, session, or transport prerequisites near the guarded edge",
            }
        )

    stale = _stale_guard_messages(messages, guards, protocol, last_index)
    if stale:
        variants.append(
            {
                "variant": "stale_session_value",
                "objective": "Check whether stale or invalid guard-bearing state is accepted.",
                "messages": stale,
                "mutation_points": [last_index],
                "expected_feedback": ["guard_rejection", "unexpected_acceptance"],
                "reason": "substitute stale session/authentication material",
            }
        )

    malformed = _malformed_guard_messages(messages, guards, protocol, last_index)
    if malformed:
        variants.append(
            {
                "variant": "malformed_guard_field",
                "objective": "Stress parser recovery at guard-bearing fields.",
                "messages": malformed,
                "mutation_points": [last_index],
                "expected_feedback": ["parser_error", "state_desynchronization"],
                "reason": "malform the field most likely to guard the transition",
            }
        )

    if len(messages) >= 2:
        variants.append(
            {
                "variant": "wrong_message_order",
                "objective": "Verify that the implementation rejects the target command before prerequisites.",
                "messages": [messages[-1], *messages[:-1]],
                "mutation_points": [0],
                "expected_feedback": ["protocol_error", "unexpected_state_advance"],
                "reason": "move the boundary command before its state-reaching prefix",
            }
        )
        variants.append(
            {
                "variant": "duplicate_boundary_message",
                "objective": "Exercise replay/idempotency behavior around the disputed transition.",
                "messages": messages[: last_index + 1] + [messages[last_index]] + messages[last_index + 1 :],
                "mutation_points": [last_index, last_index + 1],
                "expected_feedback": ["state_reuse", "unexpected_duplicate_acceptance"],
                "reason": "duplicate the boundary message selected by mutation_points",
            }
        )
        variants.append(
            {
                "variant": "recovery_after_error",
                "objective": "Check whether an invalid early command corrupts later valid state recovery.",
                "messages": [messages[-1], *messages],
                "mutation_points": [0, len(messages)],
                "expected_feedback": ["parser_recovery", "state_desynchronization"],
                "reason": "prepend the target command as an error before the valid prefix",
            }
        )
    return variants


def _direct_trigger_messages(
    path: PlannedStatePath,
    conflict: Conflict | None,
    messages: list[str],
    protocol: str,
    fsm: ProtocolFSM | None,
) -> list[str]:
    if not conflict or not conflict.transition:
        return []
    transition = _resolve_transition(fsm, conflict.transition)
    trigger = transition_client_seed_message(transition, protocol) if transition else None
    if trigger is None:
        label_trigger = conflict.transition.split("->", 1)[0].strip()
        if "--" in label_trigger:
            label_trigger = label_trigger.split("--", 1)[1].strip()
        trigger = client_seed_message(label_trigger, protocol)
    if not trigger:
        return []
    if transition and transition.id in path.transition_ids:
        index = path.transition_ids.index(transition.id)
        return messages[:index] + [trigger]
    if trigger in messages:
        return messages[: messages.index(trigger) + 1]
    return messages + [trigger]


def _resolve_transition(fsm: ProtocolFSM | None, transition_id: str) -> StateTransition | None:
    if fsm is None:
        return None
    for transition in fsm.transitions:
        if transition.id == transition_id:
            return transition
    return None


def _missing_guard_messages(messages: list[str], guards: str, protocol: str, last_index: int) -> list[str]:
    proto = protocol.lower()
    if proto == "rtsp":
        mutated = list(messages)
        mutated[last_index] = _append_directive(mutated[last_index], "omit-session")
        if "transport" in guards:
            mutated[last_index] = _append_directive(mutated[last_index], "no-transport")
        return mutated
    if proto == "ftp":
        if any(token in guards for token in ("auth", "login", "user", "password")):
            return [message for message in messages if _method(message) not in {"USER", "PASS"}]
        if any(token in guards for token in ("data", "passive", "active", "transfer", "port", "pasv")):
            return [message for message in messages if _method(message) not in {"PORT", "PASV", "EPRT", "EPSV"}]
    if proto == "smtp":
        return [message for message in messages if _method(message) not in {"EHLO", "MAIL", "RCPT"}]
    if proto in {"daap-http", "http"}:
        mutated = list(messages)
        mutated[last_index] = _append_directive(mutated[last_index], "omit-session")
        return mutated
    if proto == "sip":
        mutated = list(messages)
        mutated[last_index] = _append_directive(mutated[last_index], "omit-via")
        return mutated
    if proto in {"tls", "dtls"}:
        # Probe handshake transition skipping prerequisite ClientHello / ChangeCipherSpec.
        if _method(messages[last_index]) in {"CLIENT_HELLO", "CLIENTHELLO"}:
            return [messages[last_index], "CHANGE_CIPHER_SPEC", "FINISHED"]
        return [message for message in messages if _method(message) not in {"CLIENT_HELLO", "CLIENTHELLO"}] or ["CHANGE_CIPHER_SPEC", "FINISHED"]
    if proto == "ssh":
        # Keep SSH banner but skip KEX / auth prerequisite before target message.
        target_msg = messages[last_index]
        if _method(target_msg) not in {"IDENTIFICATION", "VERSION", "KEXINIT", "SSH_MSG_KEXINIT"}:
            return ["IDENTIFICATION", target_msg]
        return ["IDENTIFICATION", "SSH_MSG_USERAUTH_REQUEST"]
    return []


def _stale_guard_messages(messages: list[str], guards: str, protocol: str, last_index: int) -> list[str]:
    proto = protocol.lower()
    mutated = list(messages)
    if proto == "rtsp" and any(token in guards for token in ("session", "auth", "transport", "valid")):
        mutated[last_index] = _append_directive(mutated[last_index], "stale-session")
        return mutated
    if proto == "ftp" and any(token in guards for token in ("auth", "login", "password", "valid")):
        mutated = [
            _append_directive(message, "bad-argument") if _method(message) in {"PASS", "USER"} else message
            for message in mutated
        ]
        return mutated
    if proto in {"daap-http", "http"}:
        mutated[last_index] = _append_directive(mutated[last_index], "stale-session")
        return mutated
    if proto == "sip":
        mutated[last_index] = _append_directive(mutated[last_index], "stale-session")
        return mutated
    if proto == "dtls":
        mutated[last_index] = _append_directive(mutated[last_index], "epoch=1")
        return mutated
    if proto == "tls":
        mutated[last_index] = _append_directive(mutated[last_index], "version=tls12")
        return mutated
    if proto == "ssh":
        return ["IDENTIFICATION", "SSH_MSG_KEXINIT", "SSH_MSG_NEWKEYS", "SSH_MSG_CHANNEL_OPEN"]
    return []


def _malformed_guard_messages(messages: list[str], guards: str, protocol: str, last_index: int) -> list[str]:
    proto = protocol.lower()
    mutated = list(messages)
    if proto == "rtsp" and any(token in guards for token in ("session", "transport", "valid", "auth")):
        mutated[last_index] = _append_directive(mutated[last_index], "malformed-guard")
        return mutated
    if proto in {"ftp", "smtp", "http", "daap-http", "sip"}:
        mutated[last_index] = _append_directive(mutated[last_index], "malformed")
        return mutated
    if proto == "tls":
        mutated[last_index] = _append_directive(mutated[last_index], "suite=ecdhe")
        return mutated
    if proto == "dtls":
        mutated[last_index] = _append_directive(mutated[last_index], "version=bad")
        return mutated
    if proto == "ssh":
        return ["IDENTIFICATION", "SSH_MSG_KEXINIT", "SSH_MSG_KEXDH_INIT", "SSH_MSG_NEWKEYS", "SSH_MSG_SERVICE_REQUEST"]
    return []


def _synthesize_seed_anchored_intents(
    planned_paths: list[PlannedStatePath],
    conflicts: list[Conflict],
    protocol: str,
    base_seed_prefixes: list[list[str]],
    *,
    seen: set[tuple[str, tuple[str, ...]]],
    max_anchored: int = 12,
) -> list[SeedIntent]:
    """Anchor conflict probes onto verified prefixes extracted from existing benchmark base seeds."""
    proto = protocol.lower()
    if proto not in {"tls", "dtls", "ssh", "sip", "daap-http", "http"}:
        return []

    probe_tails: list[tuple[str, list[str]]] = []
    seen_tails: set[tuple[str, ...]] = set()
    # Collect distinct target commands from reachable planned paths first.
    for path in planned_paths:
        if not path.reachable or not path.messages:
            continue
        cleaned = _clean_messages(path.messages, protocol)
        if not cleaned:
            continue
        tail = (cleaned[-1],)
        if tail not in seen_tails:
            seen_tails.add(tail)
            probe_tails.append((path.conflict_id, [cleaned[-1]]))
            if len(probe_tails) >= 6:
                break

    # Protocol-specific high-value probes when static paths are sparse or collapsed (e.g. TinyDTLS / OpenSSH / OpenSSL).
    default_conflict_id = conflicts[0].id if conflicts else f"seed_anchored_{proto}"
    default_probes: dict[str, list[list[str]]] = {
        "dtls": [
            ["CLIENT_KEY_EXCHANGE", "CHANGE_CIPHER_SPEC", "FINISHED"],
            ["CLIENT_HELLO --suite=ecdhe", "CLIENT_KEY_EXCHANGE"],
            ["CHANGE_CIPHER_SPEC", "FINISHED"],
            ["ALERT --level=2 --description=40"],
        ],
        "tls": [
            ["CLIENT_HELLO --suite=ecdhe", "CLIENT_KEY_EXCHANGE", "CHANGE_CIPHER_SPEC", "FINISHED"],
            ["CLIENT_HELLO --version=tls12 --suite=rsa", "CLIENT_KEY_EXCHANGE", "CHANGE_CIPHER_SPEC"],
            ["CHANGE_CIPHER_SPEC", "FINISHED"],
            ["CLOSE_NOTIFY"],
        ],
        "ssh": [
            ["SSH_MSG_CHANNEL_OPEN", "SSH_MSG_CHANNEL_REQUEST", "SSH_MSG_CHANNEL_DATA", "SSH_MSG_CHANNEL_CLOSE"],
            ["SSH_MSG_USERAUTH_REQUEST --method=none"],
            ["SSH_MSG_SERVICE_REQUEST", "SSH_MSG_USERAUTH_REQUEST", "SSH_MSG_CHANNEL_OPEN"],
            ["SSH_MSG_CHANNEL_EOF", "SSH_MSG_CHANNEL_CLOSE"],
        ],
        "sip": [
            ["INVITE", "ACK", "BYE"],
            ["REGISTER --stale-session", "INVITE"],
            ["OPTIONS", "SUBSCRIBE", "NOTIFY"],
            ["CANCEL", "BYE"],
        ],
        "daap-http": [
            ["GET /api/search?type=tracks&expression=artist+is+%22a%22"],
            ["GET /api/library/playlists"],
            ["PUT /api/player/play"],
            ["POST /api/queue/items/add?uris=library:track:1"],
        ],
    }
    for tail_msgs in default_probes.get(proto, []):
        tail_key = tuple(tail_msgs)
        if tail_key not in seen_tails:
            seen_tails.add(tail_key)
            probe_tails.append((default_conflict_id, tail_msgs))

    anchored: list[SeedIntent] = []
    for base_index, base_msgs in enumerate(base_seed_prefixes[:3]):
        # Use a meaningful prefix of the verified base seed (keeping handshake/auth prefix intact).
        prefix_len = max(1, min(len(base_msgs), len(base_msgs) - 1 if len(base_msgs) > 2 else len(base_msgs)))
        prefix = list(base_msgs[:prefix_len])
        for probe_index, (conflict_id, tail_msgs) in enumerate(probe_tails):
            if len(anchored) >= max_anchored:
                return anchored
            combined = prefix + list(tail_msgs)
            key = (conflict_id, tuple(_canonical_message(item) for item in combined))
            if key in seen:
                continue
            seen.add(key)
            variant = "seed_anchored_conflict_probe" if probe_index < 4 else "seed_anchored_guard_perturbation"
            seed_id = stable_id("seed", conflict_id, f"anc{base_index}_{probe_index:02d}", variant)
            anchored.append(
                SeedIntent(
                    seed_id=seed_id,
                    conflict_id=conflict_id,
                    family_id=stable_id("family", conflict_id),
                    variant=variant,
                    objective="Combine a verified benchmark base-seed prefix with a targeted state/guard probe.",
                    states=[],
                    messages=combined,
                    mutation_points=list(range(len(prefix), len(combined))),
                    required_guards=[],
                    expected_feedback=["queue_match", "new_path_or_rejection_boundary"],
                    priority=240,
                    reachable=True,
                    reason=f"seed-anchored synthesis from base corpus prefix ({len(prefix)} verified message(s))",
                    source_path_index=None,
                    source_candidate_id="",
                )
            )
    return anchored


def _priority(conflict: Conflict | None, path: PlannedStatePath, variant: str) -> int:
    score = {"P0": 220, "P1": 170, "P2": 120}.get(conflict.priority if conflict else "P2", 120)
    score += min(80, 20 * len(path.required_guards))
    score += min(60, 10 * len(path.messages))
    if variant in {"missing_guard_material", "stale_session_value", "malformed_guard_field"}:
        score += 80
    elif variant in {"direct_divergent_trigger", "wrong_message_order"}:
        score += 60
    elif variant in {"duplicate_boundary_message", "recovery_after_error"}:
        score += 35
    return min(500, max(50, score))


def _last_mutation_index(path: PlannedStatePath, messages: list[str]) -> int:
    if not messages:
        return 0
    valid = [item for item in path.mutation_points if 0 <= item < len(messages)]
    return valid[-1] if valid else len(messages) - 1


def _append_directive(message: str, directive: str) -> str:
    return message if f"--{directive}" in message else f"{message} --{directive}"


def _clean_messages(messages: list[str], protocol: str) -> list[str]:
    return [
        normalized
        for message in messages
        for normalized in [client_seed_message(str(message), protocol)]
        if normalized
    ]


def _method(message: str) -> str:
    return message.split()[0].upper() if message.split() else message.upper()


def _canonical_message(message: str) -> str:
    return " ".join(str(message).strip().split()).lower()
