from __future__ import annotations

from protolens.agents.base_agent import AgentContext, BaseAgent
from protolens.fsm.fsm_model import Evidence, ReasoningFinding


class SingleReasoningAgent(BaseAgent):
    """Unified single-agent baseline for offline ASR vs. single-agent ablations."""

    name = "single_agent"
    role = "attacker"

    def analyze(self, context: AgentContext) -> list[ReasoningFinding]:
        if self.should_use_llm():
            findings = self.analyze_with_llm(
                context,
                system_prompt=(
                    "You are a unified protocol security analyst. In a single pass, evaluate "
                    "adversarial exploitability, existing implementation guards/protections, and "
                    "cross-layer session or transport interactions. Filter out claims clearly "
                    "blocked by verified guards and return only high-value, concrete, testable "
                    "protocol fuzzing hypotheses as valid JSON matching the requested schema."
                ),
                task_prompt=(
                    "Jointly inspect the FSM, divergences, and code evidence. Weigh both attack "
                    "opportunities (guard bypass, out-of-order commands, stale sessions, parser "
                    "recovery, cross-layer state desynchronization) and defensive checks in one "
                    "analysis, then emit prioritized, testable findings grounded in specific states "
                    "or transitions."
                ),
            )
            if findings or not self.last_llm_failed():
                return findings
        findings: list[ReasoningFinding] = []
        for divergence in context.divergences:
            if divergence.kind not in {"extra_transition", "guard_mismatch", "state_mismatch", "action_mismatch"}:
                continue
            element = divergence.impl_element or divergence.spec_element or context.fsm.initial_state
            state = element.split("--", 1)[0].strip() if "--" in element else (element.strip() or "START")
            confidence = 0.85 if divergence.severity == "P0" else 0.72
            findings.append(
                ReasoningFinding(
                    agent="attacker",
                    state=state,
                    transition=divergence.impl_element or divergence.spec_element,
                    claim=(
                        f"Unified analysis flagged {divergence.kind} as a testable security hypothesis "
                        "requiring empirical fuzzing around the boundary."
                    ),
                    confidence=confidence,
                    preconditions=["Reach the target source state"],
                    suggested_tests=["Send valid prefix followed by boundary trigger and malformed guard fields."],
                    evidence=list(divergence.evidence),
                )
            )
        if not findings and context.fsm.transitions:
            transition = context.fsm.transitions[0]
            findings.append(
                ReasoningFinding(
                    agent="attacker",
                    state=transition.source,
                    transition=transition.id,
                    claim="No explicit divergence found; prioritize parser recovery and state sequencing probes.",
                    confidence=0.6,
                    preconditions=["Server accepts baseline request"],
                    suggested_tests=["Reorder and duplicate initial protocol transitions."],
                    evidence=[
                        Evidence(
                            "fsm",
                            transition.id,
                            f"{transition.source} --{transition.trigger}-> {transition.target}",
                            0.5,
                        )
                    ],
                )
            )
        return findings
