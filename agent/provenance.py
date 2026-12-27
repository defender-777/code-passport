"""AI Provenance Officer.

Combines declared authorship scenario, generation metadata, static risk
analysis and policy evaluation into a structured JSON result.

Authorship is NEVER inferred from coding style: trusted scenarios are recorded
with their evidence, while INCONCLUSIVE means no trusted origin evidence exists.
The optional LLM review only contributes additional security findings.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from .config import Settings, get_settings
from .openrouter import OpenRouterClient, OpenRouterError
from .risk_analyzer import analyze_source_code

RISK_LEVELS = ("LOW", "MEDIUM", "HIGH")
AUTHORSHIP_NOTE = (
    "Authorship is established from the declared authorship scenario and "
    "recorded generation events, not inferred from code style."
)


class AuthorshipScenario(str, Enum):
    HUMAN_ONLY = "HUMAN_ONLY"
    AI_ASSISTED = "AI_ASSISTED"
    AI_AUTONOMOUS = "AI_AUTONOMOUS"
    INCONCLUSIVE = "INCONCLUSIVE"


# Default approval policy. Each entry maps scenario -> minimum risk level
# that triggers human approval, or "NEVER" / "ALWAYS".
APPROVAL_POLICIES: dict[str, dict[str, str]] = {
    "default": {
        "HUMAN_ONLY": "NEVER",
        "AI_ASSISTED": "MEDIUM",
        "AI_AUTONOMOUS": "ALWAYS",
        "INCONCLUSIVE": "ALWAYS",
    },
    "strict": {
        "HUMAN_ONLY": "NEVER",
        "AI_ASSISTED": "LOW",
        "AI_AUTONOMOUS": "ALWAYS",
        "INCONCLUSIVE": "ALWAYS",
    },
    "permissive": {
        "HUMAN_ONLY": "NEVER",
        "AI_ASSISTED": "HIGH",
        "AI_AUTONOMOUS": "HIGH",
        "INCONCLUSIVE": "ALWAYS",
    },
}


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass
class ApprovalPolicy:
    """Decides whether human approval is required for a scenario/risk pair."""

    thresholds: dict[str, str]
    name: str = "custom"

    @classmethod
    def default(cls, name: str = "default") -> "ApprovalPolicy":
        if name not in APPROVAL_POLICIES:
            raise ValueError(
                f"Unknown policy '{name}'. Available: {', '.join(APPROVAL_POLICIES)}"
            )
        return cls(thresholds=dict(APPROVAL_POLICIES[name]), name=name)

    @classmethod
    def from_dict(
        cls, data: dict[str, Any] | None, name: str = "custom"
    ) -> "ApprovalPolicy":
        if not data:
            return cls.default()
        thresholds = dict(APPROVAL_POLICIES["default"])
        thresholds.update({str(k): str(v).upper() for k, v in data.items()})
        return cls(thresholds=thresholds, name=name)

    def requires_approval(self, scenario: str, risk_level: str) -> tuple[bool, str]:
        rule = self.thresholds.get(scenario, "ALWAYS")
        if rule == "NEVER":
            return (
                False,
                f"Policy '{self.name}': {scenario} does not require human approval.",
            )
        if rule == "ALWAYS":
            return (
                True,
                f"Policy '{self.name}': {scenario} always requires human approval.",
            )
        order = {level: index for index, level in enumerate(RISK_LEVELS)}
        if risk_level not in order or rule not in order:
            return (
                True,
                f"Policy '{self.name}': unrecognized rule, requiring approval to be safe.",
            )
        if order[risk_level] >= order[rule]:
            return (
                True,
                f"Policy '{self.name}': {scenario} with risk {risk_level} meets or exceeds "
                f"the approval threshold ({rule}).",
            )
        return (
            False,
            f"Policy '{self.name}': {scenario} with risk {risk_level} is below the "
            f"approval threshold ({rule}).",
        )

    def to_dict(self) -> dict[str, Any]:
        return {"name": self.name, "thresholds": dict(self.thresholds)}


def normalize_model_metadata(metadata: dict[str, Any] | None) -> dict[str, Any]:
    """Normalize AI model/generation metadata into a predictable shape."""
    raw = dict(metadata or {})
    model = (
        raw.get("model")
        or raw.get("model_id")
        or raw.get("model_name")
        or raw.get("openrouter_model")
    )
    provider = raw.get("provider")
    if not provider and isinstance(model, str) and "/" in model:
        provider = model.split("/", 1)[0]
    usage = raw.get("usage") if isinstance(raw.get("usage"), dict) else None
    trusted = (
        bool(raw.get("server_generated"))
        or raw.get("attribution_type") == "provider_reported"
    )
    normalized: dict[str, Any] = {
        "used": bool(model) or raw.get("ai_used", False),
        "model": model,
        "provider": provider,
        "promptHash": raw.get("prompt_hash") or raw.get("promptHash"),
        "requestedModel": raw.get("requested_model") or raw.get("requestedModel"),
        "generationId": raw.get("generation_id") or raw.get("generationId"),
        "providerResponseId": raw.get("provider_response_id")
        or raw.get("providerResponseId"),
        "temperature": raw.get("temperature"),
        "generationTimestamp": raw.get("generation_timestamp")
        or raw.get("timestamp")
        or raw.get("generated_at"),
        "usage": usage,
        "attributionType": (
            "provider_reported" if trusted else raw.get("attribution_type")
        ),
        "raw": raw,
    }
    return normalized


class ProvenanceOfficer:
    """AI-powered provenance analysis with policy-based approval decisions."""

    def __init__(
        self,
        *,
        openrouter: OpenRouterClient | None = None,
        policy: ApprovalPolicy | dict[str, Any] | str | None = None,
        settings: Settings | None = None,
    ) -> None:
        self.settings = settings or get_settings()
        self.openrouter = openrouter
        if isinstance(policy, ApprovalPolicy):
            self.policy = policy
        elif isinstance(policy, str):
            self.policy = ApprovalPolicy.default(policy)
        elif isinstance(policy, dict):
            self.policy = ApprovalPolicy.from_dict(policy)
        else:
            self.policy = ApprovalPolicy.default()

    def _llm_review(
        self, code: str, filename: str | None
    ) -> tuple[dict[str, Any] | None, str | None]:
        """Optional LLM security review. Only adds findings; never judges authorship."""
        client = self.openrouter
        if client is None:
            client = OpenRouterClient(
                api_key=self.settings.openrouter_api_key,
                model=self.settings.openrouter_model,
                base_url=self.settings.openrouter_base_url,
                timeout=self.settings.openrouter_timeout,
            )
        if not client.is_configured():
            return None, "OpenRouter API key not configured; LLM review skipped."
        prompt = (
            "Review the following source code for security vulnerabilities. "
            "Respond with strict JSON only: an object with keys "
            '"findings" (array of objects with severity in LOW|MEDIUM|HIGH, '
            'title, explanation, recommendation, line) and "summary". '
            "Do not attempt to infer whether the code was written by a human or AI.\n\n"
            f"Filename: {filename or 'unknown'}\n```\n{code[:20000]}\n```"
        )
        try:
            result = client.chat(
                [
                    {
                        "role": "system",
                        "content": "You are a security reviewer. Output JSON only.",
                    },
                    {"role": "user", "content": prompt},
                ],
                temperature=0.0,
                max_tokens=1200,
            )
        except OpenRouterError as exc:
            return None, f"LLM review failed: {exc.message}"

        text = result.get("content", "").strip()
        text = re.sub(r"^```[a-zA-Z0-9_+-]*\s*\n?", "", text)
        text = re.sub(r"\n?```\s*$", "", text)
        match = re.search(r"\{.*\}", text, re.DOTALL)
        if not match:
            return None, "LLM review returned no parseable JSON."
        try:
            parsed = json.loads(match.group(0))
        except json.JSONDecodeError as exc:
            return None, f"LLM review JSON parse error: {exc}"
        raw_findings = parsed.get("findings") or []
        clean: list[dict[str, Any]] = []
        if isinstance(raw_findings, list):
            for item in raw_findings:
                if not isinstance(item, dict):
                    continue
                severity = str(item.get("severity", "MEDIUM")).upper()
                if severity not in RISK_LEVELS:
                    severity = "MEDIUM"
                clean.append(
                    {
                        "rule_id": "LLM",
                        "category": "llm_review",
                        "severity": severity,
                        "title": str(item.get("title", "LLM-reported issue"))[:200],
                        "line": item.get("line"),
                        "explanation": str(item.get("explanation", ""))[:1000],
                        "recommendation": str(item.get("recommendation", ""))[:1000],
                        "snippet": None,
                    }
                )
        return (
            {"findings": clean, "summary": str(parsed.get("summary", ""))[:500]},
            None,
        )

    def analyze_code(
        self,
        code: str,
        *,
        artifact_metadata: dict[str, Any] | None = None,
        authorship_scenario: str | AuthorshipScenario = "HUMAN_ONLY",
        model_metadata: dict[str, Any] | None = None,
        generation_events: list[dict[str, Any]] | None = None,
        filename: str | None = None,
        use_llm: bool = False,
    ) -> dict[str, Any]:
        """Produce the full provenance-officer JSON result."""
        if not isinstance(code, str):
            raise ValueError("code must be a string")
        scenario = (
            authorship_scenario.value
            if isinstance(authorship_scenario, AuthorshipScenario)
            else str(authorship_scenario).upper()
        )
        if scenario not in {s.value for s in AuthorshipScenario}:
            raise ValueError("Unsupported authorship scenario")
        if not artifact_metadata or not artifact_metadata.get("name"):
            filename = filename or (artifact_metadata or {}).get("filename")

        static = analyze_source_code(code, filename=filename)
        findings = list(static["findings"])
        methods = ["static_heuristic"]
        llm_meta: dict[str, Any] = {"used": False}
        if use_llm:
            llm_result, error = self._llm_review(code, filename)
            if llm_result is not None:
                methods.append("llm_review")
                llm_meta = {
                    "used": True,
                    "findings_count": len(llm_result["findings"]),
                    "summary": llm_result["summary"],
                }
                findings.extend(llm_result["findings"])
            else:
                llm_meta = {"used": False, "error": error}

        # Recompute risk level from merged findings.
        from .risk_analyzer import SEVERITY_WEIGHTS

        score = sum(SEVERITY_WEIGHTS.get(f["severity"], 0) for f in findings)
        severities = {f["severity"] for f in findings}
        if "HIGH" in severities or score >= 60:
            level = "HIGH"
        elif "MEDIUM" in severities or score >= 15:
            level = "MEDIUM"
        else:
            level = "LOW"
        if scenario == AuthorshipScenario.INCONCLUSIVE.value and level == "LOW":
            level = "MEDIUM"

        normalized_model = normalize_model_metadata(model_metadata)
        # INCONCLUSIVE clears client-declared model claims, but server-owned
        # generation metadata (loaded from the trusted GenerationRecord by
        # the backend, never from client input) is preserved. Recording the
        # provider-reported model is generation provenance, not an authorship
        # claim: authorship stays INCONCLUSIVE either way.
        trusted_server_generation = normalized_model.get("attributionType") == (
            "provider_reported"
        )
        if (
            scenario == AuthorshipScenario.INCONCLUSIVE.value
            and not trusted_server_generation
        ):
            normalized_model["used"] = None
            normalized_model["model"] = None
            normalized_model["provider"] = None
            normalized_model["raw"] = {}
        elif trusted_server_generation:
            # Signed statements must not embed the caller-supplied raw dict;
            # the normalized, explicit fields above are the trusted record.
            normalized_model["raw"] = {}
        approval_required, approval_reason = self.policy.requires_approval(
            scenario, level
        )
        now = utc_now_iso()
        return {
            "ok": True,
            "timestamp": now,
            "artifact": {
                "name": (artifact_metadata or {}).get("name")
                or filename
                or "unnamed-artifact",
                "metadata": artifact_metadata or {},
                "filename": filename,
            },
            "authorship": {
                "scenario": scenario,
                "declared": scenario != AuthorshipScenario.INCONCLUSIVE.value,
                "basis": (
                    "no_server_verified_origin_evidence"
                    if scenario == AuthorshipScenario.INCONCLUSIVE.value
                    else "declared_scenario_and_recorded_generation_events"
                ),
                "note": (
                    "Authorship is inconclusive because no server-verified origin "
                    "evidence was available; it is not inferred from code style."
                    if scenario == AuthorshipScenario.INCONCLUSIVE.value
                    else AUTHORSHIP_NOTE
                ),
                "human_author": (
                    None
                    if scenario == AuthorshipScenario.INCONCLUSIVE.value
                    else (artifact_metadata or {}).get("human_author")
                ),
                "generation_events": generation_events or [],
            },
            "model_metadata": normalized_model,
            "risk": {
                "level": level,
                "score": score,
                "summary": static["summary"]
                if not findings
                else f"Detected {len(findings)} finding(s). Overall risk is {level}.",
                "findings": findings,
                "analysis_methods": methods,
                "llm_review": llm_meta,
                "rules_checked": static["rules_checked"],
            },
            "approval": {
                "required": approval_required,
                "status": "PENDING_HUMAN_APPROVAL"
                if approval_required
                else "NOT_REQUIRED",
                "reason": approval_reason,
                "policy": self.policy.to_dict(),
                "approved": False if approval_required else None,
                "approver": None,
                "approved_at": None,
            },
        }


def analyze_code(
    code: str,
    *,
    artifact_metadata: dict[str, Any] | None = None,
    authorship_scenario: str = "HUMAN_ONLY",
    model_metadata: dict[str, Any] | None = None,
    generation_events: list[dict[str, Any]] | None = None,
    filename: str | None = None,
    use_llm: bool = False,
    policy: str | dict[str, Any] | None = None,
    openrouter: OpenRouterClient | None = None,
) -> dict[str, Any]:
    """Convenience function wrapping ProvenanceOfficer.analyze_code."""
    officer = ProvenanceOfficer(openrouter=openrouter, policy=policy)
    return officer.analyze_code(
        code,
        artifact_metadata=artifact_metadata,
        authorship_scenario=authorship_scenario,
        model_metadata=model_metadata,
        generation_events=generation_events,
        filename=filename,
        use_llm=use_llm,
    )
