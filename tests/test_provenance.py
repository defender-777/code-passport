"""AI Provenance Officer and risk analyzer tests."""

import json

import pytest

from agent.provenance import ApprovalPolicy, ProvenanceOfficer, analyze_code

SAFE_CODE = '''def add(a: int, b: int) -> int:
    """Return the sum of two integers."""
    return a + b
'''

RISKY_CODE = """import os

API_KEY = "sk-live-1234567890abcdef"
def run(cmd):
    eval(cmd)
    os.system(cmd)
    return API_KEY
"""


def test_safe_code_is_low_risk_and_json_compatible():
    result = analyze_code(
        SAFE_CODE,
        authorship_scenario="HUMAN_ONLY",
        artifact_metadata={"name": "math.py"},
    )
    assert result["ok"] is True
    assert result["risk"]["level"] == "LOW"
    assert result["risk"]["findings"] == []
    assert result["authorship"]["scenario"] == "HUMAN_ONLY"
    assert result["authorship"]["declared"] is True
    assert result["approval"]["required"] is False
    json.dumps(result)


def test_risky_code_is_high_risk_with_explanations_and_redaction():
    result = analyze_code(
        RISKY_CODE,
        authorship_scenario="AI_ASSISTED",
        artifact_metadata={"name": "risky.py"},
    )
    assert result["risk"]["level"] == "HIGH"
    rule_ids = {f["rule_id"] for f in result["risk"]["findings"]}
    assert "CP001" in rule_ids and "CP002" in rule_ids and "CP003" in rule_ids
    secret_finding = next(
        f for f in result["risk"]["findings"] if f["rule_id"] == "CP001"
    )
    assert "sk-live" not in secret_finding["snippet"]
    assert all(
        f["explanation"] and f["recommendation"] for f in result["risk"]["findings"]
    )
    assert result["risk"]["findings"][0]["line"] >= 1


def test_approval_policy_by_scenario():
    low = analyze_code(SAFE_CODE, authorship_scenario="AI_ASSISTED")
    assert low["approval"]["required"] is False

    high_human = analyze_code(RISKY_CODE, authorship_scenario="HUMAN_ONLY")
    assert high_human["approval"]["required"] is False

    high_assisted = analyze_code(RISKY_CODE, authorship_scenario="AI_ASSISTED")
    assert high_assisted["approval"]["required"] is True
    assert high_assisted["approval"]["status"] == "PENDING_HUMAN_APPROVAL"

    low_auto = analyze_code(SAFE_CODE, authorship_scenario="AI_AUTONOMOUS")
    assert low_auto["approval"]["required"] is True

    permissive = analyze_code(
        SAFE_CODE, authorship_scenario="AI_ASSISTED", policy="permissive"
    )
    assert permissive["approval"]["required"] is False


def test_custom_policy_and_invalid_scenario():
    policy = ApprovalPolicy.from_dict({"AI_ASSISTED": "HIGH"})
    officer = ProvenanceOfficer(policy=policy)
    result = officer.analyze_code(
        "import hashlib\nhashlib.md5(b'x')\n", authorship_scenario="AI_ASSISTED"
    )
    assert result["risk"]["level"] == "MEDIUM"
    assert result["approval"]["required"] is False
    with pytest.raises(ValueError):
        analyze_code(SAFE_CODE, authorship_scenario="UNKNOWN")


def test_authorship_comes_from_declaration_not_llm():
    class FakeClient:
        def is_configured(self):
            return True

        def chat(self, *args, **kwargs):
            return {
                "content": '{"findings": [{"severity": "MEDIUM", "title": "Use of assert", "explanation": "Asserts can be stripped", "recommendation": "Use explicit checks", "line": 1}], "summary": "one issue"}',
                "model": "fake/model",
                "usage": {"total_tokens": 10},
            }

    officer = ProvenanceOfficer(openrouter=FakeClient())
    result = officer.analyze_code(
        "assert True\n",
        authorship_scenario="AI_ASSISTED",
        model_metadata={"model": "openai/gpt-4o-mini", "prompt_hash": "c" * 64},
        use_llm=True,
    )
    assert "llm_review" in result["risk"]["analysis_methods"]
    assert result["risk"]["level"] == "MEDIUM"
    assert result["authorship"]["scenario"] == "AI_ASSISTED"
    assert (
        result["authorship"]["basis"]
        == "declared_scenario_and_recorded_generation_events"
    )
    assert "not inferred from code style" in result["authorship"]["note"]
    assert result["model_metadata"]["model"] == "openai/gpt-4o-mini"
    assert result["model_metadata"]["promptHash"] == "c" * 64


def test_inconclusive_origin_is_medium_risk_and_always_requires_review():
    result = analyze_code(SAFE_CODE, authorship_scenario="INCONCLUSIVE")
    assert result["authorship"]["scenario"] == "INCONCLUSIVE"
    assert result["authorship"]["declared"] is False
    assert result["authorship"]["basis"] == "no_server_verified_origin_evidence"
    assert result["authorship"]["human_author"] is None
    assert result["model_metadata"]["used"] is None
    assert result["risk"]["level"] == "MEDIUM"
    assert result["approval"]["required"] is True
    assert result["approval"]["status"] == "PENDING_HUMAN_APPROVAL"


def test_llm_review_error_does_not_crash():
    from agent.openrouter import OpenRouterError

    class FailingClient:
        def is_configured(self):
            return True

        def chat(self, *args, **kwargs):
            raise OpenRouterError("network down")

    result = ProvenanceOfficer(openrouter=FailingClient()).analyze_code(
        SAFE_CODE, use_llm=True
    )
    assert result["risk"]["llm_review"]["used"] is False
    assert "network down" in result["risk"]["llm_review"]["error"]
    assert result["risk"]["level"] == "LOW"
