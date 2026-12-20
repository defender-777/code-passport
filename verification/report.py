"""Structured verification reports for Code Passport bundles.

Every check has one of three statuses: PASS, FAIL or NOT CHECKED. The overall
status is VALID, INVALID or INCOMPLETE. INCOMPLETE means some evidence could not
be checked; it is never presented as fully valid.
"""

from __future__ import annotations

import json
from typing import Any

PASS = "PASS"
FAIL = "FAIL"
NOT_CHECKED = "NOT CHECKED"

VALID = "VALID"
INVALID = "INVALID"
INCOMPLETE = "INCOMPLETE"

CHECK_ORDER: tuple[tuple[str, str], ...] = (
    ("artifact_digest", "Artifact digest"),
    ("dsse_signature", "DSSE signature"),
    ("intoto_statement", "in-toto statement"),
    ("subject_binding", "Subject binding"),
    ("bundle_integrity", "Bundle integrity"),
    ("rekor_inclusion", "Rekor inclusion"),
)

CORE_CHECKS = (
    "artifact_digest",
    "dsse_signature",
    "intoto_statement",
    "subject_binding",
    "bundle_integrity",
)

SIGNATURE_CAVEAT = (
    "A valid DSSE signature proves only that the envelope was signed by the "
    "key whose public key is in the bundle. It does not prove who controls "
    "that key, that the signer is trustworthy, or that the declared provenance "
    "and authorship are true."
)

LIMITATIONS: tuple[str, ...] = (
    SIGNATURE_CAVEAT,
    "Signer identity is reported separately from signature validity; it is "
    "authenticated only when a trusted-signer policy matches the signing key.",
    "Rekor inclusion is marked verified only when the entry-to-attestation "
    "binding, the Merkle inclusion proof and the signed checkpoint (validated "
    "with a configured trusted Rekor key) all pass. Fetching an entry alone is "
    "never treated as proof of inclusion.",
    "Authorship and provenance fields in the in-toto statement are declared by "
    "the signer and are not independently proven by this validator.",
    "The manifest is not separately signed. Its integrity comes from the "
    "manifest self-digest, full file digest verification and cross-checks "
    "against the signed attestation and the artifact bytes.",
    "The validator only reads bundle bytes into memory and never executes "
    "bundle contents.",
)


def make_check(
    status: str,
    label: str,
    *,
    reason: str | None = None,
    details: dict[str, Any] | None = None,
    error_code: str | None = None,
) -> dict[str, Any]:
    """Build a single check result in the report's normalized shape."""
    if status not in (PASS, FAIL, NOT_CHECKED):
        raise ValueError(f"invalid check status: {status!r}")
    check: dict[str, Any] = {"status": status, "label": label}
    if reason:
        check["reason"] = reason
    if error_code:
        check["error_code"] = error_code
    if details is not None:
        check["details"] = details
    return check


def pass_check(
    label: str,
    *,
    reason: str | None = None,
    details: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return make_check(PASS, label, reason=reason, details=details)


def fail_check(
    label: str,
    reason: str,
    *,
    error_code: str | None = None,
    details: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return make_check(
        FAIL, label, reason=reason, details=details, error_code=error_code
    )


def not_checked_check(
    label: str,
    reason: str,
    *,
    error_code: str | None = None,
    details: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return make_check(
        NOT_CHECKED, label, reason=reason, details=details, error_code=error_code
    )


def build_report(
    *,
    mode: str,
    checks: dict[str, dict[str, Any]],
    trust: dict[str, Any] | None = None,
    bundle: dict[str, Any] | None = None,
    errors: list[dict[str, Any]] | None = None,
    warnings: list[str] | None = None,
) -> dict[str, Any]:
    """Assemble the final report and compute VALID / INVALID / INCOMPLETE."""
    ordered_checks: dict[str, dict[str, Any]] = {}
    for check_id, label in CHECK_ORDER:
        check = checks.get(check_id)
        if check is None:
            check = not_checked_check(label, "check did not run")
        else:
            check = dict(check)
            check["label"] = label
        ordered_checks[check_id] = check

    trust_result = dict(
        trust
        or {
            "status": NOT_CHECKED,
            "reason": "no trusted-signer policy configured",
            "trusted": None,
        }
    )
    trust_result.setdefault("status", NOT_CHECKED)

    failed = []
    not_checked = []
    for check_id, check in ordered_checks.items():
        if check["status"] == FAIL:
            failed.append(check_id)
        elif check["status"] == NOT_CHECKED:
            not_checked.append(check_id)

    trust_failed = trust_result.get("status") == FAIL
    trust_unchecked = trust_result.get("status") == NOT_CHECKED
    trust_required = bool(
        trust_result.get("required") or trust_result.get("blocking_on_unchecked")
    )

    if failed or trust_failed:
        status = INVALID
    else:
        incomplete = False
        if any(check_id in not_checked for check_id in CORE_CHECKS):
            incomplete = True
        rekor = ordered_checks["rekor_inclusion"]
        if rekor["status"] == NOT_CHECKED:
            rekor_details = rekor.get("details") or {}
            if mode == "online":
                incomplete = True
            elif rekor_details.get("evidence_present"):
                incomplete = True
        if trust_required and trust_unchecked:
            incomplete = True
        status = INCOMPLETE if incomplete else VALID

    report: dict[str, Any] = {
        "status": status,
        "mode": mode,
        "checks": ordered_checks,
        "trust": trust_result,
        "summary": {
            "passed": sum(1 for c in ordered_checks.values() if c["status"] == PASS),
            "failed": len(failed),
            "not_checked": len(not_checked),
            "tests": [
                {
                    "id": cid,
                    "label": ordered_checks[cid]["label"],
                    "status": ordered_checks[cid]["status"],
                }
                for cid, _ in CHECK_ORDER
            ],
        },
        "signature_note": SIGNATURE_CAVEAT,
        "limitations": list(LIMITATIONS),
    }
    if bundle is not None:
        report["bundle"] = bundle
    if errors:
        report["errors"] = errors
    if warnings:
        report["warnings"] = warnings
    return report


def format_json(report: dict[str, Any]) -> str:
    """Deterministic JSON rendering of a report."""
    return json.dumps(report, sort_keys=True, indent=2, ensure_ascii=False)


def _format_detail(check: dict[str, Any]) -> str:
    parts: list[str] = []
    reason = check.get("reason")
    if reason:
        parts.append(str(reason))
    code = check.get("error_code")
    if code:
        parts.append(f"[{code}]")
    return (" — " + " ".join(parts)) if parts else ""


def format_human(report: dict[str, Any]) -> str:
    """Readable multi-line rendering of a verification report."""
    lines: list[str] = []
    lines.append("CODE PASSPORT VERIFICATION REPORT")
    lines.append(
        f"Status: {report.get('status', 'UNKNOWN')} (mode: {report.get('mode', 'unknown')})"
    )
    bundle = report.get("bundle") or {}
    lines.append(f"Artifact: {bundle.get('artifact_name') or 'unavailable'}")
    lines.append(f"Artifact SHA-256: {bundle.get('artifact_sha256') or 'unavailable'}")
    if bundle.get("passport_id"):
        lines.append(f"Passport ID: {bundle.get('passport_id')}")
    lines.append(f"Signer key id: {bundle.get('signer_key_id') or 'unavailable'}")
    if bundle.get("attestation_type"):
        lines.append(f"Attestation Type: {bundle.get('attestation_type')}")
    lines.append("Checks:")
    checks = report.get("checks") or {}
    for check_id, label in CHECK_ORDER:
        check = checks.get(check_id) or {}
        status = str(check.get("status", NOT_CHECKED))
        lines.append(f"[{status}] {label}{_format_detail(check)}")
    trust = report.get("trust") or {}
    trust_status = str(trust.get("status", NOT_CHECKED))
    trust_line = f"Trust: {trust_status}"
    if trust.get("reason"):
        trust_line += f" — {trust['reason']}"
    lines.append(trust_line)
    errors = report.get("errors") or []
    if errors:
        lines.append("Errors:")
        for err in errors:
            code = err.get("code", "error")
            message = err.get("message", "")
            lines.append(f"  - {code}: {message}")
    lines.append(f"Final Status: {report.get('status', 'UNKNOWN')}")
    lines.append(
        "Note: a valid signature only proves possession of the matching key; "
        "it does not by itself establish trustworthy provenance."
    )
    return "\n".join(lines)
