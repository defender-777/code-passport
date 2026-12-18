"""Evidence-first attribution for submitted source code.

Source style is not reliable proof of authorship. Until a trusted generation
receipt or repository/IDE attestation is verified server-side, attribution is
intentionally inconclusive rather than guessed.
"""

from __future__ import annotations

import hashlib
from typing import Any


def analyze_provenance(
    source_code: str, evidence: list[dict[str, Any]] | None = None
) -> dict[str, Any]:
    if not source_code.strip():
        raise ValueError("source_code must not be blank")
    # Client-provided evidence is metadata only; never trust a client-supplied
    # "verified" flag as proof. Trusted verifiers must be wired before a
    # generation event can change the attribution.
    supplied = evidence or []
    return {
        "attribution": "inconclusive",
        "confidence": 0.0,
        "basis": "no_server_verified_origin_evidence",
        "content_hash": hashlib.sha256(source_code.encode("utf-8")).hexdigest(),
        "evidence": [
            {
                "kind": str(item.get("kind", "untrusted"))[:80],
                "status": "unverified",
                "note": "Client-supplied evidence is not accepted as proof.",
            }
            for item in supplied[:50]
        ],
        "limitations": [
            "Authorship cannot be reliably established from source-code style alone.",
            "A trusted IDE or AI-provider generation receipt is required for positive AI attribution.",
            "A repository commit proves repository history, not necessarily the identity of the original author.",
        ],
        "next_evidence_required": [
            "Server-verified signed AI generation receipt bound to this exact content hash",
            "Or trusted IDE/repository provenance event with verifiable identity and timestamps",
        ],
    }
