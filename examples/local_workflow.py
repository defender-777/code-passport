#!/usr/bin/env python3
"""End-to-end local Code Passport workflow.

Creates a temporary Ed25519 keypair, analyzes sample code, builds an in-toto
Statement v1, signs a DSSE envelope, verifies it, detects tampering, and
optionally publishes to Rekor when --rekor is passed.

Run from the repository root:
    python examples/local_workflow.py
    python examples/local_workflow.py --rekor
"""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from agent import passport_service as service  # noqa: E402
from agent.config import Settings  # noqa: E402
from crypto.hashing import detect_modification  # noqa: E402

SAMPLE_CODE = '''import hashlib


def fingerprint(data: bytes) -> str:
    """Return a SHA-256 hex digest."""
    return hashlib.sha256(data).hexdigest()


def run_command(cmd: str) -> None:
    import os
    os.system(cmd)
'''


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--rekor",
        action="store_true",
        help="Also submit the signed envelope to Rekor (fails gracefully if unavailable).",
    )
    args = parser.parse_args()

    with tempfile.TemporaryDirectory() as tmp:
        settings = Settings(
            private_key_path=str(Path(tmp) / "keys" / "private_key.pem"),
            public_key_path=str(Path(tmp) / "keys" / "public_key.pem"),
            auto_generate_keys=True,
        )

        officer_result = service.analyze_code(
            SAMPLE_CODE,
            artifact_metadata={"name": "sender.py", "language": "python"},
            authorship_scenario="AI_ASSISTED",
            model_metadata={
                "model": "openai/gpt-4o-mini",
                "provider": "openai",
                "temperature": 0.2,
            },
            generation_events=[
                {"event": "code_generation", "model": "openai/gpt-4o-mini"}
            ],
            settings=settings,
        )
        print("=== 1. Provenance analysis ===")
        print(json.dumps({
            "risk": officer_result["risk"]["level"],
            "approval_required": officer_result["approval"]["required"],
            "approval_reason": officer_result["approval"]["reason"],
            "findings": [f["rule_id"] for f in officer_result["risk"]["findings"]],
        }, indent=2))

        attestation = service.create_attestation(
            SAMPLE_CODE,
            artifact_name="sender.py",
            authorship_scenario="AI_ASSISTED",
            human_author="Gagan R",
            artifact_metadata={"language": "python"},
            model_metadata={"model": "openai/gpt-4o-mini", "provider": "openai"},
            prompt="Write a file fingerprint helper",
            generation_events=[{"event": "code_generation", "model": "openai/gpt-4o-mini"}],
            settings=settings,
        )
        print("\n=== 2. Signed DSSE envelope ===")
        print(json.dumps(attestation["envelope"], indent=2)[:600] + "...")

        verified = service.verify_attestation(attestation["envelope"], settings=settings)
        print("\n=== 3. Local verification ===")
        print(json.dumps({
            "valid": verified["valid"],
            "artifact_name": verified.get("artifact_name"),
            "content_hash": verified.get("content_hash"),
            "key_id": verified.get("key_id"),
        }, indent=2))

        content_hash = attestation["statement"]["subject"][0]["digest"]["sha256"]
        tamper = detect_modification(
            SAMPLE_CODE, SAMPLE_CODE.replace("os.system(cmd)", "pass"), content_hash
        )
        print("\n=== 4. Tamper detection ===")
        print(json.dumps(tamper, indent=2))

        if args.rekor:
            print("\n=== 5. Rekor publication ===")
            publish = service.publish_to_rekor(
                attestation["envelope"],
                public_key_pem=attestation["public_key_pem"],
                settings=settings,
            )
            print(json.dumps({k: v for k, v in publish.items() if k != "raw"}, indent=2))
            if publish.get("ok"):
                record = service.verify_rekor_entry(
                    publish["uuid"],
                    attestation["envelope"],
                    public_key_pem=attestation["public_key_pem"],
                    settings=settings,
                )
                print("\n=== 6. Rekor record verification ===")
                print(json.dumps({
                    k: record.get(k)
                    for k in ("ok", "verified", "signature_valid", "hash_match", "log_index", "integrated_time")
                }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
