#!/usr/bin/env python3
"""Verify a saved DSSE envelope and check the artifact content hash.

Usage:
    python examples/verify_attestation.py \
        --envelope out/envelope.dsse.json \
        --public-key out/public_key.pem \
        --artifact out/generated_code.py
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from agent import passport_service as service  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--envelope", required=True)
    parser.add_argument("--public-key", required=True)
    parser.add_argument("--artifact", default=None)
    args = parser.parse_args()

    envelope = json.loads(Path(args.envelope).read_text(encoding="utf-8"))
    public_key_pem = Path(args.public_key).read_text(encoding="utf-8")
    result = service.verify_attestation(envelope, public_key_pem=public_key_pem)
    output = {
        "valid": result.get("valid"),
        "error": result.get("error"),
        "artifact_name": result.get("artifact_name"),
        "content_hash": result.get("content_hash"),
        "key_id": result.get("key_id"),
    }
    if args.artifact:
        content = Path(args.artifact).read_text(encoding="utf-8")
        output["artifact_matches_attestation"] = service.verify_hash(
            content, result.get("content_hash", "")
        )["valid"]
    print(json.dumps(output, indent=2))
    return 0 if result.get("valid") and output.get("artifact_matches_attestation", True) else 1


if __name__ == "__main__":
    raise SystemExit(main())
