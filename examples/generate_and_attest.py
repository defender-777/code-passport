#!/usr/bin/env python3
"""Generate code with OpenRouter and produce a signed Code Passport attestation.

Requires OPENROUTER_API_KEY. Optionally saves the code, passport data and DSSE
envelope to an output directory.

Run from the repository root:
    python examples/generate_and_attest.py \
        --prompt "Write a Python function that reverses a string" \
        --language python --scenario AI_AUTONOMOUS --out ./out
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from agent import passport_service as service  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--prompt", required=True)
    parser.add_argument("--language", default="python")
    parser.add_argument("--scenario", default="AI_ASSISTED")
    parser.add_argument("--artifact-name", default="generated_code.py")
    parser.add_argument("--model", default=None)
    parser.add_argument("--out", default=None, help="Directory to write outputs")
    args = parser.parse_args()

    generated = service.generate_code(
        args.prompt,
        language=args.language,
        model=args.model,
    )
    if not generated.get("ok"):
        print(json.dumps(generated, indent=2))
        print(
            "Code generation failed. Set OPENROUTER_API_KEY in your environment or .env file.",
            file=sys.stderr,
        )
        return 1

    code = generated["code"]
    prompt_hash = hashlib.sha256(args.prompt.encode("utf-8")).hexdigest()
    attestation = service.create_attestation(
        code,
        artifact_name=args.artifact_name,
        authorship_scenario=args.scenario,
        model_metadata={
            "model": generated["model"],
            "prompt_hash": prompt_hash,
            "usage": generated.get("usage") or {},
        },
        prompt=args.prompt,
        generation_events=[
            {
                "event": "code_generation",
                "model": generated["model"],
                "prompt_hash": prompt_hash,
                "usage": generated.get("usage") or {},
            }
        ],
    )
    verified = service.verify_attestation(attestation["envelope"])
    summary = {
        "generated": {
            "model": generated["model"],
            "usage": generated.get("usage"),
            "code_length": len(code),
        },
        "risk": attestation["passport_data"]["analysis"]["risk"]["level"],
        "approval_required": attestation["passport_data"]["approval"]["required"],
        "verification_valid": verified.get("valid"),
        "key_id": attestation.get("key_id"),
    }
    print(json.dumps(summary, indent=2))

    if args.out:
        out = Path(args.out)
        out.mkdir(parents=True, exist_ok=True)
        (out / args.artifact_name).write_text(code, encoding="utf-8")
        (out / "passport_data.json").write_text(
            json.dumps(attestation["passport_data"], indent=2), encoding="utf-8"
        )
        (out / "envelope.dsse.json").write_text(
            json.dumps(attestation["envelope"], indent=2), encoding="utf-8"
        )
        (out / "public_key.pem").write_text(
            attestation["public_key_pem"], encoding="utf-8"
        )
        print(f"Wrote outputs to {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
