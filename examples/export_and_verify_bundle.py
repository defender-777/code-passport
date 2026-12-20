#!/usr/bin/env python3
"""Create, export and independently verify a Code Passport verification bundle.

Everything runs locally with generated test keys; no network access and no
OpenRouter API key are required.
"""

from __future__ import annotations

import base64
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from agent import passport_service as service  # noqa: E402
from crypto.keys import generate_keypair  # noqa: E402
from verification import bundle as bundle_mod  # noqa: E402
from verification.report import format_human  # noqa: E402
from verification.validator import load_bundle, validate_bundle  # noqa: E402

ARTIFACT_NAME = "greeting.py"
CODE = """def greet(name: str) -> str:
    return f"Hello, {name}!"
"""


def main() -> int:
    out_dir = (
        Path(sys.argv[1]).resolve()
        if len(sys.argv) > 1
        else Path(tempfile.mkdtemp(prefix="code-passport-bundle-"))
    )
    out_dir.mkdir(parents=True, exist_ok=True)

    # Ephemeral generated keys for this demo only.
    pair = generate_keypair()
    os.environ["PASSPORT_PRIVATE_KEY"] = pair["private_key_pem"]
    os.environ["PASSPORT_PUBLIC_KEY"] = pair["public_key_pem"]

    attestation = service.create_attestation(
        CODE,
        artifact_name=ARTIFACT_NAME,
        authorship_scenario="AI_ASSISTED",
        human_author="Gagan R",
        model_metadata={"provider": "demo", "model": "demo-model"},
        prompt="Write a greeting function",
    )
    assert attestation["ok"], attestation

    zip_path = out_dir / "verification-bundle.zip"
    bundle_dir = out_dir / "verification-bundle"
    created = bundle_mod.create_bundle_from_attestation(
        bundle_dir, attestation, CODE, zip_path=zip_path, overwrite=True
    )
    print(f"Exported bundle: {zip_path}")
    print(f"Artifact SHA-256: {created['artifact_sha256']}")

    print("\n=== 1. Offline verification of the exported bundle ===")
    report = validate_bundle(zip_path, mode="offline")
    print(format_human(report))
    assert report["status"] == "VALID", report

    print("\n=== 2. Tampering scenario: one byte changed in the artifact ===")
    files = load_bundle(zip_path)["files"]
    files[f"artifact/{ARTIFACT_NAME}"] += b"# tampered\n"
    tampered_artifact = out_dir / "tampered-artifact.zip"
    bundle_mod.write_bundle_zip(files, tampered_artifact)
    bad_report = validate_bundle(tampered_artifact, mode="offline")
    print(format_human(bad_report))
    assert bad_report["status"] == "INVALID"
    assert bad_report["checks"]["artifact_digest"]["status"] == "FAIL"

    print("\n=== 3. Tampering scenario: signature byte changed ===")
    files = load_bundle(zip_path)["files"]
    envelope = json.loads(files["attestation/envelope.json"])
    sig = envelope["signatures"][0]["sig"]
    envelope["signatures"][0]["sig"] = ("A" if sig[0] != "A" else "B") + sig[1:]
    files["attestation/envelope.json"] = json.dumps(
        envelope, sort_keys=True, indent=2
    ).encode("utf-8")
    tampered_sig = out_dir / "tampered-signature.zip"
    bundle_mod.write_bundle_zip(files, tampered_sig)
    bad_sig_report = validate_bundle(tampered_sig, mode="offline")
    print(format_human(bad_sig_report))
    assert bad_sig_report["status"] == "INVALID"
    assert bad_sig_report["checks"]["dsse_signature"]["status"] == "FAIL"

    print("\n=== 4. CLI exit codes (0=VALID, 1=INVALID, 2=INCOMPLETE, 3=ERROR) ===")
    for path in (zip_path, tampered_artifact):
        proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "verification.cli",
                "verify",
                str(path),
                "--offline",
                "--json",
            ],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
        )
        payload = json.loads(proc.stdout)
        print(f"{path.name}: exit={proc.returncode} status={payload['status']}")

    print("\nBundle verification example completed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
