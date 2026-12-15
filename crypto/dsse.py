"""DSSE (Dead Simple Signing Envelope) with Ed25519.

Spec: https://github.com/secure-systems-lab/dsse/blob/master/envelope.md
The signature covers the DSSE Pre-Authentication Encoding (PAE) of
payloadType and payload.
"""

from __future__ import annotations

import base64
import json
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from .hashing import canonical_json
from .intoto import StatementError, validate_statement
from .keys import public_key_id, sign_bytes, verify_bytes

DSSE_PAYLOAD_TYPE = "application/vnd.in-toto+json"


class DSSEError(ValueError):
    """Raised when a DSSE envelope is malformed or fails verification."""


def pae(payload_type: str | bytes, payload: bytes) -> bytes:
    """DSSE Pre-Authentication Encoding: ``DSSEv1 <len(type)> <type> <len(payload)> <payload>``."""
    type_bytes = (
        payload_type.encode("utf-8") if isinstance(payload_type, str) else payload_type
    )
    if not isinstance(payload, (bytes, bytearray)):
        raise DSSEError("payload must be bytes")
    return (
        b"DSSEv1 "
        + str(len(type_bytes)).encode("ascii")
        + b" "
        + type_bytes
        + b" "
        + str(len(payload)).encode("ascii")
        + b" "
        + bytes(payload)
    )


def sign_envelope(
    payload: dict[str, Any] | bytes,
    private_key: Ed25519PrivateKey,
    *,
    payload_type: str = DSSE_PAYLOAD_TYPE,
    key_id: str | None = None,
) -> dict[str, Any]:
    """Create a signed DSSE envelope around a JSON payload (e.g. in-toto Statement).

    The payload bytes are the canonical JSON encoding of the statement, so
    verification is byte-exact.
    """
    if isinstance(payload, (bytes, bytearray)):
        payload_bytes = bytes(payload)
    else:
        payload_bytes = canonical_json(payload)
    signature = sign_bytes(private_key, pae(payload_type, payload_bytes))
    return {
        "payloadType": payload_type,
        "payload": base64.b64encode(payload_bytes).decode("ascii"),
        "signatures": [
            {
                "keyid": key_id or public_key_id(private_key.public_key()),
                "sig": base64.b64encode(signature).decode("ascii"),
            }
        ],
    }


def decode_payload(envelope: dict[str, Any]) -> bytes:
    """Decode and validate the base64 payload of a DSSE envelope."""
    if not isinstance(envelope.get("payload"), str):
        raise DSSEError("envelope.payload must be a base64 string")
    try:
        return base64.b64decode(envelope["payload"], validate=True)
    except Exception as exc:  # noqa: BLE001
        raise DSSEError(f"envelope.payload is not valid base64: {exc}") from exc


def verify_envelope(
    envelope: dict[str, Any],
    public_key: Ed25519PublicKey,
    *,
    verify_statement: bool = True,
    strict: bool = False,
) -> dict[str, Any]:
    """Verify DSSE signatures and (optionally) the embedded in-toto Statement.

    Returns a structured result. When strict=True, invalid envelopes raise
    DSSEError instead of returning valid=False.
    """

    def fail(reason: str) -> dict[str, Any]:
        if strict:
            raise DSSEError(reason)
        return {"valid": False, "error": reason}

    if not isinstance(envelope, dict):
        return fail("envelope must be a JSON object")
    payload_type = envelope.get("payloadType")
    if not isinstance(payload_type, str) or not payload_type:
        return fail("envelope.payloadType is required")
    signatures = envelope.get("signatures")
    if not isinstance(signatures, list) or not signatures:
        return fail("envelope.signatures must be a non-empty list")
    try:
        payload_bytes = decode_payload(envelope)
    except DSSEError as exc:
        return fail(str(exc))

    expected_key_id = public_key_id(public_key)
    pae_bytes = pae(payload_type, payload_bytes)
    matched_key_id = False
    signature_valid = False
    for entry in signatures:
        if not isinstance(entry, dict):
            continue
        keyid = entry.get("keyid") or ""
        if keyid and keyid != expected_key_id:
            continue
        if keyid == expected_key_id:
            matched_key_id = True
        try:
            sig_bytes = base64.b64decode(entry.get("sig", ""), validate=True)
        except Exception:  # noqa: BLE001
            continue
        if verify_bytes(public_key, sig_bytes, pae_bytes):
            signature_valid = True
            break

    if not signature_valid:
        return fail(
            "no signature verified with the configured Ed25519 public key"
            + ("" if matched_key_id else " (keyid mismatch)")
        )

    statement: dict[str, Any] | None = None
    try:
        decoded = json.loads(payload_bytes.decode("utf-8"))
        if isinstance(decoded, dict):
            statement = decoded
    except Exception:  # noqa: BLE001
        decoded = None

    if verify_statement and payload_type == DSSE_PAYLOAD_TYPE:
        if statement is None:
            return fail("DSSE payload is not valid JSON in-toto statement")
        try:
            validate_statement(statement)
        except StatementError as exc:
            return fail(f"invalid in-toto statement: {exc}")

    result: dict[str, Any] = {
        "valid": True,
        "payloadType": payload_type,
        "signatures_verified": 1,
        "signer_key_id": expected_key_id,
        "statement": statement,
    }
    return result


def parse_envelope_payload(envelope: dict[str, Any]) -> dict[str, Any]:
    """Return the JSON payload of an envelope without verifying it."""
    payload_bytes = decode_payload(envelope)
    try:
        decoded = json.loads(payload_bytes.decode("utf-8"))
    except Exception as exc:  # noqa: BLE001
        raise DSSEError(f"DSSE payload is not valid JSON: {exc}") from exc
    if not isinstance(decoded, dict):
        raise DSSEError("DSSE payload must be a JSON object")
    return decoded
