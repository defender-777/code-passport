"""Sigstore Rekor transparency log integration.

Implements submission of DSSE attestations, retrieval of entries, and
verification of published records against the local envelope. Network or
service failures are returned as structured JSON results rather than raised,
so callers (FastAPI / MCP) can degrade gracefully.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
from typing import Any

import httpx
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization

from .dsse import decode_payload, parse_envelope_payload
from .hashing import canonical_json
from .keys import KeyConfigError, load_public_key
from .dsse import verify_envelope

DEFAULT_REKOR_URL = "https://rekor.sigstore.dev"


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _entry_uuid_matches(uuid: str, canonical_body: bytes) -> bool:
    if len(uuid) not in {64, 80} or any(
        char not in "0123456789abcdefABCDEF" for char in uuid
    ):
        return False
    leaf_hash = hashlib.sha256(b"\x00" + canonical_body).hexdigest()
    return uuid.lower().endswith(leaf_hash)


class RekorClient:
    """Thin Sigstore Rekor API client for DSSE envelopes."""

    def __init__(
        self,
        base_url: str | None = None,
        *,
        timeout: float | None = None,
        enabled: bool | None = None,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.base_url = (
            base_url or os.getenv("REKOR_URL") or DEFAULT_REKOR_URL
        ).rstrip("/")
        self.timeout = (
            timeout if timeout is not None else float(os.getenv("REKOR_TIMEOUT", "15"))
        )
        if enabled is None:
            env_enabled = os.getenv("REKOR_ENABLED", "true").strip().lower()
            enabled = env_enabled not in {"0", "false", "no", "off"}
        self.enabled = enabled
        self._transport = transport

    def _client(self) -> httpx.Client:
        return httpx.Client(timeout=self.timeout, transport=self._transport)

    @staticmethod
    def _unavailable(
        exc: Exception | str, *, code: str = "rekor_unavailable"
    ) -> dict[str, Any]:
        return {
            "ok": False,
            "rekor_available": False,
            "error": str(exc),
            "code": code,
        }

    def submit_attestation(
        self,
        envelope: dict[str, Any],
        public_key_pem: str | None = None,
    ) -> dict[str, Any]:
        """Submit a signed DSSE envelope to Rekor as a ``dsse`` entry."""
        if not self.enabled:
            return {
                "ok": False,
                "rekor_available": False,
                "skipped": True,
                "error": "Rekor integration is disabled (REKOR_ENABLED=false)",
                "code": "rekor_disabled",
            }
        if not isinstance(envelope, dict) or "payload" not in envelope:
            return {
                "ok": False,
                "rekor_available": True,
                "error": "A signed DSSE envelope is required",
                "code": "invalid_envelope",
            }
        if public_key_pem is None:
            try:
                public_key_pem = (
                    load_public_key()
                    .public_bytes(
                        encoding=serialization.Encoding.PEM,
                        format=serialization.PublicFormat.SubjectPublicKeyInfo,
                    )
                    .decode("utf-8")
                )
            except KeyConfigError as exc:
                return {
                    "ok": False,
                    "rekor_available": True,
                    "error": f"No public key available: {exc}",
                    "code": "missing_public_key",
                }

        try:
            signing_key = serialization.load_pem_public_key(
                public_key_pem.encode("utf-8")
            )
            envelope_check = verify_envelope(envelope, signing_key)
        except Exception as exc:  # noqa: BLE001
            return {
                "ok": False,
                "rekor_available": True,
                "error": f"DSSE envelope could not be validated: {exc}",
                "code": "invalid_envelope",
            }
        if not envelope_check.get("valid"):
            return {
                "ok": False,
                "rekor_available": True,
                "error": envelope_check.get("error", "DSSE signature is invalid"),
                "code": "invalid_envelope",
            }

        entry = {
            "kind": "dsse",
            "apiVersion": "0.0.1",
            "spec": {
                "proposedContent": {
                    "envelope": json.dumps(
                        envelope, separators=(",", ":"), sort_keys=True
                    ),
                    "verifiers": [
                        base64.b64encode(public_key_pem.encode("utf-8")).decode("ascii")
                    ],
                }
            },
        }
        try:
            with self._client() as client:
                response = client.post(
                    f"{self.base_url}/api/v1/log/entries",
                    json=entry,
                    headers={
                        "Content-Type": "application/json",
                        "Accept": "application/json",
                    },
                )
        except httpx.TimeoutException:
            return self._unavailable("Rekor request timed out", code="rekor_timeout")
        except httpx.HTTPError as exc:
            return self._unavailable(
                f"Rekor request failed: {exc}", code="rekor_network_error"
            )

        if response.status_code >= 400:
            detail: Any
            try:
                detail = response.json()
            except Exception:  # noqa: BLE001
                detail = response.text[:500]
            message = f"Rekor rejected the entry (HTTP {response.status_code})"
            if isinstance(detail, dict) and detail.get("message"):
                message = f"{message}: {detail['message']}"
            return {
                "ok": False,
                "rekor_available": response.status_code < 500,
                "error": message,
                "status_code": response.status_code,
                "details": detail,
                "code": "rekor_rejected",
            }

        try:
            body = response.json()
        except Exception as exc:  # noqa: BLE001
            return self._unavailable(
                f"Rekor returned non-JSON response: {exc}",
                code="rekor_invalid_response",
            )
        if not isinstance(body, dict) or len(body) != 1:
            return self._unavailable(
                "Rekor returned an invalid entry response",
                code="rekor_invalid_response",
            )

        uuid = next(iter(body.keys()))
        record = body[uuid]
        if (
            not isinstance(uuid, str)
            or not uuid
            or not isinstance(record, dict)
            or not isinstance(record.get("logIndex"), int)
            or isinstance(record.get("logIndex"), bool)
            or not isinstance(record.get("integratedTime"), int)
            or isinstance(record.get("integratedTime"), bool)
            or not isinstance(record.get("logID"), str)
            or len(record["logID"]) != 64
            or any(char not in "0123456789abcdefABCDEF" for char in record["logID"])
        ):
            return self._unavailable(
                "Rekor returned an incomplete entry reference",
                code="rekor_invalid_response",
            )
        encoded_body = record.get("body")
        try:
            canonical_body = base64.b64decode(encoded_body, validate=True)
        except (TypeError, ValueError):
            canonical_body = b""
        if not _entry_uuid_matches(uuid, canonical_body):
            return self._unavailable(
                "Rekor submission UUID does not end in the RFC 6962 leaf hash of its canonical entry body",
                code="rekor_invalid_response",
            )
        result = {
            "ok": True,
            "rekor_available": True,
            "uuid": uuid,
            "log_index": record.get("logIndex"),
            "integrated_time": record.get("integratedTime"),
            "log_id": record.get("logID"),
            "entry_url": f"{self.base_url}/api/v1/log/entries/{uuid}",
            "rekor_url": self.base_url,
            "raw": body,
        }
        return result

    def get_entry(self, uuid: str) -> dict[str, Any]:
        """Retrieve a transparency log entry by UUID."""
        if not uuid:
            return {
                "ok": False,
                "rekor_available": True,
                "error": "uuid is required",
                "code": "invalid_request",
            }
        if not self.enabled:
            return {
                "ok": False,
                "rekor_available": False,
                "skipped": True,
                "error": "Rekor integration is disabled (REKOR_ENABLED=false)",
                "code": "rekor_disabled",
            }
        try:
            with self._client() as client:
                response = client.get(
                    f"{self.base_url}/api/v1/log/entries/{uuid}",
                    headers={"Accept": "application/json"},
                )
        except httpx.TimeoutException:
            return self._unavailable("Rekor request timed out", code="rekor_timeout")
        except httpx.HTTPError as exc:
            return self._unavailable(
                f"Rekor request failed: {exc}", code="rekor_network_error"
            )

        if response.status_code == 404:
            return {
                "ok": False,
                "rekor_available": True,
                "error": "Rekor entry not found",
                "status_code": 404,
                "code": "rekor_not_found",
            }
        if response.status_code >= 400:
            return {
                "ok": False,
                "rekor_available": response.status_code < 500,
                "error": f"Rekor returned HTTP {response.status_code}",
                "status_code": response.status_code,
                "code": "rekor_error",
            }
        try:
            body = response.json()
        except Exception as exc:  # noqa: BLE001
            return {
                "ok": False,
                "rekor_available": True,
                "error": f"Rekor returned non-JSON response: {exc}",
                "code": "rekor_invalid_response",
            }
        record = body.get(uuid) if isinstance(body, dict) else None
        if not isinstance(record, dict):
            return {
                "ok": False,
                "rekor_available": True,
                "error": "Rekor response did not contain the requested UUID",
                "code": "rekor_invalid_response",
            }
        decoded = self._decode_record(record)
        if not isinstance(decoded, dict):
            return {
                "ok": False,
                "rekor_available": True,
                "error": "Rekor entry body could not be decoded as a JSON object",
                "code": "rekor_invalid_response",
            }
        canonical_body = base64.b64decode(record["body"], validate=True)
        if not _entry_uuid_matches(uuid, canonical_body):
            return {
                "ok": False,
                "rekor_available": True,
                "error": "Rekor UUID does not end in the RFC 6962 leaf hash of the independently retrieved entry body",
                "code": "rekor_uuid_mismatch",
            }
        return {
            "ok": True,
            "rekor_available": True,
            "uuid": uuid,
            "log_index": record.get("logIndex"),
            "integrated_time": record.get("integratedTime"),
            "log_id": record.get("logID"),
            "entry_url": f"{self.base_url}/api/v1/log/entries/{uuid}",
            "body": decoded,
            "verification": record.get("verification"),
            "raw": record,
        }

    @staticmethod
    def _decode_record(record: dict[str, Any]) -> dict[str, Any] | None:
        body = record.get("body")
        if not isinstance(body, str):
            return None
        try:
            decoded = base64.b64decode(body, validate=True)
            parsed = json.loads(decoded.decode("utf-8"))
            return parsed if isinstance(parsed, dict) else None
        except Exception:  # noqa: BLE001
            return None

    def verify_entry(
        self,
        uuid: str,
        envelope: dict[str, Any],
        public_key_pem: str | None = None,
    ) -> dict[str, Any]:
        """Verify a published Rekor record against the local signed envelope."""
        fetched = self.get_entry(uuid)
        if not fetched.get("ok"):
            return fetched
        body = fetched.get("body")
        if not isinstance(body, dict):
            return {
                "ok": False,
                "rekor_available": True,
                "error": "Rekor entry body could not be decoded",
                "code": "rekor_invalid_record",
            }

        # 1. Local DSSE signature verification against the provided/configured key.
        signature_valid = False
        signature_error = None
        try:
            if public_key_pem is not None:
                key = serialization.load_pem_public_key(public_key_pem.encode("utf-8"))
            else:
                key = load_public_key()
            sig_result = verify_envelope(envelope, key)
            signature_valid = bool(sig_result.get("valid"))
            signature_error = sig_result.get("error")
        except Exception as exc:  # noqa: BLE001
            signature_error = str(exc)

        # 2. Compare payload/envelope hashes recorded by Rekor with the local envelope.
        candidates = envelope_hash_candidates(envelope)
        spec = body.get("spec") if isinstance(body.get("spec"), dict) else {}
        hash_matches: list[bool] = []
        checked_hashes: dict[str, str | None] = {}
        for key_name in ("payloadHash", "envelopeHash"):
            hash_obj = spec.get(key_name)
            if isinstance(hash_obj, dict) and hash_obj.get("value"):
                value = str(hash_obj["value"]).lower()
                checked_hashes[key_name] = value
                hash_matches.append(value in candidates)
        hash_match = all(hash_matches) if hash_matches else None

        binding = entry_binds_envelope(body, envelope)
        verified = signature_valid and binding["bound"]
        return {
            "ok": True,
            "rekor_available": True,
            "verified": verified,
            "uuid": uuid,
            "log_index": fetched.get("log_index"),
            "integrated_time": fetched.get("integrated_time"),
            "log_id": fetched.get("log_id"),
            "entry_url": fetched.get("entry_url"),
            "signature_valid": signature_valid,
            "signature_error": signature_error,
            "hash_match": hash_match,
            "entry_binding": binding,
            "code": "inclusion_binding_verified"
            if verified
            else "entry_binding_failed",
            "entry_hashes": checked_hashes,
            "entry_body": body,
        }


def submit_attestation(
    envelope: dict[str, Any],
    public_key_pem: str | None = None,
    *,
    base_url: str | None = None,
) -> dict[str, Any]:
    return RekorClient(base_url=base_url).submit_attestation(envelope, public_key_pem)


def get_entry(uuid: str, *, base_url: str | None = None) -> dict[str, Any]:
    return RekorClient(base_url=base_url).get_entry(uuid)


def verify_entry(
    uuid: str,
    envelope: dict[str, Any],
    public_key_pem: str | None = None,
    *,
    base_url: str | None = None,
) -> dict[str, Any]:
    return RekorClient(base_url=base_url).verify_entry(uuid, envelope, public_key_pem)


# ---------------------------------------------------------------------------
# Pure helpers for offline/online verification of Rekor evidence
# ---------------------------------------------------------------------------


def envelope_hash_candidates(envelope: dict[str, Any]) -> set[str]:
    """Return SHA-256 hashes Rekor may record for a DSSE envelope."""
    payload_bytes = decode_payload(envelope)
    envelope_bytes = json.dumps(envelope, separators=(",", ":"), sort_keys=True).encode(
        "utf-8"
    )
    return {
        _sha256_hex(payload_bytes),
        _sha256_hex(str(envelope["payload"]).encode("ascii")),
        _sha256_hex(envelope_bytes),
        _sha256_hex(canonical_json(parse_envelope_payload(envelope))),
    }


def entry_binds_envelope(
    entry_body: dict[str, Any],
    envelope: dict[str, Any],
) -> dict[str, Any]:
    """Check that a decoded Rekor entry body refers to the local DSSE envelope.

    A DSSE Rekor entry binds the envelope by payload/envelope hash and/or by
    recording the signature bytes. Matching hashes or signatures is required;
    a conflicting hash or signature makes the binding fail.
    """
    result: dict[str, Any] = {
        "entry_kind": None,
        "bound": False,
        "hash_match": None,
        "signature_match": None,
        "checked_hashes": {},
        "reason": None,
    }
    if not isinstance(entry_body, dict):
        result["reason"] = "Rekor entry body is not a JSON object"
        return result
    kind = entry_body.get("kind")
    result["entry_kind"] = kind
    if kind != "dsse":
        result["reason"] = f"unsupported Rekor entry kind: {kind!r}"
        return result

    try:
        candidates = envelope_hash_candidates(envelope)
    except Exception:  # noqa: BLE001
        result["reason"] = "local envelope cannot be hashed for binding comparison"
        return result

    spec = entry_body.get("spec") if isinstance(entry_body.get("spec"), dict) else {}
    hash_matches: list[bool] = []
    checked: dict[str, str] = {}
    for key_name in ("payloadHash", "envelopeHash"):
        hash_obj = spec.get(key_name)
        if not isinstance(hash_obj, dict) or not hash_obj.get("value"):
            continue
        value = str(hash_obj["value"]).lower().removeprefix("sha256:")
        checked[key_name] = value
        algorithm = hash_obj.get("algorithm")
        algorithm_ok = algorithm in (None, "sha256", "SHA256", "sha-256")
        hash_matches.append(algorithm_ok and value in candidates)
    hash_match: bool | None = None
    if checked:
        hash_match = all(hash_matches)
    result["checked_hashes"] = checked
    result["hash_match"] = hash_match

    envelope_sigs: set[str] = set()
    if isinstance(envelope, dict) and isinstance(envelope.get("signatures"), list):
        for entry in envelope["signatures"]:
            if isinstance(entry, dict) and isinstance(entry.get("sig"), str):
                envelope_sigs.add(entry["sig"])
    spec_sigs = spec.get("signatures")
    sig_match: bool | None = None
    if isinstance(spec_sigs, list) and spec_sigs:
        found = False
        malformed = False
        for item in spec_sigs:
            if isinstance(item, dict) and isinstance(item.get("signature"), str):
                if item["signature"] in envelope_sigs:
                    found = True
            else:
                malformed = True
        sig_match = found and not malformed
    result["signature_match"] = sig_match

    bound = (
        (hash_match is True or sig_match is True)
        and hash_match is not False
        and sig_match is not False
    )
    result["bound"] = bound
    if not bound:
        if hash_match is False:
            result["reason"] = (
                "Rekor entry payload/envelope hash does not match the local envelope"
            )
        elif sig_match is False:
            result["reason"] = "Rekor entry signature does not match the local envelope"
        else:
            result["reason"] = (
                "Rekor entry does not record a matching hash or signature for this envelope"
            )
    return result


def normalize_hash_hex(value: Any) -> str:
    """Normalize a 32-byte hash given as 64-char hex or base64 to lowercase hex."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError("hash must be a non-empty string")
    text = value.strip()
    if len(text) == 64:
        try:
            int(text, 16)
            return text.lower()
        except ValueError:
            pass
    try:
        raw = base64.b64decode(text, validate=True)
    except Exception as exc:  # noqa: BLE001
        raise ValueError("hash is neither 64-char hex nor valid base64") from exc
    if len(raw) != 32:
        raise ValueError("base64 hash must decode to 32 bytes")
    return raw.hex()


def merkle_leaf_hash(data: bytes) -> str:
    """RFC 6962 leaf hash: SHA-256(0x00 || data)."""
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("leaf data must be bytes")
    return hashlib.sha256(b"\x00" + bytes(data)).hexdigest()


def merkle_node_hash(left_hex: str, right_hex: str) -> str:
    """RFC 6962 interior node hash: SHA-256(0x01 || left || right)."""
    left = normalize_hash_hex(left_hex)
    right = normalize_hash_hex(right_hex)
    return hashlib.sha256(
        b"\x01" + bytes.fromhex(left) + bytes.fromhex(right)
    ).hexdigest()


def verify_inclusion_proof(
    leaf_hash: str,
    proof_hashes: Any,
    log_index: Any,
    tree_size: Any,
    root_hash: str,
) -> dict[str, Any]:
    """Verify an RFC 6962 Merkle inclusion proof for one log entry.

    Returns a structured result; it never raises for malformed evidence.
    """
    result: dict[str, Any] = {
        "valid": False,
        "leaf_hash": None,
        "expected_root": None,
        "computed_root": None,
        "log_index": log_index if isinstance(log_index, int) else None,
        "tree_size": tree_size if isinstance(tree_size, int) else None,
        "proof_length": None,
        "error": None,
    }
    try:
        leaf = normalize_hash_hex(leaf_hash)
        root = normalize_hash_hex(root_hash)
        if isinstance(proof_hashes, (str, bytes)) or not isinstance(
            proof_hashes, (list, tuple)
        ):
            raise ValueError("proof hashes must be a list")
        hashes = [normalize_hash_hex(item) for item in proof_hashes]
        if isinstance(log_index, bool) or not isinstance(log_index, int):
            raise ValueError("log_index must be an integer")
        if isinstance(tree_size, bool) or not isinstance(tree_size, int):
            raise ValueError("tree_size must be an integer")
        if tree_size <= 0:
            raise ValueError("tree_size must be positive")
        if log_index < 0 or log_index >= tree_size:
            raise ValueError("log_index must be within [0, tree_size)")
    except ValueError as exc:
        result["error"] = str(exc)
        return result

    result["leaf_hash"] = leaf
    result["expected_root"] = root
    result["proof_length"] = len(hashes)

    fn = log_index
    sn = tree_size - 1
    node = leaf
    try:
        for sibling in hashes:
            if sn == 0:
                result["error"] = "inclusion proof contains extra hashes"
                return result
            if (fn & 1) == 1 or fn == sn:
                node = merkle_node_hash(sibling, node)
                while fn != 0 and (fn & 1) == 0:
                    fn >>= 1
                    sn >>= 1
            else:
                node = merkle_node_hash(node, sibling)
            fn >>= 1
            sn >>= 1
        result["computed_root"] = node
        if sn != 0:
            result["error"] = "inclusion proof is incomplete"
            return result
        if not hmac.compare_digest(node, root):
            result["error"] = "computed root hash does not match the expected root hash"
            return result
        result["valid"] = True
    except Exception:  # noqa: BLE001
        result["error"] = "inclusion proof could not be verified"
    return result


def _parse_signed_note(note: str) -> dict[str, Any]:
    if not isinstance(note, str) or not note.strip():
        raise ValueError("signed checkpoint note must be a non-empty string")
    normalized = note.replace("\r\n", "\n")
    if "\n\n" not in normalized:
        raise ValueError("signed note is missing its signature block")
    body_text, sig_block = normalized.split("\n\n", 1)
    lines = body_text.split("\n")
    if len(lines) != 3:
        raise ValueError("checkpoint body must have exactly three lines")
    origin = lines[0].strip()
    if not origin:
        raise ValueError("checkpoint origin is empty")
    try:
        tree_size = int(lines[1].strip())
    except ValueError as exc:
        raise ValueError("checkpoint tree size is not an integer") from exc
    if tree_size < 0:
        raise ValueError("checkpoint tree size must not be negative")
    try:
        root_bytes = base64.b64decode(lines[2].strip(), validate=True)
    except Exception as exc:  # noqa: BLE001
        raise ValueError("checkpoint root hash is not valid base64") from exc
    if len(root_bytes) != 32:
        raise ValueError("checkpoint root hash must be 32 bytes")
    body_bytes = (body_text + "\n").encode("utf-8")

    signatures: list[dict[str, Any]] = []
    for raw_line in sig_block.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line.startswith("— "):
            rest = line[2:]
        elif line.startswith("-- "):
            rest = line[3:]
        else:
            raise ValueError("signed note signature line is malformed")
        if " " not in rest:
            raise ValueError("signed note signature line is missing a value")
        name, sig_b64 = rest.split(" ", 1)
        if not name.strip():
            raise ValueError("signed note signature has no signer name")
        try:
            raw_sig = base64.b64decode(sig_b64.strip(), validate=True)
        except Exception as exc:  # noqa: BLE001
            raise ValueError("checkpoint signature is not valid base64") from exc
        if len(raw_sig) == 68:
            key_hint = raw_sig[:4].hex()
            signature = raw_sig[4:]
        elif len(raw_sig) == 64:
            key_hint = None
            signature = raw_sig
        else:
            raise ValueError("checkpoint signature has an unsupported length")
        signatures.append(
            {"name": name.strip(), "key_hint": key_hint, "signature": signature}
        )
    if not signatures:
        raise ValueError("signed note contains no signatures")
    return {
        "origin": origin,
        "tree_size": tree_size,
        "root_hash": root_bytes.hex(),
        "body": body_bytes,
        "signatures": signatures,
    }


def parse_checkpoint(note: str) -> dict[str, Any]:
    """Parse a Sigstore signed-note checkpoint into metadata (no key check)."""
    parsed = _parse_signed_note(note)
    return {
        "origin": parsed["origin"],
        "tree_size": parsed["tree_size"],
        "root_hash": parsed["root_hash"],
        "signature_names": [s["name"] for s in parsed["signatures"]],
        "signature_count": len(parsed["signatures"]),
    }


def verify_signed_checkpoint(
    note: str,
    trusted_public_keys: list[str] | tuple[str, ...] | str,
) -> dict[str, Any]:
    """Verify a signed checkpoint note against one or more trusted Ed25519 keys."""
    keys = (
        [trusted_public_keys]
        if isinstance(trusted_public_keys, str)
        else list(trusted_public_keys or [])
    )
    result: dict[str, Any] = {
        "valid": False,
        "origin": None,
        "tree_size": None,
        "root_hash": None,
        "verified_signers": [],
        "error": None,
    }
    try:
        parsed = _parse_signed_note(note)
    except ValueError as exc:
        result["error"] = str(exc)
        return result
    result["origin"] = parsed["origin"]
    result["tree_size"] = parsed["tree_size"]
    result["root_hash"] = parsed["root_hash"]
    if not keys:
        result["error"] = "no trusted Rekor public keys provided"
        return result
    loaded = []
    for pem in keys:
        try:
            key = load_public_key(public_key=pem)
        except KeyConfigError:
            continue
        if not hasattr(key, "verify"):
            continue
        loaded.append(key)
    if not loaded:
        result["error"] = (
            "configured Rekor public keys are not valid Ed25519 public keys"
        )
        return result
    verified_signers: list[str] = []
    for sig in parsed["signatures"]:
        for key in loaded:
            try:
                key.verify(sig["signature"], parsed["body"])
            except (InvalidSignature, ValueError, TypeError):
                continue
            if sig["name"] not in verified_signers:
                verified_signers.append(sig["name"])
    result["verified_signers"] = verified_signers
    if verified_signers:
        result["valid"] = True
    else:
        result["error"] = (
            "no checkpoint signature verified with the trusted Rekor public key"
        )
    return result
