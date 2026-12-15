"""Sigstore Rekor transparency log integration.

Implements submission of DSSE attestations, retrieval of entries, and
verification of published records against the local envelope. Network or
service failures are returned as structured JSON results rather than raised,
so callers (FastAPI / MCP) can degrade gracefully.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
from typing import Any

import httpx
from cryptography.hazmat.primitives import serialization

from .dsse import decode_payload, parse_envelope_payload
from .hashing import canonical_json
from .keys import KeyConfigError, load_public_key
from .dsse import verify_envelope

DEFAULT_REKOR_URL = "https://rekor.sigstore.dev"


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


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
        self.timeout = timeout if timeout is not None else float(os.getenv("REKOR_TIMEOUT", "15"))
        if enabled is None:
            env_enabled = os.getenv("REKOR_ENABLED", "true").strip().lower()
            enabled = env_enabled not in {"0", "false", "no", "off"}
        self.enabled = enabled
        self._transport = transport

    def _client(self) -> httpx.Client:
        return httpx.Client(timeout=self.timeout, transport=self._transport)

    @staticmethod
    def _unavailable(exc: Exception | str, *, code: str = "rekor_unavailable") -> dict[str, Any]:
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
                public_key_pem = load_public_key().public_bytes(
                    encoding=serialization.Encoding.PEM,
                    format=serialization.PublicFormat.SubjectPublicKeyInfo,
                ).decode("utf-8")
            except KeyConfigError as exc:
                return {
                    "ok": False,
                    "rekor_available": True,
                    "error": f"No public key available: {exc}",
                    "code": "missing_public_key",
                }

        entry = {
            "kind": "dsse",
            "apiVersion": "0.0.1",
            "spec": {
                "proposedContent": {
                    "envelope": json.dumps(envelope, separators=(",", ":"), sort_keys=True),
                    "verifiers": [base64.b64encode(public_key_pem.encode("utf-8")).decode("ascii")],
                }
            },
        }
        try:
            with self._client() as client:
                response = client.post(
                    f"{self.base_url}/api/v1/log/entries",
                    json=entry,
                    headers={"Content-Type": "application/json", "Accept": "application/json"},
                )
        except httpx.TimeoutException:
            return self._unavailable("Rekor request timed out", code="rekor_timeout")
        except httpx.HTTPError as exc:
            return self._unavailable(f"Rekor request failed: {exc}", code="rekor_network_error")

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
            return self._unavailable(f"Rekor returned non-JSON response: {exc}", code="rekor_invalid_response")
        if not isinstance(body, dict) or not body:
            return self._unavailable("Rekor returned an empty entry response", code="rekor_invalid_response")

        uuid = next(iter(body.keys()))
        record = body[uuid] if isinstance(body[uuid], dict) else {}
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
            return {"ok": False, "rekor_available": True, "error": "uuid is required", "code": "invalid_request"}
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
            return self._unavailable(f"Rekor request failed: {exc}", code="rekor_network_error")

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
            return self._unavailable(f"Rekor returned non-JSON response: {exc}", code="rekor_invalid_response")
        record = body.get(uuid) if isinstance(body, dict) and uuid in body else None
        if record is None and isinstance(body, dict) and len(body) == 1:
            record = next(val for val in body.values() if isinstance(val, dict))
        if not isinstance(record, dict):
            return self._unavailable("Rekor response did not contain an entry", code="rekor_invalid_response")
        decoded = self._decode_record(record)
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
            decoded = base64.b64decode(body)
            return json.loads(decoded.decode("utf-8"))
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
        payload_bytes = decode_payload(envelope)
        envelope_bytes = json.dumps(envelope, separators=(",", ":"), sort_keys=True).encode("utf-8")
        candidates = {
            _sha256_hex(payload_bytes),
            _sha256_hex(envelope["payload"].encode("ascii")),
            _sha256_hex(envelope_bytes),
            _sha256_hex(canonical_json(parse_envelope_payload(envelope))),
        }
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

        verified = signature_valid and (hash_match is not False)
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
