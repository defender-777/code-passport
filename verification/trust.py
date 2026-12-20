"""Trusted-signer and trusted-Rehor-log policies.

Cryptographic signature verification and signer trust are deliberately
separate: a bundle can carry a signature that verifies with the embedded
public key while that key is not trusted. A TrustPolicy decides whether the
signing key (and optionally the Rekor log identity) is trusted.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from crypto import keys as crypto_keys
from crypto.keys import KeyConfigError

from .report import NOT_CHECKED, PASS, FAIL


class TrustPolicyError(ValueError):
    """Raised when a trust policy configuration is malformed."""


def _normalize_key_id(value: str) -> str:
    text = str(value).strip().lower()
    if text.startswith("sha256:"):
        text = text[len("sha256:") :]
    return text


def _normalize_pem_list(values: Any) -> tuple[str, ...]:
    if values is None:
        return ()
    if isinstance(values, str):
        values = [values]
    if not isinstance(values, (list, tuple)):
        raise TrustPolicyError("trusted public keys must be a list of PEM strings")
    out: list[str] = []
    for item in values:
        if not isinstance(item, str) or "BEGIN PUBLIC KEY" not in item:
            raise TrustPolicyError(
                "trusted public key must be an Ed25519 public key PEM"
            )
        out.append(item.strip())
    return tuple(out)


def _normalize_str_tuple(values: Any) -> tuple[str, ...]:
    if values is None:
        return ()
    if isinstance(values, str):
        values = [values]
    if not isinstance(values, (list, tuple)):
        raise TrustPolicyError("expected a string or list of strings")
    return tuple(str(v).strip() for v in values if str(v).strip())


@dataclass(frozen=True)
class TrustPolicy:
    """Trust configuration kept separate from cryptographic verification.

    ``trusted_key_ids`` / ``trusted_public_keys`` define the allowed signer
    identities. When either is configured, a bundle signed by any other key is
    reported as untrusted (FAIL). ``require_trusted_signer`` additionally makes
    an empty allowlist fail closed instead of being reported NOT CHECKED.

    Rekor fields configure the trusted transparency log:
    - ``trusted_rekor_public_keys``: Ed25519 public key PEMs used to verify the
      signed checkpoint (tree head) note.
    - ``trusted_rekor_origins``: allowed checkpoint origins, e.g.
      ``rekor.sigstore.dev``.
    - ``allowed_rekor_log_ids``: allowed Rekor log IDs (hex, optional
      ``sha256:`` prefix).
    - ``require_rekor_checkpoint``: when True, a Rekor inclusion result without
      a verified checkpoint signature is never considered PASS.
    """

    trusted_key_ids: tuple[str, ...] = ()
    trusted_public_keys: tuple[str, ...] = ()
    require_trusted_signer: bool = False
    trusted_rekor_public_keys: tuple[str, ...] = ()
    trusted_rekor_origins: tuple[str, ...] = ()
    allowed_rekor_log_ids: tuple[str, ...] = ()
    require_rekor_checkpoint: bool = True

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> "TrustPolicy":
        if data is None:
            return cls()
        if not isinstance(data, dict):
            raise TrustPolicyError("trust policy must be a JSON object")
        known = {
            "trusted_key_ids",
            "trusted_public_keys",
            "require_trusted_signer",
            "trusted_rekor_public_keys",
            "trusted_rekor_origins",
            "allowed_rekor_log_ids",
            "require_rekor_checkpoint",
        }
        unknown = sorted(set(data) - known)
        if unknown:
            raise TrustPolicyError(f"unknown trust policy fields: {unknown}")
        ids = tuple(
            _normalize_key_id(v)
            for v in _normalize_str_tuple(data.get("trusted_key_ids"))
        )
        require = bool(data.get("require_trusted_signer", False))
        return cls(
            trusted_key_ids=ids,
            trusted_public_keys=_normalize_pem_list(data.get("trusted_public_keys")),
            require_trusted_signer=require,
            trusted_rekor_public_keys=_normalize_pem_list(
                data.get("trusted_rekor_public_keys")
            ),
            trusted_rekor_origins=_normalize_str_tuple(
                data.get("trusted_rekor_origins")
            ),
            allowed_rekor_log_ids=tuple(
                _normalize_key_id(v)
                for v in _normalize_str_tuple(data.get("allowed_rekor_log_ids"))
            ),
            require_rekor_checkpoint=bool(data.get("require_rekor_checkpoint", True)),
        )

    @classmethod
    def from_file(cls, path: str | Path) -> "TrustPolicy":
        try:
            raw = Path(path).read_text(encoding="utf-8")
        except OSError as exc:
            raise TrustPolicyError(f"cannot read trust policy file: {exc}") from exc
        try:
            data = json.loads(raw)
        except (json.JSONDecodeError, ValueError) as exc:
            raise TrustPolicyError(
                f"trust policy file is not valid JSON: {exc}"
            ) from exc
        return cls.from_dict(data)

    def to_dict(self) -> dict[str, Any]:
        return {
            "trusted_key_ids": list(self.trusted_key_ids),
            "trusted_public_keys": list(self.trusted_public_keys),
            "require_trusted_signer": self.require_trusted_signer,
            "trusted_rekor_public_keys": list(self.trusted_rekor_public_keys),
            "trusted_rekor_origins": list(self.trusted_rekor_origins),
            "allowed_rekor_log_ids": list(self.allowed_rekor_log_ids),
            "require_rekor_checkpoint": self.require_rekor_checkpoint,
        }

    def has_signer_allowlist(self) -> bool:
        return bool(self.trusted_key_ids or self.trusted_public_keys)

    def has_rekor_trust(self) -> bool:
        return bool(
            self.trusted_rekor_public_keys
            or self.trusted_rekor_origins
            or self.allowed_rekor_log_ids
        )


def _key_id_from_pem(pem: str) -> str:
    key = crypto_keys.load_public_key(public_key=pem)
    if not isinstance(key, Ed25519PublicKey):
        raise KeyConfigError("trusted public key is not an Ed25519 key")
    return crypto_keys.public_key_id(key)


def evaluate_signer_trust(
    policy: TrustPolicy | None,
    *,
    public_key: Ed25519PublicKey | None,
    key_id: str | None,
) -> dict[str, Any]:
    """Compare an observed signing key against a trusted-signer policy.

    Returns a dictionary with status PASS / FAIL / NOT CHECKED and a
    ``trusted`` boolean (or None when no policy was configured). Trust FAIL is
    blocking for the final report; NOT CHECKED is non-blocking unless the
    policy explicitly requires a trusted signer.
    """
    policy = policy or TrustPolicy()
    result: dict[str, Any] = {
        "status": NOT_CHECKED,
        "required": policy.require_trusted_signer,
        "trusted": None,
        "signer_key_id": key_id,
        "policy_configured": policy.has_signer_allowlist(),
    }
    if public_key is None or not key_id:
        if policy.has_signer_allowlist() or policy.require_trusted_signer:
            result.update(
                {
                    "status": FAIL,
                    "trusted": False,
                    "reason": "signing key unavailable; cannot evaluate trust policy",
                    "error_code": "signer_key_unavailable",
                }
            )
        else:
            result["reason"] = (
                "signing key unavailable; no trusted-signer policy configured"
            )
        return result

    if not policy.has_signer_allowlist():
        if policy.require_trusted_signer:
            result.update(
                {
                    "status": FAIL,
                    "trusted": False,
                    "reason": (
                        "trusted signer is required but no trusted key ids or "
                        "public keys are configured"
                    ),
                    "error_code": "trust_policy_misconfigured",
                }
            )
            return result
        result["reason"] = (
            "no trusted-signer policy configured; signature validity does not "
            "establish that the signer is trusted"
        )
        return result

    observed_id = _normalize_key_id(key_id)
    allowed_ids = {_normalize_key_id(v) for v in policy.trusted_key_ids}
    if observed_id in allowed_ids:
        result.update(
            {
                "status": PASS,
                "trusted": True,
                "matched": "trusted_key_id",
                "reason": "signing key id matches the trusted-signer policy",
            }
        )
        return result

    if policy.trusted_public_keys:
        observed_fingerprint = crypto_keys.public_key_id(public_key)
        for pem in policy.trusted_public_keys:
            try:
                trusted_id = _normalize_key_id(_key_id_from_pem(pem))
            except KeyConfigError as exc:
                raise TrustPolicyError(
                    f"invalid trusted public key in policy: {exc}"
                ) from None
            if trusted_id == _normalize_key_id(observed_fingerprint):
                result.update(
                    {
                        "status": PASS,
                        "trusted": True,
                        "matched": "trusted_public_key",
                        "reason": "signing public key matches the trusted-signer policy",
                    }
                )
                return result

    result.update(
        {
            "status": FAIL,
            "trusted": False,
            "reason": "signing key is not in the configured trusted-signer policy",
            "error_code": "untrusted_signer",
        }
    )
    return result
