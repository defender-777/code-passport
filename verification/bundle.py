"""Portable Code Passport verification bundle generator.

Produces a deterministic, self-describing bundle directory (and optional ZIP):

    verification-bundle/
      passport.json
      artifact/<artifact>
      attestation/envelope.json
      attestation/statement.json
      keys/public_key.pem
      transparency/rekor_entry.json        (optional)
      transparency/inclusion_proof.json    (optional)
      transparency/signed_checkpoint.json  (optional)
      verification/manifest.json

Private keys and API keys are never written; generated metadata files are
scanned for secret material before anything is written.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import zipfile
from pathlib import Path
from typing import Any

from crypto import dsse, hashing, intoto, keys as crypto_keys, rekor as crypto_rekor
from crypto.dsse import DSSEError
from crypto.intoto import StatementError
from crypto.keys import KeyConfigError

BUNDLE_ROOT_DIR = "verification-bundle"
FORMAT_BUNDLE = "code-passport-verification-bundle"
FORMAT_MANIFEST = "code-passport-bundle-manifest"
FORMAT_REKOR_ENTRY = "code-passport-rekor-entry"
FORMAT_INCLUSION_PROOF = "code-passport-inclusion-proof"
FORMAT_SIGNED_CHECKPOINT = "code-passport-signed-checkpoint"
FORMAT_VERSION = "1.0"

PASSPORT_PATH = "passport.json"
ENVELOPE_PATH = "attestation/envelope.json"
STATEMENT_PATH = "attestation/statement.json"
PUBLIC_KEY_PATH = "keys/public_key.pem"
MANIFEST_PATH = "verification/manifest.json"
REKOR_ENTRY_PATH = "transparency/rekor_entry.json"
INCLUSION_PROOF_PATH = "transparency/inclusion_proof.json"
SIGNED_CHECKPOINT_PATH = "transparency/signed_checkpoint.json"

MANDATORY_FILES: tuple[str, ...] = (
    PASSPORT_PATH,
    ENVELOPE_PATH,
    STATEMENT_PATH,
    PUBLIC_KEY_PATH,
    MANIFEST_PATH,
)
OPTIONAL_TRANSPARENCY_FILES: tuple[str, ...] = (
    REKOR_ENTRY_PATH,
    INCLUSION_PROOF_PATH,
    SIGNED_CHECKPOINT_PATH,
)

_ROLE_BY_PATH = {
    PASSPORT_PATH: "passport",
    ENVELOPE_PATH: "attestation_envelope",
    STATEMENT_PATH: "attestation_statement",
    PUBLIC_KEY_PATH: "public_key",
    REKOR_ENTRY_PATH: "rekor_entry",
    INCLUSION_PROOF_PATH: "inclusion_proof",
    SIGNED_CHECKPOINT_PATH: "signed_checkpoint",
}

_SECRET_PATTERNS: tuple[tuple[re.Pattern[bytes], str], ...] = (
    (re.compile(rb"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"), "private_key_pem"),
    (re.compile(rb"sk-or-v1-[A-Za-z0-9_-]{16,}"), "openrouter_api_key"),
    (re.compile(rb"sk-[A-Za-z0-9]{20,}"), "api_key"),
    (re.compile(rb"ghp_[A-Za-z0-9]{20,}"), "github_token"),
    (re.compile(rb"AKIA[0-9A-Z]{16}"), "aws_access_key"),
    (re.compile(rb"AIza[0-9A-Za-z_-]{30,}"), "google_api_key"),
)


class BundleError(ValueError):
    """Raised when a bundle cannot be created from the supplied inputs."""

    def __init__(
        self,
        message: str,
        *,
        code: str = "bundle_error",
        details: Any = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.details = details


def _json_bytes(value: Any) -> bytes:
    """Deterministic, readable JSON encoding."""
    return (
        json.dumps(value, sort_keys=True, indent=2, ensure_ascii=False) + "\n"
    ).encode("utf-8")


def sanitize_artifact_name(name: str) -> str:
    """Validate that an artifact name is a safe single filename."""
    if not isinstance(name, str) or not name or not name.strip():
        raise BundleError("artifact name is required", code="invalid_artifact_name")
    if name != name.strip():
        raise BundleError(
            "artifact name must not start or end with whitespace",
            code="invalid_artifact_name",
        )
    if (
        name in {".", ".."}
        or "/" in name
        or "\\" in name
        or "\x00" in name
        or ":" in name
        or any(ord(ch) < 32 or ord(ch) == 127 for ch in name)
    ):
        raise BundleError(
            "artifact name must be a plain filename without path components",
            code="invalid_artifact_name",
        )
    if len(name) > 128:
        raise BundleError("artifact name is too long", code="invalid_artifact_name")
    return name


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _decode_b64(value: Any, what: str) -> bytes:
    if not isinstance(value, str) or not value:
        raise BundleError(f"{what} must be a base64 string", code="invalid_rekor_record")
    try:
        return base64.b64decode(value, validate=True)
    except Exception:  # noqa: BLE001
        raise BundleError(
            f"{what} is not valid base64", code="invalid_rekor_record"
        ) from None


def _extract_record_source(
    rekor_record: Any,
    *,
    uuid: str | None = None,
) -> tuple[dict[str, Any], str | None, str | None]:
    """Accept a Rekor API record, wrapped response or client result."""
    if not isinstance(rekor_record, dict):
        raise BundleError(
            "rekor_record must be a JSON object", code="invalid_rekor_record"
        )
    found_uuid = uuid
    rekor_url: str | None = None
    source: Any = rekor_record
    if "ok" in rekor_record and "raw" in rekor_record:
        found_uuid = found_uuid or rekor_record.get("uuid")
        rekor_url = rekor_record.get("rekor_url")
        raw = rekor_record.get("raw")
        if isinstance(raw, dict):
            if found_uuid and isinstance(raw.get(found_uuid), dict):
                source = raw[found_uuid]
            elif len(raw) == 1 and isinstance(next(iter(raw.values())), dict):
                source = next(iter(raw.values()))
            else:
                source = raw
        else:
            raise BundleError(
                "Rekor client result has no record in 'raw'",
                code="invalid_rekor_record",
            )
    if isinstance(source, dict) and "body" not in source and len(source) == 1:
        only_key, only_value = next(iter(source.items()))
        if isinstance(only_value, dict) and "body" in only_value:
            found_uuid = found_uuid or only_key
            source = only_value
    if not isinstance(source, dict) or "body" not in source:
        raise BundleError(
            "Rekor record is missing its base64 'body' field",
            code="invalid_rekor_record",
        )
    return source, found_uuid, rekor_url


def normalize_inclusion_proof(
    raw: dict[str, Any],
    *,
    body_bytes: bytes | None = None,
    default_log_index: int | None = None,
    default_log_id: str | None = None,
) -> dict[str, Any]:
    """Normalize a Rekor-style or bundle-style inclusion proof."""
    if not isinstance(raw, dict):
        raise BundleError(
            "inclusion proof must be a JSON object", code="invalid_rekor_proof"
        )
    try:
        log_index = raw.get("logIndex", raw.get("log_index", default_log_index))
        if isinstance(log_index, str) and log_index.isdigit():
            log_index = int(log_index)
        if isinstance(log_index, bool) or not isinstance(log_index, int):
            raise ValueError("log_index must be an integer")
        tree_size = raw.get("treeSize", raw.get("tree_size"))
        if isinstance(tree_size, str) and tree_size.isdigit():
            tree_size = int(tree_size)
        if isinstance(tree_size, bool) or not isinstance(tree_size, int):
            raise ValueError("tree_size must be an integer")
        root_raw = raw.get("rootHash", raw.get("root_hash"))
        root_hash = crypto_rekor.normalize_hash_hex(root_raw)
        raw_hashes = raw.get("hashes")
        if isinstance(raw_hashes, (str, bytes)) or not isinstance(raw_hashes, (list, tuple)):
            raise ValueError("hashes must be a list")
        hashes = [crypto_rekor.normalize_hash_hex(item) for item in raw_hashes]
        leaf_raw = raw.get("leafHash", raw.get("leaf_hash"))
        if leaf_raw is not None:
            leaf_hash = crypto_rekor.normalize_hash_hex(leaf_raw)
        elif body_bytes is not None:
            leaf_hash = crypto_rekor.merkle_leaf_hash(body_bytes)
        else:
            raise ValueError("leaf_hash is required when no entry body is supplied")
        log_id = raw.get("logID", raw.get("log_id", default_log_id))
    except (ValueError, TypeError) as exc:
        raise BundleError(
            f"invalid inclusion proof: {exc}", code="invalid_rekor_proof"
        ) from None
    proof: dict[str, Any] = {
        "format": FORMAT_INCLUSION_PROOF,
        "format_version": FORMAT_VERSION,
        "hash_algorithm": "sha256",
        "leaf_hash_algorithm": "rfc6962-sha256",
        "log_index": log_index,
        "tree_size": tree_size,
        "root_hash": root_hash,
        "leaf_hash": leaf_hash,
        "hashes": hashes,
    }
    if log_id is not None:
        proof["log_id"] = str(log_id)
    return proof


def normalize_checkpoint(value: str | dict[str, Any]) -> dict[str, Any]:
    """Normalize a signed checkpoint note into the bundle wrapper."""
    if isinstance(value, dict):
        note = value.get("note", value.get("checkpoint"))
        if not isinstance(note, str):
            raise BundleError(
                "signed checkpoint JSON must contain a 'note' string",
                code="invalid_rekor_checkpoint",
            )
    elif isinstance(value, str):
        note = value
    else:
        raise BundleError(
            "signed checkpoint must be a note string or JSON object",
            code="invalid_rekor_checkpoint",
        )
    try:
        parsed = crypto_rekor.parse_checkpoint(note)
    except ValueError as exc:
        raise BundleError(
            f"invalid signed checkpoint: {exc}", code="invalid_rekor_checkpoint"
        ) from None
    return {
        "format": FORMAT_SIGNED_CHECKPOINT,
        "format_version": FORMAT_VERSION,
        "note": note,
        "origin": parsed["origin"],
        "tree_size": parsed["tree_size"],
        "root_hash": parsed["root_hash"],
    }


def _evidence_from_record(
    rekor_record: Any,
    *,
    uuid: str | None = None,
    rekor_url: str | None = None,
) -> dict[str, Any]:
    source, found_uuid, found_url = _extract_record_source(rekor_record, uuid=uuid)
    body_b64 = source.get("body")
    body_bytes = _decode_b64(body_b64, "Rekor entry body")
    try:
        entry_json = json.loads(body_bytes.decode("utf-8"))
    except Exception:  # noqa: BLE001
        raise BundleError(
            "Rekor entry body is not valid JSON", code="invalid_rekor_record"
        ) from None
    if not isinstance(entry_json, dict):
        raise BundleError(
            "Rekor entry body must be a JSON object", code="invalid_rekor_record"
        )
    log_index = source.get("logIndex", source.get("log_index"))
    integrated_time = source.get("integratedTime", source.get("integrated_time"))
    log_id = source.get("logID", source.get("log_id"))
    entry_file: dict[str, Any] = {
        "format": FORMAT_REKOR_ENTRY,
        "format_version": FORMAT_VERSION,
        "uuid": found_uuid,
        "log_index": log_index,
        "integrated_time": integrated_time,
        "log_id": str(log_id) if log_id is not None else None,
        "body_b64": body_b64,
        "entry": entry_json,
    }
    if rekor_url or found_url:
        entry_file["rekor_url"] = rekor_url or found_url

    proof_file = None
    checkpoint_note = None
    verification = source.get("verification")
    if isinstance(verification, dict):
        inclusion = verification.get("inclusionProof")
        if isinstance(inclusion, dict):
            proof_file = normalize_inclusion_proof(
                inclusion,
                body_bytes=body_bytes,
                default_log_index=log_index if isinstance(log_index, int) else None,
                default_log_id=str(log_id) if log_id is not None else None,
            )
            checkpoint = inclusion.get("checkpoint")
            if isinstance(checkpoint, str) and checkpoint.strip():
                checkpoint_note = checkpoint
    return {
        "entry": entry_file,
        "inclusion_proof": proof_file,
        "checkpoint": checkpoint_note,
        "body_bytes": body_bytes,
    }


def _scan_for_secrets(files: dict[str, bytes], *, skip: set[str] | None = None) -> None:
    skip = skip or set()
    for path, content in files.items():
        if path in skip:
            continue
        for pattern, label in _SECRET_PATTERNS:
            if pattern.search(content):
                raise BundleError(
                    f"refusing to write bundle: possible {label} detected in {path}",
                    code="secret_material_detected",
                    details={"path": path},
                )


def build_bundle_files(
    *,
    artifact_name: str,
    artifact_content: str | bytes,
    envelope: dict[str, Any],
    public_key_pem: str,
    statement: dict[str, Any] | None = None,
    passport_extra: dict[str, Any] | None = None,
    rekor_record: dict[str, Any] | None = None,
    rekor_uuid: str | None = None,
    inclusion_proof: dict[str, Any] | None = None,
    signed_checkpoint: str | dict[str, Any] | None = None,
    created_at: str | None = None,
    verify_signature: bool = True,
) -> dict[str, bytes]:
    """Build the complete in-memory bundle file map (relative path -> bytes)."""
    name = sanitize_artifact_name(artifact_name)
    if isinstance(artifact_content, str):
        artifact_bytes = artifact_content.encode("utf-8")
    elif isinstance(artifact_content, (bytes, bytearray)):
        artifact_bytes = bytes(artifact_content)
    else:
        raise BundleError(
            "artifact_content must be str or bytes", code="invalid_artifact"
        )
    if not isinstance(public_key_pem, str) or not public_key_pem.strip():
        raise BundleError("public_key_pem is required", code="missing_public_key")
    if "PRIVATE KEY" in public_key_pem:
        raise BundleError(
            "refusing to include private key material in a bundle",
            code="private_key_in_bundle",
        )
    try:
        public_key = crypto_keys.load_public_key(public_key=public_key_pem)
    except KeyConfigError:
        raise BundleError(
            "public_key_pem is not a valid Ed25519 public key",
            code="invalid_public_key",
        ) from None
    normalized_pem = crypto_keys.public_key_pem(public_key)
    signer_info = crypto_keys.public_key_info(public_key)

    if not isinstance(envelope, dict):
        raise BundleError("envelope must be a JSON object", code="invalid_envelope")
    if envelope.get("payloadType") != dsse.DSSE_PAYLOAD_TYPE:
        raise BundleError(
            "envelope payloadType must be application/vnd.in-toto+json",
            code="unsupported_payload_type",
        )
    if verify_signature:
        verified = dsse.verify_envelope(
            envelope, public_key, verify_statement=False
        )
        if not verified.get("valid"):
            raise BundleError(
                f"envelope signature does not verify: {verified.get('error')}",
                code="invalid_envelope_signature",
            )
    try:
        payload_statement = dsse.parse_envelope_payload(envelope)
    except DSSEError as exc:
        raise BundleError(str(exc), code="invalid_envelope") from None
    if statement is None:
        statement = payload_statement
    elif statement != payload_statement:
        raise BundleError(
            "statement does not match the signed envelope payload",
            code="statement_mismatch",
        )
    try:
        intoto.validate_statement(statement)
    except StatementError as exc:
        raise BundleError(
            f"invalid in-toto statement: {exc}", code="invalid_statement"
        ) from None

    artifact_sha = hashing.hash_content(artifact_bytes)
    subject = (statement.get("subject") or [{}])[0]
    subject_digest = (subject.get("digest") or {}).get("sha256")
    if not isinstance(subject_digest, str) or subject_digest.lower() != artifact_sha:
        raise BundleError(
            "attestation subject digest does not match the artifact",
            code="subject_artifact_mismatch",
        )
    if subject.get("name") != name:
        raise BundleError(
            "attestation subject name does not match the artifact name",
            code="subject_name_mismatch",
        )

    entry_file: dict[str, Any] | None = None
    proof_file: dict[str, Any] | None = None
    checkpoint_file: dict[str, Any] | None = None
    body_bytes: bytes | None = None
    if rekor_record is not None:
        extracted = _evidence_from_record(
            rekor_record, uuid=rekor_uuid
        )
        entry_file = extracted["entry"]
        proof_file = extracted["inclusion_proof"]
        body_bytes = extracted["body_bytes"]
        if extracted["checkpoint"]:
            checkpoint_file = normalize_checkpoint(extracted["checkpoint"])

    if inclusion_proof is not None:
        if not isinstance(inclusion_proof, dict):
            raise BundleError(
                "inclusion_proof must be a JSON object",
                code="invalid_rekor_proof",
            )
        proof_file = normalize_inclusion_proof(
            inclusion_proof,
            body_bytes=body_bytes,
            default_log_index=(
                entry_file.get("log_index") if entry_file else None
            ),
            default_log_id=(entry_file.get("log_id") if entry_file else None),
        )
        embedded_checkpoint = inclusion_proof.get("checkpoint")
        if (
            signed_checkpoint is None
            and checkpoint_file is None
            and isinstance(embedded_checkpoint, str)
            and embedded_checkpoint.strip()
        ):
            checkpoint_file = normalize_checkpoint(embedded_checkpoint)

    if signed_checkpoint is not None:
        checkpoint_file = normalize_checkpoint(signed_checkpoint)

    if proof_file is not None:
        if isinstance(proof_file.get("log_index"), int) and entry_file is not None:
            entry_index = entry_file.get("log_index")
            if isinstance(entry_index, int) and entry_index != proof_file["log_index"]:
                raise BundleError(
                    "inclusion proof log_index does not match the Rekor entry",
                    code="evidence_mismatch",
                )
        if checkpoint_file is not None:
            if (
                checkpoint_file["tree_size"] != proof_file["tree_size"]
                or checkpoint_file["root_hash"] != proof_file["root_hash"]
            ):
                raise BundleError(
                    "signed checkpoint does not match the inclusion proof root/tree size",
                    code="evidence_mismatch",
                )
        if entry_file is not None and body_bytes is not None:
            expected_leaf = crypto_rekor.merkle_leaf_hash(body_bytes)
            if proof_file.get("leaf_hash") != expected_leaf:
                raise BundleError(
                    "inclusion proof leaf hash does not match the Rekor entry body",
                    code="evidence_mismatch",
                )

    created = created_at or intoto.utc_now_iso()
    files: dict[str, bytes] = {}
    artifact_path = f"artifact/{name}"
    files[artifact_path] = artifact_bytes
    files[ENVELOPE_PATH] = _json_bytes(envelope)
    files[STATEMENT_PATH] = _json_bytes(statement)
    files[PUBLIC_KEY_PATH] = normalized_pem.encode("utf-8")

    transparency: dict[str, Any] = {
        "available": bool(entry_file or proof_file or checkpoint_file),
        "rekor_entry": REKOR_ENTRY_PATH if entry_file else None,
        "inclusion_proof": INCLUSION_PROOF_PATH if proof_file else None,
        "signed_checkpoint": SIGNED_CHECKPOINT_PATH if checkpoint_file else None,
        "uuid": (entry_file or {}).get("uuid"),
        "log_index": (
            (entry_file or {}).get("log_index")
            if (entry_file or {}).get("log_index") is not None
            else (proof_file or {}).get("log_index")
        ),
        "log_id": (entry_file or {}).get("log_id"),
    }
    passport: dict[str, Any] = {
        "format": FORMAT_BUNDLE,
        "format_version": FORMAT_VERSION,
        "passport_id": _sha256_hex(hashing.canonical_json(statement)),
        "created_at": created,
        "artifact": {
            "name": name,
            "path": artifact_path,
            "algorithm": "sha256",
            "sha256": artifact_sha,
            "size": len(artifact_bytes),
        },
        "attestation": {
            "envelope_path": ENVELOPE_PATH,
            "statement_path": STATEMENT_PATH,
            "payload_type": dsse.DSSE_PAYLOAD_TYPE,
        },
        "signer": {
            "algorithm": signer_info["algorithm"],
            "key_id": signer_info["key_id"],
            "public_key_path": PUBLIC_KEY_PATH,
        },
        "transparency": transparency,
    }
    if passport_extra is not None:
        if not isinstance(passport_extra, dict):
            raise BundleError(
                "passport_extra must be a JSON object", code="invalid_passport_extra"
            )
        passport["metadata"] = passport_extra
    files[PASSPORT_PATH] = _json_bytes(passport)

    if entry_file is not None:
        files[REKOR_ENTRY_PATH] = _json_bytes(entry_file)
    if proof_file is not None:
        files[INCLUSION_PROOF_PATH] = _json_bytes(proof_file)
    if checkpoint_file is not None:
        files[SIGNED_CHECKPOINT_PATH] = _json_bytes(checkpoint_file)

    entries: list[dict[str, Any]] = []
    for path in sorted(files):
        if path == MANIFEST_PATH:
            continue
        content = files[path]
        role = _ROLE_BY_PATH.get(path)
        if role is None and path.startswith("artifact/"):
            role = "artifact"
        entries.append(
            {
                "path": path,
                "role": role or "unknown",
                "required": path not in OPTIONAL_TRANSPARENCY_FILES,
                "sha256": _sha256_hex(content),
                "size": len(content),
            }
        )
    required_files = sorted(
        set(MANDATORY_FILES) | {artifact_path}
    )
    manifest: dict[str, Any] = {
        "format": FORMAT_MANIFEST,
        "format_version": FORMAT_VERSION,
        "bundle_root": BUNDLE_ROOT_DIR,
        "created_at": created,
        "algorithm": "sha256",
        "required_files": required_files,
        "optional_files": sorted(OPTIONAL_TRANSPARENCY_FILES),
        "files": entries,
    }
    manifest["self_integrity"] = {
        "algorithm": "sha256",
        "value": _sha256_hex(hashing.canonical_json(manifest)),
        "covers": "manifest content excluding self_integrity",
    }
    manifest_bytes = _json_bytes(manifest)
    files[MANIFEST_PATH] = manifest_bytes

    _scan_for_secrets(files, skip={artifact_path})
    return files


def write_bundle_directory(
    files: dict[str, bytes],
    output_dir: str | Path,
    *,
    overwrite: bool = False,
) -> Path:
    """Write bundle files under output_dir using safe relative paths."""
    root = Path(output_dir)
    if root.exists():
        if not root.is_dir():
            raise BundleError(
                "output path exists and is not a directory",
                code="output_exists",
            )
        if any(root.iterdir()) and not overwrite:
            raise BundleError(
                "output directory already exists and is not empty",
                code="output_exists",
            )
    else:
        root.mkdir(parents=True)
    resolved_root = root.resolve()
    for rel_path, content in files.items():
        parts = Path(rel_path).parts
        if (
            not rel_path
            or rel_path.startswith("/")
            or "\\" in rel_path
            or any(part in ("", ".", "..") for part in parts)
        ):
            raise BundleError(
                "refusing to write unsafe relative path", code="unsafe_bundle_path"
            )
        target = (root / rel_path).resolve()
        try:
            target.relative_to(resolved_root)
        except ValueError:
            raise BundleError(
                "refusing to write outside the bundle directory",
                code="unsafe_bundle_path",
            ) from None
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content)
    return root


def write_bundle_zip(files: dict[str, bytes], zip_path: str | Path) -> Path:
    """Write a deterministic ZIP archive with a verification-bundle/ root."""
    path = Path(zip_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(
        path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9
    ) as archive:
        for rel_path in sorted(files):
            info = zipfile.ZipInfo(
                filename=f"{BUNDLE_ROOT_DIR}/{rel_path}",
                date_time=(1980, 1, 1, 0, 0, 0),
            )
            info.compress_type = zipfile.ZIP_DEFLATED
            info.create_system = 3
            info.external_attr = (0o100644 & 0xFFFF) << 16
            archive.writestr(
                info,
                files[rel_path],
                compress_type=zipfile.ZIP_DEFLATED,
                compresslevel=9,
            )
    return path


def create_bundle(
    output_dir: str | Path,
    *,
    artifact_name: str,
    artifact_content: str | bytes,
    envelope: dict[str, Any],
    public_key_pem: str,
    statement: dict[str, Any] | None = None,
    passport_extra: dict[str, Any] | None = None,
    rekor_record: dict[str, Any] | None = None,
    rekor_uuid: str | None = None,
    inclusion_proof: dict[str, Any] | None = None,
    signed_checkpoint: str | dict[str, Any] | None = None,
    created_at: str | None = None,
    zip_path: str | Path | None = None,
    overwrite: bool = False,
    verify_signature: bool = True,
) -> dict[str, Any]:
    """Create a verification bundle directory and optional ZIP archive."""
    files = build_bundle_files(
        artifact_name=artifact_name,
        artifact_content=artifact_content,
        envelope=envelope,
        public_key_pem=public_key_pem,
        statement=statement,
        passport_extra=passport_extra,
        rekor_record=rekor_record,
        rekor_uuid=rekor_uuid,
        inclusion_proof=inclusion_proof,
        signed_checkpoint=signed_checkpoint,
        created_at=created_at,
        verify_signature=verify_signature,
    )
    bundle_dir = write_bundle_directory(files, output_dir, overwrite=overwrite)
    zip_result = None
    if zip_path is not None:
        zip_file = write_bundle_zip(files, zip_path)
        zip_result = {
            "path": str(zip_file),
            "sha256": _sha256_hex(zip_file.read_bytes()),
            "size": zip_file.stat().st_size,
        }
    manifest = json.loads(files[MANIFEST_PATH].decode("utf-8"))
    passport = json.loads(files[PASSPORT_PATH].decode("utf-8"))
    return {
        "ok": True,
        "bundle_dir": str(bundle_dir),
        "zip": zip_result,
        "artifact_name": passport["artifact"]["name"],
        "artifact_sha256": passport["artifact"]["sha256"],
        "key_id": passport["signer"]["key_id"],
        "files": [
            {
                "path": entry["path"],
                "role": entry["role"],
                "required": entry["required"],
                "sha256": entry["sha256"],
                "size": entry["size"],
            }
            for entry in manifest["files"]
        ],
        "manifest_self_integrity": manifest["self_integrity"]["value"],
        "transparency": passport["transparency"],
    }


def create_bundle_from_attestation(
    output_dir: str | Path,
    attestation_result: dict[str, Any],
    artifact_content: str | bytes,
    *,
    artifact_name: str | None = None,
    **kwargs: Any,
) -> dict[str, Any]:
    """Convenience wrapper around agent.passport_service.create_attestation output."""
    if not isinstance(attestation_result, dict) or not attestation_result.get("ok"):
        raise BundleError(
            "attestation result must be a successful create_attestation result",
            code="invalid_attestation_result",
        )
    envelope = attestation_result.get("envelope")
    statement = attestation_result.get("statement")
    public_key_pem = attestation_result.get("public_key_pem")
    if not isinstance(envelope, dict) or not isinstance(statement, dict):
        raise BundleError(
            "attestation result is missing envelope or statement",
            code="invalid_attestation_result",
        )
    if not isinstance(public_key_pem, str):
        raise BundleError(
            "attestation result is missing public_key_pem",
            code="invalid_attestation_result",
        )
    if artifact_name is None:
        subject = (statement.get("subject") or [{}])[0]
        artifact_name = subject.get("name")
    if not isinstance(artifact_name, str):
        raise BundleError(
            "artifact_name could not be determined from the statement",
            code="invalid_artifact_name",
        )
    kwargs.pop("public_key_pem", None)
    kwargs.pop("statement", None)
    kwargs.pop("envelope", None)
    return create_bundle(
        output_dir,
        artifact_name=artifact_name,
        artifact_content=artifact_content,
        envelope=envelope,
        public_key_pem=public_key_pem,
        statement=statement,
        **kwargs,
    )
