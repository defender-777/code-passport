"""Offline and online verification of Code Passport bundles.

Loads a bundle directory or ZIP archive with strict safety limits (no path
traversal, no symlinks, bounded size and file counts), then independently
checks:

- artifact SHA-256 against the passport and the in-toto subject
- Ed25519 public key parsing (Ed25519 only)
- DSSE signature over the DSSE PAE bytes
- in-toto Statement v1 structure and consistency with the signed payload
- bundle manifest integrity and required-file completeness
- optional trust policy (trusted signers, trusted Rekor log)
- optional Rekor transparency evidence (offline files or live API)

All cryptographic primitives come from the existing ``crypto`` package.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import stat
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from crypto import dsse, hashing, intoto, keys as crypto_keys, rekor as crypto_rekor
from crypto.dsse import DSSEError
from crypto.intoto import StatementError
from crypto.keys import KeyConfigError

from . import bundle as bundle_mod
from .report import (
    FAIL,
    NOT_CHECKED,
    PASS,
    build_report,
    fail_check,
    not_checked_check,
    pass_check,
)
from .trust import TrustPolicy, TrustPolicyError, evaluate_signer_trust

REQUIRED_FILES: tuple[str, ...] = bundle_mod.MANDATORY_FILES


@dataclass(frozen=True)
class BundleLimits:
    """Hard limits applied while loading untrusted bundle archives."""

    max_archive_bytes: int = 50 * 1024 * 1024
    max_total_bytes: int = 100 * 1024 * 1024
    max_file_bytes: int = 25 * 1024 * 1024
    max_json_bytes: int = 2 * 1024 * 1024
    max_files: int = 200
    max_depth: int = 8
    max_path_length: int = 255


class BundleLoadError(ValueError):
    """Raised when a bundle cannot be safely loaded."""

    def __init__(
        self,
        message: str,
        *,
        code: str = "invalid_bundle",
        details: Any = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.details = details


# ---------------------------------------------------------------------------
# Safe bundle loading
# ---------------------------------------------------------------------------


def _split_safe_name(name: str, limits: BundleLimits) -> list[str]:
    """Validate an archive-relative path and return its components."""
    if not isinstance(name, str) or not name:
        raise BundleLoadError(
            "archive entry has an empty name", code="unsafe_bundle_path"
        )
    if "\x00" in name:
        raise BundleLoadError(
            "archive entry name contains a NUL byte", code="unsafe_bundle_path"
        )
    if "\\" in name:
        raise BundleLoadError(
            f"archive entry uses backslashes: {name!r}", code="unsafe_bundle_path"
        )
    if name.startswith("/") or (len(name) > 1 and name[1] == ":"):
        raise BundleLoadError(
            f"archive entry has an absolute path: {name!r}",
            code="unsafe_bundle_path",
        )
    if len(name) > limits.max_path_length:
        raise BundleLoadError(
            "archive entry path is too long", code="unsafe_bundle_path"
        )
    raw_parts = name.split("/")
    parts: list[str] = []
    for part in raw_parts:
        if part == "":
            raise BundleLoadError(
                f"archive entry has an empty path component: {name!r}",
                code="unsafe_bundle_path",
            )
        if part in {".", ".."}:
            raise BundleLoadError(
                f"archive entry attempts path traversal: {name!r}",
                code="unsafe_bundle_path",
            )
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in part):
            raise BundleLoadError(
                "archive entry name contains control characters",
                code="unsafe_bundle_path",
            )
        if ":" in part:
            raise BundleLoadError(
                f"archive entry name contains a colon: {name!r}",
                code="unsafe_bundle_path",
            )
        parts.append(part)
    if len(parts) > limits.max_depth:
        raise BundleLoadError(
            "archive entry nesting depth exceeds the configured limit",
            code="bundle_too_deep",
        )
    return parts


def _strip_common_root(
    entries: list[tuple[list[str], Any]],
) -> list[tuple[list[str], Any]]:
    """Strip a single shared top-level directory (e.g. verification-bundle/)."""
    files = [parts for parts, _ in entries if len(parts) > 1]
    if not files or len(files) != len(entries):
        return entries
    first = entries[0][0][0]
    if all(parts[0] == first for parts, _ in entries):
        stripped = []
        for parts, payload in entries:
            new_parts = parts[1:]
            if not new_parts:
                raise BundleLoadError(
                    "archive entry resolves to the bundle root",
                    code="unsafe_bundle_path",
                )
            stripped.append((new_parts, payload))
        return stripped
    return entries


def _load_zip_bundle(path: Path, limits: BundleLimits) -> dict[str, bytes]:
    try:
        size = path.stat().st_size
    except OSError as exc:
        raise BundleLoadError(
            f"cannot read bundle: {exc}", code="bundle_unreadable"
        ) from None
    if size > limits.max_archive_bytes:
        raise BundleLoadError(
            f"archive is {size} bytes, above the {limits.max_archive_bytes} byte limit",
            code="archive_too_large",
        )
    try:
        archive = zipfile.ZipFile(path)
    except zipfile.BadZipFile as exc:
        raise BundleLoadError(
            f"bundle is not a valid ZIP archive: {exc}", code="invalid_zip"
        ) from None
    except OSError as exc:
        raise BundleLoadError(
            f"cannot read bundle: {exc}", code="bundle_unreadable"
        ) from None
    with archive:
        infos = archive.infolist()
        if len(infos) > limits.max_files:
            raise BundleLoadError(
                f"archive has {len(infos)} entries, above the {limits.max_files} file limit",
                code="too_many_files",
            )
        declared_total = 0
        entries: list[tuple[list[str], zipfile.ZipInfo]] = []
        for info in infos:
            name = info.filename
            if name.endswith("/"):
                _split_safe_name(name.rstrip("/"), limits)
                continue
            if info.flag_bits & 0x1:
                raise BundleLoadError(
                    "encrypted archive entries are not supported",
                    code="encrypted_archive",
                )
            mode_bits = stat.S_IFMT((info.external_attr >> 16) & 0xFFFF)
            if mode_bits == stat.S_IFLNK:
                raise BundleLoadError(
                    f"archive contains a symbolic link: {name!r}",
                    code="unsafe_bundle_path",
                )
            parts = _split_safe_name(name, limits)
            declared_total += max(0, int(info.file_size or 0))
            if declared_total > limits.max_total_bytes:
                raise BundleLoadError(
                    "archive decompressed size exceeds the configured limit",
                    code="archive_too_large",
                )
            entries.append((parts, info))
        entries = _strip_common_root(entries)
        files: dict[str, bytes] = {}
        total = 0
        for parts, info in entries:
            rel = "/".join(parts)
            if rel in files:
                raise BundleLoadError(
                    f"archive contains a duplicate entry: {rel}",
                    code="duplicate_bundle_path",
                )
            try:
                with archive.open(info) as handle:
                    data = handle.read(limits.max_file_bytes + 1)
            except (zipfile.BadZipFile, RuntimeError, OSError) as exc:
                raise BundleLoadError(
                    f"cannot read archive entry {rel}: {exc}", code="invalid_zip"
                ) from None
            if len(data) > limits.max_file_bytes:
                raise BundleLoadError(
                    f"archive entry {rel} exceeds the per-file size limit",
                    code="archive_too_large",
                )
            total += len(data)
            if total > limits.max_total_bytes:
                raise BundleLoadError(
                    "archive decompressed size exceeds the configured limit",
                    code="archive_too_large",
                )
            files[rel] = data
    return files


def _load_directory_bundle(root: Path, limits: BundleLimits) -> dict[str, bytes]:
    files: dict[str, bytes] = {}
    total = 0
    count = 0
    for current, dirnames, filenames in os.walk(root, followlinks=False):
        current_path = Path(current)
        rel_dir = current_path.relative_to(root)
        depth = 0 if str(rel_dir) == "." else len(rel_dir.parts)
        if depth > limits.max_depth:
            raise BundleLoadError(
                "bundle directory is nested too deeply", code="bundle_too_deep"
            )
        for entry_name in list(dirnames) + list(filenames):
            p = current_path / entry_name
            if p.is_symlink():
                raise BundleLoadError(
                    f"bundle contains a symbolic link: {p.name}",
                    code="unsafe_bundle_path",
                )
        for filename in filenames:
            p = current_path / filename
            rel_parts = list(p.relative_to(root).parts)
            if len(rel_parts) > limits.max_depth:
                raise BundleLoadError(
                    "bundle directory is nested too deeply", code="bundle_too_deep"
                )
            try:
                st = p.lstat()
            except OSError as exc:
                raise BundleLoadError(
                    f"cannot read bundle file: {exc}", code="bundle_unreadable"
                ) from None
            if not stat.S_ISREG(st.st_mode):
                raise BundleLoadError(
                    f"bundle contains a non-regular file: {p.name}",
                    code="unsafe_bundle_path",
                )
            count += 1
            if count > limits.max_files:
                raise BundleLoadError(
                    "bundle contains too many files", code="too_many_files"
                )
            if st.st_size > limits.max_file_bytes:
                raise BundleLoadError(
                    f"bundle file {p.name} exceeds the per-file size limit",
                    code="archive_too_large",
                )
            total += st.st_size
            if total > limits.max_total_bytes:
                raise BundleLoadError(
                    "bundle total size exceeds the configured limit",
                    code="archive_too_large",
                )
            try:
                files["/".join(rel_parts)] = p.read_bytes()
            except OSError as exc:
                raise BundleLoadError(
                    f"cannot read bundle file: {exc}", code="bundle_unreadable"
                ) from None
    return files


def load_bundle(path: str | Path, limits: BundleLimits | None = None) -> dict[str, Any]:
    """Load a bundle directory or ZIP into a normalized ``{path: bytes}`` map."""
    limits = limits or BundleLimits()
    target = Path(path)
    if not target.exists():
        raise BundleLoadError(
            f"bundle path does not exist: {target}", code="bundle_not_found"
        )
    if target.is_dir():
        if target.is_symlink():
            raise BundleLoadError(
                "bundle path must not be a symbolic link", code="unsafe_bundle_path"
            )
        files = _load_directory_bundle(target, limits)
        kind = "directory"
    elif target.is_file():
        files = _load_zip_bundle(target, limits)
        kind = "zip"
    else:
        raise BundleLoadError(
            "bundle path is neither a file nor a directory", code="bundle_unreadable"
        )
    if not files:
        raise BundleLoadError("bundle contains no files", code="empty_bundle")
    return {
        "source": str(target),
        "kind": kind,
        "files": files,
        "file_count": len(files),
        "total_size": sum(len(v) for v in files.values()),
    }


# ---------------------------------------------------------------------------
# Small parsing helpers
# ---------------------------------------------------------------------------


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _parse_json_object(
    files: dict[str, bytes],
    path: str,
    limits: BundleLimits,
) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    raw = files.get(path)
    if raw is None:
        return None, {
            "code": "missing_file",
            "file": path,
            "message": f"{path} is missing",
        }
    if len(raw) > limits.max_json_bytes:
        return None, {
            "code": "json_too_large",
            "file": path,
            "message": f"{path} exceeds the JSON size limit",
        }
    try:
        decoded = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        return None, {
            "code": "malformed_json",
            "file": path,
            "message": f"{path} is not valid JSON: {exc}",
        }
    if not isinstance(decoded, dict):
        return None, {
            "code": "unexpected_json_type",
            "file": path,
            "message": f"{path} must contain a JSON object",
        }
    return decoded, None


def _check_public_key(pem_bytes: bytes) -> tuple[Ed25519PublicKey | None, str | None]:
    try:
        pem_text = pem_bytes.decode("utf-8")
    except UnicodeDecodeError:
        return None, "public key file is not valid UTF-8 PEM"
    if "PRIVATE KEY" in pem_text:
        return None, "public key file contains private key material"
    try:
        key = crypto_keys.load_public_key(public_key=pem_text)
    except KeyConfigError as exc:
        return None, f"public key could not be loaded: {exc}"
    if not isinstance(key, Ed25519PublicKey):
        return None, "public key is not an Ed25519 key"
    return key, None


# ---------------------------------------------------------------------------
# Individual checks
# ---------------------------------------------------------------------------


def _checks_bundle_integrity(
    files: dict[str, bytes],
    limits: BundleLimits,
    passport_obj: dict[str, Any] | None,
    manifest_obj: dict[str, Any] | None,
    key_id_from_key: str | None,
    parse_errors: dict[str, dict[str, Any]],
    key_error: str | None = None,
) -> dict[str, Any]:
    label = "Bundle integrity"
    problems: list[dict[str, Any]] = []
    details: dict[str, Any] = {}

    for path in REQUIRED_FILES:
        if path not in files:
            problems.append({"code": "missing_required_file", "file": path})
    if parse_errors:
        for path, err in sorted(parse_errors.items()):
            problems.append(err)
        details["parse_errors"] = parse_errors
    if key_error is not None:
        problems.append(
            {
                "code": "invalid_public_key",
                "file": bundle_mod.PUBLIC_KEY_PATH,
                "message": key_error,
            }
        )

    if manifest_obj is not None:
        manifest = manifest_obj
        if manifest.get("format") != bundle_mod.FORMAT_MANIFEST:
            problems.append(
                {"code": "invalid_manifest_format", "file": bundle_mod.MANIFEST_PATH}
            )
        self_integrity = manifest.get("self_integrity")
        if not isinstance(self_integrity, dict) or not isinstance(
            self_integrity.get("value"), str
        ):
            problems.append(
                {
                    "code": "manifest_self_integrity_missing",
                    "file": bundle_mod.MANIFEST_PATH,
                }
            )
        else:
            body = {k: v for k, v in manifest.items() if k != "self_integrity"}
            try:
                computed = _sha256_hex(hashing.canonical_json(body))
            except Exception:  # noqa: BLE001
                computed = None
            if computed is None or computed != str(self_integrity["value"]).lower():
                problems.append(
                    {
                        "code": "manifest_self_integrity_mismatch",
                        "file": bundle_mod.MANIFEST_PATH,
                        "expected": str(self_integrity.get("value")),
                        "computed": computed,
                    }
                )
        entries = manifest.get("files")
        if not isinstance(entries, list) or not entries:
            problems.append(
                {"code": "manifest_files_invalid", "file": bundle_mod.MANIFEST_PATH}
            )
            entries = []
        listed: set[str] = set()
        for entry in entries:
            if not isinstance(entry, dict) or not isinstance(entry.get("path"), str):
                problems.append(
                    {"code": "manifest_entry_invalid", "file": bundle_mod.MANIFEST_PATH}
                )
                continue
            rel = entry["path"]
            if rel in listed:
                problems.append({"code": "manifest_duplicate_entry", "file": rel})
                continue
            listed.add(rel)
            data = files.get(rel)
            if data is None:
                if entry.get("required", True):
                    problems.append({"code": "missing_listed_file", "file": rel})
                continue
            expected_sha = entry.get("sha256")
            if (
                not isinstance(expected_sha, str)
                or _sha256_hex(data) != expected_sha.lower()
            ):
                problems.append(
                    {
                        "code": "manifest_digest_mismatch",
                        "file": rel,
                        "expected": expected_sha,
                        "computed": _sha256_hex(data),
                    }
                )
            expected_size = entry.get("size")
            if isinstance(expected_size, int) and expected_size != len(data):
                problems.append(
                    {
                        "code": "manifest_size_mismatch",
                        "file": rel,
                        "expected": expected_size,
                        "computed": len(data),
                    }
                )
        unlisted = sorted(
            p for p in files if p != bundle_mod.MANIFEST_PATH and p not in listed
        )
        if unlisted:
            problems.append({"code": "unlisted_bundle_files", "files": unlisted})
        required_files = manifest.get("required_files")
        if not isinstance(required_files, list):
            problems.append({"code": "manifest_required_files_invalid"})
        else:
            for path in required_files:
                if isinstance(path, str) and path not in files:
                    problems.append({"code": "missing_required_file", "file": path})
            for path in REQUIRED_FILES:
                if path != bundle_mod.MANIFEST_PATH and path not in required_files:
                    # artifact path is dynamic and added separately
                    problems.append(
                        {"code": "manifest_does_not_mark_required", "file": path}
                    )
        details["manifest_files_checked"] = len(listed)

    if passport_obj is not None and key_id_from_key is not None:
        signer = passport_obj.get("signer")
        if not isinstance(signer, dict):
            problems.append({"code": "invalid_passport_signer"})
        elif (
            isinstance(signer.get("key_id"), str)
            and signer["key_id"] != key_id_from_key
        ):
            problems.append(
                {
                    "code": "passport_key_id_mismatch",
                    "passport_key_id": signer["key_id"],
                    "public_key_id": key_id_from_key,
                }
            )

    if problems:
        # de-duplicate identical missing required file entries
        seen: set[str] = set()
        unique_problems = []
        for p in problems:
            marker = json.dumps(p, sort_keys=True)
            if marker not in seen:
                seen.add(marker)
                unique_problems.append(p)
        details["problems"] = unique_problems
        first = unique_problems[0]
        reason = first.get("message") or (
            first.get("code", "integrity problem")
            + (f": {first.get('file')}" if first.get("file") else "")
        )
        code = first.get("code", "bundle_integrity_failed")
        return fail_check(
            label,
            f"bundle integrity check failed: {reason}",
            error_code=code,
            details=details,
        )
    return pass_check(
        label, reason="manifest, required files and digests are intact", details=details
    )


def _check_artifact_digest(
    files: dict[str, bytes],
    passport_obj: dict[str, Any] | None,
    limits: BundleLimits,
) -> tuple[dict[str, Any], bytes | None, str | None]:
    label = "Artifact digest"
    if passport_obj is None:
        return not_checked_check(label, "passport.json is unavailable"), None, None
    artifact_obj = passport_obj.get("artifact")
    if not isinstance(artifact_obj, dict):
        return (
            fail_check(
                label,
                "passport.json has no artifact section",
                error_code="invalid_passport",
            ),
            None,
            None,
        )
    name = artifact_obj.get("name")
    rel_path = artifact_obj.get("path") or (
        f"artifact/{name}" if isinstance(name, str) else None
    )
    expected_sha = artifact_obj.get("sha256")
    if (
        not isinstance(name, str)
        or not isinstance(rel_path, str)
        or not isinstance(expected_sha, str)
    ):
        return (
            fail_check(
                label,
                "passport artifact name, path or sha256 is missing",
                error_code="invalid_passport",
            ),
            None,
            None,
        )
    try:
        bundle_mod.sanitize_artifact_name(name)
    except bundle_mod.BundleError as exc:
        return (
            fail_check(
                label,
                f"invalid artifact name in passport: {exc}",
                error_code="invalid_passport",
            ),
            None,
            None,
        )
    if rel_path != f"artifact/{name}":
        return (
            fail_check(
                label,
                "passport artifact path does not match artifact/<name>",
                error_code="invalid_artifact_path",
            ),
            None,
            None,
        )
    data = files.get(rel_path)
    if data is None:
        return (
            fail_check(
                label,
                f"artifact file is missing from the bundle: {rel_path}",
                error_code="missing_artifact",
            ),
            None,
            None,
        )
    if len(data) > limits.max_file_bytes:
        return (
            fail_check(
                label,
                "artifact exceeds the configured size limit",
                error_code="artifact_too_large",
            ),
            None,
            None,
        )
    computed = _sha256_hex(data)
    details = {
        "artifact": rel_path,
        "expected_sha256": expected_sha.lower(),
        "computed_sha256": computed,
        "size": len(data),
    }
    if computed != expected_sha.lower():
        return (
            fail_check(
                label,
                "artifact bytes do not match the SHA-256 recorded in passport.json",
                error_code="artifact_digest_mismatch",
                details=details,
            ),
            data,
            computed,
        )
    expected_size = artifact_obj.get("size")
    if isinstance(expected_size, int) and expected_size != len(data):
        return (
            fail_check(
                label,
                "artifact size does not match the size recorded in passport.json",
                error_code="artifact_size_mismatch",
                details=details,
            ),
            data,
            computed,
        )
    return (
        pass_check(
            label, reason="artifact SHA-256 matches passport.json", details=details
        ),
        data,
        computed,
    )


def _check_dsse_signature(
    files: dict[str, bytes],
    limits: BundleLimits,
    public_key: Ed25519PublicKey | None,
    key_error: str | None,
    parse_errors: dict[str, dict[str, Any]],
) -> tuple[dict[str, Any], dict[str, Any] | None]:
    label = "DSSE signature"
    envelope, err = _parse_json_object(files, bundle_mod.ENVELOPE_PATH, limits)
    if err is not None:
        return fail_check(label, err["message"], error_code=err["code"]), None
    assert envelope is not None
    if public_key is None:
        return fail_check(
            label,
            f"cannot verify signature: {key_error or 'public key unavailable'}",
            error_code="invalid_public_key",
        ), envelope
    if envelope.get("payloadType") != dsse.DSSE_PAYLOAD_TYPE:
        return fail_check(
            label,
            f"envelope payloadType must be {dsse.DSSE_PAYLOAD_TYPE!r}",
            error_code="invalid_payload_type",
        ), envelope
    try:
        payload_bytes = dsse.decode_payload(envelope)
        pae_bytes = dsse.pae(envelope["payloadType"], payload_bytes)
    except (DSSEError, KeyError, TypeError) as exc:
        return fail_check(
            label, f"invalid DSSE envelope: {exc}", error_code="invalid_envelope"
        ), envelope
    result = dsse.verify_envelope(envelope, public_key, verify_statement=False)
    if not result.get("valid"):
        return fail_check(
            label,
            f"DSSE signature is not valid: {result.get('error')}",
            error_code="invalid_signature",
            details={"pae_bytes": len(pae_bytes)},
        ), envelope
    return pass_check(
        label,
        reason="Ed25519 DSSE signature verifies over the PAE bytes",
        details={
            "pae_checked": True,
            "pae_bytes": len(pae_bytes),
            "payload_type": envelope.get("payloadType"),
            "signer_key_id": crypto_keys.public_key_id(public_key),
        },
    ), envelope


def _check_intoto_statement(
    files: dict[str, bytes],
    limits: BundleLimits,
    envelope: dict[str, Any] | None,
) -> tuple[dict[str, Any], dict[str, Any] | None]:
    label = "in-toto statement"
    statement, err = _parse_json_object(files, bundle_mod.STATEMENT_PATH, limits)
    if err is not None:
        return fail_check(label, err["message"], error_code=err["code"]), None
    assert statement is not None
    try:
        intoto.validate_statement(statement)
    except StatementError as exc:
        return fail_check(
            label,
            f"in-toto Statement v1 is invalid: {exc}",
            error_code="invalid_statement",
        ), statement
    if envelope is not None:
        try:
            payload_statement = dsse.parse_envelope_payload(envelope)
        except DSSEError as exc:
            return fail_check(
                label,
                f"signed payload is not a valid statement: {exc}",
                error_code="invalid_statement",
            ), statement
        if payload_statement != statement:
            return fail_check(
                label,
                "statement.json does not match the statement inside the signed DSSE envelope",
                error_code="statement_envelope_mismatch",
            ), statement
    subject = (statement.get("subject") or [{}])[0]
    predicate = statement.get("predicate") or {}
    authorship = (
        predicate.get("authorship")
        if isinstance(predicate.get("authorship"), dict)
        else {}
    )
    return pass_check(
        label,
        reason="in-toto Statement v1 is structurally valid and matches the signed payload",
        details={
            "statement_type": statement.get("_type"),
            "predicate_type": statement.get("predicateType"),
            "subject_name": subject.get("name"),
            "authorship_type": authorship.get("type"),
        },
    ), statement


def _check_subject_binding(
    files: dict[str, bytes],
    statement: dict[str, Any] | None,
    artifact_bytes: bytes | None,
    artifact_sha: str | None,
    passport_obj: dict[str, Any] | None,
) -> dict[str, Any]:
    label = "Subject binding"
    if statement is None:
        return not_checked_check(label, "statement is unavailable")
    if artifact_bytes is None or artifact_sha is None:
        return not_checked_check(label, "artifact is unavailable")
    subject = (statement.get("subject") or [{}])[0]
    if not isinstance(subject, dict):
        return fail_check(
            label, "statement subject is malformed", error_code="invalid_subject"
        )
    subject_name = subject.get("name")
    subject_sha = (
        (subject.get("digest") or {}).get("sha256")
        if isinstance(subject.get("digest"), dict)
        else None
    )
    artifact_name = None
    if passport_obj is not None and isinstance(passport_obj.get("artifact"), dict):
        artifact_name = passport_obj["artifact"].get("name")
    details = {
        "subject_name": subject_name,
        "artifact_name": artifact_name,
        "subject_sha256": subject_sha,
        "artifact_sha256": artifact_sha,
    }
    if artifact_name is not None and subject_name != artifact_name:
        return fail_check(
            label,
            "attestation subject name does not match the artifact in the bundle",
            error_code="subject_name_mismatch",
            details=details,
        )
    if not isinstance(subject_sha, str) or subject_sha.lower() != artifact_sha:
        return fail_check(
            label,
            "attestation subject digest does not match the artifact bytes",
            error_code="subject_digest_mismatch",
            details=details,
        )
    return pass_check(
        label,
        reason="attestation subject matches the artifact name and digest",
        details=details,
    )


# ---------------------------------------------------------------------------
# Rekor transparency checks
# ---------------------------------------------------------------------------


def _rekor_fail(
    reason: str, code: str, details: dict[str, Any] | None = None
) -> dict[str, Any]:
    return fail_check("Rekor inclusion", reason, error_code=code, details=details)


def _rekor_not_checked(
    reason: str,
    *,
    evidence_present: bool,
    details: dict[str, Any] | None = None,
    code: str | None = None,
) -> dict[str, Any]:
    merged = {"evidence_present": evidence_present}
    if details:
        merged.update(details)
    return not_checked_check("Rekor inclusion", reason, error_code=code, details=merged)


def _check_rekor_evidence(
    *,
    entry_body: dict[str, Any] | None,
    entry_bytes: bytes | None,
    entry_meta: dict[str, Any],
    proof: dict[str, Any] | None,
    proof_error: str | None,
    checkpoint_note: str | None,
    checkpoint_error: str | None,
    envelope: dict[str, Any] | None,
    policy: TrustPolicy,
    evidence_present: bool,
    mode: str,
) -> dict[str, Any]:
    """Common offline/online Rekor inclusion verification."""
    details: dict[str, Any] = {
        "evidence_present": evidence_present,
        "mode": mode,
        "entry_uuid": entry_meta.get("uuid"),
        "log_index": entry_meta.get("log_index"),
        "log_id": entry_meta.get("log_id"),
    }
    if entry_body is None or entry_bytes is None:
        return _rekor_not_checked(
            "Rekor entry body is unavailable; entry-to-attestation binding cannot be checked",
            evidence_present=evidence_present,
            details=details,
            code="rekor_entry_missing",
        )
    if envelope is None:
        return _rekor_not_checked(
            "envelope is unavailable; Rekor binding cannot be checked",
            evidence_present=evidence_present,
            details=details,
        )
    binding = crypto_rekor.entry_binds_envelope(entry_body, envelope)
    details["entry_binding"] = {
        "bound": binding.get("bound"),
        "hash_match": binding.get("hash_match"),
        "signature_match": binding.get("signature_match"),
        "reason": binding.get("reason"),
    }
    if not binding.get("bound"):
        return _rekor_fail(
            binding.get("reason") or "Rekor entry does not bind the signed envelope",
            "rekor_entry_not_bound",
            details,
        )
    leaf_hash = crypto_rekor.merkle_leaf_hash(entry_bytes)
    details["leaf_hash"] = leaf_hash

    entry_log_id = entry_meta.get("log_id")
    if isinstance(entry_log_id, str):
        entry_log_id_norm = str(entry_log_id).lower().removeprefix("sha256:")
    else:
        entry_log_id_norm = None
    details["log_id"] = entry_log_id_norm

    if policy.allowed_rekor_log_ids:
        allowed = {
            str(v).lower().removeprefix("sha256:") for v in policy.allowed_rekor_log_ids
        }
        if entry_log_id_norm is None:
            return _rekor_not_checked(
                "Rekor entry has no log id; cannot check the trusted-log allowlist",
                evidence_present=evidence_present,
                details=details,
                code="rekor_log_id_missing",
            )
        if entry_log_id_norm not in allowed:
            return _rekor_fail(
                "Rekor log id is not in the configured allowed log ids",
                "untrusted_rekor_log_id",
                details,
            )

    # Inclusion proof
    proof_valid = False
    checkpoint_info: dict[str, Any] = {
        "present": checkpoint_note is not None,
        "verified": False,
    }
    if proof_error is not None:
        return _rekor_fail(proof_error, "invalid_rekor_proof", details)
    if proof is None:
        return _rekor_not_checked(
            "inclusion proof is missing from the Rekor evidence",
            evidence_present=evidence_present,
            details=details,
            code="rekor_proof_missing",
        )
    proof_leaf = proof.get("leaf_hash")
    if isinstance(proof_leaf, str) and proof_leaf.lower() != leaf_hash:
        return _rekor_fail(
            "inclusion proof leaf hash does not match the Rekor entry body",
            "rekor_leaf_mismatch",
            details,
        )
    if entry_meta.get("log_index") is not None and proof.get(
        "log_index"
    ) != entry_meta.get("log_index"):
        return _rekor_fail(
            "inclusion proof log_index does not match the Rekor entry",
            "rekor_log_index_mismatch",
            details,
        )
    proof_log_id = proof.get("log_id")
    if isinstance(proof_log_id, str) and entry_log_id_norm is not None:
        if str(proof_log_id).lower().removeprefix("sha256:") != entry_log_id_norm:
            return _rekor_fail(
                "inclusion proof log id does not match the Rekor entry",
                "rekor_log_id_mismatch",
                details,
            )
    proof_result = crypto_rekor.verify_inclusion_proof(
        leaf_hash,
        proof.get("hashes"),
        proof.get("log_index"),
        proof.get("tree_size"),
        proof.get("root_hash"),
    )
    details["inclusion_proof"] = {
        "valid": proof_result.get("valid"),
        "error": proof_result.get("error"),
        "tree_size": proof_result.get("tree_size"),
        "log_index": proof_result.get("log_index"),
    }
    if not proof_result.get("valid"):
        return _rekor_fail(
            f"Rekor inclusion proof does not verify: {proof_result.get('error')}",
            "invalid_inclusion_proof",
            details,
        )
    proof_valid = True

    # Signed checkpoint (tree head)
    checkpoint_verified = False
    if checkpoint_error is not None:
        return _rekor_fail(checkpoint_error, "invalid_rekor_checkpoint", details)
    if checkpoint_note is None:
        if policy.require_rekor_checkpoint:
            return _rekor_not_checked(
                "inclusion proof verified, but no signed checkpoint is available to authenticate the tree head",
                evidence_present=evidence_present,
                details=details,
                code="rekor_checkpoint_missing",
            )
        checkpoint_info.update(
            {"reason": "signed checkpoint not included; policy does not require it"}
        )
    else:
        try:
            parsed_checkpoint = crypto_rekor.parse_checkpoint(checkpoint_note)
        except ValueError as exc:
            return _rekor_fail(
                f"signed checkpoint is malformed: {exc}",
                "invalid_rekor_checkpoint",
                details,
            )
        if parsed_checkpoint["tree_size"] != proof_result.get(
            "tree_size"
        ) or parsed_checkpoint["root_hash"] != proof_result.get("expected_root"):
            return _rekor_fail(
                "signed checkpoint tree size or root hash does not match the inclusion proof",
                "rekor_checkpoint_mismatch",
                details,
            )
        checkpoint_info["origin"] = parsed_checkpoint["origin"]
        if policy.trusted_rekor_origins:
            allowed_origins = {str(v).strip() for v in policy.trusted_rekor_origins}
            if parsed_checkpoint["origin"] not in allowed_origins:
                return _rekor_fail(
                    "signed checkpoint origin is not in the trusted Rekor origins",
                    "untrusted_rekor_origin",
                    details,
                )
        if not policy.trusted_rekor_public_keys:
            if policy.require_rekor_checkpoint:
                return _rekor_not_checked(
                    "checkpoint present but no trusted Rekor public key is configured to verify its signature",
                    evidence_present=evidence_present,
                    details=details,
                    code="rekor_trusted_key_missing",
                )
            checkpoint_info.update(
                {
                    "reason": "no trusted Rekor public key configured; checkpoint signature unchecked"
                }
            )
        else:
            verified_cp = crypto_rekor.verify_signed_checkpoint(
                checkpoint_note, policy.trusted_rekor_public_keys
            )
            checkpoint_info["verified"] = bool(verified_cp.get("valid"))
            checkpoint_info["verified_signers"] = verified_cp.get("verified_signers")
            checkpoint_info["error"] = verified_cp.get("error")
            if not verified_cp.get("valid"):
                return _rekor_fail(
                    f"signed checkpoint signature is not valid: {verified_cp.get('error')}",
                    "rekor_checkpoint_signature_invalid",
                    details,
                )
            checkpoint_verified = True
    details["checkpoint"] = checkpoint_info
    details["inclusion_proof_valid"] = proof_valid

    if checkpoint_verified or (proof_valid and not policy.require_rekor_checkpoint):
        details["verified"] = True
        return pass_check(
            "Rekor inclusion",
            reason="Rekor entry binds the envelope and the inclusion proof verifies",
            details=details,
        )
    return _rekor_not_checked(
        "Rekor inclusion evidence could not be fully authenticated",
        evidence_present=evidence_present,
        details=details,
    )


def _read_bundle_rekor_evidence(
    files: dict[str, bytes],
    limits: BundleLimits,
) -> dict[str, Any]:
    """Read optional transparency evidence files from a bundle."""
    evidence: dict[str, Any] = {
        "present": False,
        "entry_body": None,
        "entry_bytes": None,
        "entry_meta": {},
        "proof": None,
        "proof_error": None,
        "checkpoint_note": None,
        "checkpoint_error": None,
        "has_entry_file": bundle_mod.REKOR_ENTRY_PATH in files,
        "has_proof_file": bundle_mod.INCLUSION_PROOF_PATH in files,
        "has_checkpoint_file": bundle_mod.SIGNED_CHECKPOINT_PATH in files,
    }
    if not (
        evidence["has_entry_file"]
        or evidence["has_proof_file"]
        or evidence["has_checkpoint_file"]
    ):
        return evidence
    evidence["present"] = True

    entry_file = None
    if evidence["has_entry_file"]:
        entry_file, err = _parse_json_object(files, bundle_mod.REKOR_ENTRY_PATH, limits)
        if err is not None:
            evidence["entry_error"] = err["message"]
        elif entry_file is not None:
            body_b64 = entry_file.get("body_b64")
            if not isinstance(body_b64, str):
                # Accept the normalized "entry" field only when body_b64 is absent.
                if isinstance(entry_file.get("entry"), dict):
                    evidence["entry_body"] = entry_file["entry"]
                    evidence["entry_bytes"] = hashing.canonical_json(
                        entry_file["entry"]
                    )
                else:
                    evidence["entry_error"] = (
                        "rekor_entry.json has no body_b64 or entry"
                    )
            else:
                try:
                    body_bytes = base64.b64decode(body_b64, validate=True)
                    entry_body = json.loads(body_bytes.decode("utf-8"))
                except Exception:  # noqa: BLE001
                    evidence["entry_error"] = (
                        "rekor_entry.json body_b64 is not valid base64 JSON"
                    )
                else:
                    if not isinstance(entry_body, dict):
                        evidence["entry_error"] = (
                            "rekor_entry.json entry body is not a JSON object"
                        )
                    else:
                        if (
                            isinstance(entry_file.get("entry"), dict)
                            and entry_file["entry"] != entry_body
                        ):
                            evidence["entry_error"] = (
                                "rekor_entry.json entry field does not match body_b64"
                            )
                        else:
                            evidence["entry_body"] = entry_body
                            evidence["entry_bytes"] = body_bytes
            evidence["entry_meta"] = {
                "uuid": entry_file.get("uuid"),
                "log_index": entry_file.get("log_index"),
                "integrated_time": entry_file.get("integrated_time"),
                "log_id": entry_file.get("log_id"),
                "rekor_url": entry_file.get("rekor_url"),
            }

    if evidence["has_proof_file"]:
        proof, err = _parse_json_object(files, bundle_mod.INCLUSION_PROOF_PATH, limits)
        if err is not None:
            evidence["proof_error"] = err["message"]
        elif proof is not None:
            if proof.get("format") not in (None, bundle_mod.FORMAT_INCLUSION_PROOF):
                evidence["proof_error"] = (
                    "inclusion_proof.json has an unexpected format"
                )
            elif proof.get("hash_algorithm") not in (None, "sha256"):
                evidence["proof_error"] = (
                    "inclusion_proof.json uses an unsupported hash algorithm"
                )
            else:
                evidence["proof"] = proof
    if evidence["has_checkpoint_file"]:
        cp_obj, err = _parse_json_object(
            files, bundle_mod.SIGNED_CHECKPOINT_PATH, limits
        )
        if err is not None:
            evidence["checkpoint_error"] = err["message"]
        elif cp_obj is not None:
            note = cp_obj.get("note")
            if not isinstance(note, str) or not note.strip():
                evidence["checkpoint_error"] = (
                    "signed_checkpoint.json has no note string"
                )
            else:
                evidence["checkpoint_note"] = note
    return evidence


def _check_rekor_offline(
    files: dict[str, bytes],
    limits: BundleLimits,
    envelope: dict[str, Any] | None,
    policy: TrustPolicy,
) -> dict[str, Any]:
    evidence = _read_bundle_rekor_evidence(files, limits)
    if not evidence["present"]:
        return _rekor_not_checked(
            "no Rekor transparency evidence is included in this bundle",
            evidence_present=False,
        )
    error_details = {
        k: evidence.get(k)
        for k in ("entry_error", "proof_error", "checkpoint_error")
        if evidence.get(k)
    }
    if evidence.get("entry_error"):
        return _rekor_fail(
            evidence["entry_error"], "invalid_rekor_evidence", error_details
        )
    return _check_rekor_evidence(
        entry_body=evidence["entry_body"],
        entry_bytes=evidence["entry_bytes"],
        entry_meta=evidence["entry_meta"],
        proof=evidence["proof"],
        proof_error=evidence["proof_error"],
        checkpoint_note=evidence["checkpoint_note"],
        checkpoint_error=evidence["checkpoint_error"],
        envelope=envelope,
        policy=policy,
        evidence_present=True,
        mode="offline",
    )


def _check_rekor_online(
    files: dict[str, bytes],
    limits: BundleLimits,
    envelope: dict[str, Any] | None,
    policy: TrustPolicy,
    *,
    rekor_url: str | None = None,
    timeout: float | None = None,
    transport: Any = None,
) -> dict[str, Any]:
    evidence = _read_bundle_rekor_evidence(files, limits)
    if not evidence["present"] or not evidence["entry_meta"].get("uuid"):
        return _rekor_not_checked(
            "online check requested but the bundle has no Rekor entry UUID to look up",
            evidence_present=bool(evidence["present"]),
        )
    if evidence.get("entry_error"):
        return _rekor_fail(evidence["entry_error"], "invalid_rekor_evidence")
    uuid = str(evidence["entry_meta"]["uuid"])
    base_url = rekor_url or evidence["entry_meta"].get("rekor_url")
    client = crypto_rekor.RekorClient(
        base_url=base_url,
        timeout=timeout,
        transport=transport,
    )
    fetched = client.get_entry(uuid)
    if not fetched.get("ok"):
        if fetched.get("rekor_available") is False:
            return _rekor_not_checked(
                f"Rekor service is unavailable: {fetched.get('error')}",
                evidence_present=True,
                details={"rekor_available": False, "error_code": fetched.get("code")},
                code="rekor_unavailable",
            )
        return _rekor_fail(
            f"Rekor entry could not be retrieved: {fetched.get('error')}",
            fetched.get("code") or "rekor_entry_not_found",
            {"rekor_available": fetched.get("rekor_available")},
        )
    record = fetched.get("raw") if isinstance(fetched.get("raw"), dict) else {}
    body_b64 = record.get("body")
    try:
        body_bytes = (
            base64.b64decode(body_b64, validate=True)
            if isinstance(body_b64, str)
            else None
        )
        entry_body = (
            json.loads(body_bytes.decode("utf-8"))
            if body_bytes is not None
            else fetched.get("body")
        )
    except Exception:  # noqa: BLE001
        return _rekor_fail(
            "Rekor returned an undecodable entry body", "invalid_rekor_response"
        )
    if not isinstance(entry_body, dict):
        return _rekor_fail(
            "Rekor returned an entry with no JSON body", "invalid_rekor_response"
        )
    if evidence["entry_bytes"] is not None and _sha256_hex(
        evidence["entry_bytes"]
    ) != _sha256_hex(body_bytes or b""):
        if evidence["entry_bytes"] != (body_bytes or b""):
            return _rekor_fail(
                "bundle rekor_entry.json does not match the live Rekor entry body",
                "rekor_evidence_mismatch",
            )
    entry_meta = {
        "uuid": uuid,
        "log_index": record.get("logIndex", fetched.get("log_index")),
        "integrated_time": record.get("integratedTime", fetched.get("integrated_time")),
        "log_id": record.get("logID", fetched.get("log_id")),
    }
    verification = fetched.get("verification")
    if not isinstance(verification, dict):
        verification = (
            record.get("verification")
            if isinstance(record.get("verification"), dict)
            else {}
        )
    inclusion = (
        verification.get("inclusionProof") if isinstance(verification, dict) else None
    )
    proof = None
    checkpoint_note = None
    proof_error = None
    if isinstance(inclusion, dict):
        checkpoint_note = (
            inclusion.get("checkpoint")
            if isinstance(inclusion.get("checkpoint"), str)
            else None
        )
        try:
            proof = bundle_mod.normalize_inclusion_proof(
                inclusion,
                body_bytes=body_bytes,
                default_log_index=entry_meta["log_index"]
                if isinstance(entry_meta["log_index"], int)
                else None,
                default_log_id=str(entry_meta["log_id"])
                if entry_meta["log_id"] is not None
                else None,
            )
        except bundle_mod.BundleError as exc:
            proof_error = str(exc)
    else:
        proof_error = (
            None
            if evidence["proof"] is not None
            else "Rekor response has no inclusion proof"
        )
        proof = evidence["proof"]
        checkpoint_note = evidence["checkpoint_note"]
    result = _check_rekor_evidence(
        entry_body=entry_body,
        entry_bytes=body_bytes,
        entry_meta=entry_meta,
        proof=proof,
        proof_error=proof_error,
        checkpoint_note=checkpoint_note,
        checkpoint_error=None,
        envelope=envelope,
        policy=policy,
        evidence_present=True,
        mode="online",
    )
    if isinstance(result.get("details"), dict):
        result["details"]["rekor_available"] = True
        result["details"]["retrieved_from"] = client.base_url
    return result


# ---------------------------------------------------------------------------
# Public validation entry points
# ---------------------------------------------------------------------------


def validate_bundle(
    path: str | Path,
    *,
    mode: str = "offline",
    trust_policy: TrustPolicy | dict[str, Any] | None = None,
    limits: BundleLimits | None = None,
    rekor_url: str | None = None,
    timeout: float | None = None,
    transport: Any = None,
) -> dict[str, Any]:
    """Validate a Code Passport verification bundle and return a report dict."""
    if mode not in ("offline", "online"):
        raise ValueError("mode must be 'offline' or 'online'")
    limits = limits or BundleLimits()
    if trust_policy is None:
        policy = TrustPolicy()
    elif isinstance(trust_policy, TrustPolicy):
        policy = trust_policy
    elif isinstance(trust_policy, dict):
        policy = TrustPolicy.from_dict(trust_policy)
    else:
        raise TrustPolicyError("trust_policy must be a TrustPolicy or dict")

    try:
        loaded = load_bundle(path, limits)
    except BundleLoadError as exc:
        checks = {
            "artifact_digest": not_checked_check(
                "Artifact digest", "bundle could not be loaded"
            ),
            "dsse_signature": not_checked_check(
                "DSSE signature", "bundle could not be loaded"
            ),
            "intoto_statement": not_checked_check(
                "in-toto statement", "bundle could not be loaded"
            ),
            "subject_binding": not_checked_check(
                "Subject binding", "bundle could not be loaded"
            ),
            "bundle_integrity": fail_check(
                "Bundle integrity",
                f"bundle could not be loaded safely: {exc}",
                error_code=exc.code,
                details=exc.details if isinstance(exc.details, dict) else None,
            ),
            "rekor_inclusion": not_checked_check(
                "Rekor inclusion", "bundle could not be loaded"
            ),
        }
        return build_report(
            mode=mode,
            checks=checks,
            trust={
                "status": NOT_CHECKED,
                "reason": "bundle could not be loaded",
                "trusted": None,
            },
            bundle={"source": str(path)},
            errors=[{"code": exc.code, "message": str(exc)}],
        )

    files: dict[str, bytes] = loaded["files"]
    parse_errors: dict[str, dict[str, Any]] = {}
    passport_obj, passport_err = _parse_json_object(
        files, bundle_mod.PASSPORT_PATH, limits
    )
    if passport_err is not None:
        parse_errors[bundle_mod.PASSPORT_PATH] = passport_err
    manifest_obj, manifest_err = _parse_json_object(
        files, bundle_mod.MANIFEST_PATH, limits
    )
    if manifest_err is not None:
        parse_errors[bundle_mod.MANIFEST_PATH] = manifest_err

    public_key: Ed25519PublicKey | None = None
    key_error: str | None = None
    key_id: str | None = None
    if bundle_mod.PUBLIC_KEY_PATH not in files:
        key_error = "keys/public_key.pem is missing"
    else:
        public_key, key_error = _check_public_key(files[bundle_mod.PUBLIC_KEY_PATH])
        if public_key is not None:
            key_id = crypto_keys.public_key_id(public_key)

    body_check = _checks_bundle_integrity(
        files, limits, passport_obj, manifest_obj, key_id, parse_errors, key_error
    )
    artifact_check, artifact_bytes, artifact_sha = _check_artifact_digest(
        files, passport_obj, limits
    )
    signature_check, envelope = _check_dsse_signature(
        files, limits, public_key, key_error, parse_errors
    )
    statement_check, statement = _check_intoto_statement(files, limits, envelope)
    subject_check = _check_subject_binding(
        files, statement, artifact_bytes, artifact_sha, passport_obj
    )

    if mode == "offline":
        rekor_check = _check_rekor_offline(files, limits, envelope, policy)
    else:
        rekor_check = _check_rekor_online(
            files,
            limits,
            envelope,
            policy,
            rekor_url=rekor_url,
            timeout=timeout,
            transport=transport,
        )

    trust_result = evaluate_signer_trust(policy, public_key=public_key, key_id=key_id)
    if key_error is not None and public_key is None:
        trust_result.setdefault("reason", key_error)

    bundle_info: dict[str, Any] = {
        "source": loaded["source"],
        "kind": loaded["kind"],
        "file_count": loaded["file_count"],
        "total_size": loaded["total_size"],
        "artifact_name": None,
        "artifact_sha256": artifact_sha,
        "passport_id": None,
        "signer_key_id": key_id,
        "attestation_type": None,
    }
    if passport_obj is not None:
        artifact_obj = (
            passport_obj.get("artifact")
            if isinstance(passport_obj.get("artifact"), dict)
            else {}
        )
        bundle_info["artifact_name"] = artifact_obj.get("name")
        meta = (
            passport_obj.get("metadata")
            if isinstance(passport_obj.get("metadata"), dict)
            else {}
        )
        bundle_info["passport_id"] = passport_obj.get("passport_id") or meta.get(
            "passport_id"
        )
    if statement is not None:
        subject = (statement.get("subject") or [{}])[0]
        if isinstance(subject, dict) and bundle_info["artifact_name"] is None:
            bundle_info["artifact_name"] = subject.get("name")
        predicate = (
            statement.get("predicate")
            if isinstance(statement.get("predicate"), dict)
            else {}
        )
        authorship = (
            predicate.get("authorship")
            if isinstance(predicate.get("authorship"), dict)
            else {}
        )
        bundle_info["attestation_type"] = authorship.get("type") or statement.get(
            "predicateType"
        )

    return build_report(
        mode=mode,
        checks={
            "artifact_digest": artifact_check,
            "dsse_signature": signature_check,
            "intoto_statement": statement_check,
            "subject_binding": subject_check,
            "bundle_integrity": body_check,
            "rekor_inclusion": rekor_check,
        },
        trust=trust_result,
        bundle=bundle_info,
    )


def inspect_bundle(
    path: str | Path, limits: BundleLimits | None = None
) -> dict[str, Any]:
    """List what a bundle contains without verifying cryptography."""
    limits = limits or BundleLimits()
    loaded = load_bundle(path, limits)
    files: dict[str, bytes] = loaded["files"]
    entries = []
    for rel in sorted(files):
        content = files[rel]
        role = bundle_mod._ROLE_BY_PATH.get(rel)
        if role is None and rel.startswith("artifact/"):
            role = "artifact"
        entries.append(
            {
                "path": rel,
                "role": role or "unknown",
                "required": rel in REQUIRED_FILES or rel.startswith("artifact/"),
                "size": len(content),
                "sha256": _sha256_hex(content),
            }
        )
    passport_obj, _ = _parse_json_object(files, bundle_mod.PASSPORT_PATH, limits)
    manifest_obj, manifest_err = _parse_json_object(
        files, bundle_mod.MANIFEST_PATH, limits
    )
    result: dict[str, Any] = {
        "source": loaded["source"],
        "kind": loaded["kind"],
        "file_count": len(files),
        "total_size": loaded["total_size"],
        "files": entries,
        "format": passport_obj.get("format") if passport_obj else None,
        "format_version": passport_obj.get("format_version") if passport_obj else None,
        "artifact": passport_obj.get("artifact") if passport_obj else None,
        "signer": passport_obj.get("signer") if passport_obj else None,
        "transparency": passport_obj.get("transparency") if passport_obj else None,
        "created_at": passport_obj.get("created_at") if passport_obj else None,
        "has_manifest": manifest_obj is not None,
        "manifest_error": manifest_err,
        "transparency_files_present": [
            p for p in bundle_mod.OPTIONAL_TRANSPARENCY_FILES if p in files
        ],
    }
    return result
