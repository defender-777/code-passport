"""Command-line interface for Code Passport portable verification.

Usage:
    python -m verification.cli verify bundle.zip --offline
    python -m verification.cli verify bundle.zip --online
    python -m verification.cli verify bundle-dir --json
    python -m verification.cli inspect bundle.zip

Exit codes:
    0  VALID       all checks passed
    1  INVALID     a check failed (or the bundle could not be loaded safely)
    2  INCOMPLETE  no check failed, but some evidence could not be checked
    3  ERROR       usage or execution error (missing path, bad trust policy, ...)
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from .report import INCOMPLETE, INVALID, VALID, format_human, format_json
from .trust import TrustPolicy, TrustPolicyError
from .validator import BundleLimits, BundleLoadError, inspect_bundle, validate_bundle

EXIT_VALID = 0
EXIT_INVALID = 1
EXIT_INCOMPLETE = 2
EXIT_ERROR = 3

EXIT_BY_STATUS = {
    VALID: EXIT_VALID,
    INVALID: EXIT_INVALID,
    INCOMPLETE: EXIT_INCOMPLETE,
}


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> None:  # pragma: no cover - argparse path
        self.print_usage(sys.stderr)
        print(f"error: {message}", file=sys.stderr)
        raise SystemExit(EXIT_ERROR)


def _build_parser() -> argparse.ArgumentParser:
    parser = _Parser(
        prog="python -m verification.cli",
        description="Verify or inspect a Code Passport verification bundle.",
    )
    sub = parser.add_subparsers(dest="command", parser_class=_Parser)

    verify = sub.add_parser("verify", help="verify a bundle directory or ZIP archive")
    verify.add_argument(
        "bundle", help="path to a verification bundle (.zip or directory)"
    )
    mode = verify.add_mutually_exclusive_group()
    mode.add_argument(
        "--offline", action="store_true", help="offline verification (default)"
    )
    mode.add_argument(
        "--online",
        action="store_true",
        help="also check Rekor transparency evidence online",
    )
    verify.add_argument(
        "--json", action="store_true", help="emit machine-readable JSON"
    )
    verify.add_argument("--trust-policy", help="path to a trust policy JSON file")
    verify.add_argument(
        "--trusted-key-id",
        action="append",
        default=[],
        help="trusted signer key id (repeatable)",
    )
    verify.add_argument(
        "--trusted-key-pem",
        action="append",
        default=[],
        help="path to a trusted signer public key PEM (repeatable)",
    )
    verify.add_argument(
        "--require-trusted-signer",
        action="store_true",
        help="fail when no trusted signer matches",
    )
    verify.add_argument(
        "--trusted-rekor-key",
        action="append",
        default=[],
        help="path to a trusted Rekor checkpoint public key PEM (repeatable)",
    )
    verify.add_argument(
        "--trusted-rekor-origin",
        action="append",
        default=[],
        help="trusted checkpoint origin (repeatable)",
    )
    verify.add_argument(
        "--allowed-rekor-log-id",
        action="append",
        default=[],
        help="allowed Rekor log id (repeatable)",
    )
    verify.add_argument(
        "--no-require-rekor-checkpoint",
        action="store_true",
        help="allow inclusion pass without a verified checkpoint signature",
    )
    verify.add_argument(
        "--rekor-url", help="override the Rekor base URL for online checks"
    )
    verify.add_argument(
        "--timeout",
        type=float,
        default=None,
        help="HTTP timeout in seconds for online checks",
    )

    inspect = sub.add_parser("inspect", help="list bundle contents without verifying")
    inspect.add_argument(
        "bundle", help="path to a verification bundle (.zip or directory)"
    )
    inspect.add_argument(
        "--json", action="store_true", help="emit machine-readable JSON"
    )
    return parser


def _read_optional_file(path_text: str, what: str) -> str:
    """Read an optional input file without allowing paths outside the working directory."""
    try:
        allowed_root = Path.cwd().resolve()
        candidate = Path(path_text)
        resolved = candidate.resolve(strict=True)
        try:
            resolved.relative_to(allowed_root)
        except ValueError as exc:
            raise _CliError(
                f"{what} file must be inside the current working directory: {path_text}"
            ) from exc
        if not resolved.is_file():
            raise _CliError(f"{what} path is not a regular file: {path_text}")
        return resolved.read_text(encoding="utf-8")
    except OSError as exc:
        raise _CliError(f"cannot read {what} file {path_text}: {exc}") from exc


class _CliError(Exception):
    pass


def _resolve_policy(args: argparse.Namespace) -> TrustPolicy:
    data: dict[str, Any] = {}
    if args.trust_policy:
        try:
            data.update(
                json.loads(_read_optional_file(args.trust_policy, "trust policy"))
            )
        except json.JSONDecodeError as exc:
            raise _CliError(f"trust policy file is not valid JSON: {exc}") from exc
        if not isinstance(data, dict):
            raise _CliError("trust policy file must contain a JSON object")
    if args.trusted_key_id:
        data["trusted_key_ids"] = list(args.trusted_key_id)
    if args.trusted_key_pem:
        pems = data.get("trusted_public_keys", [])
        if not isinstance(pems, list):
            pems = [pems]
        for pem_path in args.trusted_key_pem:
            pems.append(_read_optional_file(pem_path, "trusted public key"))
        data["trusted_public_keys"] = pems
    if args.require_trusted_signer:
        data["require_trusted_signer"] = True
    if args.trusted_rekor_key:
        keys = data.get("trusted_rekor_public_keys", [])
        if not isinstance(keys, list):
            keys = [keys]
        for key_path in args.trusted_rekor_key:
            keys.append(_read_optional_file(key_path, "trusted Rekor key"))
        data["trusted_rekor_public_keys"] = keys
    if args.trusted_rekor_origin:
        data["trusted_rekor_origins"] = list(args.trusted_rekor_origin)
    if args.allowed_rekor_log_id:
        data["allowed_rekor_log_ids"] = list(args.allowed_rekor_log_id)
    if args.no_require_rekor_checkpoint:
        data["require_rekor_checkpoint"] = False
    try:
        return TrustPolicy.from_dict(data)
    except TrustPolicyError as exc:
        raise _CliError(f"invalid trust policy: {exc}") from exc


def _safe_cli_report(report: dict[str, Any]) -> dict[str, Any]:
    """Return only fixed, non-sensitive verification fields for terminal output.

    Bundle metadata and diagnostic strings can be attacker-controlled and may
    contain credentials or other sensitive values. Keep those in the
    programmatic report API, but never echo them from the CLI.
    """
    checks: dict[str, dict[str, str]] = {}
    for check_id, label in (
        ("artifact_digest", "Artifact digest"),
        ("dsse_signature", "DSSE signature"),
        ("intoto_statement", "in-toto statement"),
        ("subject_binding", "Subject binding"),
        ("bundle_integrity", "Bundle integrity"),
        ("rekor_inclusion", "Rekor inclusion"),
    ):
        raw = report.get("checks", {}).get(check_id, {})
        status = raw.get("status", "NOT CHECKED")
        checks[check_id] = {
            "label": label,
            "status": status
            if status in {"PASS", "FAIL", "NOT CHECKED"}
            else "NOT CHECKED",
        }
        code = raw.get("error_code")
        if isinstance(code, str) and code.isascii() and code.replace("_", "").isalnum():
            checks[check_id]["error_code"] = code
    trust = report.get("trust") or {}
    trust_status = trust.get("status", "NOT CHECKED")
    if trust_status not in {"PASS", "FAIL", "NOT CHECKED"}:
        trust_status = "NOT CHECKED"
    return {
        "status": report.get("status")
        if report.get("status") in {VALID, INVALID, INCOMPLETE}
        else "UNKNOWN",
        "mode": report.get("mode")
        if report.get("mode") in {"offline", "online"}
        else "unknown",
        "checks": checks,
        "trust": {"status": trust_status},
    }


def _cmd_verify(args: argparse.Namespace) -> int:
    bundle_path = Path(args.bundle)
    if not bundle_path.exists():
        raise _CliError("bundle path does not exist")
    policy = _resolve_policy(args)
    mode = "online" if args.online else "offline"
    try:
        report = validate_bundle(
            bundle_path,
            mode=mode,
            trust_policy=policy,
            rekor_url=args.rekor_url,
            timeout=args.timeout,
        )
    except (BundleLoadError, TrustPolicyError, ValueError) as exc:
        raise _CliError("verification could not be completed") from exc
    safe_report = _safe_cli_report(report)
    if args.json:
        print(format_json(safe_report))
    else:
        print(format_human(safe_report))
    return EXIT_BY_STATUS.get(report.get("status"), EXIT_ERROR)


def _cmd_inspect(args: argparse.Namespace) -> int:
    bundle_path = Path(args.bundle)
    if not bundle_path.exists():
        raise _CliError(f"bundle path does not exist: {bundle_path}")
    try:
        summary = inspect_bundle(bundle_path)
    except BundleLoadError as exc:
        if args.json:
            print(
                json.dumps({"ok": False, "error": str(exc), "code": exc.code}, indent=2)
            )
        else:
            print(f"cannot inspect bundle: {exc}", file=sys.stderr)
        return EXIT_ERROR
    if args.json:
        print(json.dumps(summary, sort_keys=True, indent=2))
    else:
        print(
            f"Bundle: {summary['source']} ({summary['kind']}, {summary['file_count']} files)"
        )
        if summary.get("artifact"):
            art = summary["artifact"]
            print(f"Artifact: {art.get('name')} sha256={art.get('sha256')}")
        if summary.get("signer"):
            print(f"Signer key id: {summary['signer'].get('key_id')}")
        for entry in summary["files"]:
            marker = "*" if entry["required"] else " "
            print(f" {marker} {entry['path']} ({entry['size']} bytes)")
        print("* = required")
    return EXIT_VALID


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else EXIT_ERROR
    if not getattr(args, "command", None):
        parser.print_usage(sys.stderr)
        return EXIT_ERROR
    try:
        if args.command == "verify":
            return _cmd_verify(args)
        if args.command == "inspect":
            return _cmd_inspect(args)
    except _CliError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    return EXIT_ERROR


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
