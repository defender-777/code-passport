"""Portable verification bundles and offline Code Passport validation.

Public entry points:

- ``verification.bundle`` — export a portable verification bundle (directory or ZIP)
- ``verification.validator`` — offline / online bundle validation
- ``verification.trust`` — trusted-signer and trusted-Rekor policies
- ``verification.report`` — structured report rendering
- ``verification.cli`` — ``python -m verification.cli verify|inspect``
"""

from .bundle import (
    BundleError,
    build_bundle_files,
    create_bundle,
    create_bundle_from_attestation,
    write_bundle_directory,
    write_bundle_zip,
)
from .report import format_human, format_json
from .trust import TrustPolicy, TrustPolicyError
from .validator import BundleLimits, BundleLoadError, inspect_bundle, validate_bundle

__all__ = [
    "BundleError",
    "BundleLimits",
    "BundleLoadError",
    "TrustPolicy",
    "TrustPolicyError",
    "build_bundle_files",
    "create_bundle",
    "create_bundle_from_attestation",
    "format_human",
    "format_json",
    "inspect_bundle",
    "validate_bundle",
    "write_bundle_directory",
    "write_bundle_zip",
]
