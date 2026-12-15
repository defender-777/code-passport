"""Code Passport cryptographic primitives (SHA-256, Ed25519, in-toto, DSSE, Rekor)."""

from .hashing import (
    canonical_json,
    compute_hashes,
    detect_modification,
    hash_content,
    hash_file,
    hash_metadata,
    verify_hash,
)
from .keys import (
    generate_keypair,
    generate_and_save_keypair,
    load_private_key,
    load_public_key,
    public_key_info,
    save_keypair,
    sign_bytes,
    verify_bytes,
)
from .intoto import (
    PREDICATE_TYPE,
    STATEMENT_TYPE,
    StatementError,
    build_statement,
    validate_statement,
)
from .dsse import (
    DSSE_PAYLOAD_TYPE,
    DSSEError,
    pae,
    sign_envelope,
    verify_envelope,
)

__all__ = [
    "canonical_json",
    "compute_hashes",
    "detect_modification",
    "hash_content",
    "hash_file",
    "hash_metadata",
    "verify_hash",
    "generate_keypair",
    "generate_and_save_keypair",
    "load_private_key",
    "load_public_key",
    "public_key_info",
    "save_keypair",
    "sign_bytes",
    "verify_bytes",
    "PREDICATE_TYPE",
    "STATEMENT_TYPE",
    "StatementError",
    "build_statement",
    "validate_statement",
    "DSSE_PAYLOAD_TYPE",
    "DSSEError",
    "pae",
    "sign_envelope",
    "verify_envelope",
]
