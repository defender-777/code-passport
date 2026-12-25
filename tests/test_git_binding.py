"""Cryptographic tests for Git commit-to-artifact binding verification."""

from __future__ import annotations

import base64
import hashlib
import json
import subprocess
import zlib
from pathlib import Path

import pytest

from backend.app.services.git_binding import (
    UNAVAILABLE,
    UNCOMMITTED,
    UNVERIFIED,
    VERIFIED,
    evaluate_git_evidence,
)
from crypto.dsse import sign_envelope, verify_envelope
from crypto.git_objects import GitBindingError
from crypto.intoto import build_statement
from crypto.keys import generate_keypair, load_private_key, load_public_key


ARTIFACT = "print('passport artifact')\n"


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", *args], cwd=repo, check=True, capture_output=True, text=True
    ).stdout


def _read_loose(repo: Path, oid: str) -> bytes:
    """Read the raw (zlib-compressed) loose object file for an oid."""
    return (repo / ".git" / "objects" / oid[:2] / oid[2:]).read_bytes()


@pytest.fixture()
def git_repo(tmp_path: Path) -> dict:
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    _git(repo, "config", "user.email", "dev@example.com")
    _git(repo, "config", "user.name", "Developer")
    (repo / "src").mkdir()
    (repo / "src" / "app.py").write_text(ARTIFACT)
    _git(repo, "add", "src/app.py")
    _git(repo, "commit", "-q", "-m", "add app")
    commit = _git(repo, "rev-parse", "HEAD").strip()
    tree = _git(repo, "rev-parse", "HEAD^{tree}").strip()
    src_tree = _git(repo, "rev-parse", "HEAD:src").strip()
    blob = _git(repo, "rev-parse", "HEAD:src/app.py").strip()
    config = (repo / ".git" / "config").read_text()
    return {
        "path": repo,
        "commit": commit,
        "root_tree": tree,
        "src_tree": src_tree,
        "blob": blob,
        "config": config,
    }


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _evidence(repo: dict, **overrides) -> dict:
    evidence = {
        "repository_identifier": "github.com/example/repo",
        "file_path": "src/app.py",
        "commit_sha": repo["commit"],
        "blob_sha": repo["blob"],
        "committed": True,
        "commit_object": _b64(_read_loose(repo["path"], repo["commit"])),
        "tree_objects": {
            repo["root_tree"]: _b64(_read_loose(repo["path"], repo["root_tree"])),
            repo["src_tree"]: _b64(_read_loose(repo["path"], repo["src_tree"])),
        },
        "blob_object": _b64(_read_loose(repo["path"], repo["blob"])),
        "repository_config": repo["config"],
    }
    evidence.update(overrides)
    return evidence


def test_valid_commit_file_blob_binding_is_verified(git_repo):
    result = evaluate_git_evidence(_evidence(git_repo), ARTIFACT)
    assert result["status"] == VERIFIED
    assert result["commit_sha"] == git_repo["commit"]
    assert result["blob_sha"] == git_repo["blob"]
    assert result["file_path"] == "src/app.py"
    assert result["artifact_digest"] == hashlib.sha256(ARTIFACT.encode()).hexdigest()
    assert result["object_format"] == "sha1"


def test_binding_is_verified_for_sha256_repository(tmp_path):
    repo = tmp_path / "repo256"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main", "--object-format=sha256")
    _git(repo, "config", "user.email", "dev@example.com")
    _git(repo, "config", "user.name", "Developer")
    (repo / "app.py").write_text(ARTIFACT)
    _git(repo, "add", "app.py")
    _git(repo, "commit", "-q", "-m", "add")
    commit = _git(repo, "rev-parse", "HEAD").strip()
    tree = _git(repo, "rev-parse", "HEAD^{tree}").strip()
    blob = _git(repo, "rev-parse", "HEAD:app.py").strip()
    assert len(commit) == 64
    result = evaluate_git_evidence(
        {
            "repository_identifier": "example/repo256",
            "file_path": "app.py",
            "commit_sha": commit,
            "commit_object": _b64(_read_loose(repo, commit)),
            "tree_objects": {tree: _b64(_read_loose(repo, tree))},
            "blob_object": _b64(_read_loose(repo, blob)),
            "repository_config": (repo / ".git" / "config").read_text(),
        },
        ARTIFACT,
    )
    assert result["status"] == VERIFIED
    assert result["object_format"] == "sha256"


def test_incorrect_artifact_bytes_are_rejected(git_repo):
    result = evaluate_git_evidence(_evidence(git_repo), "print('tampered')\n")
    assert result["status"] == UNVERIFIED
    assert "bytes" in result["error"]


def test_incorrect_commit_sha_is_rejected(git_repo):
    result = evaluate_git_evidence(_evidence(git_repo, commit_sha="0" * 40), ARTIFACT)
    assert result["status"] == UNVERIFIED


def test_incorrect_file_path_is_rejected(git_repo):
    result = evaluate_git_evidence(
        _evidence(git_repo, file_path="src/other.py"), ARTIFACT
    )
    assert result["status"] == UNVERIFIED


def test_incorrect_blob_identifier_is_rejected(git_repo):
    result = evaluate_git_evidence(_evidence(git_repo, blob_sha="1" * 40), ARTIFACT)
    assert result["status"] == UNVERIFIED


def test_file_absent_from_commit_is_rejected(git_repo):
    evidence = _evidence(git_repo)
    evidence["tree_objects"][git_repo["src_tree"]] = _b64(
        _read_loose(git_repo["path"], git_repo["root_tree"])
    )
    result = evaluate_git_evidence(evidence, ARTIFACT)
    assert result["status"] == UNVERIFIED


def test_path_traversal_is_rejected(git_repo):
    result = evaluate_git_evidence(
        _evidence(git_repo, file_path="../../etc/passwd"), ARTIFACT
    )
    assert result["status"] == UNVERIFIED


def test_uncommitted_file_is_reported_uncommitted(git_repo):
    result = evaluate_git_evidence(_evidence(git_repo, committed=False), ARTIFACT)
    assert result["status"] == UNCOMMITTED
    assert result["commit_sha"] is None


def test_untracked_file_without_objects_is_unverified(git_repo):
    result = evaluate_git_evidence(
        {
            "repository_identifier": "example/repo",
            "file_path": "src/app.py",
            "commit_sha": git_repo["commit"],
            "committed": True,
        },
        ARTIFACT,
    )
    assert result["status"] == UNVERIFIED


def test_missing_evidence_is_unavailable():
    assert evaluate_git_evidence(None, ARTIFACT)["status"] == UNAVAILABLE
    assert evaluate_git_evidence({}, ARTIFACT)["status"] == UNAVAILABLE


def test_raw_object_hashing_rejects_modified_objects(git_repo):
    body = zlib.decompress(_read_loose(git_repo["path"], git_repo["blob"]))
    tampered = zlib.compress(body + b" ")
    result = evaluate_git_evidence(
        _evidence(git_repo, blob_object=_b64(tampered)), ARTIFACT
    )
    assert result["status"] == UNVERIFIED


def test_binding_is_covered_by_dsse_signature():
    """A modified signed binding must invalidate offline verification."""
    from crypto.intoto import build_statement

    pair = generate_keypair()
    private_key = load_private_key(pair["private_key_pem"])
    digest = hashlib.sha256(ARTIFACT.encode()).hexdigest()
    binding = {
        "status": VERIFIED,
        "repository_identifier": "example/repo",
        "commit_sha": "a" * 40,
        "file_path": "src/app.py",
        "blob_sha": "b" * 40,
        "artifact_digest": digest,
        "object_format": "sha1",
    }
    statement = build_statement(
        artifact_name="app.py",
        content_hash=digest,
        authorship_type="HUMAN_ONLY",
        human_author="Developer",
        ai_model=None,
        prompt_hash=None,
        approval={"required": True, "approved": True, "status": "APPROVED"},
        risk={"level": "LOW"},
        artifact_metadata={"git_binding": binding},
    )
    envelope = sign_envelope(statement, private_key)
    assert verify_envelope(envelope, load_public_key(pair["public_key_pem"]))["valid"]
    binding["commit_sha"] = "c" * 40
    tampered_statement = dict(statement)
    tampered_statement["predicate"] = dict(statement["predicate"])
    tampered_statement["predicate"]["artifactMetadata"] = {"git_binding": binding}
    envelope["payload"] = base64.b64encode(
        json.dumps(tampered_statement, sort_keys=True).encode()
    ).decode()
    assert not verify_envelope(envelope, load_public_key(pair["public_key_pem"]))[
        "valid"
    ]


def test_legacy_statement_without_git_binding_still_signs():
    from crypto.intoto import build_statement

    pair = generate_keypair()
    private_key = load_private_key(pair["private_key_pem"])
    statement = build_statement(
        artifact_name="legacy.py",
        content_hash="d" * 64,
        authorship_type="HUMAN_ONLY",
        human_author=None,
        ai_model=None,
        prompt_hash=None,
        approval={"required": False},
        risk={"level": "LOW"},
    )
    from crypto.dsse import sign_envelope

    envelope = sign_envelope(statement, private_key)
    assert verify_envelope(envelope, load_public_key(pair["public_key_pem"]))["valid"]
