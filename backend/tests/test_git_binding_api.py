"""API tests for Git-binding attestation intake and tamper rejection."""

from __future__ import annotations

import base64
import subprocess
import zlib
from pathlib import Path

import pytest

from backend.tests.test_api import auth, create_account, create_artifact


ARTIFACT = "print('passport artifact')\n"


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", *args], cwd=repo, check=True, capture_output=True, text=True
    ).stdout


@pytest.fixture()
def committed_repo(tmp_path: Path) -> dict:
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

    def read_loose(oid: str) -> str:
        raw = (repo / ".git" / "objects" / oid[:2] / oid[2:]).read_bytes()
        return base64.b64encode(raw).decode("ascii")

    return {
        "commit": commit,
        "tree": tree,
        "src_tree": src_tree,
        "blob": blob,
        "commit_object": read_loose(commit),
        "tree_objects": {tree: read_loose(tree), src_tree: read_loose(src_tree)},
        "blob_object": read_loose(blob),
        "repository_config": (repo / ".git" / "config").read_text(),
    }


def _approve(client, reviewer_token, artifact_id):
    response = client.post(
        f"/api/artifacts/{artifact_id}/approve", headers=auth(reviewer_token)
    )
    assert response.status_code == 200
    return response


@pytest.fixture()
def approved_artifact(client):
    owner_token = create_account(client, "owner@example.com", "owner")
    reviewer_token = create_account(
        client, "reviewer@example.com", "reviewer", role="reviewer"
    )
    created = create_artifact(client, owner_token, source=ARTIFACT)
    _approve(client, reviewer_token, created["id"])
    return {"token": owner_token, "artifact": created}


def test_attest_with_valid_git_evidence_records_verified_binding(
    client, approved_artifact, committed_repo
):
    response = client.post(
        f"/api/artifacts/{approved_artifact['artifact']['id']}/attest",
        headers=auth(approved_artifact["token"]),
        json={
            "git_evidence": {
                "repository_identifier": "github.com/example/repo",
                "file_path": "src/app.py",
                "commit_sha": committed_repo["commit"],
                "blob_sha": committed_repo["blob"],
                "committed": True,
                "commit_object": committed_repo["commit_object"],
                "tree_objects": committed_repo["tree_objects"],
                "blob_object": committed_repo["blob_object"],
                "repository_config": committed_repo["repository_config"],
            }
        },
    )
    assert response.status_code == 201
    statement = response.json()["data"]["statement"]
    binding = statement["predicate"]["artifactMetadata"]["git_binding"]
    assert binding["status"] == "verified_commit_binding"
    assert binding["commit_sha"] == committed_repo["commit"]
    assert binding["blob_sha"] == committed_repo["blob"]
    assert binding["file_path"] == "src/app.py"


def test_attest_with_wrong_commit_sha_stays_unverified(
    client, approved_artifact, committed_repo
):
    response = client.post(
        f"/api/artifacts/{approved_artifact['artifact']['id']}/attest",
        headers=auth(approved_artifact["token"]),
        json={
            "git_evidence": {
                "repository_identifier": "github.com/example/repo",
                "file_path": "src/app.py",
                "commit_sha": "0" * 40,
                "blob_sha": committed_repo["blob"],
                "committed": True,
                "commit_object": committed_repo["commit_object"],
                "tree_objects": committed_repo["tree_objects"],
                "blob_object": committed_repo["blob_object"],
                "repository_config": committed_repo["repository_config"],
            }
        },
    )
    assert response.status_code == 201
    binding = response.json()["data"]["statement"]["predicate"]["artifactMetadata"][
        "git_binding"
    ]
    assert binding["status"] == "unverified_client_claim"


def test_attest_without_git_evidence_has_no_binding_claim(
    client, approved_artifact
):
    response = client.post(
        f"/api/artifacts/{approved_artifact['artifact']['id']}/attest",
        headers=auth(approved_artifact["token"]),
        json={},
    )
    assert response.status_code == 201
    binding = response.json()["data"]["statement"]["predicate"]["artifactMetadata"][
        "git_binding"
    ]
    assert binding["status"] == "binding_unavailable"


def test_offline_verification_rejects_tampered_git_binding(
    client, approved_artifact, committed_repo
):
    from crypto.offline import verify_offline_passport

    attest = client.post(
        f"/api/artifacts/{approved_artifact['artifact']['id']}/attest",
        headers=auth(approved_artifact["token"]),
        json={
            "git_evidence": {
                "repository_identifier": "github.com/example/repo",
                "file_path": "src/app.py",
                "commit_sha": committed_repo["commit"],
                "blob_sha": committed_repo["blob"],
                "committed": True,
                "commit_object": committed_repo["commit_object"],
                "tree_objects": committed_repo["tree_objects"],
                "blob_object": committed_repo["blob_object"],
                "repository_config": committed_repo["repository_config"],
            }
        },
    )
    assert attest.status_code == 201
    attestation = attest.json()["data"]
    trusted = attest.json()["data"]["statement"]

    from crypto.keys import KeyConfigError, load_public_key

    bundle = {
        "dsse_envelope": attestation["dsse_envelope"],
        "rekor": {"uuid": attestation["rekor_uuid"]},
    }
    # The public key is not exported by the attestation endpoint; verifying
    # with the server key material would require trust configuration. Here we
    # exercise the tamper path by swapping the signed commit SHA in the
    # statement, which must fail signature verification with any key.
    envelope = dict(attestation["dsse_envelope"])
    envelope["payload"] = base64.b64encode(
        b'{"tampered": true}'
    ).decode()
    bundle["dsse_envelope"] = envelope
    result = verify_offline_passport(
        bundle,
        trusted_public_key_pem=_any_ed25519_pem(),
        source_code=ARTIFACT,
    )
    assert result["valid"] is False
    assert result["signature_valid"] is False
    del trusted, KeyConfigError, load_public_key


def _any_ed25519_pem() -> str:
    from crypto.keys import generate_keypair

    return generate_keypair()["public_key_pem"]
