from datetime import datetime, timezone
from types import SimpleNamespace
from uuid import uuid4

from app.services.provenance_verification import build_verification_report


def test_verification_report_is_inconclusive_even_when_evidence_is_consistent():
    session = SimpleNamespace(
        id=uuid4(),
        repository_identifier="acme/repo",
        status="completed",
        started_at=datetime(2026, 12, 24, tzinfo=timezone.utc),
        ended_at=datetime(2026, 12, 24, 1, tzinfo=timezone.utc),
        start_commit_sha=None,
        end_commit_sha=None,
    )
    report = build_verification_report(session, [])

    assert report["attribution"] == "INCONCLUSIVE"
    assert report["review_required"] is True
    assert report["signing_allowed"] is False
    assert report["verification_status"] == "review_required"
    assert any(item["code"] == "no_evidence" for item in report["findings"])


def test_verification_report_explains_commit_path_coverage():
    session = SimpleNamespace(
        id=uuid4(),
        repository_identifier="acme/repo",
        status="completed",
        started_at=datetime(2026, 12, 24, tzinfo=timezone.utc),
        ended_at=datetime(2026, 12, 24, 1, tzinfo=timezone.utc),
        start_commit_sha=None,
        end_commit_sha=None,
    )
    event = SimpleNamespace(
        event_id="commit-1",
        event_type="commit_created",
        occurred_at=datetime(2026, 12, 24, 0, 30, tzinfo=timezone.utc),
        sequence=None,
        event_hash=None,
        prev_hash=None,
        content_sha256=None,
        commit_sha="a" * 40,
        parent_sha=None,
        repository_identifier="acme/repo",
        relative_path=".",
        previous_relative_path=None,
        git_branch="main",
        details={
            "changed_paths": [
                {"path": "src/a.py", "change_type": "modified", "previous_path": None}
            ],
            "changed_paths_truncated": False,
            "stats": {"files_changed": 1, "insertions": 1, "deletions": 0},
        },
    )
    report = build_verification_report(session, [event])

    assert report["attribution"] == "INCONCLUSIVE"
    assert report["counts"]["commit_events"] == 1
    assert report["correlation"]["unmatched_commit_paths"] == ["src/a.py"]
    assert any(
        item["code"] == "commit_paths_without_session_activity"
        for item in report["findings"]
    )
