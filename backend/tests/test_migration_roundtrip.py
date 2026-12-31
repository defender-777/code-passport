"""Executable Alembic round trip for the combined scorecard + attribution graph.

PR #31's ``0011_verification_scorecards`` and PR #32's
``0011_code_attribution`` → ``0012_attribution_lineage`` both descend from
``0010_development_passports`` and are joined by the empty merge revision
``0013_merge_scorecard_attribution``. This test runs the migration graph
against a scratch SQLite database: a fresh upgrade creates both feature sets,
representative rows are inserted into both, a downgrade to
``0010_development_passports`` removes both feature tables while keeping
unrelated data, and a second upgrade restores them.
"""

from __future__ import annotations

import json
import sqlite3
import uuid
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parent.parent
NOW = "2026-12-31 12:00:00"
HEX64 = "a" * 64


def _alembic(monkeypatch, db_path: Path, action: str, revision: str) -> None:
    from alembic import command
    from alembic.config import Config

    monkeypatch.chdir(BACKEND_DIR)
    monkeypatch.syspath_prepend(str(BACKEND_DIR.parent))
    monkeypatch.syspath_prepend(str(BACKEND_DIR))
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db_path}")
    from app.config import get_settings

    get_settings.cache_clear()
    config = Config(str(BACKEND_DIR / "alembic.ini"))
    config.set_main_option("script_location", str(BACKEND_DIR / "migrations"))
    try:
        getattr(command, action)(config, revision)
    finally:
        # Do not leave a cached test database URL for later tests.
        get_settings.cache_clear()


def _tables(conn: sqlite3.Connection) -> set[str]:
    return {
        row[0]
        for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")
    }


def _insert_shared_rows(conn: sqlite3.Connection) -> dict[str, str]:
    ids = {
        "user": uuid.uuid4().hex,
        "artifact": uuid.uuid4().hex,
        "passport": uuid.uuid4().hex,
    }
    conn.execute(
        "INSERT INTO users (id, email, username, role, is_active, created_at) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (ids["user"], "migration@example.com", "migration-user", "user", 1, NOW),
    )
    conn.execute(
        "INSERT INTO code_artifacts (id, passport_id, source_code, language, "
        "authorship_type, content_hash, risk_class, approval_status, owner_id, "
        "created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            ids["artifact"],
            "CP-MIGRATION-ARTIFACT",
            "def f():\n    return 1\n",
            "python",
            "inconclusive",
            HEX64,
            "low",
            "pending",
            ids["user"],
            NOW,
        ),
    )
    conn.execute(
        "INSERT INTO development_passports (id, passport_id, owner_id, title, "
        "repository_identifier, session_ids, evidence_summary, evidence_digest, "
        "event_count, commit_count, agent_event_count, "
        "attribution_classification, created_at) VALUES "
        "(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            ids["passport"],
            "CP-2026-MIGRATION",
            ids["user"],
            "Migration round trip",
            "repo-migration",
            json.dumps([]),
            json.dumps({"session_count": 0}),
            HEX64,
            0,
            0,
            0,
            "inconclusive",
            NOW,
        ),
    )
    return ids


def _insert_scorecard_row(conn: sqlite3.Connection, ids: dict[str, str]) -> str:
    scorecard_id = uuid.uuid4().hex
    conn.execute(
        "INSERT INTO verification_scorecards (id, subject_key, artifact_id, "
        "development_passport_id, requested_by, snapshot_digest, snapshot, "
        "result, overall_score, classification, evidence_completeness, "
        "scoring_definition_version, created_at) VALUES "
        "(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            scorecard_id,
            f"artifact:{ids['artifact']}",
            ids["artifact"],
            None,
            ids["user"],
            HEX64,
            json.dumps({"schema_version": "test"}),
            json.dumps({"overall": {"score": 0}}),
            0,
            "insufficient_evidence",
            0.0,
            "1.1.0",
            NOW,
        ),
    )
    return scorecard_id


def _insert_attribution_rows(conn: sqlite3.Connection, ids: dict[str, str]) -> str:
    revision_id = uuid.uuid4().hex
    attribution_id = uuid.uuid4().hex
    conn.execute(
        "INSERT INTO code_file_revisions (id, owner_id, session_id, "
        "repository_identifier, relative_path, revision_label, file_digest, "
        "line_hashes, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            revision_id,
            ids["user"],
            None,
            "repo-migration",
            "src/app.py",
            "rev-1",
            HEX64,
            json.dumps([HEX64]),
            NOW,
        ),
    )
    conn.execute(
        "INSERT INTO code_attributions (id, owner_id, revision_id, "
        "repository_identifier, relative_path, start_line, end_line, "
        "line_hashes, region_hash, contribution_type, contributor_type, "
        "provenance, confidence, basis, evidence_event_ids, created_at) VALUES "
        "(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            attribution_id,
            ids["user"],
            revision_id,
            "repo-migration",
            "src/app.py",
            1,
            1,
            json.dumps([HEX64]),
            HEX64,
            "unknown",
            "unknown",
            "unknown",
            0.0,
            "no_claim",
            json.dumps([]),
            NOW,
        ),
    )
    return revision_id


def test_combined_migration_upgrade_downgrade_reupgrade(tmp_path, monkeypatch):
    db_path = tmp_path / "combined-migration.db"
    _alembic(monkeypatch, db_path, "upgrade", "head")

    conn = sqlite3.connect(db_path)
    try:
        conn.execute("PRAGMA foreign_keys = ON")
        tables = _tables(conn)
        assert {
            "verification_scorecards",
            "code_file_revisions",
            "code_attributions",
            "code_attribution_events",
        } <= tables
        version = conn.execute("SELECT version_num FROM alembic_version").fetchall()
        assert version == [("0013_merge_scorecard_attribution",)]

        ids = _insert_shared_rows(conn)
        scorecard_id = _insert_scorecard_row(conn, ids)
        revision_id = _insert_attribution_rows(conn, ids)
        conn.commit()
        assert (
            conn.execute(
                "SELECT COUNT(*) FROM verification_scorecards WHERE id = ?",
                (scorecard_id,),
            ).fetchone()[0]
            == 1
        )
        assert (
            conn.execute(
                "SELECT COUNT(*) FROM code_file_revisions WHERE id = ?",
                (revision_id,),
            ).fetchone()[0]
            == 1
        )
    finally:
        conn.close()

    _alembic(monkeypatch, db_path, "downgrade", "0010_development_passports")

    conn = sqlite3.connect(db_path)
    try:
        tables = _tables(conn)
        assert "verification_scorecards" not in tables
        assert "code_file_revisions" not in tables
        assert "code_attributions" not in tables
        assert "code_attribution_events" not in tables
        # Unrelated pre-existing data remains intact.
        assert conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 1
        assert conn.execute("SELECT COUNT(*) FROM code_artifacts").fetchone()[0] == 1
        assert (
            conn.execute("SELECT COUNT(*) FROM development_passports").fetchone()[0]
            == 1
        )
        assert conn.execute("SELECT version_num FROM alembic_version").fetchall() == [
            ("0010_development_passports",)
        ]
    finally:
        conn.close()

    _alembic(monkeypatch, db_path, "upgrade", "head")

    conn = sqlite3.connect(db_path)
    try:
        conn.execute("PRAGMA foreign_keys = ON")
        tables = _tables(conn)
        assert {
            "verification_scorecards",
            "code_file_revisions",
            "code_attributions",
            "code_attribution_events",
        } <= tables
        assert conn.execute("SELECT version_num FROM alembic_version").fetchall() == [
            ("0013_merge_scorecard_attribution",)
        ]
        # Existing unrelated data survived both migrations.
        assert conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 1
        assert conn.execute("SELECT COUNT(*) FROM code_artifacts").fetchone()[0] == 1
        assert (
            conn.execute("SELECT COUNT(*) FROM development_passports").fetchone()[0]
            == 1
        )
        # Both feature tables accept rows again after re-upgrade.
        scorecard_id = _insert_scorecard_row(conn, ids)
        revision_id = _insert_attribution_rows(conn, ids)
        conn.commit()
        assert (
            conn.execute(
                "SELECT COUNT(*) FROM verification_scorecards WHERE id = ?",
                (scorecard_id,),
            ).fetchone()[0]
            == 1
        )
        assert (
            conn.execute(
                "SELECT COUNT(*) FROM code_file_revisions WHERE id = ?",
                (revision_id,),
            ).fetchone()[0]
            == 1
        )
    finally:
        conn.close()
