"""Central, configurable definition of the AI Change Verification Scorecard.

Every weight, threshold and classification rule lives here so the evaluation
model is transparent and auditable in one place. Nothing in this module reads
the database or performs verification: it only declares the model.

The scorecard measures the quality and completeness of the available evidence.
It never measures how much code an AI produced, and it never treats volume,
passing tests, a valid signature, reviewer approval or owner attestation as
proof of correctness or of each other.
"""

from __future__ import annotations

from dataclasses import dataclass

SCORECARD_SCHEMA_VERSION = "code-passport.verification-scorecard.v1"
SCORING_DEFINITION_VERSION = "1.1.0"


@dataclass(frozen=True)
class Criterion:
    """One transparent, individually explained scoring requirement."""

    key: str
    title: str
    max_score: int
    description: str


@dataclass(frozen=True)
class Dimension:
    key: str
    title: str
    weight: int
    description: str
    criteria: tuple[Criterion, ...]


# Weight rationale (total 100):
#
# - Test verification (25) is the largest weight because executed, relevant and
#   current tests are the strongest available evidence about the change itself.
# - Origin traceability (20) is next because every other dimension is only as
#   meaningful as the link between the artifact and the development activity
#   that produced it.
# - Attribution quality, reviewer verification and integrity verification (15
#   each) are comparable, independent checks: none of them substitutes for
#   another, so none is allowed to dominate.
# - Owner attestation (10) is weighted lower because it is a lifecycle
#   requirement with a binary outcome; it is gated separately and can never be
#   satisfied by reviewer approval.
#
# The weights measure evidence completeness. They are not a measure of code
# quality, developer productivity or AI contribution volume.
DIMENSIONS: tuple[Dimension, ...] = (
    Dimension(
        key="origin_traceability",
        title="Origin traceability",
        weight=20,
        description=(
            "Whether the contribution can be connected to original development "
            "activity, a development session, evidence events, Git commits and "
            "the relevant changed files."
        ),
        criteria=(
            Criterion(
                key="session_linked",
                title="Development session linked",
                max_score=5,
                description="At least one development session is linked to the contribution.",
            ),
            Criterion(
                key="evidence_events_present",
                title="Development evidence events recorded",
                max_score=4,
                description=(
                    "The linked session(s) carry recorded evidence events with a "
                    "server-computed hash chain."
                ),
            ),
            Criterion(
                key="git_commit_evidence",
                title="Git commit evidence",
                max_score=5,
                description="Commit-created evidence links the contribution to Git history.",
            ),
            Criterion(
                key="changed_files_correlated",
                title="Changed files correlated with session activity",
                max_score=4,
                description=(
                    "Committed paths match the file activity observed in the "
                    "linked development session(s)."
                ),
            ),
            Criterion(
                key="artifact_evidence_binding",
                title="Contribution bound to its evidence record",
                max_score=2,
                description=(
                    "A development passport digest or evidence events bind the "
                    "reviewed artifact to the recorded evidence."
                ),
            ),
        ),
    ),
    Dimension(
        key="attribution_quality",
        title="Human-AI attribution quality",
        weight=15,
        description=(
            "Whether attribution is supported by evidence, how strong that "
            "evidence's provenance is, and what remains unknown."
        ),
        criteria=(
            Criterion(
                key="attribution_evidence_present",
                title="Attribution evidence present",
                max_score=5,
                description=(
                    "A server-recorded generation record, classified agent "
                    "activity evidence, or a declared human-authorship statement "
                    "exists for this contribution."
                ),
            ),
            Criterion(
                key="attribution_provenance_strength",
                title="Attribution provenance strength",
                max_score=5,
                description=(
                    "Provenance of the strongest attribution claim. User-confirmed "
                    "attribution is never promoted to verified attribution."
                ),
            ),
            Criterion(
                key="model_metadata_completeness",
                title="Model metadata completeness",
                max_score=3,
                description=(
                    "The AI model identity is known; missing model information "
                    "stays unknown."
                ),
            ),
            Criterion(
                key="change_classification_coverage",
                title="Per-change classification coverage",
                max_score=2,
                description=(
                    "Observed agent activity keeps its own classification and "
                    "affected paths instead of being collapsed into one claim."
                ),
            ),
        ),
    ),
    Dimension(
        key="test_verification",
        title="Test verification",
        weight=25,
        description=(
            "Whether relevant tests exist, are linked to this contribution, "
            "passed, resolved earlier failures and are current for the change."
        ),
        criteria=(
            Criterion(
                key="relevant_tests_exist",
                title="Relevant test executions linked to the contribution",
                max_score=8,
                description=(
                    "Test-run evidence exists for a commit that belongs to this "
                    "contribution. Unrelated passing tests are never credited."
                ),
            ),
            Criterion(
                key="latest_relevant_run_passed",
                title="Latest relevant test run passed",
                max_score=9,
                description="The most recent relevant test execution succeeded.",
            ),
            Criterion(
                key="failures_resolved",
                title="Failed tests resolved",
                max_score=4,
                description="Recorded test failures were followed by a passing relevant run.",
            ),
            Criterion(
                key="test_evidence_current",
                title="Test evidence current and validated",
                max_score=4,
                description=(
                    "The latest relevant run covers the final commit and its "
                    "evidence record validated."
                ),
            ),
        ),
    ),
    Dimension(
        key="review_quality",
        title="Reviewer verification",
        weight=15,
        description=(
            "Whether an independent reviewer approval exists through the "
            "existing review workflow. Reviewer approval is never treated as "
            "owner attestation."
        ),
        criteria=(
            Criterion(
                key="approval_recorded",
                title="Reviewer approval recorded",
                max_score=6,
                description="A persisted approval decision exists for this artifact.",
            ),
            Criterion(
                key="reviewer_identity_authorized",
                title="Reviewer identity and authorization valid",
                max_score=5,
                description=(
                    "The recorded reviewer is an active, authorized reviewer and "
                    "is independent of the artifact owner."
                ),
            ),
            Criterion(
                key="review_evidence_available",
                title="Review evidence available",
                max_score=2,
                description="The review record carries a timestamped decision and reason.",
            ),
            Criterion(
                key="workflow_consistency",
                title="Decision consistent with artifact state",
                max_score=2,
                description=(
                    "The artifact approval status matches the recorded review "
                    "decision from the existing workflow."
                ),
            ),
        ),
    ),
    Dimension(
        key="owner_attestation",
        title="Owner attestation",
        weight=10,
        description=(
            "Whether the artifact carries the required owner attestation and "
            "whether it is valid under the existing lifecycle. An administrator "
            "or unrelated reviewer can never substitute for the owner."
        ),
        criteria=(
            Criterion(
                key="attestation_present",
                title="Owner attestation present",
                max_score=4,
                description="An attestation record exists for this artifact.",
            ),
            Criterion(
                key="owner_issued_under_lifecycle",
                title="Issued under the existing attestation lifecycle",
                max_score=4,
                description=(
                    "The attestation follows an independent reviewer approval on "
                    "an approved artifact owned by the attesting account."
                ),
            ),
            Criterion(
                key="attestation_statement_approval",
                title="Signed statement records the approval",
                max_score=2,
                description="The signed in-toto predicate records the required approval.",
            ),
        ),
    ),
    Dimension(
        key="integrity_provenance",
        title="Integrity and provenance verification",
        weight=15,
        description=(
            "Results consumed from the existing verification pipeline: content "
            "hashes, DSSE signature, in-toto statement, transparency evidence "
            "and the development evidence hash chain. A verified signature "
            "never implies the code is correct."
        ),
        criteria=(
            Criterion(
                key="content_hash_integrity",
                title="Artifact content hash integrity",
                max_score=3,
                description="The stored content hash matches the recomputed artifact digest.",
            ),
            Criterion(
                key="dsse_signature_verified",
                title="DSSE signature verification",
                max_score=5,
                description=(
                    "The existing DSSE verifier accepted the envelope against the "
                    "configured trusted key. Unavailable verification earns nothing."
                ),
            ),
            Criterion(
                key="intoto_statement_valid",
                title="in-toto statement valid and bound",
                max_score=3,
                description=(
                    "The existing statement validator accepted the statement and "
                    "its subject digest matches the artifact content hash."
                ),
            ),
            Criterion(
                key="transparency_evidence",
                title="Transparency-log evidence",
                max_score=2,
                description=(
                    "Stored Rekor evidence, including existing checkpoint and "
                    "inclusion verification results."
                ),
            ),
            Criterion(
                key="evidence_chain_integrity",
                title="Development evidence chain integrity",
                max_score=2,
                description="The existing session evidence hash-chain verification result.",
            ),
        ),
    ),
)

# Attribution provenance tiers. Scores never promote a weaker tier: a
# user-confirmed claim stays user-confirmed, an inferred claim stays inferred.
ATTRIBUTION_PROVENANCE_SCORES: dict[str, int] = {
    "server_recorded_generation": 5,
    "integration_reported_agent_event": 3,
    "user_confirmed_agent_activity": 2,
    "declared_human_authorship": 2,
    "inferred_from_activity": 1,
    "unknown": 0,
}

# Mapping of the existing agent-activity classifications to provenance tiers.
AGENT_CLASSIFICATION_PROVENANCE: dict[str, str] = {
    "DIRECT_AGENT_EVENT": "integration_reported_agent_event",
    "USER_CONFIRMED_AGENT_ACTIVITY": "user_confirmed_agent_activity",
    "EDITOR_FILE_ACTIVITY": "inferred_from_activity",
    "GIT_EVIDENCE": "inferred_from_activity",
    "UNOBSERVED_AGENT_ACTIVITY": "inferred_from_activity",
}

# Attribution claims the scorecard can report. ``verified`` is always false: no
# available evidence independently verifies authorship.
#
# The vocabulary maps onto the existing artifact ``AuthorshipType`` conventions
# (``human_only`` / ``ai_assisted`` / ``ai_autonomous`` / ``inconclusive``)
# without duplicating that enum or changing any stored artifact value:
#
# - ``human_authored``    ~ ``human_only``     - ONLY when the signed in-toto
#                                                statement explicitly declares
#                                                human authorship (HUMAN_ONLY).
#                                                Recorded file or commit
#                                                activity alone never proves
#                                                human authorship.
# - ``agent_assisted``    ~ ``ai_assisted``    - agent activity linked to this
#                                                artifact's development evidence.
# - ``ai_generated``      ~ ``ai_autonomous``  - ONLY when a server-recorded
#                                                generation record is bound to the
#                                                artifact owner and to this exact
#                                                artifact content hash.
# - ``unknown``           ~ ``inconclusive``   - everything else, including
#                                                recorded development activity
#                                                without explicit authorship
#                                                evidence, unlinked agent
#                                                activity and unbound generation
#                                                records.
#
# Recorded agent activity proves an agent was involved; it never establishes
# that the submitted artifact was generated entirely by AI. Missing AI evidence
# is never treated as proof of human authorship, and missing file activity is
# never treated as evidence of AI authorship. Conflicting human and AI evidence
# stays unknown.
ATTRIBUTION_CLAIMS: tuple[str, ...] = (
    "human_authored",
    "agent_assisted",
    "ai_generated",
    "unknown",
)

# Transparency evidence tiers consumed from stored attestation records.
TRANSPARENCY_SCORES: dict[str, int] = {
    "inclusion_verified": 2,
    "entry_retrieved": 1,
    "submission_succeeded_entry_retrieval_pending": 1,
}

# Development evidence hash-chain integrity tiers from the existing analyzer.
EVIDENCE_CHAIN_SCORES: dict[str, int] = {
    "valid": 2,
    "partial": 1,
}

# Overall classification bands, evaluated from the highest threshold down.
#
# Rationale: the bands describe how much of the *verification evidence* is
# present and consistent, not how good the code is.
#
# - ``verified`` (>= 85): every dimension is close to fully evidenced. The
#   gating requirements below still cap the result when reviewer approval,
#   owner attestation or signature verification is missing, so a high score
#   alone can never present a contribution as fully verified.
# - ``substantially_verified`` (>= 65): most dimensions are evidenced, with
#   gaps that are usually one missing category.
# - ``partially_verified`` (>= 40): meaningful evidence exists but several
#   dimensions are incomplete.
# - ``unverified`` (< 40): too little evidence to support a verification claim.
CLASSIFICATION_BANDS: tuple[tuple[str, int], ...] = (
    ("verified", 85),
    ("substantially_verified", 65),
    ("partially_verified", 40),
    ("unverified", 0),
)

# Classification ceiling applied when any gating requirement is unmet.
GATED_CLASSIFICATION_CAP = "partially_verified"
GATING_REQUIREMENTS: tuple[str, ...] = (
    "reviewer_approval_recorded",
    "owner_attestation_present",
    "dsse_signature_verified",
)

# Insufficient-evidence rules. When any rule trips, no overall score is forced.
INSUFFICIENT_EVIDENCE_RULES: dict[str, object] = {
    "min_dimensions_with_evidence": 3,
    "require_origin_or_attestation_anchor": True,
}

# Evidence-completeness rounding used for deterministic output.
COMPLETENESS_PRECISION = 4

# Maximum number of evidence references listed per criterion. The full counts
# stay in the snapshot; lists are truncated deterministically for readability.
MAX_EVIDENCE_REFERENCES = 20


def total_weight() -> int:
    return sum(dimension.weight for dimension in DIMENSIONS)


def _validate_definition() -> None:
    if total_weight() != 100:
        raise ValueError("Scorecard dimension weights must total 100")
    for dimension in DIMENSIONS:
        criteria_total = sum(item.max_score for item in dimension.criteria)
        if criteria_total != dimension.weight:
            raise ValueError(
                f"Dimension {dimension.key} criteria ({criteria_total}) must total "
                f"its weight ({dimension.weight})"
            )


_validate_definition()
