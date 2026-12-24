# Phase 3 — Provenance Verification Engine

The authenticated read-only endpoint `GET /api/development-sessions/{session_id}/verification`
produces an explainable report from the existing session event stream.

## What it checks

- Reuses the existing event hash-chain and per-event validation analysis.
- Summarizes commit, file, test and build evidence.
- Compares changed paths in commit metadata with observed IDE file activity.
- Reports missing, truncated or unmatched evidence as explicit findings.
- Returns bounded path samples and aggregate counts for the UI.

## Trust boundary

A consistent report is not an authorship verdict. IDE activity and Git commits
are supporting evidence; a valid hash chain establishes integrity of the
recorded event fields, not the truth of every client-reported event. The report
therefore always returns `attribution: INCONCLUSIVE`, requires human review,
and never authorizes signing. Existing approval and signing gates remain
unchanged. No source code, prompts, terminal output or secrets are collected.
