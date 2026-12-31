import { describe, expect, it } from "vitest";

import { PassportState } from "../src/core/types";
import { renderSidebarHtml } from "../src/views/sidebarViewProvider";

function baseState(overrides: Partial<PassportState> = {}): PassportState {
  return {
    connection: {
      status: "connected",
      email: "dev@example.com",
      username: "dev",
      baseUrl: "https://passport.example.com",
    },
    repo: {
      name: "passport",
      root: "/repo",
      identifier: "acme/passport",
      branch: "feature/automatic-evidence-engine",
      headSha: "b".repeat(40),
      remoteUrl: "https://github.com/acme/passport",
      dirtyCount: 0,
      changeSummary: { created: 0, modified: 0, deleted: 0, renamed: 0 },
    },
    session: {
      id: "11111111-1111-1111-1111-111111111111",
      repositoryIdentifier: "acme/passport",
      repositoryName: "passport",
      branch: "feature/automatic-evidence-engine",
      startCommitSha: "a".repeat(40),
      startedAt: "2026-12-24T09:00:00.000Z",
      eventCount: 4,
      status: "active",
    },
    evidence: {
      pending: 1,
      failed: 0,
      synced: 3,
      lastSyncAt: "2026-12-24T10:00:00.000Z",
      syncState: "idle",
      lastError: null,
      recent: [
        {
          eventId: "evt-1",
          eventType: "file_modified",
          relativePath: "src/app.ts",
          timestamp: "2026-12-24T09:30:00.000Z",
          synced: true,
          validationStatus: "valid",
        },
      ],
    },
    timeline: {
      loading: false,
      error: null,
      fetchedAt: "2026-12-24T10:05:00.000Z",
      sessionId: "11111111-1111-1111-1111-111111111111",
      entries: [
        {
          kind: "commit",
          timestamp: "2026-12-24T09:45:00.000Z",
          event_id: "commit-event",
          event_type: "commit_created",
          summary: `Commit ${"b".repeat(10)} on feature/automatic-evidence-engine: 2 path(s), +12/-3`,
          relative_path: ".",
          previous_relative_path: null,
          commit_sha: "b".repeat(40),
          git_branch: "feature/automatic-evidence-engine",
          validation: { status: "valid", issues: [] },
        },
        {
          kind: "test",
          timestamp: "2026-12-24T09:50:00.000Z",
          event_id: "test-event",
          event_type: "test_run",
          summary: "Test run 'npm test': passed (exit 0)",
          relative_path: ".",
          previous_relative_path: null,
          commit_sha: "b".repeat(40),
          git_branch: "feature/automatic-evidence-engine",
          validation: {
            status: "warning",
            issues: [
              {
                code: "missing_commit_reference",
                message: "Commit bbbbbbbbbb is not referenced",
                severity: "warning",
              },
            ],
          },
        },
      ],
      commits: [
        {
          event_id: "commit-event",
          commit_sha: "b".repeat(40),
          parent_sha: "a".repeat(40),
          git_branch: "feature/automatic-evidence-engine",
          occurred_at: "2026-12-24T09:45:00.000Z",
          changed_paths: [
            { path: "src/app.ts", change_type: "modified" },
            { path: "src/new.ts", change_type: "created" },
          ],
          changed_paths_truncated: false,
          stats: { files_changed: 2, insertions: 12, deletions: 3 },
          is_merge: false,
          validation: { status: "valid", issues: [] },
        },
      ],
      operations: [
        {
          event_id: "test-event",
          operation_type: "test",
          command_label: "npm test",
          task_id: "test:unit",
          started_at: "2026-12-24T09:49:00.000Z",
          completed_at: "2026-12-24T09:50:00.000Z",
          exit_status: 0,
          success: true,
          commit_sha: "b".repeat(40),
          git_branch: "feature/automatic-evidence-engine",
          source: "vscode-task",
          validation: { status: "valid", issues: [] },
        },
      ],
      validation: {
        status: "warning",
        total_events: 2,
        valid_events: 1,
        warning_events: 1,
        invalid_events: 0,
        unverifiable_events: 0,
        issue_counts: { missing_commit_reference: 1 },
        issues: [
          {
            code: "missing_commit_reference",
            message: "Commit bbbbbbbbbb is not referenced",
            severity: "warning",
          },
        ],
      },
      integrity: {
        status: "valid",
        verified_events: 2,
        unverifiable_events: 0,
        tampered_events: 0,
        missing_sequences: [],
        issues: [],
        checked_at: "2026-12-24T10:05:00.000Z",
      },
      fileSummary: {
        total_events: 4,
        unique_paths: 3,
        created: 1,
        modified: 2,
        deleted: 1,
        renamed: 0,
      },
      linkedArtifacts: [
        {
          id: "artifact-1",
          passport_id: "CP-1",
          language: "python",
          content_hash: "c".repeat(64),
          authorship_type: "inconclusive",
          link_basis: "content_hash_match",
          note: "Matching bytes do not establish human or AI authorship.",
        },
      ],
    },
    gitEvidence: { commits: [], lastError: null },
    operations: { test: null, build: null, lastError: null },
    excludedPatternCount: 25,
    sourceContentCaptureEnabled: false,
    ...overrides,
  };
}

describe("renderSidebarHtml timeline sections", () => {
  it("renders timeline, commits, activity summary and validation status", () => {
    const html = renderSidebarHtml(baseState(), "nonce-1");
    expect(html).toContain("Evidence timeline");
    expect(html).toContain("Session commits");
    expect(html).toContain("bbbbbbbbbb");
    expect(html).toContain("2 file(s), +12/-3");
    expect(html).toContain("modified: src/app.ts");
    expect(html).toContain("File activity summary");
    expect(html).toContain("4");
    expect(html).toContain("3");
    expect(html).toContain("Validation &amp; integrity");
    expect(html).toContain("warning");
    expect(html).toContain("missing_commit_reference");
    expect(html).toContain("verified, 0 tampered, 0 missing");
    expect(html).toContain("CP-1");
    expect(html).toContain("Record Test Run");
    expect(html).toContain("Record Build Run");
    expect(html).toContain('data-command="codePassport.recordTestRun"');
    expect(html).toContain("Waiting to sync");
    expect(html).toContain("Stop Development Session");
  });

  it("shows test success only from real exit status and falls back to local operations", () => {
    const html = renderSidebarHtml(baseState(), "nonce-2");
    expect(html).toContain("npm test");
    expect(html).toContain("passed (exit 0)");
    const unknown = baseState({
      timeline: {
        ...baseState().timeline,
        entries: [],
        operations: [
          {
            ...baseState().timeline.operations[0],
            exit_status: null,
            success: false,
            command_label: "npm run build",
            operation_type: "build",
          },
        ],
      },
    });
    const unknownHtml = renderSidebarHtml(unknown, "nonce-3");
    expect(unknownHtml).toContain("outcome unknown");
    expect(unknownHtml).not.toContain("passed (exit 0)");
  });

  it("escapes injected markup and surfaces errors clearly", () => {
    const state = baseState({
      timeline: {
        ...baseState().timeline,
        error: "Could not load <script>alert(1)</script>",
        entries: [],
        commits: [],
        validation: null,
        integrity: null,
      },
      gitEvidence: {
        commits: [
          {
            sha: "d".repeat(40),
            parentSha: "c".repeat(40),
            branch: "<img src=x>",
            timestamp: "2026-12-24T09:00:00.000Z",
            filesChanged: 1,
            insertions: 1,
            deletions: 0,
            changedPaths: 1,
            isMerge: false,
          },
        ],
        lastError: "Git <unavailable>",
      },
      operations: { test: null, build: null, lastError: "Command failed <bad>" },
    });
    const html = renderSidebarHtml(state, "nonce-4");
    expect(html).toContain("Timeline error:");
    expect(html).not.toContain("<script>alert(1)</script>");
    expect(html).toContain("&lt;script&gt;alert(1)&lt;/script&gt;");
    expect(html).not.toContain("<img src=x>");
    expect(html).toContain("Git &lt;unavailable&gt;");
    expect(html).toContain("Operation error:");
    expect(html).toContain("Command failed &lt;bad&gt;");
    expect(html).toContain("dddddddddd");
    expect(html).toContain("No server timeline entries loaded yet.");
  });

  it("keeps connect, disconnect, stop and sync controls available", () => {
    const html = renderSidebarHtml(baseState(), "nonce-5");
    for (const command of [
      "codePassport.connect",
      "codePassport.disconnect",
      "codePassport.stopSession",
      "codePassport.syncEvidence",
      "codePassport.viewActivity",
    ]) {
      expect(html).toContain(`data-command="${command}"`);
    }
  });
});


describe("renderSidebarHtml agent integration section", () => {
  it("lists detected agents with honest mode, status, counts and limitations", () => {
    const state = baseState({
      agentIntegrations: [
        {
          agentName: "claude-code",
          displayName: "Claude Code",
          enabled: true,
          detected: true,
          mode: "automatic",
          health: { status: "ready", detail: "Claude Code hooks are installed" },
          eventCapture: "authorized_hook",
          lineAttribution: "observed_line_scopes",
          validatedScopeEvents: 0,
          supportedEventTypes: ["SessionStart", "PostToolUse"],
          capturedEvents: 3,
          pendingEvents: 1,
          activeSessions: ["claude-sess-1"],
          lastCapturedAt: "2026-12-31T10:00:00.000Z",
          lastError: null,
          limitations: ["prompt and response content is never collected"],
          setupDetail: "opt-in hook installation",
        },
        {
          agentName: "cursor",
          displayName: "Cursor",
          enabled: true,
          detected: false,
          mode: "unsupported",
          health: { status: "unavailable", detail: "no authorized interface" },
          eventCapture: "unsupported",
          lineAttribution: "unsupported",
          validatedScopeEvents: 0,
          supportedEventTypes: [],
          capturedEvents: 0,
          pendingEvents: 0,
          activeSessions: [],
          lastCapturedAt: null,
          lastError: null,
          limitations: ["Cursor exposes no authorized event interface"],
          setupDetail: null,
        },
      ],
    });
    const html = renderSidebarHtml(state, "nonce-agents");
    expect(html).toContain("AI agent integrations");
    expect(html).toContain("Claude Code");
    expect(html).toContain("automatic");
    expect(html).toContain("captured 3");
    expect(html).toContain("pending 1");
    expect(html).toContain("Cursor");
    expect(html).toContain("unsupported");
    expect(html).toContain("codePassport.manageAgentIntegrations");
    expect(html).toContain("Event capture: Automatic hook capture (opt-in)");
    expect(html).toContain("Activity recorded — line attribution unknown");
    expect(html).toContain("Unsupported integration");
    expect(html).toContain("Line attribution unavailable");
    expect(html).toContain("Provenance: server verification flow only");
  });

  it("distinguishes validated observed scopes, developer confirmation and trust review", () => {
    const state = baseState({
      agentIntegrations: [
        {
          agentName: "claude-code",
          displayName: "Claude Code",
          enabled: true,
          detected: true,
          mode: "automatic",
          health: { status: "ready" },
          eventCapture: "authorized_hook",
          lineAttribution: "observed_line_scopes",
          validatedScopeEvents: 2,
          supportedEventTypes: ["PostToolUse"],
          capturedEvents: 2,
          pendingEvents: 0,
          activeSessions: [],
          lastCapturedAt: null,
          lastError: null,
          limitations: [],
          setupDetail: null,
        },
        {
          agentName: "openai-codex",
          displayName: "OpenAI Codex",
          enabled: true,
          detected: true,
          mode: "automatic",
          health: { status: "ready" },
          eventCapture: "authorized_hook",
          lineAttribution: "developer_confirmed_only",
          validatedScopeEvents: 0,
          supportedEventTypes: ["PostToolUse"],
          capturedEvents: 1,
          pendingEvents: 0,
          activeSessions: [],
          lastCapturedAt: null,
          lastError: null,
          limitations: [],
          setupDetail: null,
        },
        {
          agentName: "github-copilot",
          displayName: "GitHub Copilot",
          enabled: true,
          detected: true,
          mode: "confirmation",
          health: { status: "ready" },
          eventCapture: "developer_confirmed",
          lineAttribution: "developer_confirmed_only",
          validatedScopeEvents: 0,
          supportedEventTypes: [],
          capturedEvents: 0,
          pendingEvents: 0,
          activeSessions: [],
          lastCapturedAt: null,
          lastError: null,
          limitations: [],
          setupDetail: null,
        },
      ],
    });
    const html = renderSidebarHtml(state, "nonce-confidence");
    expect(html).toContain("Validated observed scopes: Observed AI activity");
    expect(html).toContain(
      "Automatic hook capture (opt-in; trust review required)",
    );
    expect(html).toContain("Event capture: Developer-confirmed activity");
    expect(html).toContain("Line attribution: Developer-confirmed line attribution only");
    expect(html).not.toContain("Verified authorship");
    expect(html).not.toContain("high confidence");
  });
});
