import * as vscode from "vscode";

import { generateNonce } from "../core/nonce";
import { AgentIntegrationView, PassportState } from "../core/types";

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function shortSha(sha: string | null | undefined): string {
  return sha ? sha.slice(0, 10) : "—";
}

function formatTime(value: string | null | undefined): string {
  if (!value) {
    return "—";
  }
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) {
    return value;
  }
  return date.toLocaleString();
}

function button(label: string, command: string, disabled = false, secondary = false): string {
  return `<button class="${secondary ? "secondary" : "primary"}" data-command="${escapeHtml(command)}"${
    disabled ? " disabled" : ""
  }>${escapeHtml(label)}</button>`;
}

function validationBadge(status: string | null | undefined): string {
  if (!status) {
    return `<span class="badge neutral">unchecked</span>`;
  }
  const css =
    status === "valid"
      ? "ok"
      : status === "warning"
        ? "pending"
        : status === "invalid"
          ? "error"
          : "neutral";
  return `<span class="badge ${css}">${escapeHtml(status)}</span>`;
}

function operationLabel(item: {
  success: boolean;
  exitStatus: number | null;
}): string {
  if (item.success && item.exitStatus === 0) {
    return "passed (exit 0)";
  }
  if (item.exitStatus !== null) {
    return `exited with status ${item.exitStatus}`;
  }
  return "outcome unknown";
}

function integrationHealthClass(status: string): string {
  if (status === "needs_setup") {
    return "pending";
  }
  if (status === "error") {
    return "error";
  }
  // "ready" only means the integration is configured, not that authorship
  // is verified, so it never uses the positive indicator.
  return "neutral";
}

function fallbackEventCapture(
  mode: AgentIntegrationView["mode"],
): AgentIntegrationView["eventCapture"] {
  if (mode === "automatic") {
    return "authorized_hook";
  }
  if (mode === "confirmation") {
    return "developer_confirmed";
  }
  return "unsupported";
}

function fallbackLineAttribution(
  mode: AgentIntegrationView["mode"],
): AgentIntegrationView["lineAttribution"] {
  if (mode === "automatic") {
    return "observed_line_scopes";
  }
  if (mode === "confirmation") {
    return "developer_confirmed_only";
  }
  return "unsupported";
}

function integrationCaptureLabel(item: AgentIntegrationView): string {
  const eventCapture = item.eventCapture ?? fallbackEventCapture(item.mode);
  if (eventCapture === "authorized_hook") {
    return item.agentName === "openai-codex"
      ? "Automatic hook capture (opt-in; trust review required)"
      : "Automatic hook capture (opt-in)";
  }
  if (eventCapture === "developer_confirmed") {
    return "Developer-confirmed activity";
  }
  return "Unsupported integration";
}

function integrationLineLabel(item: AgentIntegrationView): string {
  const lineAttribution =
    item.lineAttribution ?? fallbackLineAttribution(item.mode);
  if ((item.validatedScopeEvents ?? 0) > 0) {
    return "Validated observed scopes: Observed AI activity";
  }
  if (lineAttribution === "developer_confirmed_only") {
    return "Developer-confirmed line attribution only";
  }
  if (item.mode === "confirmation") {
    return "Developer-confirmed activity";
  }
  if (lineAttribution === "unsupported") {
    return "Line attribution unavailable";
  }
  if (item.capturedEvents > 0) {
    return "Activity recorded — line attribution unknown";
  }
  return "No activity captured yet";
}

export function renderSidebarHtml(state: PassportState, nonce: string): string {
  const { connection, repo, session, evidence, timeline, gitEvidence, operations } = state;
  const connectionLabel =
    connection.status === "connected"
      ? `Connected as ${connection.username ?? connection.email ?? "account"}`
      : connection.status === "expired"
        ? "Session expired — reconnect to continue"
        : "Not connected";
  const connectionDetail =
    connection.status === "connected"
      ? `${connection.email ?? ""} · ${connection.baseUrl}`
      : connection.status === "expired"
        ? connection.email ?? connection.baseUrl
        : `Backend: ${connection.baseUrl}`;

  const repoSection = repo
    ? `
      <dl>
        <dt>Repository</dt><dd>${escapeHtml(repo.name)} <span class="muted">(${escapeHtml(repo.identifier)})</span></dd>
        <dt>Branch</dt><dd><code>${escapeHtml(repo.branch)}</code></dd>
        <dt>Commit</dt><dd><code>${escapeHtml(shortSha(repo.headSha))}</code></dd>
        <dt>Working tree</dt><dd>${
          repo.dirtyCount === 0
            ? "Clean"
            : `${repo.dirtyCount} changed (${repo.changeSummary.created} created, ${repo.changeSummary.modified} modified, ${repo.changeSummary.deleted} deleted, ${repo.changeSummary.renamed} renamed)`
        }</dd>
      </dl>`
    : `<p class="muted">No Git repository detected in the open workspace.</p>`;

  const sessionSection = session
    ? `
      <dl>
        <dt>Session</dt><dd><code>${escapeHtml(session.id.slice(0, 8))}</code> <span class="badge ok">active</span></dd>
        <dt>Repository</dt><dd>${escapeHtml(session.repositoryName)} <span class="muted">(${escapeHtml(session.repositoryIdentifier)})</span></dd>
        <dt>Started</dt><dd>${escapeHtml(formatTime(session.startedAt))}</dd>
        <dt>Branch</dt><dd><code>${escapeHtml(session.branch)}</code></dd>
        <dt>Start commit</dt><dd><code>${escapeHtml(shortSha(session.startCommitSha))}</code></dd>
        <dt>Activity events</dt><dd>${session.eventCount}</dd>
      </dl>
      <div class="actions">${button("Stop Development Session", "codePassport.stopSession")}</div>`
    : `
      <p class="muted">No active development session.</p>
      <div class="actions">${button(
        "Start Development Session",
        "codePassport.startSession",
        !repo,
      )}</div>`;

  const recentItems =
    evidence.recent.length === 0
      ? `<p class="muted">No file activity recorded yet.</p>`
      : `<ul class="activity">${evidence.recent
          .slice(0, 12)
          .map(
            (item) => `<li>
              <div class="row"><span class="event">${escapeHtml(item.eventType.replace("file_", ""))}</span>
              <span class="badge ${item.synced ? "ok" : "pending"}">${item.synced ? "synced" : "queued"}</span></div>
              <div class="path" title="${escapeHtml(item.relativePath)}">${escapeHtml(item.relativePath)}</div>
              <div class="meta">${escapeHtml(formatTime(item.timestamp))}${
                item.sha256 ? ` · sha256 ${escapeHtml(item.sha256.slice(0, 12))}…` : ""
              }${item.validationStatus ? ` · ${validationBadge(item.validationStatus)}` : ""}</div>
              ${item.validationIssue ? `<div class="meta">${escapeHtml(item.validationIssue)}</div>` : ""}
            </li>`,
          )
          .join("")}</ul>`;

  const syncLabel =
    evidence.syncState === "syncing"
      ? "Syncing…"
      : evidence.syncState === "error"
        ? `Sync issue: ${evidence.lastError ?? "unknown error"}`
        : evidence.pending + evidence.failed === 0
          ? "All evidence synced"
          : "Waiting to sync";

  const validationSection = timeline.validation
    ? `<dl>
        <dt>Status</dt><dd>${validationBadge(timeline.validation.status)}</dd>
        <dt>Valid / warning</dt><dd>${timeline.validation.valid_events} / ${timeline.validation.warning_events}</dd>
        <dt>Invalid</dt><dd>${timeline.validation.invalid_events}</dd>
        <dt>Unverifiable</dt><dd>${timeline.validation.unverifiable_events}</dd>
        <dt>Hash chain</dt><dd>${validationBadge(
          timeline.integrity
            ? timeline.integrity.status === "valid"
              ? "valid"
              : timeline.integrity.status === "partial"
                ? "unverifiable"
                : "invalid"
            : null,
        )} <span class="muted">${escapeHtml(
          timeline.integrity
            ? `${timeline.integrity.verified_events} verified, ${timeline.integrity.tampered_events} tampered, ${timeline.integrity.missing_sequences.length} missing`
            : "not checked",
        )}</span></dd>
        <dt>Checked</dt><dd>${escapeHtml(formatTime(timeline.fetchedAt))}</dd>
      </dl>
      ${
        timeline.validation.issues.length > 0
          ? `<ul class="issues">${timeline.validation.issues
              .slice(0, 5)
              .map(
                (issue) =>
                  `<li><strong>${escapeHtml(issue.code)}</strong> <span class="muted">(${escapeHtml(
                    issue.severity,
                  )})</span> ${escapeHtml(issue.message)}</li>`,
              )
              .join("")}</ul>`
          : `<p class="muted">No validation issues found.</p>`
      }`
    : `<p class="muted">Validation status appears after the session timeline is loaded from the server.</p>`;
  if (timeline.loading) {
    // Loading takes precedence in the timeline status line below.
  }
  const timelineError = timeline.error
    ? `<p class="error"><strong>Timeline error:</strong> ${escapeHtml(timeline.error)}</p>`
    : "";

  const serverCommitsBlock = timeline.commits.length
    ? timeline.commits
        .slice()
        .reverse()
        .slice(0, 10)
        .map(
          (commit) => `<li>
            <div class="row"><code>${escapeHtml(commit.commit_sha.slice(0, 10))}</code>
            ${validationBadge(commit.validation.status)}</div>
            <div class="path">${escapeHtml(commit.git_branch ?? "detached")}${
              commit.is_merge ? " · merge" : ""
            }${
              commit.stats
                ? ` · ${commit.stats.files_changed} file(s), +${commit.stats.insertions}/-${commit.stats.deletions}`
                : ""
            }</div>
            <div class="meta">${escapeHtml(formatTime(commit.occurred_at))}${
              commit.changed_paths.length
                ? ` · ${escapeHtml(
                    commit.changed_paths
                      .slice(0, 5)
                      .map(
                        (entry) =>
                          `${entry.change_type}: ${entry.path}${
                            entry.previous_path ? ` (from ${entry.previous_path})` : ""
                          }`,
                      )
                      .join(", "),
                  )}${commit.changed_paths_truncated ? " …" : ""}`
                : ""
            }</div>
          </li>`,
        )
        .join("")
    : "";
  const localCommitsBlock = gitEvidence.commits
    .slice(0, 10)
    .map(
      (commit) => `<li>
        <div class="row"><code>${escapeHtml(commit.sha.slice(0, 10))}</code>
        <span class="badge neutral">${commit.isMerge ? "merge" : "local"}</span></div>
        <div class="path">${escapeHtml(commit.branch)} · ${commit.filesChanged} file(s), +${commit.insertions}/-${commit.deletions}</div>
        <div class="meta">${escapeHtml(formatTime(commit.timestamp))} · ${commit.changedPaths} path(s)</div>
      </li>`,
    )
    .join("");
  const commitsBlock = serverCommitsBlock
    ? `<ul class="activity">${serverCommitsBlock}</ul>`
    : localCommitsBlock
      ? `<ul class="activity">${localCommitsBlock}</ul>`
      : `<p class="muted">No commits recorded for this session yet.</p>`;
  const gitErrorBlock = gitEvidence.lastError
    ? `<p class="error"><strong>Git evidence error:</strong> ${escapeHtml(gitEvidence.lastError)}</p>`
    : "";

  const fileSummary = timeline.fileSummary;
  const fileSummaryBlock = fileSummary
    ? `<dl>
        <dt>Total events</dt><dd>${fileSummary.total_events}</dd>
        <dt>Unique paths</dt><dd>${fileSummary.unique_paths}</dd>
        <dt>Breakdown</dt><dd>${fileSummary.created} created, ${fileSummary.modified} modified, ${fileSummary.deleted} deleted, ${fileSummary.renamed} renamed</dd>
      </dl>`
    : `<p class="muted">File activity summary appears after the session timeline is loaded from the server.</p>`;

  const latestServerOp = (type: "test" | "build") => {
    const matches = timeline.operations.filter(
      (operation) => operation.operation_type === type,
    );
    return matches.length ? matches[matches.length - 1] : null;
  };
  const testServer = latestServerOp("test");
  const buildServer = latestServerOp("build");
  const describeOperationRow = (
    type: "test" | "build",
    server: ReturnType<typeof latestServerOp>,
    local: typeof operations.test,
  ) => {
    if (!server && !local) {
      return `<p class="muted">No ${type} evidence recorded for this session.</p>`;
    }
    const label = server?.command_label ?? local?.commandLabel ?? "unknown";
    const exitStatus = server ? server.exit_status : (local?.exitStatus ?? null);
    const success = server ? server.success : Boolean(local?.success);
    const timestamp =
      server?.completed_at ?? server?.started_at ?? local?.timestamp ?? null;
    const validation = server?.validation;
    return `<dl>
      <dt>${type === "test" ? "Test" : "Build"}</dt>
      <dd>${escapeHtml(label)} — <strong>${escapeHtml(
        operationLabel({ success, exitStatus }),
      )}</strong> ${validation ? validationBadge(validation.status) : ""}</dd>
      <dt>Recorded</dt><dd>${escapeHtml(formatTime(timestamp))}${
        server?.source || local?.source
          ? ` · ${escapeHtml(server?.source ?? local?.source ?? "")}`
          : ""
      }</dd>
    </dl>`;
  };
  const operationsBlock = `<div class="operation">
      ${describeOperationRow("test", testServer, operations.test)}
      ${describeOperationRow("build", buildServer, operations.build)}
    </div>
    <div class="actions">
      ${button("Record Test Run", "codePassport.recordTestRun", !session)}
      ${button("Record Build Run", "codePassport.recordBuildRun", !session, true)}
    </div>
    ${
      operations.lastError
        ? `<p class="error"><strong>Operation error:</strong> ${escapeHtml(operations.lastError)}</p>`
        : ""
    }
    ${
      testServer?.validation.issues.length
        ? `<p class="error">${escapeHtml(testServer.validation.issues[0].message)}</p>`
        : ""
    }
    ${
      buildServer?.validation.issues.length
        ? `<p class="error">${escapeHtml(buildServer.validation.issues[0].message)}</p>`
        : ""
    }`;

  const timelineEntriesBlock = timeline.entries.length
    ? `<ul class="activity">${timeline.entries
        .slice()
        .reverse()
        .slice(0, 20)
        .map(
          (entry) => `<li>
            <div class="row"><span class="event">${escapeHtml(
              entry.kind === "file_activity" ? entry.event_type.replace("file_", "") : entry.kind,
            )}</span>${validationBadge(entry.validation.status)}</div>
            <div class="path">${escapeHtml(entry.summary)}</div>
            <div class="meta">${escapeHtml(formatTime(entry.timestamp))}${
              entry.git_branch ? ` · <code>${escapeHtml(entry.git_branch)}</code>` : ""
            }${
              entry.validation.issues.length
                ? ` · ${escapeHtml(entry.validation.issues[0].message)}`
                : ""
            }</div>
          </li>`,
        )
        .join("")}</ul>`
    : `<p class="muted">${
        timeline.loading
          ? "Loading evidence timeline…"
          : "No server timeline entries loaded yet."
      }</p>`;

  const integrationItems = state.agentIntegrations ?? [];
  const agentIntegrationsBlock = integrationItems.length
    ? `<ul class="activity">${integrationItems
        .map((item) => {
          const healthClass = integrationHealthClass(item.health.status);
          const statusLabel = item.health.status.replaceAll("_", " ");
          return `<li>
            <div class="row"><span class="event">${escapeHtml(item.displayName)}</span>
            <span class="badge ${healthClass}">${escapeHtml(statusLabel)}</span></div>
            <div class="meta">${escapeHtml(item.mode)} · detected: ${item.detected ? "yes" : "no"} · captured ${item.capturedEvents} · pending ${item.pendingEvents}</div>
            <div class="meta">Event capture: ${escapeHtml(integrationCaptureLabel(item))}</div>
            <div class="meta">Line attribution: ${escapeHtml(integrationLineLabel(item))}</div>
            <div class="meta">Provenance: server verification flow only, not asserted by this integration</div>
            ${item.health.detail ? `<div class="meta">${escapeHtml(item.health.detail)}</div>` : ""}
            ${item.lastCapturedAt ? `<div class="meta">last capture ${escapeHtml(formatTime(item.lastCapturedAt))}</div>` : ""}
            ${item.activeSessions.length ? `<div class="meta">sessions: ${escapeHtml(item.activeSessions.join(", "))}</div>` : ""}
            ${item.lastError ? `<div class="error">${escapeHtml(item.lastError)}</div>` : ""}
            ${item.limitations.length ? `<div class="meta">${escapeHtml(item.limitations[0])}</div>` : ""}
          </li>`;
        })
        .join("")}</ul>`
    : `<p class="muted">No AI coding-agent integrations registered.</p>`;

  const linkedArtifactsBlock = timeline.linkedArtifacts.length
    ? `<ul class="issues">${timeline.linkedArtifacts
        .map(
          (artifact) =>
            `<li><code>${escapeHtml(artifact.passport_id)}</code> (${escapeHtml(
              artifact.language,
            )}) — ${escapeHtml(artifact.link_basis)}: ${escapeHtml(artifact.note)}</li>`,
        )
        .join("")}</ul>`
    : "";

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-${nonce}';" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Code Passport</title>
  <style>
    body { font-family: var(--vscode-font-family); color: var(--vscode-foreground); padding: 10px 12px; font-size: 12px; line-height: 1.45; }
    h2 { font-size: 13px; margin: 16px 0 6px; text-transform: uppercase; letter-spacing: .04em; color: var(--vscode-descriptionForeground); }
    h2:first-child { margin-top: 0; }
    .status { display: flex; align-items: center; gap: 6px; font-weight: 600; }
    .dot { width: 8px; height: 8px; border-radius: 50%; display: inline-block; background: var(--vscode-descriptionForeground); }
    .dot.connected { background: var(--vscode-testing-iconPassed, #3fb950); }
    .dot.expired { background: var(--vscode-editorWarning-foreground, #d29922); }
    .muted { color: var(--vscode-descriptionForeground); }
    dl { display: grid; grid-template-columns: 88px 1fr; gap: 2px 8px; margin: 6px 0; }
    dt { color: var(--vscode-descriptionForeground); }
    dd { margin: 0; overflow-wrap: anywhere; }
    code { font-family: var(--vscode-editor-font-family); }
    .actions { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 8px; }
    button { border: none; padding: 5px 10px; border-radius: 3px; cursor: pointer; font-size: 12px; }
    button.primary { background: var(--vscode-button-background); color: var(--vscode-button-foreground); }
    button.primary:hover:not(:disabled) { background: var(--vscode-button-hoverBackground); }
    button.secondary { background: var(--vscode-button-secondaryBackground); color: var(--vscode-button-secondaryForeground); }
    button:disabled { opacity: .5; cursor: default; }
    .badge { display: inline-block; padding: 0 6px; border-radius: 8px; font-size: 10px; text-transform: uppercase; }
    .badge.ok { background: var(--vscode-testing-iconPassed, #3fb950); color: #fff; }
    .badge.pending { background: var(--vscode-editorWarning-foreground, #d29922); color: #000; }
    .badge.neutral { background: var(--vscode-badge-background); color: var(--vscode-badge-foreground); }
    .badge.error { background: var(--vscode-errorForeground, #f85149); color: #fff; }
    .error { color: var(--vscode-errorForeground, #f85149); overflow-wrap: anywhere; }
    ul.issues { list-style: disc; padding-left: 18px; margin: 6px 0; font-size: 11px; }
    ul.issues li { margin-bottom: 3px; overflow-wrap: anywhere; }
    .operation { margin: 6px 0; }
    ul.activity { list-style: none; padding: 0; margin: 6px 0; }
    ul.activity li { border-top: 1px solid var(--vscode-panel-border); padding: 6px 0; }
    .row { display: flex; justify-content: space-between; align-items: center; gap: 6px; }
    .event { font-weight: 600; text-transform: capitalize; }
    .path { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; margin-top: 2px; }
    .meta { color: var(--vscode-descriptionForeground); font-size: 11px; }
    .privacy { margin-top: 16px; padding: 8px; border: 1px solid var(--vscode-panel-border); border-radius: 3px; color: var(--vscode-descriptionForeground); }
    .privacy strong { color: var(--vscode-foreground); }
  </style>
</head>
<body>
  <h2>Connection</h2>
  <div class="status"><span class="dot ${escapeHtml(connection.status)}"></span>${escapeHtml(connectionLabel)}</div>
  <div class="muted">${escapeHtml(connectionDetail)}</div>
  <div class="actions">
    ${button("Connect", "codePassport.connect", connection.status === "connected")}
    ${button("Disconnect", "codePassport.disconnect", connection.status !== "connected", true)}
  </div>

  <h2>Repository</h2>
  ${repoSection}

  <h2>Development session</h2>
  ${sessionSection}

  <h2>Evidence timeline</h2>
  ${timelineError}
  ${timelineEntriesBlock}

  <h2>Session commits</h2>
  ${commitsBlock}
  ${gitErrorBlock}

  <h2>File activity summary</h2>
  ${fileSummaryBlock}

  <h2>Test &amp; build evidence</h2>
  ${operationsBlock}

  <h2>Validation &amp; integrity</h2>
  ${validationSection}
  ${linkedArtifactsBlock}

  <h2>AI agent integrations</h2>
  ${agentIntegrationsBlock}
  <div class="actions">
    ${button("Manage AI Agent Integrations", "codePassport.manageAgentIntegrations")}
    ${button("Configure Hooks", "codePassport.configureAgentIntegration", false, true)}
  </div>

  <h2>Evidence &amp; sync</h2>
  <dl>
    <dt>Pending</dt><dd>${evidence.pending}</dd>
    <dt>Failed</dt><dd>${evidence.failed}</dd>
    <dt>Synced</dt><dd>${evidence.synced}</dd>
    <dt>Last sync</dt><dd>${escapeHtml(formatTime(evidence.lastSyncAt))}</dd>
    <dt>Status</dt><dd>${escapeHtml(syncLabel)}</dd>
  </dl>
  <div class="actions">
    ${button("Sync Evidence", "codePassport.syncEvidence")}
    ${button("View Development Activity", "codePassport.viewActivity", false, true)}
  </div>

  <h2>Recent file activity</h2>
  ${recentItems}

  <div class="privacy">
    <strong>Visible, consent-based tracking.</strong> File metadata and local SHA-256 hashes are recorded only while a session is active. No keystrokes, screenshots, terminal contents, source contents, diffs, or credentials are collected. Source-content capture is ${
      state.sourceContentCaptureEnabled ? "enabled in settings but not implemented in this MVP" : "disabled"
    }. ${state.excludedPatternCount} exclusion patterns (secrets, credentials, dependencies, build output, and your <code>codePassport.excludedPaths</code>) are skipped.
  </div>
  <script nonce="${nonce}">
    const vscode = acquireVsCodeApi();
    document.addEventListener("click", (event) => {
      const target = event.target instanceof Element ? event.target.closest("[data-command]") : null;
      if (!target || target.disabled) return;
      vscode.postMessage({ type: "command", command: target.getAttribute("data-command") });
    });
  </script>
</body>
</html>`;
}

export class SidebarViewProvider implements vscode.WebviewViewProvider {
  public static readonly viewType = "codePassport.sidebarView";
  private view?: vscode.WebviewView;
  private state: PassportState;

  constructor(private readonly getState: () => PassportState) {
    this.state = this.getState();
  }

  resolveWebviewView(webviewView: vscode.WebviewView): void {
    this.view = webviewView;
    webviewView.webview.options = { enableScripts: true };
    webviewView.webview.onDidReceiveMessage((message: unknown) => {
      if (
        message &&
        typeof message === "object" &&
        (message as { type?: string }).type === "command"
      ) {
        const command = (message as { command?: unknown }).command;
        if (typeof command === "string" && command.startsWith("codePassport.")) {
          void vscode.commands.executeCommand(command);
        }
      }
    });
    webviewView.onDidDispose(() => {
      this.view = undefined;
    });
    this.render();
  }

  update(state: PassportState): void {
    this.state = state;
    this.render();
  }

  private render(): void {
    if (!this.view) {
      return;
    }
    const nonce = generateNonce();
    this.view.webview.html = renderSidebarHtml(this.state, nonce);
  }
}
