import * as vscode from "vscode";

import { generateNonce } from "../core/nonce";
import { EvidenceEventRecord, PassportState, SessionActivity } from "../core/types";

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function formatTime(value: string | null | undefined): string {
  if (!value) {
    return "—";
  }
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString();
}

function eventsTable(events: EvidenceEventRecord[]): string {
  if (events.length === 0) {
    return `<p class="muted">No events recorded.</p>`;
  }
  return `<table>
    <thead><tr><th>Time</th><th>Event</th><th>Path</th><th>Branch</th><th>Commit</th><th>SHA-256</th><th>Validation</th></tr></thead>
    <tbody>${events
      .map(
        (event) => `<tr>
          <td>${escapeHtml(formatTime(event.occurred_at))}</td>
          <td>${escapeHtml(event.event_type)}</td>
          <td>${escapeHtml(
            event.previous_relative_path
              ? `${event.previous_relative_path} → ${event.relative_path}`
              : event.relative_path,
          )}</td>
          <td><code>${escapeHtml(event.git_branch ?? "—")}</code></td>
          <td><code>${escapeHtml(event.commit_sha ? event.commit_sha.slice(0, 10) : "—")}</code></td>
          <td><code>${escapeHtml(event.content_sha256 ? `${event.content_sha256.slice(0, 12)}…` : "—")}</code></td>
          <td>${escapeHtml(event.validation?.status ?? "unchecked")}${
            event.validation?.issues.length
              ? `<br /><span class="muted">${escapeHtml(event.validation.issues[0].message)}</span>`
              : ""
          }</td>
        </tr>`,
      )
      .join("")}</tbody>
  </table>`;
}

function timelineSection(state: PassportState): string {
  const timeline = state.timeline;
  if (!timeline) {
    return `<p class="muted">No server evidence timeline loaded yet.</p>`;
  }
  if (timeline.error) {
    return `<p class="muted">Timeline error: ${escapeHtml(timeline.error)}</p>`;
  }
  if (!timeline.validation && timeline.entries.length === 0) {
    return `<p class="muted">No server evidence timeline loaded yet.</p>`;
  }
  const entries = timeline.entries.length
    ? `<table>
        <thead><tr><th>Time</th><th>Kind</th><th>Summary</th><th>Validation</th></tr></thead>
        <tbody>${timeline.entries
          .map(
            (entry) => `<tr>
              <td>${escapeHtml(formatTime(entry.timestamp))}</td>
              <td>${escapeHtml(entry.kind)}</td>
              <td>${escapeHtml(entry.summary)}</td>
              <td>${escapeHtml(entry.validation.status)}${
                entry.validation.issues.length
                  ? `<br /><span class="muted">${escapeHtml(entry.validation.issues[0].message)}</span>`
                  : ""
              }</td>
            </tr>`,
          )
          .join("")}</tbody>
      </table>`
    : `<p class="muted">No timeline entries.</p>`;
  const validation = timeline.validation;
  const integrity = timeline.integrity;
  return `
    <dl>
      <dt>Validation</dt><dd>${validation ? escapeHtml(validation.status) : "unchecked"} — ${
        validation
          ? `${validation.valid_events} valid, ${validation.warning_events} warning, ${validation.invalid_events} invalid, ${validation.unverifiable_events} unverifiable`
          : "no summary"
      }</dd>
      <dt>Hash chain</dt><dd>${integrity ? escapeHtml(integrity.status) : "unchecked"}${
        integrity
          ? ` — ${integrity.verified_events} verified, ${integrity.tampered_events} tampered, ${integrity.missing_sequences.length} missing`
          : ""
      }</dd>
      <dt>Commits</dt><dd>${timeline.commits.length}</dd>
      <dt>Test / build runs</dt><dd>${timeline.operations.length}</dd>
    </dl>
    ${entries}`;
}

export function renderActivityHtml(
  state: PassportState,
  remoteActivity: SessionActivity | null,
  loadingMessage: string | null,
  nonce: string,
): string {
  const localRows = state.evidence.recent.length
    ? `<table>
        <thead><tr><th>Time</th><th>Event</th><th>Path</th><th>Status</th></tr></thead>
        <tbody>${state.evidence.recent
          .map(
            (item) => `<tr>
              <td>${escapeHtml(formatTime(item.timestamp))}</td>
              <td>${escapeHtml(item.eventType)}</td>
              <td>${escapeHtml(item.relativePath)}</td>
              <td>${item.synced ? "synced" : "queued"}</td>
            </tr>`,
          )
          .join("")}</tbody>
      </table>`
    : `<p class="muted">No local activity recorded in this workspace yet.</p>`;

  const remoteSection = loadingMessage
    ? `<p class="muted">${escapeHtml(loadingMessage)}</p>`
    : remoteActivity
      ? `
        <dl>
          <dt>Session</dt><dd><code>${escapeHtml(remoteActivity.session.id)}</code> <span class="badge">${escapeHtml(remoteActivity.session.status)}</span></dd>
          <dt>Repository</dt><dd>${escapeHtml(remoteActivity.session.repository_identifier)}</dd>
          <dt>Branch</dt><dd><code>${escapeHtml(remoteActivity.session.git_branch ?? "—")}</code></dd>
          <dt>Started</dt><dd>${escapeHtml(formatTime(remoteActivity.session.started_at))}</dd>
          <dt>Ended</dt><dd>${escapeHtml(formatTime(remoteActivity.session.ended_at))}</dd>
          <dt>Start commit</dt><dd><code>${escapeHtml(remoteActivity.session.start_commit_sha?.slice(0, 10) ?? "—")}</code></dd>
          <dt>End commit</dt><dd><code>${escapeHtml(remoteActivity.session.end_commit_sha?.slice(0, 10) ?? "—")}</code></dd>
          <dt>Events</dt><dd>${remoteActivity.total_events} (${Object.entries(remoteActivity.event_counts)
            .map(([type, count]) => `${escapeHtml(type)}: ${count}`)
            .join(", ") || "none"})</dd>
        </dl>
        ${eventsTable(remoteActivity.events)}`
      : `<p class="muted">No remote session activity available. Connect and start a session to sync evidence.</p>`;

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-${nonce}';" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Code Passport: Development Activity</title>
  <style>
    body { font-family: var(--vscode-font-family); color: var(--vscode-foreground); padding: 16px 22px; line-height: 1.5; }
    h1 { font-size: 20px; margin: 0 0 4px; }
    h2 { font-size: 15px; margin: 22px 0 8px; }
    .muted { color: var(--vscode-descriptionForeground); }
    table { border-collapse: collapse; width: 100%; font-size: 12px; }
    th, td { text-align: left; padding: 5px 8px; border-bottom: 1px solid var(--vscode-panel-border); vertical-align: top; word-break: break-word; }
    th { color: var(--vscode-descriptionForeground); font-weight: 600; }
    code { font-family: var(--vscode-editor-font-family); }
    dl { display: grid; grid-template-columns: 120px 1fr; gap: 3px 10px; font-size: 12px; }
    dt { color: var(--vscode-descriptionForeground); }
    dd { margin: 0; }
    .badge { border: 1px solid var(--vscode-panel-border); border-radius: 8px; padding: 0 6px; font-size: 11px; }
    .toolbar { display: flex; gap: 8px; margin: 10px 0; }
    button { background: var(--vscode-button-background); color: var(--vscode-button-foreground); border: none; padding: 5px 12px; border-radius: 3px; cursor: pointer; }
    .note { margin-top: 24px; padding: 10px; border: 1px solid var(--vscode-panel-border); border-radius: 3px; color: var(--vscode-descriptionForeground); font-size: 12px; }
  </style>
</head>
<body>
  <h1>Development Activity</h1>
  <p class="muted">File-activity evidence is supporting context only. It never establishes human or AI authorship, and source content is never captured or uploaded.</p>
  <div class="toolbar">
    <button id="refresh">Refresh</button>
  </div>

  <h2>Connection &amp; session</h2>
  <dl>
    <dt>Connection</dt><dd>${escapeHtml(state.connection.status)}${
      state.connection.email ? ` (${escapeHtml(state.connection.email)})` : ""
    } · ${escapeHtml(state.connection.baseUrl)}</dd>
    <dt>Active session</dt><dd>${
      state.session
        ? `<code>${escapeHtml(state.session.id)}</code> on ${escapeHtml(state.session.repositoryIdentifier)} (${escapeHtml(state.session.branch)})`
        : "None"
    }</dd>
    <dt>Evidence queue</dt><dd>${state.evidence.pending} pending, ${state.evidence.failed} failed, ${state.evidence.synced} synced${
      state.evidence.lastError ? ` — ${escapeHtml(state.evidence.lastError)}` : ""
    }</dd>
  </dl>

  <h2>Session evidence timeline &amp; validation</h2>
  ${timelineSection(state)}

  <h2>Latest server session activity</h2>
  ${remoteSection}

  <h2>Local activity in this workspace</h2>
  ${localRows}

  <div class="note">
    Tracking is visible and manual: start and stop sessions with the Code Passport commands. Evidence never establishes human or AI authorship; it records observable metadata only. Excluded patterns: ${state.excludedPatternCount}.
  </div>
  <script nonce="${nonce}">
    const vscode = acquireVsCodeApi();
    document.getElementById("refresh")?.addEventListener("click", () => {
      vscode.postMessage({ type: "refresh" });
    });
  </script>
</body>
</html>`;
}

export interface ActivityPanelDeps {
  getState: () => PassportState;
  fetchLatestActivity: () => Promise<SessionActivity | null>;
}

export class ActivityPanel implements vscode.Disposable {
  private panel?: vscode.WebviewPanel;
  private latestRemote: SessionActivity | null = null;
  private loadingMessage: string | null = null;

  constructor(private readonly deps: ActivityPanelDeps) {}

  async show(): Promise<void> {
    if (!this.panel) {
      this.panel = vscode.window.createWebviewPanel(
        "codePassport.activity",
        "Code Passport: Development Activity",
        vscode.ViewColumn.One,
        { enableScripts: true },
      );
      this.panel.onDidDispose(() => {
        this.panel = undefined;
      });
      this.panel.webview.onDidReceiveMessage((message: unknown) => {
        if (
          message &&
          typeof message === "object" &&
          (message as { type?: string }).type === "refresh"
        ) {
          void this.refreshRemote();
        }
      });
    } else {
      this.panel.reveal();
    }
    this.loadingMessage = "Loading latest server activity…";
    this.render();
    await this.refreshRemote();
  }

  private async refreshRemote(): Promise<void> {
    try {
      this.latestRemote = await this.deps.fetchLatestActivity();
      this.loadingMessage = null;
    } catch (error) {
      this.loadingMessage =
        error instanceof Error
          ? `Could not load server activity: ${error.message}`
          : "Could not load server activity.";
    }
    this.render();
  }

  update(_state: PassportState): void {
    this.render();
  }

  private render(): void {
    if (!this.panel) {
      return;
    }
    const nonce = generateNonce();
    this.panel.webview.html = renderActivityHtml(
      this.deps.getState(),
      this.latestRemote,
      this.loadingMessage,
      nonce,
    );
  }

  dispose(): void {
    this.panel?.dispose();
  }
}
