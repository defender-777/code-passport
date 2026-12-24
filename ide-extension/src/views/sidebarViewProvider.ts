import * as vscode from "vscode";

import { generateNonce } from "../core/nonce";
import { PassportState } from "../core/types";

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

export function renderSidebarHtml(state: PassportState, nonce: string): string {
  const { connection, repo, session, evidence } = state;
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
              }</div>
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
    <strong>Visible, consent-based tracking.</strong> File metadata and local SHA-256 hashes are recorded only while a session is active. No keystrokes, screenshots, source contents, or credentials are collected. Source-content capture is ${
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
