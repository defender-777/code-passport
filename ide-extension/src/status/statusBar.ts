import * as vscode from "vscode";

import { PassportState } from "../core/types";

export class StatusBarController implements vscode.Disposable {
  private readonly item: vscode.StatusBarItem;

  constructor() {
    this.item = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Left, 100);
    this.item.command = "codePassport.openSidebar";
    this.item.name = "Code Passport";
  }

  update(state: PassportState): void {
    const { connection, repo, session, evidence } = state;
    let text: string;
    if (connection.status === "expired") {
      text = "$(warning) Code Passport: Session expired";
    } else if (connection.status !== "connected") {
      text = "$(shield) Code Passport: Disconnected";
    } else if (session) {
      const pending = evidence.pending + evidence.failed;
      text = `$(shield) Code Passport: Tracking${pending > 0 ? ` · ${pending} queued` : ""}`;
    } else {
      text = `$(shield) Code Passport: Ready${repo ? ` · ${repo.branch}` : ""}`;
    }
    this.item.text = text;

    const tooltipLines = [
      `Connection: ${connection.status}${connection.email ? ` (${connection.email})` : ""}`,
      `Backend: ${connection.baseUrl}`,
      repo
        ? `Repository: ${repo.identifier} · branch ${repo.branch} · ${repo.headSha?.slice(0, 10) ?? "no commits"} · ${repo.dirtyCount} changed`
        : "Repository: not detected",
      session
        ? `Session: ${session.id.slice(0, 8)} · ${session.eventCount} events`
        : "Session: none active",
      `Evidence: ${evidence.pending} pending, ${evidence.failed} failed, ${evidence.synced} synced`,
    ];
    this.item.tooltip = tooltipLines.join("\n");
    this.item.show();
  }

  dispose(): void {
    this.item.dispose();
  }
}
