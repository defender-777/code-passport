import * as vscode from "vscode";

import type { AgentAdapter, AgentDetectionResult } from "../types";

/**
 * Continue adapter.
 *
 * Continue's local extension surfaces chat UI but no authorized per-edit
 * event stream for third-party extensions. Evidence is therefore limited to
 * developer-confirmed activity, exactly like the Copilot adapter.
 */
export class ContinueAdapter implements AgentAdapter {
  readonly declaration = {
    agentName: "continue",
    detectionMethod: "vscode-extension-id:Continue.continue",
    supportedEventTypes: [] as string[],
    availableEvidence: [
      "developer-confirmed agent activity",
      "editor file activity (unattributed)",
    ],
    permissionRequirements: [
      "explicit developer confirmation for every attributed event",
    ],
    attributionConfidence: "low" as const,
    integrationLimitations: [
      "Continue exposes no authorized per-edit event API to third-party extensions",
      "Continue edits are recorded only when the developer explicitly confirms them via the Code Passport command",
      "unconfirmed Continue activity remains classified as EDITOR_FILE_ACTIVITY",
      "prompt and response content is never collected",
    ],
  };

  async detect(): Promise<AgentDetectionResult> {
    const extension = vscode.extensions.getExtension("Continue.continue");
    if (!extension) {
      return {
        detected: false,
        detail: "Continue extension is not installed",
      };
    }
    return {
      detected: true,
      detail: `Continue installed (version ${
        (extension.packageJSON as { version?: string } | undefined)?.version ??
        "unknown"
      }); user-confirmed evidence only`,
    };
  }
}
