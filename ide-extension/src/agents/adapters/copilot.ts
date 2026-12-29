import * as vscode from "vscode";

import type { AgentAdapter, AgentDetectionResult } from "../types";

/**
 * GitHub Copilot adapter.
 *
 * GitHub Copilot does not expose an authorized per-edit event API to
 * third-party extensions, so this adapter never claims direct observation.
 * Copilot-related evidence is collected only when the developer explicitly
 * confirms it through the Code Passport command; everything else stays
 * classified as unattributed editor file activity.
 */
export class CopilotAdapter implements AgentAdapter {
  readonly declaration = {
    agentName: "github-copilot",
    detectionMethod: "vscode-extension-id:GitHub.copilot",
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
      "GitHub Copilot exposes no authorized per-edit event API to third-party extensions",
      "Copilot edits are recorded only when the developer explicitly confirms them via the Code Passport command",
      "unconfirmed Copilot activity remains classified as EDITOR_FILE_ACTIVITY, never as Copilot authorship",
      "prompt and response content is never collected; at most developer-supplied sha-256 hashes",
    ],
  };

  async detect(): Promise<AgentDetectionResult> {
    const extension = vscode.extensions.getExtension("GitHub.copilot");
    if (!extension) {
      return {
        detected: false,
        detail: "GitHub Copilot extension is not installed",
      };
    }
    return {
      detected: true,
      detail: `GitHub Copilot installed (version ${
        (extension.packageJSON as { version?: string } | undefined)?.version ??
        "unknown"
      }); user-confirmed evidence only`,
    };
  }
}
