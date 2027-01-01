import * as vscode from "vscode";

import type { AgentAdapter, AgentCapabilityDeclaration, AgentDetectionResult } from "../types";

interface ConfirmedActivityAdapterOptions {
  /** VS Code extension id that provides the agent, e.g. "GitHub.copilot". */
  readonly extensionId: string;
  readonly agentName: string;
  readonly detectionUnavailableDetail: string;
  readonly limitations: readonly string[];
}

/**
 * Shared factory for coding agents that expose no authorized per-edit event
 * API to third-party extensions. Evidence is limited to explicitly
 * developer-confirmed activity; everything else stays classified as
 * unattributed editor file activity.
 */
export function createConfirmedActivityAdapter(
  options: ConfirmedActivityAdapterOptions,
): AgentAdapter {
  const declaration: AgentCapabilityDeclaration = {
    agentName: options.agentName,
    detectionMethod: `vscode-extension-id:${options.extensionId}`,
    supportedEventTypes: [],
    availableEvidence: [
      "developer-confirmed agent activity",
      "editor file activity (unattributed)",
    ],
    permissionRequirements: [
      "explicit developer confirmation for every attributed event",
    ],
    attributionConfidence: "low",
    integrationLimitations: options.limitations,
    evidenceModes: ["confirmation"],
    confidence: {
      eventCapture: "developer_confirmed",
      lineAttribution: "developer_confirmed_only",
      provenanceVerification: "server_verification_only",
    },
  };
  return {
    declaration,
    async detect(): Promise<AgentDetectionResult> {
      const extension = vscode.extensions.getExtension(options.extensionId);
      if (!extension) {
        return { detected: false, detail: options.detectionUnavailableDetail };
      }
      const version =
        (extension.packageJSON as { version?: string } | undefined)?.version ??
        "unknown";
      return {
        detected: true,
        detail: `${declaration.agentName} installed (version ${version}); user-confirmed evidence only`,
      };
    },
  };
}
