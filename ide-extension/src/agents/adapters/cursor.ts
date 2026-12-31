import type { AgentAdapter, AgentDetectionResult } from "../types";

/**
 * Cursor adapter — explicitly unsupported.
 *
 * Cursor documents no authorized event interface that a third-party VS Code
 * extension could subscribe to. Rather than reverse-engineering private
 * interfaces or reading private databases, this adapter declares the
 * integration unavailable and explains why. Cursor activity, if the developer
 * works in Cursor against the same repository, can only ever appear as
 * unattributed git evidence.
 */
export class CursorAdapter implements AgentAdapter {
  readonly declaration = {
    agentName: "cursor",
    detectionMethod: "none — no authorized integration surface is documented",
    supportedEventTypes: [] as string[],
    availableEvidence: [],
    permissionRequirements: [],
    attributionConfidence: "none" as const,
    evidenceModes: [] as const,
    confidence: {
      eventCapture: "unsupported" as const,
      lineAttribution: "unsupported" as const,
      provenanceVerification: "server_verification_only" as const,
    },
    integrationLimitations: [
      "Cursor exposes no authorized event interface for third-party extensions",
      "no adapter surface is implemented rather than guessing at private interfaces",
      "Cursor activity can only appear as ordinary git evidence, unattributed",
    ],
  };

  async detect(): Promise<AgentDetectionResult> {
    return {
      detected: false,
      detail: "Cursor does not offer an authorized integration surface for third-party extensions",
    };
  }
}
