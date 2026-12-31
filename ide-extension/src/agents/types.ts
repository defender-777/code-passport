/**
 * AI coding-agent adapter framework — contracts.
 *
 * Adapters declare what a coding agent genuinely exposes through supported,
 * authorized interfaces. The framework never reads private agent databases,
 * prompt histories, or any data the agent has not exposed through a supported
 * interface, and never fabricates attribution.
 */

export type EvidenceClassification =
  | "DIRECT_AGENT_EVENT"
  | "USER_CONFIRMED_AGENT_ACTIVITY"
  | "EDITOR_FILE_ACTIVITY"
  | "GIT_EVIDENCE"
  | "UNOBSERVED_AGENT_ACTIVITY";

export type AttributionConfidence = "high" | "medium" | "low" | "none";

export interface AgentCapabilityDeclaration {
  /** Canonical agent identifier (slug form, e.g. "github-copilot"). */
  readonly agentName: string;
  /** How the agent is detected on this machine. */
  readonly detectionMethod: string;
  /**
   * Event kinds the agent itself reports through an authorized interface.
   * Empty means the adapter cannot observe the agent directly.
   */
  readonly supportedEventTypes: readonly string[];
  /** What evidence this integration can actually contribute. */
  readonly availableEvidence: readonly string[];
  /** Permissions or user actions required before evidence is collected. */
  readonly permissionRequirements: readonly string[];
  /** How strongly this integration can attribute authorship. */
  readonly attributionConfidence: AttributionConfidence;
  /** Honest, user-visible limitations of this integration. */
  readonly integrationLimitations: readonly string[];
}

export interface AgentDetectionResult {
  readonly detected: boolean;
  readonly detail?: string;
}

/**
 * A single agent activity observation destined for evidence collection.
 * Hashes only — prompt/response content is never carried here.
 */
export interface AgentActivityInput {
  readonly agentName: string;
  readonly agentVersion?: string;
  readonly agentSessionId?: string;
  readonly conversationId?: string;
  /** Adapter-specific event kind, e.g. "file-edit-confirmed". */
  readonly eventKind: string;
  readonly affectedPaths: readonly string[];
  readonly startedAt?: string;
  readonly completedAt?: string;
  /** sha-256 hex digests only, when the developer explicitly supplies them. */
  readonly promptHash?: string;
  readonly responseHash?: string;
  /** Provider-reported model identifier, only when the developer supplies it. */
  readonly modelId?: string;
  /**
   * Optional occurrence-aware attribution scope: validated line ranges (one
   * SHA-256 digest per line) the confirmed activity produced, keyed by
   * repository-relative path. Hashes only — never source content. Omit when
   * the developer confirmed only the file, in which case
   * `affectedContentSha256` scopes the claim.
   */
  readonly lineScopesByPath?: Readonly<
    Record<string, readonly { start_line: number; end_line: number; line_hashes: readonly string[] }[]>
  >;
  /** Digest of the file content the confirmed activity produced. */
  readonly affectedContentSha256?: string;
  readonly classification: EvidenceClassification;
  readonly notes?: string;
}

export interface AgentAdapter {
  readonly declaration: AgentCapabilityDeclaration;
  detect(): Promise<AgentDetectionResult>;
}
