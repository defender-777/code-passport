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

export type AgentEvidenceMode = "automatic" | "confirmation";

export type EventCaptureConfidence =
  | "authorized_hook"
  | "developer_confirmed"
  | "unsupported";

export type LineAttributionConfidence =
  | "observed_line_scopes"
  | "developer_confirmed_only"
  | "unsupported";

export interface AgentConfidenceModel {
  /** Confidence that the authorized integration reported the event itself. */
  eventCapture: EventCaptureConfidence;
  /** Whether this integration can provide validated line-level attribution. */
  lineAttribution: LineAttributionConfidence;
  /** Provenance verification always stays with the server verification flow. */
  provenanceVerification: "server_verification_only";
}

export interface AgentIntegrationHealth {
  status: "ready" | "needs_setup" | "unavailable" | "error";
  detail?: string;
}

export interface AgentHookSetupResult {
  configured: boolean;
  configPath?: string;
  scriptPath?: string;
  detail: string;
}

export interface AgentAdapterContext {
  workspaceRoot: string | null;
}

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
  /** How this integration can contribute evidence. */
  readonly evidenceModes?: readonly AgentEvidenceMode[];
  /** Separate event-capture, line-attribution and provenance confidence. */
  readonly confidence?: AgentConfidenceModel;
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
  /** Stable adapter-native event identifier used for deterministic dedupe. */
  readonly sourceEventId?: string;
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
  /** Prepares the adapter for this workspace, if the integration needs it. */
  initialize?(context: AgentAdapterContext): Promise<void> | void;
  /** Polls authorized events captured outside the extension (e.g. hooks). */
  poll?(): Promise<AgentActivityInput[]> | AgentActivityInput[];
  /**
   * Called after the manager has durably processed every event returned by
   * poll(); only then may a hook spool advance its committed offset.
   */
  acknowledgePoll?(): Promise<void> | void;
  /** Reports the integration's current user-visible health. */
  health?(): Promise<AgentIntegrationHealth> | AgentIntegrationHealth;
  /** Installs the documented hook/config for this workspace (opt-in). */
  installHooks?(workspaceRoot: string): Promise<AgentHookSetupResult>;
  dispose?(): void;
}
