import { createHash } from "node:crypto";

import type { EvidenceEventPayload } from "../core/types";
import type {
  AgentActivityInput,
  AgentAdapter,
  AgentDetectionResult,
  EvidenceClassification,
} from "./types";

const CLASSIFICATION_VALUES: EvidenceClassification[] = [
  "DIRECT_AGENT_EVENT",
  "USER_CONFIRMED_AGENT_ACTIVITY",
  "EDITOR_FILE_ACTIVITY",
  "GIT_EVIDENCE",
  "UNOBSERVED_AGENT_ACTIVITY",
];

function slugify(agentName: string): string {
  return (
    agentName
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, "-")
      .replace(/^-+|-+$/g, "") || "agent"
  );
}

/**
 * Deterministic event id: the same agent activity observed for the same
 * session normalizes to the same id, so replays and extension restarts are
 * deduplicated by the backend instead of double-counted.
 */
export function deterministicAgentEventId(parts: readonly string[]): string {
  return `agent-${createHash("sha256")
    .update(parts.join("\u0000"))
    .digest("hex")
    .slice(0, 32)}`;
}

function validateLineScopes(
  input: AgentActivityInput,
  affectedPaths: readonly string[],
): Record<string, unknown> {
  const scopesByPath: Record<string, unknown> = {};
  for (const [rawPath, scopes] of Object.entries(input.lineScopesByPath ?? {})) {
    const path = rawPath.replaceAll("\\", "/");
    if (!affectedPaths.includes(path)) {
      throw new Error(
        "lineScopesByPath keys must be among the confirmed affected paths",
      );
    }
    scopesByPath[path] = scopes.map((scope) => {
      for (const hash of scope.line_hashes) {
        if (!/^[a-f0-9]{64}$/.test(hash)) {
          throw new Error("line hash must be a sha-256 hex digest");
        }
      }
      if (
        scope.end_line < scope.start_line ||
        scope.line_hashes.length !== scope.end_line - scope.start_line + 1
      ) {
        throw new Error("line scope range and hashes do not match");
      }
      return {
        start_line: scope.start_line,
        end_line: scope.end_line,
        line_hashes: [...scope.line_hashes],
      };
    });
  }
  return scopesByPath;
}

export interface AgentNormalizeOptions {
  /** True only when the caller is an adapter with an authorized direct event interface. */
  directEventAuthorized?: boolean;
}

export class AgentEventNormalizer {
  /**
   * Normalize an agent activity input into a metadata-only evidence event.
   * Paths are normalized and sorted for deterministic ids; no prompt,
   * response, or source content is ever included.
   */
  normalize(
    input: AgentActivityInput,
    session: { id: string; repositoryIdentifier: string },
    repo: { branch?: string | null; headSha?: string | null },
    options: AgentNormalizeOptions = {},
  ): EvidenceEventPayload {
    if (!CLASSIFICATION_VALUES.includes(input.classification)) {
      throw new Error(
        `Unknown evidence classification: ${String(input.classification)}`,
      );
    }
    if (
      input.classification === "DIRECT_AGENT_EVENT" &&
      !options.directEventAuthorized
    ) {
      throw new Error(
        "DIRECT_AGENT_EVENT requires an adapter that receives authorized agent events; confirmed activity must use USER_CONFIRMED_AGENT_ACTIVITY",
      );
    }
    if (input.promptHash && !/^[a-f0-9]{64}$/.test(input.promptHash)) {
      throw new Error("promptHash must be a sha-256 hex digest");
    }
    if (input.responseHash && !/^[a-f0-9]{64}$/.test(input.responseHash)) {
      throw new Error("responseHash must be a sha-256 hex digest");
    }
    const affectedPaths = [
      ...new Set(
        input.affectedPaths.map((path) => path.replaceAll("\\", "/")),
      ),
    ]
      .filter((path) => path && !path.startsWith("/") && !path.startsWith(".."))
      .sort((a, b) => a.localeCompare(b));
    const relativePath = affectedPaths[0] ?? "agent-activity";
    const occurredAt =
      input.completedAt ?? input.startedAt ?? new Date().toISOString();
    const idParts = [
      session.id,
      input.agentName,
      input.eventKind,
      affectedPaths.join("|"),
      input.startedAt ?? "",
      input.completedAt ?? "",
      input.promptHash ?? "",
      input.responseHash ?? "",
    ];
    if (input.sourceEventId) {
      idParts.push(input.sourceEventId);
    }
    const event: EvidenceEventPayload = {
      event_id: deterministicAgentEventId(idParts),
      session_id: session.id,
      repository_identifier: session.repositoryIdentifier,
      event_type: "agent_activity",
      relative_path: relativePath,
      occurred_at: occurredAt,
      evidence_source: `agent-adapter.${slugify(input.agentName)}`,
      details: {
        agent_name: input.agentName,
        agent_version: input.agentVersion ?? null,
        agent_session_id: input.agentSessionId ?? null,
        conversation_id: input.conversationId ?? null,
        event_kind: input.eventKind,
        started_at: input.startedAt ?? null,
        completed_at: input.completedAt ?? null,
        affected_paths: affectedPaths,
        prompt_hash: input.promptHash ?? null,
        response_hash: input.responseHash ?? null,
        model_id: input.modelId ?? null,
        classification: input.classification,
        notes: input.notes ?? null,
      },
    };
    if (input.lineScopesByPath && Object.keys(input.lineScopesByPath).length > 0) {
      (event.details as Record<string, unknown>).line_scopes_by_path =
        validateLineScopes(input, affectedPaths);
    }
    if (input.affectedContentSha256) {
      if (!/^[a-f0-9]{64}$/.test(input.affectedContentSha256)) {
        throw new Error("affectedContentSha256 must be a sha-256 hex digest");
      }
      (event.details as Record<string, unknown>).affected_content_sha256 =
        input.affectedContentSha256;
    }
    if (repo.branch) {
      event.git_branch = repo.branch;
    }
    if (repo.headSha) {
      event.commit_sha = repo.headSha;
    }
    return event;
  }
}

/**
 * Registry of coding-agent adapters. Adapters are additive: each declares its
 * real capabilities, and the registry refuses to normalize direct agent
 * events for agents that expose no authorized event interface.
 */
export class AgentCapabilityRegistry {
  private readonly adapters = new Map<string, AgentAdapter>();
  readonly normalizer = new AgentEventNormalizer();

  register(adapter: AgentAdapter): void {
    this.adapters.set(adapter.declaration.agentName, adapter);
  }

  list(): AgentAdapter[] {
    return [...this.adapters.values()];
  }

  get(agentName: string): AgentAdapter | undefined {
    return this.adapters.get(agentName);
  }

  async detectAll(): Promise<
    Array<{ agentName: string; detection: AgentDetectionResult }>
  > {
    return Promise.all(
      this.list().map(async (adapter) => ({
        agentName: adapter.declaration.agentName,
        detection: await adapter.detect(),
      })),
    );
  }
}
