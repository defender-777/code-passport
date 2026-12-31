import type {
  AgentActivityInput,
  AgentAdapter,
  AgentIntegrationHealth,
  AgentHookSetupResult,
} from "./types";
import type { AgentCapabilityRegistry } from "./registry";
import type { AgentIntegrationView } from "../core/types";

interface ManagerStorage {
  get<T>(key: string, defaultValue: T): T;
  set(key: string, value: unknown): Promise<void>;
}

interface StoredAgentStats {
  captured: number;
  validatedScopeEvents?: number;
  lastCapturedAt?: string;
  sessions?: string[];
}

interface StoredAgentState {
  disabled?: string[];
  stats?: Record<string, StoredAgentStats>;
}

export interface AgentIntegrationManagerOptions {
  storage: ManagerStorage;
  getWorkspaceRoot: () => string | null;
  canCapture: () => boolean;
  getCaptureWindowStart?: () => number | null;
  record: (input: AgentActivityInput, adapter: AgentAdapter) => Promise<void>;
  onChange?: () => void;
  storageKey?: string;
}

const DISPLAY_NAMES: Record<string, string> = {
  "github-copilot": "GitHub Copilot",
  "claude-code": "Claude Code",
  "openai-codex": "OpenAI Codex",
  cursor: "Cursor",
  continue: "Continue",
};

function displayName(agentName: string): string {
  return (
    DISPLAY_NAMES[agentName] ??
    agentName
      .split(/[-_]/)
      .filter(Boolean)
      .map((part) => part[0].toUpperCase() + part.slice(1))
      .join(" ")
  );
}

function defaultEventCapture(
  modes: readonly string[],
): "authorized_hook" | "developer_confirmed" | "unsupported" {
  if (modes.includes("automatic")) {
    return "authorized_hook";
  }
  if (modes.includes("confirmation")) {
    return "developer_confirmed";
  }
  return "unsupported";
}

function defaultLineAttribution(
  modes: readonly string[],
): "observed_line_scopes" | "developer_confirmed_only" | "unsupported" {
  if (modes.includes("automatic")) {
    return "observed_line_scopes";
  }
  if (modes.includes("confirmation")) {
    return "developer_confirmed_only";
  }
  return "unsupported";
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

/**
 * Lifecycle and status manager for the coding-agent integrations.
 *
 * It keeps each adapter isolated: discovery, health, hook polling and event
 * capture for one agent can fail without affecting Code Passport's file/Git
 * evidence or any other adapter. Only adapters that implement the authorized
 * `poll()` surface contribute direct agent events; confirmation-only and
 * unsupported adapters stay honest about their mode.
 */
export class AgentIntegrationManager {
  private readonly storageKey: string;
  private readonly disabled = new Set<string>();
  private readonly stats = new Map<string, StoredAgentStats>();
  private readonly detections = new Map<
    string,
    { detected: boolean; detail?: string }
  >();
  private readonly health = new Map<string, AgentIntegrationHealth>();
  private readonly errors = new Map<string, string>();
  private readonly pending = new Map<string, number>();
  private readonly seen = new Set<string>();
  private readonly maxSeen = 5000;
  private workspaceRoot: string | null = null;
  private polling = false;

  constructor(
    private readonly registry: AgentCapabilityRegistry,
    private readonly options: AgentIntegrationManagerOptions,
  ) {
    this.storageKey = options.storageKey ?? "codePassport.agentIntegrations.v1";
    this.readStoredState();
  }

  private parseStoredStats(value: unknown): StoredAgentStats {
    if (!value || typeof value !== "object") {
      return { captured: 0, sessions: [] };
    }
    const source = value as Partial<StoredAgentStats>;
    const sessions = Array.isArray(source.sessions)
      ? source.sessions
          .filter((item): item is string => typeof item === "string")
          .slice(0, 5)
      : [];
    return {
      captured: typeof source.captured === "number" && Number.isFinite(source.captured) ? source.captured : 0,
      validatedScopeEvents:
        typeof source.validatedScopeEvents === "number" &&
        Number.isFinite(source.validatedScopeEvents)
          ? source.validatedScopeEvents
          : 0,
      lastCapturedAt: source.lastCapturedAt,
      sessions,
    };
  }

  private readStoredState(): void {
    try {
      const stored = this.options.storage.get<StoredAgentState | undefined>(
        this.storageKey,
        undefined,
      );
      if (!stored || typeof stored !== "object") {
        return;
      }
      if (Array.isArray(stored.disabled)) {
        for (const name of stored.disabled) {
          if (typeof name === "string") {
            this.disabled.add(name);
          }
        }
      }
      if (stored.stats && typeof stored.stats === "object") {
        for (const [name, value] of Object.entries(stored.stats)) {
          this.stats.set(name, this.parseStoredStats(value));
        }
      }
    } catch {
      // Corrupted integration state must never block activation.
    }
  }

  private async persistState(): Promise<void> {
    const stats: Record<string, StoredAgentStats> = {};
    for (const [name, value] of this.stats.entries()) {
      stats[name] = value;
    }
    try {
      await this.options.storage.set(this.storageKey, {
        disabled: [...this.disabled],
        stats,
      });
    } catch {
      // Status persistence is best-effort.
    }
  }

  async initialize(): Promise<void> {
    await this.ensureWorkspace();
    await this.refresh();
  }

  private async ensureWorkspace(): Promise<void> {
    const root = this.options.getWorkspaceRoot();
    if (root === this.workspaceRoot) {
      return;
    }
    this.workspaceRoot = root;
    for (const adapter of this.registry.list()) {
      try {
        await adapter.initialize?.({ workspaceRoot: root });
      } catch (error) {
        this.errors.set(adapter.declaration.agentName, errorMessage(error));
      }
    }
  }

  async setWorkspaceRoot(root: string | null): Promise<void> {
    if (root === this.workspaceRoot) {
      return;
    }
    this.workspaceRoot = root;
    for (const adapter of this.registry.list()) {
      try {
        await adapter.initialize?.({ workspaceRoot: root });
      } catch (error) {
        this.errors.set(adapter.declaration.agentName, errorMessage(error));
      }
    }
    await this.refresh();
  }

  async refresh(): Promise<void> {
    for (const adapter of this.registry.list()) {
      const name = adapter.declaration.agentName;
      try {
        this.detections.set(name, await adapter.detect());
      } catch (error) {
        this.detections.set(name, {
          detected: false,
          detail: errorMessage(error),
        });
        this.errors.set(name, errorMessage(error));
      }
      try {
        if (adapter.health) {
          this.health.set(name, await adapter.health());
        } else {
          const detection = this.detections.get(name);
          const modes = adapter.declaration.evidenceModes ?? [];
          if (!detection?.detected) {
            this.health.set(name, {
              status: "unavailable",
              detail: detection?.detail ?? "Agent not detected",
            });
          } else if (modes.includes("confirmation")) {
            this.health.set(name, {
              status: "ready",
              detail: "Developer-confirmed activity is available",
            });
          } else {
            this.health.set(name, {
              status: "unavailable",
              detail: "No authorized integration interface is available",
            });
          }
        }
      } catch (error) {
        this.health.set(name, { status: "error", detail: errorMessage(error) });
        this.errors.set(name, errorMessage(error));
      }
    }
    this.options.onChange?.();
  }

  getViews(): AgentIntegrationView[] {
    return this.registry.list().map((adapter) => {
      const name = adapter.declaration.agentName;
      const detection = this.detections.get(name);
      const stats = this.stats.get(name);
      const enabled = !this.disabled.has(name);
      const modes = adapter.declaration.evidenceModes ?? [];
      let mode: AgentIntegrationView["mode"];
      if (!enabled) {
        mode = "disabled";
      } else if (typeof adapter.poll === "function") {
        mode = "automatic";
      } else if (modes.includes("confirmation")) {
        mode = "confirmation";
      } else {
        mode = "unsupported";
      }
      const health =
        this.health.get(name) ??
        (detection?.detected
          ? { status: "needs_setup" as const }
          : { status: "unavailable" as const });
      const confidence = adapter.declaration.confidence;
      const eventCapture =
        confidence?.eventCapture ?? defaultEventCapture(modes);
      const lineAttribution =
        confidence?.lineAttribution ?? defaultLineAttribution(modes);
      return {
        agentName: name,
        displayName: displayName(name),
        enabled,
        detected: Boolean(detection?.detected),
        mode,
        health,
        eventCapture,
        lineAttribution,
        validatedScopeEvents: stats?.validatedScopeEvents ?? 0,
        supportedEventTypes: [...adapter.declaration.supportedEventTypes],
        capturedEvents: stats?.captured ?? 0,
        pendingEvents: this.pending.get(name) ?? 0,
        activeSessions: stats?.sessions ?? [],
        lastCapturedAt: stats?.lastCapturedAt ?? null,
        lastError: this.errors.get(name) ?? null,
        limitations: [...adapter.declaration.integrationLimitations],
        setupDetail:
          adapter.declaration.permissionRequirements[0] ?? null,
      };
    });
  }

  async setEnabled(agentName: string, enabled: boolean): Promise<void> {
    if (!this.registry.get(agentName)) {
      throw new Error(`Unknown agent integration: ${agentName}`);
    }
    if (enabled) {
      this.disabled.delete(agentName);
    } else {
      this.disabled.add(agentName);
    }
    await this.persistState();
    this.options.onChange?.();
  }

  async installHooks(
    agentName: string,
    workspaceRoot: string,
  ): Promise<AgentHookSetupResult> {
    const adapter = this.registry.get(agentName);
    if (!adapter?.installHooks) {
      throw new Error(`Integration ${agentName} has no hook setup`);
    }
    const result = await adapter.installHooks(workspaceRoot);
    await this.refresh();
    return result;
  }

  private markSeen(key: string): void {
    this.seen.add(key);
    if (this.seen.size > this.maxSeen) {
      const oldest = this.seen.values().next().value;
      if (oldest !== undefined) {
        this.seen.delete(oldest);
      }
    }
  }

  private eventKey(name: string, input: AgentActivityInput): string {
    const identity =
      input.sourceEventId ??
      `${input.startedAt ?? ""}|${input.agentSessionId ?? ""}`;
    return `${name}|${input.eventKind}|${input.affectedPaths.join("|")}|${identity}`;
  }

  private recordCapturedStat(name: string, input: AgentActivityInput): void {
    const stats = this.stats.get(name) ?? {
      captured: 0,
      validatedScopeEvents: 0,
      sessions: [],
    };
    stats.captured += 1;
    const hasScopes = Object.values(input.lineScopesByPath ?? {}).some((scopes) =>
      scopes.some((scope) => scope.line_hashes.length > 0),
    );
    if (hasScopes) {
      stats.validatedScopeEvents = (stats.validatedScopeEvents ?? 0) + 1;
    }
    stats.lastCapturedAt = input.completedAt ?? new Date().toISOString();
    if (input.agentSessionId) {
      const sessions = (stats.sessions ?? []).filter(
        (item) => item !== input.agentSessionId,
      );
      sessions.unshift(input.agentSessionId);
      stats.sessions = sessions.slice(0, 5);
    }
    this.stats.set(name, stats);
  }

  private async pollAdapter(
    name: string,
    adapter: AgentAdapter,
    windowStart: number | null,
  ): Promise<{ captured: number; statsChanged: boolean }> {
    const inputs = await adapter.poll?.();
    if (!inputs?.length) {
      await adapter.acknowledgePoll?.();
      return { captured: 0, statsChanged: false };
    }
    this.pending.set(name, (this.pending.get(name) ?? 0) + inputs.length);
    let captured = 0;
    let adapterHadError = false;
    for (const input of inputs) {
      const key = this.eventKey(name, input);
      try {
        if (this.seen.has(key)) {
          continue;
        }
        const capturedNow = await this.captureOne(name, adapter, input, windowStart);
        this.markSeen(key);
        if (capturedNow) {
          captured += 1;
        }
      } catch (error) {
        adapterHadError = true;
        this.errors.set(name, errorMessage(error));
      } finally {
        this.pending.set(name, Math.max(0, (this.pending.get(name) ?? 1) - 1));
      }
    }
    if (!adapterHadError) {
      this.errors.delete(name);
      await adapter.acknowledgePoll?.();
    }
    return { captured, statsChanged: captured > 0 };
  }

  private async captureOne(
    name: string,
    adapter: AgentAdapter,
    input: AgentActivityInput,
    windowStart: number | null,
  ): Promise<boolean> {
    const occurredAt = Date.parse(input.completedAt ?? input.startedAt ?? "");
    if (
      windowStart !== null &&
      Number.isFinite(occurredAt) &&
      occurredAt < windowStart
    ) {
      // Hook activity recorded before the active session began cannot belong
      // to this session and is not claimed for it.
      return false;
    }
    await this.options.record(input, adapter);
    this.recordCapturedStat(name, input);
    return true;
  }

  async pollAll(): Promise<number> {
    if (this.polling || !this.options.canCapture()) {
      return 0;
    }
    await this.ensureWorkspace();
    this.polling = true;
    let captured = 0;
    let statsChanged = false;
    const windowStart = this.options.getCaptureWindowStart?.() ?? null;
    try {
      for (const adapter of this.registry.list()) {
        const name = adapter.declaration.agentName;
        if (this.disabled.has(name) || typeof adapter.poll !== "function") {
          continue;
        }
        try {
          const result = await this.pollAdapter(name, adapter, windowStart);
          captured += result.captured;
          statsChanged = statsChanged || result.statsChanged;
        } catch (error) {
          this.errors.set(name, errorMessage(error));
        }
      }
      if (statsChanged) {
        await this.persistState();
      }
      if (captured > 0) {
        this.options.onChange?.();
      }
      return captured;
    } finally {
      this.polling = false;
    }
  }

  dispose(): void {
    for (const adapter of this.registry.list()) {
      try {
        adapter.dispose?.();
      } catch {
        // Disposal must not throw during extension shutdown.
      }
    }
  }
}
