import { spawn } from "node:child_process";
import { createHash, randomUUID } from "node:crypto";
import { isAbsolute, relative, resolve as resolvePath } from "node:path";
import * as vscode from "vscode";

import { AuthService } from "./auth/authService";
import { readConfig } from "./config";
import { ApiError } from "./core/apiClient";
import { EvidenceQueue, EvidenceBatchSender } from "./core/evidenceQueue";
import {
  defaultExcludedPatternCount,
  isExcluded,
} from "./core/exclusion";
import {
  GitEvidenceCollector,
} from "./core/gitEvidenceCollector";
import { toCommitEventDetails } from "./core/gitEvidence";
import {
  OperationType,
  buildOperationDetails,
  classifyOperation,
  executeOperation,
  sanitizeCommandLabel,
  sanitizeTaskLabel,
  CommandRunner,
} from "./core/operationEvidence";
import {
  ActiveSession,
  DevelopmentPassportRecord,
  EvidenceEventPayload,
  EvidenceEventType,
  EvidenceState,
  LocalActivityItem,
  LocalCommitItem,
  OperationStatusItem,
  PassportState,
  RepoInfo,
  SessionActivity,
  SessionTimeline,
  TimelineUiState,
} from "./core/types";
import { Logger } from "./logging/output";
import { AgentCapabilityRegistry } from "./agents/registry";
import { AgentIntegrationManager } from "./agents/manager";
import { CopilotAdapter } from "./agents/adapters/copilot";
import { ContinueAdapter } from "./agents/adapters/continue";
import { CursorAdapter } from "./agents/adapters/cursor";
import { ClaudeCodeAdapter } from "./agents/adapters/claudeCode";
import { CodexAdapter } from "./agents/adapters/codex";
import type { AgentActivityInput, AgentAdapter } from "./agents/types";
import { FileActivityTracker, RepoService } from "./repo/repoService";
import {
  attributionFileDigest,
  buildAttributionRevision,
  buildConfirmedLineScope,
  buildLineScopes,
  parseLineRanges,
  type AttributionRevisionPayload,
} from "./core/attribution";
import {
  AttributionQueue,
  isRetryableAttributionStatus,
  type AttributionSubmitOutcome,
} from "./core/attributionQueue";
import { open } from "node:fs/promises";
import { MAX_HASH_BYTES } from "./core/hash";

const ACTIVE_SESSION_KEY = "codePassport.activeSession.v1";
const RECENT_ACTIVITY_KEY = "codePassport.recentActivity.v1";
const PENDING_COMPLETION_KEY = "codePassport.pendingCompletion.v1";
const SESSION_COMMITS_KEY = "codePassport.sessionCommits.v1";
const OPERATION_STATUS_KEY = "codePassport.operationStatus.v1";
const REPOSITORY_CHANGE_KEY = "codePassport.repositoryChangeRecorded.v1";
const PAUSED_SESSION_KEY = "codePassport.pausedSession.v1";
const MAX_RECENT_ITEMS = 50;
const MAX_SESSION_COMMITS = 50;

interface StoredOperationStatus {
  sessionId: string;
  test: OperationStatusItem | null;
  build: OperationStatusItem | null;
}

interface PendingTaskStart {
  operation: OperationType;
  label: string;
  startedAt: Date;
}

function emptyTimeline(): TimelineUiState {
  return {
    loading: false,
    error: null,
    fetchedAt: null,
    sessionId: null,
    entries: [],
    commits: [],
    operations: [],
    validation: null,
    integrity: null,
    fileSummary: null,
    linkedArtifacts: [],
  };
}

interface PendingCompletion {
  sessionId: string;
  endCommitSha?: string;
  endedAt: string;
}

interface RepoRef {
  identifier: string;
  branch: string;
  headSha: string | null;
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

function attributionChangeKind(
  eventType: string,
): "created" | "modified" | "renamed" | "deleted" {
  if (eventType === "file_created") return "created";
  if (eventType === "file_renamed") return "renamed";
  if (eventType === "file_deleted") return "deleted";
  return "modified";
}

export interface AttributionSubmissionApi {
  submitAttributionRevision(
    token: string,
    payload: AttributionRevisionPayload,
  ): Promise<{ revision_id: string }>;
  getCurrentUser?(token: string): Promise<{ email?: string; username?: string }>;
}

export interface AttributionSubmissionAuth {
  getAccountKey(): string | null;
  getValidToken(): Promise<string | null>;
  createApiClient(): AttributionSubmissionApi;
  handleUnauthorized(): Promise<void>;
}

function deferredAttributionOutcome(): AttributionSubmitOutcome {
  return {
    ok: false,
    retryable: true,
    deferred: true,
    status: 0,
    error: "Account changed during authentication; attribution submission deferred",
  };
}

function identityMatchesAccount(
  accountKey: string,
  user: { email?: string; username?: string },
): boolean {
  const expected = accountKey.trim().toLowerCase();
  return [user.email, user.username].some(
    (value) =>
      typeof value === "string" && value.trim().toLowerCase() === expected,
  );
}

/**
 * Submits one attribution revision bound to its originating account.
 *
 * The expected account is checked before and after asynchronous token and
 * identity resolution. An authenticated-user lookup binds the token itself
 * to the expected account when available, so a revision queued by account A
 * is never submitted with account B's token; an account switch returns a
 * deferred outcome instead of a permanent failure.
 */
export async function submitAttributionForAccount(
  payload: AttributionRevisionPayload,
  expectedAccountKey: string,
  auth: AttributionSubmissionAuth,
): Promise<AttributionSubmitOutcome> {
  if (!expectedAccountKey || auth.getAccountKey() !== expectedAccountKey) {
    return deferredAttributionOutcome();
  }
  const token = await auth.getValidToken();
  if (auth.getAccountKey() !== expectedAccountKey) {
    return deferredAttributionOutcome();
  }
  if (!token) {
    return { ok: false, retryable: true, status: 0, error: "Not connected" };
  }
  const api = auth.createApiClient();
  try {
    if (typeof api.getCurrentUser === "function") {
      const user = await api.getCurrentUser(token);
      if (
        auth.getAccountKey() !== expectedAccountKey ||
        !identityMatchesAccount(expectedAccountKey, user)
      ) {
        return deferredAttributionOutcome();
      }
    } else if (auth.getAccountKey() !== expectedAccountKey) {
      return deferredAttributionOutcome();
    }
    const result = await api.submitAttributionRevision(token, payload);
    return { ok: true, retryable: false, revisionId: result.revision_id };
  } catch (error) {
    if (error instanceof ApiError) {
      if (error.status === 401) {
        await auth.handleUnauthorized();
      }
      return {
        ok: false,
        retryable: isRetryableAttributionStatus(error.status),
        status: error.status,
        error: error.message,
      };
    }
    return { ok: false, retryable: true, status: 0, error: errorMessage(error) };
  }
}

export class PassportController implements vscode.Disposable {
  private readonly emitter = new vscode.EventEmitter<PassportState>();
  readonly onDidChange = this.emitter.event;

  private readonly auth: AuthService;
  private readonly repoService: RepoService;
  private readonly tracker: FileActivityTracker;
  private readonly queue: EvidenceQueue;
  private readonly gitCollector: GitEvidenceCollector;
  private readonly agentRegistry = new AgentCapabilityRegistry();
  private readonly agentIntegrationManager: AgentIntegrationManager;
  private readonly attributionQueue: AttributionQueue;
  private readonly commandRunner: CommandRunner;
  private readonly pendingTaskStarts = new Map<object, PendingTaskStart>();
  private readonly disposables: vscode.Disposable[] = [];
  private readonly timers: Array<ReturnType<typeof setInterval>> = [];
  private state: PassportState;
  private watcher?: vscode.FileSystemWatcher;
  private debounceTimer?: ReturnType<typeof setTimeout>;
  private busySyncing = false;
  private capturing = false;
  private captureQueued = false;
  private disposed = false;

  constructor(
    private readonly context: vscode.ExtensionContext,
    private readonly logger: Logger,
  ) {
    const config = readConfig();
    this.auth = new AuthService(context, logger, () => {
      void this.handleAuthChange();
    });
    this.repoService = new RepoService(logger);
    this.agentRegistry.register(CopilotAdapter);
    this.agentRegistry.register(ContinueAdapter);
    this.agentRegistry.register(new CursorAdapter());
    this.agentRegistry.register(new ClaudeCodeAdapter());
    this.agentRegistry.register(new CodexAdapter());
    this.tracker = new FileActivityTracker(this.repoService, {
      getHashFileContents: () => readConfig().hashFileContents,
      getExcludedPatterns: () => readConfig().excludedPaths,
      logger,
    });
    this.queue = new EvidenceQueue({
      get: (key, defaultValue) =>
        this.context.workspaceState.get(key, defaultValue),
      set: async (key, value) => {
        await this.context.workspaceState.update(key, value);
      },
    });
    this.queue.onChange(() => {
      this.refreshEvidenceState();
    });
    this.attributionQueue = new AttributionQueue(
      {
        get: (key, defaultValue) =>
          this.context.workspaceState.get(key, defaultValue),
        set: async (key, value) => {
          await this.context.workspaceState.update(key, value);
        },
      },
      (payload, accountKey) => this.submitAttributionPayload(payload, accountKey),
    );
    const storage = {
      get: <T>(
        key: string,
        defaultValue: T,
      ): T => this.context.workspaceState.get(key, defaultValue),
      set: async (key: string, value: unknown): Promise<void> => {
        await this.context.workspaceState.update(key, value);
      },
    };
    this.gitCollector = new GitEvidenceCollector(
      { runGit: (args, cwd) => this.repoService.runGit(args, cwd) },
      storage,
      { isExcluded: (path) => isExcluded(path, readConfig().excludedPaths) },
      logger,
    );
    this.agentIntegrationManager = new AgentIntegrationManager(this.agentRegistry, {
      storage,
      getWorkspaceRoot: () => this.state?.repo?.root ?? null,
      canCapture: () => Boolean(this.state?.session),
      getCaptureWindowStart: () => {
        const startedAt = this.state?.session?.startedAt;
        const parsed = startedAt ? Date.parse(startedAt) : Number.NaN;
        return Number.isFinite(parsed) ? parsed : null;
      },
      record: (input, adapter) => this.recordAutomaticAgentActivity(input, adapter),
      onChange: () => this.refreshAgentIntegrationState(),
    });
    this.commandRunner = (command, cwd, timeoutMs) =>
      this.runCommandDiscardingOutput(command, cwd, timeoutMs);
    const storedOperations = this.readStoredOperations();
    this.state = {
      connection: this.auth.getConnectionState(),
      repo: null,
      session: this.loadStoredSession(),
      evidence: {
        pending: 0,
        failed: 0,
        synced: 0,
        lastSyncAt: null,
        syncState: "idle",
        lastError: null,
        recent: this.readRecentActivity(),
      },
      timeline: emptyTimeline(),
      gitEvidence: {
        commits: this.readStoredCommits(),
        lastError: null,
      },
      operations: {
        test: storedOperations?.test ?? null,
        build: storedOperations?.build ?? null,
        lastError: null,
      },
      excludedPatternCount: defaultExcludedPatternCount(config.excludedPaths),
      sourceContentCaptureEnabled: config.captureSourceContent,
    };
    this.refreshEvidenceState(false);
  }

  getState(): PassportState {
    return this.state;
  }

  private emit(): void {
    this.emitter.fire(this.state);
  }

  private loadStoredSession(): ActiveSession | null {
    const stored = this.context.workspaceState.get<ActiveSession | undefined>(
      ACTIVE_SESSION_KEY,
    );
    if (
      stored &&
      typeof stored.id === "string" &&
      typeof stored.repositoryIdentifier === "string" &&
      stored.status === "active"
    ) {
      return stored;
    }
    return null;
  }

  private readRecentActivity(): LocalActivityItem[] {
    const stored = this.context.workspaceState.get<LocalActivityItem[] | undefined>(
      RECENT_ACTIVITY_KEY,
      [],
    );
    return Array.isArray(stored) ? stored.slice(0, MAX_RECENT_ITEMS) : [];
  }

  private readStoredCommits(): LocalCommitItem[] {
    const stored = this.context.workspaceState.get<LocalCommitItem[] | undefined>(
      SESSION_COMMITS_KEY,
      [],
    );
    return Array.isArray(stored) ? stored.slice(0, MAX_SESSION_COMMITS) : [];
  }

  private readStoredOperations(): StoredOperationStatus | undefined {
    const stored = this.context.workspaceState.get<StoredOperationStatus | undefined>(
      OPERATION_STATUS_KEY,
      undefined,
    );
    if (stored && typeof stored.sessionId === "string") {
      return stored;
    }
    return undefined;
  }

  private async resetSessionLocalEvidence(): Promise<void> {
    await this.context.workspaceState.update(SESSION_COMMITS_KEY, []);
    await this.context.workspaceState.update(OPERATION_STATUS_KEY, undefined);
    await this.context.workspaceState.update(REPOSITORY_CHANGE_KEY, undefined);
    this.state = {
      ...this.state,
      gitEvidence: { commits: [], lastError: null },
      operations: { test: null, build: null, lastError: null },
      timeline: emptyTimeline(),
    };
  }

  private async saveOperationStatus(
    sessionId: string,
    operationType: OperationType,
    item: OperationStatusItem,
  ): Promise<void> {
    const existing = this.readStoredOperations();
    const base: StoredOperationStatus =
      existing && existing.sessionId === sessionId
        ? existing
        : { sessionId, test: null, build: null };
    const next: StoredOperationStatus = {
      ...base,
      [operationType]: item,
    };
    await this.context.workspaceState.update(OPERATION_STATUS_KEY, next);
    this.state = {
      ...this.state,
      operations: {
        test: next.test,
        build: next.build,
        lastError: null,
      },
    };
  }

  private refreshEvidenceState(emit = true): void {
    const counts = this.queue.counts();
    const queueState = this.queue.getState();
    const validationByEvent = new Map(
      this.state.timeline.entries.map((entry) => [entry.event_id, entry.validation]),
    );
    const recent = this.readRecentActivity().map((item) => {
      const validation = validationByEvent.get(item.eventId);
      return {
        ...item,
        synced: !this.queue.isPending(item.eventId),
        validationStatus: validation?.status ?? item.validationStatus,
        validationIssue: validation?.issues[0]?.message ?? item.validationIssue,
      };
    });
    const evidence: EvidenceState = {
      ...this.state.evidence,
      pending: counts.pending,
      failed: counts.failed,
      synced: queueState.syncedCount,
      lastSyncAt: queueState.lastSyncAt,
      recent,
    };
    this.state = { ...this.state, evidence };
    if (emit) {
      this.emit();
    }
  }

  async initialize(): Promise<void> {
    await this.auth.initialize();
    this.state = {
      ...this.state,
      connection: this.auth.getConnectionState(),
    };
    await this.refreshRepository();
    await this.agentIntegrationManager.initialize();
    this.refreshAgentIntegrationState(false);

    if (vscode.workspace.workspaceFolders?.length) {
      this.watcher = vscode.workspace.createFileSystemWatcher("**/*");
      this.watcher.onDidChange((uri) => this.onFileSystemEvent(uri));
      this.watcher.onDidCreate((uri) => this.onFileSystemEvent(uri));
      this.watcher.onDidDelete((uri) => this.onFileSystemEvent(uri));
      this.disposables.push(this.watcher);
    }
    this.disposables.push(
      vscode.workspace.onDidChangeWorkspaceFolders(() => {
        void this.refreshRepository();
      }),
      vscode.workspace.onDidChangeConfiguration((event) => {
        if (event.affectsConfiguration("codePassport")) {
          this.handleConfigurationChange();
        }
      }),
    );
    this.registerTaskListeners();

    if (this.state.session && this.state.repo) {
      await this.tracker.establishBaseline(this.state.repo.root);
      await this.gitCollector.restore(
        this.state.repo.root,
        this.state.session.startCommitSha,
      );
    }
    const syncIntervalMs = Math.max(10, readConfig().syncIntervalSeconds) * 1000;
    this.timers.push(
      setInterval(() => {
        if (
          !this.disposed &&
          (this.state.session || this.hasPendingCompletion()) &&
          (this.queue.hasDue() || this.hasPendingCompletion()) &&
          this.state.connection.status === "connected"
        ) {
          void this.attemptSync(false, false);
        }
      }, syncIntervalMs),
      setInterval(() => {
        if (!this.disposed) {
          void this.refreshRepositoryQuiet();
        }
      }, 45_000),
      setInterval(() => {
        if (!this.disposed) {
          void this.pollAgentIntegrations();
        }
      }, 5_000),
    );
    this.logger.info(
      `Extension initialized (connection: ${this.state.connection.status}, session: ${
        this.state.session ? "active" : "none"
      })`,
    );
    this.emit();
    if (
      this.state.connection.status === "connected" &&
      (this.queue.counts().total > 0 || this.hasPendingCompletion())
    ) {
      void this.attemptSync(false, false);
    }
    if (this.state.connection.status === "connected") {
      await this.refreshTimeline();
    }
  }

  private handleConfigurationChange(): void {
    const config = readConfig();
    this.state = {
      ...this.state,
      excludedPatternCount: defaultExcludedPatternCount(config.excludedPaths),
      sourceContentCaptureEnabled: config.captureSourceContent,
      connection:
        this.state.connection.status === "connected"
          ? this.state.connection
          : { ...this.state.connection, baseUrl: config.apiBaseUrl },
    };
    this.emit();
  }

  private onFileSystemEvent(uri: vscode.Uri): void {
    if (!this.state.session) {
      return;
    }
    const repo = this.state.repo;
    if (repo) {
      const relativePath = relative(repo.root, uri.fsPath).replace(/\\/g, "/");
      if (!relativePath || relativePath.startsWith("..")) {
        return;
      }
      if (isExcluded(relativePath, readConfig().excludedPaths)) {
        return;
      }
    }
    this.scheduleCapture();
  }

  private scheduleCapture(): void {
    if (!this.state.session) {
      return;
    }
    if (this.debounceTimer) {
      clearTimeout(this.debounceTimer);
    }
    this.debounceTimer = setTimeout(() => {
      this.debounceTimer = undefined;
      void this.captureChanges();
    }, 700);
  }

  async refreshRepository(): Promise<RepoInfo | null> {
    const config = readConfig();
    const repo = await this.repoService.detectRepository(config.excludedPaths);
    this.state = {
      ...this.state,
      repo,
      excludedPatternCount: defaultExcludedPatternCount(config.excludedPaths),
      sourceContentCaptureEnabled: config.captureSourceContent,
    };
    this.emit();
    await this.agentIntegrationManager.setWorkspaceRoot(repo?.root ?? null);
    this.refreshAgentIntegrationState(false);
    return repo;
  }

  private async refreshRepositoryQuiet(): Promise<void> {
    try {
      const repo = await this.repoService.detectRepository(
        readConfig().excludedPaths,
      );
      const previousIdentifier = this.state.repo?.identifier;
      const previousHeadSha = this.state.repo?.headSha;
      this.state = { ...this.state, repo };
      this.emit();
      await this.agentIntegrationManager.setWorkspaceRoot(repo?.root ?? null);
      this.refreshAgentIntegrationState(false);
      if (
        this.state.session &&
        repo &&
        (repo.branch !== this.state.session.branch ||
          repo.identifier !== previousIdentifier ||
          (repo.headSha ?? null) !== (previousHeadSha ?? null))
      ) {
        await this.captureChanges();
      }
    } catch (error) {
      this.logger.warn("Repository refresh failed", error);
    }
  }

  private async handleAuthChange(): Promise<void> {
    this.state = {
      ...this.state,
      connection: this.auth.getConnectionState(),
    };
    this.emit();
    if (
      this.state.connection.status === "connected" &&
      (this.queue.counts().total > 0 || this.hasPendingCompletion())
    ) {
      await this.attemptSync(false, false);
    }
  }

  async connectWithTestCredentials(credentials: unknown): Promise<boolean> {
    if (
      !credentials ||
      typeof credentials !== "object" ||
      typeof (credentials as { baseUrl?: unknown }).baseUrl !== "string" ||
      typeof (credentials as { email?: unknown }).email !== "string" ||
      typeof (credentials as { password?: unknown }).password !== "string"
    ) {
      throw new Error("Disposable runtime-provided test credentials are required");
    }
    const test = credentials as { baseUrl: string; email: string; password: string };
    const connected = await this.auth.connectWithTestCredentials(test);
    if (connected) {
      await this.refreshRepository();
      await this.refreshTimeline();
    }
    return connected;
  }

  async connect(): Promise<void> {
    const connected = await this.auth.connect();
    if (connected) {
      const connection = this.auth.getConnectionState();
      await this.refreshRepository();
      await this.refreshTimeline();
      void vscode.window.showInformationMessage(
        `Code Passport: Connected as ${connection.username ?? connection.email ?? "account"}.`,
      );
    }
  }

  async disconnect(): Promise<void> {
    if (this.state.connection.status !== "connected") {
      void vscode.window.showInformationMessage(
        "Code Passport: Not connected.",
      );
      return;
    }
    if (this.state.session) {
      const choice = await vscode.window.showWarningMessage(
        "Disconnect from Code Passport? The active development session stays open on the server and local evidence sync pauses until you reconnect.",
        { modal: true },
        "Disconnect",
      );
      if (choice !== "Disconnect") {
        return;
      }
    }
    await this.auth.disconnect();
    void vscode.window.showInformationMessage(
      "Code Passport: Disconnected. The stored token was removed.",
    );
  }

  private buildEvent(
    eventType: EvidenceEventType,
    relativePath: string,
    session: ActiveSession,
    repo: RepoRef,
    extras: {
      previousRelativePath?: string;
      sha256?: string;
      branch?: string;
      commitSha?: string | null;
      parentSha?: string | null;
      details?: Record<string, unknown>;
      occurredAt?: string;
      repositoryIdentifier?: string;
    } = {},
  ): EvidenceEventPayload {
    const branch = extras.branch ?? repo.branch;
    const commitSha = extras.commitSha === undefined ? repo.headSha : extras.commitSha;
    const event: EvidenceEventPayload = {
      event_id: randomUUID(),
      session_id: session.id,
      repository_identifier: extras.repositoryIdentifier ?? session.repositoryIdentifier,
      event_type: eventType,
      relative_path: relativePath,
      occurred_at: extras.occurredAt ?? new Date().toISOString(),
      evidence_source: "vscode-extension",
    };
    if (extras.previousRelativePath) {
      event.previous_relative_path = extras.previousRelativePath;
    }
    if (extras.sha256) {
      event.content_sha256 = extras.sha256;
    }
    if (branch) {
      event.git_branch = branch;
    }
    if (commitSha) {
      event.commit_sha = commitSha;
    }
    if (extras.parentSha) {
      event.parent_sha = extras.parentSha;
    }
    if (extras.details) {
      event.details = extras.details;
    }
    return event;
  }

  private async recordLocalActivity(
    events: EvidenceEventPayload[],
  ): Promise<void> {
    const newItems: LocalActivityItem[] = events.map((event) => ({
      eventId: event.event_id,
      eventType: event.event_type,
      relativePath: this.describeLocalEventPath(event),
      timestamp: event.occurred_at,
      sha256: event.content_sha256,
      synced: false,
    }));
    const recent = [...newItems, ...this.readRecentActivity()].slice(
      0,
      MAX_RECENT_ITEMS,
    );
    await this.context.workspaceState.update(RECENT_ACTIVITY_KEY, recent);
    this.refreshEvidenceState(false);
  }

  private describeLocalEventPath(event: EvidenceEventPayload): string {
    if (event.event_type === "commit_created") {
      const paths = Array.isArray(event.details?.changed_paths)
        ? (event.details?.changed_paths as unknown[]).length
        : 0;
      return `commit ${event.commit_sha?.slice(0, 10) ?? "?"} · ${paths} path(s)`;
    }
    if (event.event_type === "test_run" || event.event_type === "build_run") {
      const label = String(event.details?.command_label ?? "command");
      const status = event.details?.exit_status;
      return `${event.event_type === "test_run" ? "test" : "build"}: ${label} (exit ${
        status === null || status === undefined ? "unknown" : status
      })`;
    }
    if (event.event_type === "repository_changed") {
      return `repository → ${String(
        event.details?.current_repository_identifier ?? event.repository_identifier,
      )}`;
    }
    return event.previous_relative_path
      ? `${event.previous_relative_path} → ${event.relative_path}`
      : event.relative_path;
  }

  private async saveActiveSession(session: ActiveSession | null): Promise<void> {
    await this.context.workspaceState.update(ACTIVE_SESSION_KEY, session ?? undefined);
  }

  async startSession(): Promise<void> {
    if (this.state.session) {
      void vscode.window.showInformationMessage(
        `Code Passport: A development session is already active for ${this.state.session.repositoryIdentifier}.`,
      );
      return;
    }
    const repo = await this.refreshRepository();
    if (!repo) {
      void vscode.window.showErrorMessage(
        "Code Passport: Open a folder inside a Git repository to start a development session.",
      );
      return;
    }
    const token = await this.auth.getValidToken();
    if (!token) {
      const action = await vscode.window.showWarningMessage(
        "Code Passport: Connect your account before starting a session.",
        "Connect",
      );
      if (action === "Connect") {
        await this.connect();
      }
      return;
    }
    const api = this.auth.createApiClient();
    try {
      const created = await api.createSession(token, {
        repository_identifier: repo.identifier,
        repository_name: repo.name,
        git_branch: repo.branch,
        start_commit_sha: repo.headSha ?? undefined,
      });
      const session: ActiveSession = {
        id: created.id,
        repositoryIdentifier: created.repository_identifier,
        repositoryName: created.repository_name ?? repo.name,
        branch: created.git_branch ?? repo.branch,
        startCommitSha: created.start_commit_sha,
        startedAt: created.started_at,
        eventCount: created.event_count,
        status: "active",
      };
      await this.activateSession(session, repo, true);
      void vscode.window.showInformationMessage(
        `Code Passport: Development session started for ${session.repositoryIdentifier} on ${session.branch}.`,
      );
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) {
        await this.auth.handleUnauthorized();
        void vscode.window.showErrorMessage(
          "Code Passport: Your session expired. Reconnect and try again.",
        );
        return;
      }
      if (error instanceof ApiError && error.status === 409) {
        await this.tryResumeExistingSession(api, token, repo);
        return;
      }
      this.logger.error("Could not start development session", error);
      void vscode.window.showErrorMessage(
        `Code Passport: Could not start the development session — ${errorMessage(error)}.`,
      );
    }
  }

  private async tryResumeExistingSession(
    api: ReturnType<AuthService["createApiClient"]>,
    token: string,
    repo: RepoInfo,
  ): Promise<void> {
    try {
      const active = await api.listSessions(token, { status: "active", limit: 50 });
      const existing = active.items.find(
        (item) => item.repository_identifier === repo.identifier,
      );
      if (!existing) {
        void vscode.window.showErrorMessage(
          "Code Passport: An active session already exists for this repository on the server. Stop it to start a new one.",
        );
        return;
      }
      const choice = await vscode.window.showWarningMessage(
        `An active Code Passport session already exists for ${repo.identifier}. Resume tracking it in this window?`,
        { modal: true },
        "Resume",
      );
      if (choice !== "Resume") {
        return;
      }
      const session: ActiveSession = {
        id: existing.id,
        repositoryIdentifier: existing.repository_identifier,
        repositoryName: existing.repository_name ?? repo.name,
        branch: existing.git_branch ?? repo.branch,
        startCommitSha: existing.start_commit_sha,
        startedAt: existing.started_at,
        eventCount: existing.event_count,
        status: "active",
      };
      await this.activateSession(session, repo, false);
      void vscode.window.showInformationMessage(
        `Code Passport: Resumed development session ${session.id.slice(0, 8)} for ${session.repositoryIdentifier}.`,
      );
    } catch (error) {
      this.logger.error("Could not resume existing session", error);
      void vscode.window.showErrorMessage(
        `Code Passport: Could not resume the existing session — ${errorMessage(error)}.`,
      );
    }
  }

  private async activateSession(
    session: ActiveSession,
    repo: RepoInfo,
    emitStartEvent: boolean,
  ): Promise<void> {
    await this.tracker.establishBaseline(repo.root);
    let working = session;
    if (emitStartEvent) {
      await this.resetSessionLocalEvidence();
      const startEvent = this.buildEvent(
        "session_started",
        ".",
        session,
        { identifier: repo.identifier, branch: session.branch, headSha: repo.headSha },
        {
          repositoryIdentifier: repo.identifier,
          branch: session.branch,
          commitSha: session.startCommitSha ?? repo.headSha,
        },
      );
      await this.gitCollector.reset(session.startCommitSha ?? repo.headSha);
      await this.queue.enqueue([startEvent]);
      await this.recordLocalActivity([startEvent]);
      working = { ...session, eventCount: session.eventCount + 1 };
    } else {
      await this.gitCollector.restore(repo.root, session.startCommitSha);
    }
    await this.saveActiveSession(working);
    this.state = { ...this.state, session: working, repo };
    this.refreshEvidenceState();
    if (this.state.connection.status === "connected") {
      await this.attemptSync(false, false);
      await this.refreshTimeline();
    }
  }

  async captureChanges(): Promise<void> {
    if (!this.state.session) {
      return;
    }
    if (this.capturing) {
      this.captureQueued = true;
      return;
    }
    this.capturing = true;
    try {
      const session = this.state.session;
      const config = readConfig();
      let repo = this.state.repo;
      if (!repo) {
        repo = await this.repoService.detectRepository(config.excludedPaths);
      }
      if (!repo) {
        return;
      }
      const { branch, headSha } = await this.repoService.getBranchAndHead(
        repo.root,
      );
      const repoRef: RepoRef = {
        identifier: repo.identifier,
        branch,
        headSha,
      };
      if (repo.identifier !== session.repositoryIdentifier) {
        await this.recordRepositoryChange(session, repo, repoRef);
        return;
      }
      const events: EvidenceEventPayload[] = [];
      let workingSession = session;
      if (branch !== session.branch) {
        const branchEvent = this.buildEvent(
          "branch_changed",
          ".",
          session,
          repoRef,
          { branch, commitSha: headSha },
        );
        events.push(branchEvent);
        workingSession = { ...session, branch };
        this.logger.info(`Branch changed to ${branch} during active session`);
      }
      const commitResult = await this.gitCollector.collectNewCommits(repo.root);
      const commitEvents: EvidenceEventPayload[] = [];
      for (const commit of commitResult.commits) {
        commitEvents.push(
          this.buildEvent("commit_created", ".", workingSession, repoRef, {
            branch,
            commitSha: commit.sha,
            parentSha: commit.parentSha,
            details: toCommitEventDetails(commit),
            occurredAt: commit.timestamp,
            repositoryIdentifier: repo.identifier,
          }),
        );
      }
      events.push(...commitEvents);
      if (commitEvents.length > 0) {
        const localCommits: LocalCommitItem[] = commitResult.commits.map(
          (commit) => ({
            sha: commit.sha,
            parentSha: commit.parentSha,
            branch,
            timestamp: commit.timestamp,
            filesChanged: commit.stats.filesChanged,
            insertions: commit.stats.insertions,
            deletions: commit.stats.deletions,
            changedPaths: commit.changedPaths.length,
            isMerge: commit.isMerge,
          }),
        );
        const allCommits = [...localCommits, ...this.readStoredCommits()].slice(
          0,
          MAX_SESSION_COMMITS,
        );
        await this.context.workspaceState.update(SESSION_COMMITS_KEY, allCommits);
        this.state = {
          ...this.state,
          gitEvidence: {
            commits: allCommits,
            lastError: commitResult.error,
          },
        };
      } else if (commitResult.error !== this.state.gitEvidence.lastError) {
        this.state = {
          ...this.state,
          gitEvidence: {
            ...this.state.gitEvidence,
            lastError: commitResult.error,
          },
        };
      }
      const changes = await this.tracker.collectChanges(repo.root);
      for (const change of changes) {
        if (isExcluded(change.relativePath, config.excludedPaths)) {
          continue;
        }
        if (
          change.previousRelativePath &&
          isExcluded(change.previousRelativePath, config.excludedPaths)
        ) {
          continue;
        }
        events.push(
          this.buildEvent(change.eventType, change.relativePath, workingSession, repoRef, {
            previousRelativePath: change.previousRelativePath,
            sha256: change.sha256,
            branch,
            commitSha: headSha,
          }),
        );
      }
      const repoInfo: RepoInfo = {
        ...repo,
        branch,
        headSha,
      };
      if (events.length === 0) {
        const sessionChanged = workingSession !== session;
        this.state = { ...this.state, repo: repoInfo, session: workingSession };
        if (sessionChanged) {
          await this.saveActiveSession(workingSession);
        }
        this.emit();
        return;
      }
      const accepted = await this.queue.enqueue(events);
      workingSession = {
        ...workingSession,
        eventCount: workingSession.eventCount + accepted,
      };
      await this.recordLocalActivity(events);
      await this.saveActiveSession(workingSession);
      this.state = { ...this.state, session: workingSession, repo: repoInfo };
      this.refreshEvidenceState();
      this.logger.info(
        `Recorded ${accepted} evidence event(s) for session ${workingSession.id.slice(0, 8)}`,
      );
      await this.enqueueAttributionRevisions(
        repo.root,
        changes,
        workingSession,
        repoRef,
      );
      if (this.state.connection.status === "connected") {
        await this.attemptSync(false, false);
      }
    } catch (error) {
      this.logger.warn("Could not capture file activity", error);
      this.state = {
        ...this.state,
        gitEvidence: {
          ...this.state.gitEvidence,
          lastError: `Could not collect git evidence: ${errorMessage(error)}`,
        },
      };
      this.emit();
    } finally {
      this.capturing = false;
      if (this.captureQueued) {
        this.captureQueued = false;
        this.scheduleCapture();
      }
    }
  }

  private async recordRepositoryChange(
    session: ActiveSession,
    repo: RepoInfo,
    repoRef: RepoRef,
  ): Promise<void> {
    const recordedFor = this.context.workspaceState.get<string | undefined>(
      REPOSITORY_CHANGE_KEY,
      undefined,
    );
    if (recordedFor === session.id) {
      return;
    }
    const event = this.buildEvent("repository_changed", ".", session, repoRef, {
      branch: repoRef.branch,
      commitSha: repoRef.headSha,
      repositoryIdentifier: repo.identifier,
      details: {
        previous_repository_identifier: session.repositoryIdentifier,
        current_repository_identifier: repo.identifier,
      },
    });
    await this.queue.enqueue([event]);
    await this.recordLocalActivity([event]);
    await this.context.workspaceState.update(REPOSITORY_CHANGE_KEY, session.id);
    const message = `Workspace repository changed to ${repo.identifier} during this session. Recorded repository_changed evidence and paused file/commit capture for ${session.repositoryIdentifier}. Stop the session or return to the original repository.`;
    this.logger.warn(message);
    this.state = {
      ...this.state,
      gitEvidence: { ...this.state.gitEvidence, lastError: message },
    };
    this.refreshEvidenceState();
    void vscode.window.showWarningMessage(`Code Passport: ${message}`);
    if (this.state.connection.status === "connected") {
      void this.attemptSync(false, false);
    }
  }

  async stopSession(): Promise<void> {
    const initialSession = this.state.session;
    if (!initialSession) {
      void vscode.window.showInformationMessage(
        "Code Passport: No active development session to stop.",
      );
      return;
    }
    const config = readConfig();
    await this.captureChanges();
    const session = this.state.session ?? initialSession;
    let repo = this.state.repo;
    try {
      const detected = await this.repoService.detectRepository(config.excludedPaths);
      if (detected) {
        repo = detected;
      }
    } catch (error) {
      this.logger.warn("Could not refresh repository while stopping session", error);
    }
    let branch = session.branch;
    let endCommitSha = session.startCommitSha ?? undefined;
    if (repo) {
      const fresh = await this.repoService.getBranchAndHead(repo.root);
      branch = fresh.branch;
      endCommitSha = fresh.headSha ?? endCommitSha;
    }
    const repoRef: RepoRef = repo
      ? { identifier: repo.identifier, branch, headSha: endCommitSha ?? null }
      : {
          identifier: session.repositoryIdentifier,
          branch,
          headSha: endCommitSha ?? null,
        };
    const endedAt = new Date().toISOString();
    const stopEvent = this.buildEvent(
      "session_stopped",
      ".",
      { ...session, branch },
      repoRef,
      { branch, commitSha: endCommitSha ?? null, occurredAt: endedAt },
    );
    await this.queue.enqueue([stopEvent]);
    await this.recordLocalActivity([stopEvent]);
    const finalSession = { ...session, branch, eventCount: session.eventCount + 1 };
    await this.saveActiveSession(finalSession);

    const token = await this.auth.getValidToken();
    let completionRecorded = false;
    let completionFailure = "Not connected to Code Passport";
    let permanentFailure = false;
    if (token) {
      try {
        const api = this.auth.createApiClient();
        // Flush queued evidence before completing: completed sessions reject evidence.
        await this.attemptSync(false, false, true);
        if (this.queue.counts().total > 0) {
          throw new Error(
            "Pending evidence could not be synced; session completion will retry after evidence sync",
          );
        }
        await api.completeSession(token, session.id, {
          end_commit_sha: endCommitSha,
          ended_at: endedAt,
        });
        completionRecorded = true;
      } catch (error) {
        completionFailure = errorMessage(error);
        if (error instanceof ApiError && error.status === 401) {
          await this.auth.handleUnauthorized();
        }
        if (error instanceof ApiError && error.status === 404) {
          permanentFailure = true;
        }
        this.logger.warn("Session completion will be retried", error);
      }
    }
    if (!completionRecorded && !permanentFailure) {
      const pending: PendingCompletion = {
        sessionId: session.id,
        endCommitSha,
        endedAt,
      };
      await this.context.workspaceState.update(PENDING_COMPLETION_KEY, pending);
    }
    await this.saveActiveSession(null);
    this.tracker.reset();
    this.state = {
      ...this.state,
      session: null,
      repo: repo ?? this.state.repo,
    };
    this.refreshEvidenceState();
    if (this.state.connection.status === "connected") {
      await this.refreshTimeline();
    }
    if (completionRecorded) {
      this.logger.info(`Development session ${session.id.slice(0, 8)} stopped`);
      if (this.state.connection.status === "connected") {
        await this.attemptSync(false, false);
      }
      void vscode.window.showInformationMessage(
        `Code Passport: Development session stopped for ${session.repositoryIdentifier}.`,
      );
    } else if (permanentFailure) {
      void vscode.window.showWarningMessage(
        `Code Passport: Session stopped locally, but the server no longer has a record of it (${completionFailure}).`,
      );
    } else {
      void vscode.window.showWarningMessage(
        `Code Passport: Session stopped locally. Server completion is pending (${completionFailure}) and will retry on the next sync.`,
      );
    }
  }

  private hasPendingCompletion(): boolean {
    return Boolean(
      this.context.workspaceState.get<PendingCompletion | undefined>(
        PENDING_COMPLETION_KEY,
      ),
    );
  }

  private async tryCompletePending(api: ReturnType<AuthService["createApiClient"]>, token: string): Promise<void> {
    const pending = this.context.workspaceState.get<PendingCompletion | undefined>(
      PENDING_COMPLETION_KEY,
    );
    if (!pending) {
      return;
    }
    try {
      await api.completeSession(token, pending.sessionId, {
        end_commit_sha: pending.endCommitSha,
        ended_at: pending.endedAt,
      });
      await this.context.workspaceState.update(PENDING_COMPLETION_KEY, undefined);
      this.logger.info(
        `Pending completion recorded for session ${pending.sessionId.slice(0, 8)}`,
      );
    } catch (error) {
      if (error instanceof ApiError && error.status === 404) {
        await this.context.workspaceState.update(PENDING_COMPLETION_KEY, undefined);
        this.logger.warn(
          `Pending session ${pending.sessionId.slice(0, 8)} no longer exists on the server`,
        );
        return;
      }
      if (error instanceof ApiError && error.status === 401) {
        await this.auth.handleUnauthorized();
      }
      throw error;
    }
  }

  async syncEvidence(manual = true): Promise<void> {
    await this.attemptSync(manual, manual);
  }

  private async attemptSync(
    manual: boolean,
    showErrors: boolean,
    force = false,
  ): Promise<void> {
    if (this.busySyncing) {
      return;
    }
    const token = await this.auth.getValidToken();
    if (!token) {
      this.state = {
        ...this.state,
        evidence: {
          ...this.state.evidence,
          syncState: "error",
          lastError: "Connect to Code Passport to sync evidence",
        },
      };
      this.emit();
      if (manual) {
        void vscode.window.showWarningMessage(
          "Code Passport: Connect to your account to sync evidence.",
        );
      }
      return;
    }
    this.busySyncing = true;
    this.state = {
      ...this.state,
      evidence: {
        ...this.state.evidence,
        syncState: "syncing",
        lastError: null,
      },
    };
    this.emit();
    const api = this.auth.createApiClient();
    const sender: EvidenceBatchSender = async (events) => {
      const currentToken = await this.auth.getValidToken();
      if (!currentToken) {
        throw new Error("Not connected to Code Passport");
      }
      const groups = new Map<string, EvidenceEventPayload[]>();
      for (const event of events) {
        const group = groups.get(event.session_id) ?? [];
        group.push(event);
        groups.set(event.session_id, group);
      }
      let accepted = 0;
      let duplicates = 0;
      let totalEvents = 0;
      try {
        for (const [sessionId, group] of groups) {
          const result = await api.submitEvidence(
            currentToken,
            sessionId,
            group,
          );
          accepted += result.accepted;
          duplicates += result.duplicates;
          totalEvents = result.total_events;
        }
      } catch (error) {
        if (error instanceof ApiError && error.status === 401) {
          await this.auth.handleUnauthorized();
        }
        throw error;
      }
      return { accepted, duplicates, total_events: totalEvents };
    };

    try {
      const result = await this.queue.sync(sender, {
        ignoreBackoff: manual || force,
      });
      if (result.ok) {
        await this.tryCompletePending(api, token);
      }
      this.refreshEvidenceState(false);
      if (result.ok && this.state.session) {
        void this.refreshTimeline();
      }
      if (result.ok) {
        this.state = {
          ...this.state,
          evidence: {
            ...this.state.evidence,
            syncState: "idle",
            lastError: null,
          },
        };
        this.emit();
        if (result.pending === 0) {
          // Evidence is confirmed persisted: attribution revisions that
          // depend on it may now be submitted.
          await this.flushAttributionQueue();
        }
        if (manual) {
          void vscode.window.showInformationMessage(
            result.syncedEvents > 0
              ? `Code Passport: Synced ${result.syncedEvents} evidence event(s).`
              : "Code Passport: No pending evidence to sync.",
          );
        }
      } else {
        this.state = {
          ...this.state,
          evidence: {
            ...this.state.evidence,
            syncState: "error",
            lastError: result.error ?? "Evidence sync failed",
          },
        };
        this.emit();
        if (showErrors || manual) {
          void vscode.window.showWarningMessage(
            `Code Passport: Evidence sync failed — ${result.error ?? "unknown error"}. Queued evidence will retry.`,
          );
        }
      }
    } catch (error) {
      this.logger.error("Evidence sync failed", error);
      this.state = {
        ...this.state,
        evidence: {
          ...this.state.evidence,
          syncState: "error",
          lastError: errorMessage(error),
        },
      };
      this.emit();
      if (manual) {
        void vscode.window.showWarningMessage(
          `Code Passport: Evidence sync failed — ${errorMessage(error)}.`,
        );
      }
    } finally {
      this.busySyncing = false;
    }
  }

  async recordTestRun(): Promise<void> {
    await this.runOperation("test");
  }

  async recordBuildRun(): Promise<void> {
    await this.runOperation("build");
  }

  private async runOperation(operationType: OperationType): Promise<void> {
    const session = this.state.session;
    if (!session) {
      void vscode.window.showWarningMessage(
        "Code Passport: Start a development session before recording test or build evidence.",
      );
      return;
    }
    const repo =
      this.state.repo ??
      (await this.repoService.detectRepository(readConfig().excludedPaths));
    if (!repo) {
      this.state = {
        ...this.state,
        operations: {
          ...this.state.operations,
          lastError: "No Git repository detected; repository and commit SHA are required.",
        },
      };
      this.emit();
      void vscode.window.showWarningMessage(
        "Code Passport: A Git repository is required to record test/build evidence.",
      );
      return;
    }
    const config = readConfig();
    const configured =
      operationType === "test" ? config.testCommand : config.buildCommand;
    let command = configured.trim();
    if (!command) {
      command =
        (await vscode.window.showInputBox({
          title: `Code Passport: Record ${operationType} evidence`,
          prompt: `Command to run for ${operationType} evidence. Only a sanitized label and the exit status are recorded; arguments, terminal output, and secrets are never uploaded.`,
          ignoreFocusOut: true,
        })) ?? "";
    }
    if (!command.trim()) {
      return;
    }
    command = command.trim();
    const { branch, headSha } = await this.repoService.getBranchAndHead(repo.root);
    const commitSha = headSha ?? session.startCommitSha;
    if (!commitSha) {
      void vscode.window.showWarningMessage(
        "Code Passport: Commit SHA unavailable; cannot record test/build evidence without a repository commit reference.",
      );
      return;
    }
    const label = sanitizeCommandLabel(command);
    const startedAt = new Date();
    let result;
    try {
      result = await executeOperation(this.commandRunner, command, repo.root);
    } catch (error) {
      this.logger.warn("Test/build command could not be started", error);
      result = {
        outcome: { exitStatus: null, success: false },
        timedOut: false,
        error: errorMessage(error),
      };
    }
    const completedAt = new Date();
    const details = buildOperationDetails({
      operationType,
      commandLabel: label,
      startedAt,
      completedAt,
      exitStatus: result.outcome.exitStatus,
      source: "manual-command",
    });
    const event = this.buildEvent(
      operationType === "test" ? "test_run" : "build_run",
      ".",
      session,
      { identifier: repo.identifier, branch, headSha: commitSha },
      {
        branch,
        commitSha,
        details: { ...details },
        occurredAt: completedAt.toISOString(),
        repositoryIdentifier: repo.identifier,
      },
    );
    await this.queue.enqueue([event]);
    await this.recordLocalActivity([event]);
    const item: OperationStatusItem = {
      operationType,
      commandLabel: label,
      timestamp: completedAt.toISOString(),
      exitStatus: result.outcome.exitStatus,
      success: result.outcome.success,
      source: "manual-command",
      commitSha,
    };
    await this.saveOperationStatus(session.id, operationType, item);
    const workingSession = { ...session, eventCount: session.eventCount + 1 };
    await this.saveActiveSession(workingSession);
    this.state = { ...this.state, session: workingSession };
    this.refreshEvidenceState();
    const outcomeText = this.describeOperationOutcome(item, result.error);
    const kindLabel = operationType === "test" ? "Test" : "Build";
    const message = `Code Passport: ${kindLabel} run (${label}) ${outcomeText}.`;
    if (result.error || !item.success) {
      void vscode.window.showWarningMessage(message);
    } else {
      void vscode.window.showInformationMessage(message);
    }
    if (this.state.connection.status === "connected") {
      await this.attemptSync(false, false);
    }
  }

  private describeOperationOutcome(
    item: OperationStatusItem,
    error?: string | null,
  ): string {
    if (error === "timeout") {
      return "timed out (outcome unknown)";
    }
    if (error) {
      return `could not be executed: ${error}`;
    }
    if (item.success && item.exitStatus === 0) {
      return "passed (exit 0)";
    }
    if (item.exitStatus !== null) {
      return `exited with status ${item.exitStatus}`;
    }
    return "completed with unknown exit status";
  }

  private registerTaskListeners(): void {
    if (!vscode.tasks?.onDidStartTask || !vscode.tasks?.onDidEndTaskProcess) {
      return;
    }
    this.disposables.push(
      vscode.tasks.onDidStartTask((event) => {
        if (!this.state.session) {
          return;
        }
        const taskName = event.execution.task.name ?? "";
        const operation = classifyOperation(taskName);
        if (!operation) {
          return;
        }
        this.pendingTaskStarts.set(event.execution as unknown as object, {
          operation,
          label: sanitizeTaskLabel(taskName),
          startedAt: new Date(),
        });
      }),
      vscode.tasks.onDidEndTaskProcess((event) => {
        const key = event.execution as unknown as object;
        const tracked = this.pendingTaskStarts.get(key);
        if (!tracked) {
          return;
        }
        this.pendingTaskStarts.delete(key);
        void this.recordTaskOperation(tracked, event.exitCode);
      }),
    );
  }

  private async recordTaskOperation(
    tracked: PendingTaskStart,
    exitCode: number | undefined,
  ): Promise<void> {
    const session = this.state.session;
    if (!session) {
      return;
    }
    try {
      const repo =
        this.state.repo ??
        (await this.repoService.detectRepository(readConfig().excludedPaths));
      if (!repo) {
        return;
      }
      const { branch, headSha } = await this.repoService.getBranchAndHead(
        repo.root,
      );
      const commitSha = headSha ?? session.startCommitSha;
      if (!commitSha) {
        return;
      }
      const completedAt = new Date();
      const exitStatus = typeof exitCode === "number" ? exitCode : null;
      const details = buildOperationDetails({
        operationType: tracked.operation,
        commandLabel: tracked.label,
        startedAt: tracked.startedAt,
        completedAt,
        exitStatus,
        source: "vscode-task",
      });
      const event = this.buildEvent(
        tracked.operation === "test" ? "test_run" : "build_run",
        ".",
        session,
        { identifier: repo.identifier, branch, headSha: commitSha },
        {
          branch,
          commitSha,
          details: { ...details },
          occurredAt: completedAt.toISOString(),
          repositoryIdentifier: repo.identifier,
        },
      );
      await this.queue.enqueue([event]);
      await this.recordLocalActivity([event]);
      const item: OperationStatusItem = {
        operationType: tracked.operation,
        commandLabel: tracked.label,
        timestamp: completedAt.toISOString(),
        exitStatus,
        success: exitStatus === 0,
        source: "vscode-task",
        commitSha,
      };
      await this.saveOperationStatus(session.id, tracked.operation, item);
      const workingSession = { ...session, eventCount: session.eventCount + 1 };
      await this.saveActiveSession(workingSession);
      this.state = { ...this.state, session: workingSession };
      this.refreshEvidenceState();
      this.logger.info(
        `${tracked.operation} task "${tracked.label}" ended with exit status ${
          exitStatus === null ? "unknown" : exitStatus
        }`,
      );
      if (this.state.connection.status === "connected") {
        void this.attemptSync(false, false);
      }
    } catch (error) {
      this.logger.warn("Could not record task execution evidence", error);
      this.state = {
        ...this.state,
        operations: {
          ...this.state.operations,
          lastError: `Could not record task evidence: ${errorMessage(error)}`,
        },
      };
      this.emit();
    }
  }

  private runCommandDiscardingOutput(
    command: string,
    cwd: string,
    timeoutMs: number,
  ): Promise<{ exitCode: number | null; error?: string }> {
    return new Promise((resolve) => {
      let settled = false;
      let timedOut = false;
      let child;
      const finish = (result: { exitCode: number | null; error?: string }) => {
        if (settled) {
          return;
        }
        settled = true;
        clearTimeout(timeout);
        resolve(result);
      };
      try {
        // stdio: "ignore" guarantees terminal output is never captured or stored.
        child = spawn(command, {
          cwd,
          shell: true,
          stdio: "ignore",
          windowsHide: true,
        });
      } catch (error) {
        resolve({ exitCode: null, error: errorMessage(error) });
        return;
      }
      const timeout = setTimeout(() => {
        timedOut = true;
        try {
          child.kill("SIGTERM");
        } catch {
          // Process may already have exited.
        }
        setTimeout(() => {
          try {
            child.kill("SIGKILL");
          } catch {
            // Process may already have exited.
          }
        }, 5000);
      }, timeoutMs);
      child.on("error", (error) => {
        finish({ exitCode: null, error: error.message });
      });
      child.on("close", (code) => {
        finish({
          exitCode: typeof code === "number" ? code : null,
          error: timedOut ? "timeout" : undefined,
        });
      });
    });
  }

  async refreshTimeline(): Promise<void> {
    const token = await this.auth.getValidToken();
    if (!token) {
      this.state = {
        ...this.state,
        timeline: {
          ...this.state.timeline,
          loading: false,
          error:
            this.state.connection.status === "connected"
              ? null
              : "Connect to Code Passport to load the server evidence timeline.",
        },
      };
      this.emit();
      return;
    }
    const api = this.auth.createApiClient();
    this.state = {
      ...this.state,
      timeline: { ...this.state.timeline, loading: true, error: null },
    };
    this.emit();
    try {
      let sessionId = this.state.session?.id;
      if (!sessionId) {
        const sessions = await api.listSessions(token, { limit: 1 });
        sessionId = sessions.items[0]?.id;
      }
      if (!sessionId) {
        this.state = {
          ...this.state,
          timeline: { ...emptyTimeline(), fetchedAt: new Date().toISOString() },
        };
        this.emit();
        this.refreshEvidenceState();
        return;
      }
      const timeline: SessionTimeline = await api.getSessionTimeline(
        token,
        sessionId,
        { limit: 200 },
      );
      this.state = {
        ...this.state,
        timeline: {
          loading: false,
          error: null,
          fetchedAt: new Date().toISOString(),
          sessionId,
          entries: timeline.entries,
          commits: timeline.commits,
          operations: timeline.operations,
          validation: timeline.validation,
          integrity: timeline.integrity,
          fileSummary: timeline.file_activity_summary,
          linkedArtifacts: timeline.linked_artifacts,
        },
      };
      this.refreshEvidenceState(false);
      this.emit();
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) {
        await this.auth.handleUnauthorized();
      }
      this.state = {
        ...this.state,
        timeline: {
          ...this.state.timeline,
          loading: false,
          error: `Could not load evidence timeline: ${errorMessage(error)}`,
        },
      };
      this.emit();
    }
  }

  async fetchLatestActivity(): Promise<SessionActivity | null> {
    const token = await this.auth.getValidToken();
    if (!token) {
      return null;
    }
    const api = this.auth.createApiClient();
    try {
      let sessionId = this.state.session?.id;
      if (!sessionId) {
        const sessions = await api.listSessions(token, { limit: 1 });
        sessionId = sessions.items[0]?.id;
      }
      if (!sessionId) {
        return null;
      }
      return await api.getSessionActivity(token, sessionId, { limit: 100 });
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) {
        await this.auth.handleUnauthorized();
      }
      throw error;
    }
  }

  async pauseSession(): Promise<void> {
    const session = this.state.session;
    if (!session) {
      void vscode.window.showInformationMessage(
        "Code Passport: No active development session to pause.",
      );
      return;
    }
    const token = await this.auth.getValidToken();
    if (!token) {
      void vscode.window.showWarningMessage(
        "Code Passport: Connect to your account before pausing the session.",
      );
      return;
    }
    const repo = this.state.repo;
    const repoRef: RepoRef = repo
      ? {
          identifier: repo.identifier,
          branch: repo.branch,
          headSha: repo.headSha ?? null,
        }
      : {
          identifier: session.repositoryIdentifier,
          branch: session.branch,
          headSha: null,
        };
    try {
      await this.attemptSync(false, false, true);
      const pauseEvent = this.buildEvent(
        "session_paused",
        "session",
        session,
        repoRef,
      );
      await this.queue.enqueue([pauseEvent]);
      await this.recordLocalActivity([pauseEvent]);
      await this.auth.createApiClient().pauseSession(token, session.id);
      await this.context.workspaceState.update(PAUSED_SESSION_KEY, session);
      await this.saveActiveSession(null);
      this.tracker.reset();
      this.state = { ...this.state, session: null };
      this.refreshEvidenceState();
      void vscode.window.showInformationMessage(
        `Code Passport: Development session paused for ${session.repositoryIdentifier}. Use "Code Passport: Resume Development Session" to continue.`,
      );
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) {
        await this.auth.handleUnauthorized();
      }
      this.logger.error("Could not pause development session", error);
      void vscode.window.showErrorMessage(
        `Code Passport: Could not pause the session — ${errorMessage(error)}.`,
      );
    }
  }

  async resumeSession(): Promise<void> {
    const token = await this.auth.getValidToken();
    if (!token) {
      void vscode.window.showWarningMessage(
        "Code Passport: Connect to resume a paused session.",
      );
      return;
    }
    const repo = await this.refreshRepository();
    if (!repo) {
      void vscode.window.showErrorMessage(
        "Code Passport: Open a folder inside a Git repository to resume a session.",
      );
      return;
    }
    const api = this.auth.createApiClient();
    try {
      const sessions = await api.listSessions(token, { limit: 50 });
      const paused =
        sessions.items.find(
          (item) =>
            item.status === "paused" &&
            item.repository_identifier === repo.identifier,
        ) ?? sessions.items.find((item) => item.status === "paused");
      if (!paused) {
        void vscode.window.showInformationMessage(
          "Code Passport: No paused development session is available to resume.",
        );
        return;
      }
      await api.resumeSession(token, paused.id);
      const session: ActiveSession = {
        id: paused.id,
        repositoryIdentifier: paused.repository_identifier,
        repositoryName: paused.repository_name ?? repo.name,
        branch: paused.git_branch ?? repo.branch,
        startCommitSha: paused.start_commit_sha,
        startedAt: paused.started_at,
        eventCount: paused.event_count,
        status: "active",
      };
      await this.activateSession(session, repo, false);
      await this.context.workspaceState.update(PAUSED_SESSION_KEY, undefined);
      void vscode.window.showInformationMessage(
        `Code Passport: Development session resumed for ${session.repositoryIdentifier}.`,
      );
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) {
        await this.auth.handleUnauthorized();
      }
      this.logger.error("Could not resume development session", error);
      void vscode.window.showErrorMessage(
        `Code Passport: Could not resume the session — ${errorMessage(error)}.`,
      );
    }
  }

  /**
   * Submits hash-only attribution revisions for file changes. Attribution is
   * evidence-backed: the backend maps it from recorded session evidence, so
   * this runs after evidence sync. Failures are logged, never guessed around.
   */
  /** Account whose attribution work may be submitted right now. */
  private attributionAccountKey(): string | null {
    const connection = this.auth.getConnectionState();
    if (connection.status !== "connected") {
      return null;
    }
    return connection.email ?? connection.username ?? null;
  }

  /** Submits one queued attribution revision bound to its account. */
  private async submitAttributionPayload(
    payload: Parameters<AttributionQueue["enqueue"]>[0],
    expectedAccountKey: string,
  ): Promise<AttributionSubmitOutcome> {
    return submitAttributionForAccount(payload, expectedAccountKey, {
      getAccountKey: () => this.attributionAccountKey(),
      getValidToken: () => this.auth.getValidToken(),
      createApiClient: () => this.auth.createApiClient(),
      handleUnauthorized: () => this.auth.handleUnauthorized(),
    });
  }

  /**
   * Queues hash-only attribution revisions for file changes. They are
   * submitted only after the evidence they depend on has synced (see
   * attemptSync), scoped to the account that recorded them.
   */
  private async enqueueAttributionRevisions(
    root: string,
    changes: ReadonlyArray<{
      eventType: string;
      relativePath: string;
      previousRelativePath?: string;
      sha256?: string;
    }>,
    session: ActiveSession,
    repoRef: RepoRef,
  ): Promise<void> {
    const account = this.attributionAccountKey();
    if (!account) {
      return;
    }
    let capacityReported = false;
    for (const change of changes) {
      const changeKind = attributionChangeKind(change.eventType);
      let content: string | null = null;
      if (changeKind !== "deleted") {
        const candidate = resolvePath(root, change.relativePath);
        const rel = relative(resolvePath(root), candidate);
        if (!rel || rel.startsWith("..") || isAbsolute(rel)) {
          continue;
        }
        try {
          content = await this.readBoundedText(candidate);
          if (content === null) {
            this.logger.warn(
              `Skipping attribution snapshot for ${change.relativePath}: file exceeds hash size limit`,
            );
            continue;
          }
        } catch (error) {
          this.logger.warn(
            `Could not read ${change.relativePath} for attribution`,
            error,
          );
          continue;
        }
      }
      const payload = buildAttributionRevision({
        repositoryIdentifier: session.repositoryIdentifier,
        relativePath: change.relativePath,
        content,
        sessionId: session.id,
        commitSha: repoRef.headSha,
        gitBranch: repoRef.branch,
        previousRelativePath: change.previousRelativePath,
        changeKind,
      });
      const enqueueResult = await this.attributionQueue.enqueue(payload, account);
      if (!enqueueResult.queued && !capacityReported) {
        capacityReported = true;
        const message = `Code Passport: Attribution queue is full for the active account (${enqueueResult.accountPending}/${enqueueResult.accountCapacity}). New attribution snapshots were not queued; pending evidence was preserved.`;
        this.logger.warn(message);
        void vscode.window.showWarningMessage(message);
      }
    }
  }

  /**
   * Flushes queued attribution revisions for the active account. Called after
   * evidence sync succeeds so no revision is finalized against missing
   * evidence; other accounts' entries are never submitted here.
   */
  private async flushAttributionQueue(): Promise<void> {
    const account = this.attributionAccountKey();
    if (!account) {
      return;
    }
    this.attributionQueue.setAccount(account);
    const result = await this.attributionQueue.flush();
    if (result.submitted > 0 || result.dropped > 0 || result.deferred > 0) {
      this.logger.info(
        `Attribution queue: ${result.submitted} submitted, ${result.remaining} pending, ${result.deferred} deferred, ${result.dropped} dropped`,
      );
    }
  }

  /**
   * Reads a small file from one open handle, returning null when it exceeds
   * the hash size limit. One handle avoids any check-then-read race.
   */
  private async readBoundedText(candidate: string): Promise<string | null> {
    const handle = await open(candidate, "r");
    try {
      const buffer = Buffer.alloc(MAX_HASH_BYTES + 1);
      const { bytesRead } = await handle.read(buffer, 0, buffer.length, 0);
      if (bytesRead > MAX_HASH_BYTES) {
        return null;
      }
      return buffer.subarray(0, bytesRead).toString("utf8");
    } finally {
      await handle.close();
    }
  }

  /** Reads the current content of confirmed agent paths for line-level scope. */
  private async readConfirmedFiles(
    root: string,
    paths: readonly string[],
  ): Promise<Array<{ path: string; content: string }>> {
    const files: Array<{ path: string; content: string }> = [];
    for (const path of paths) {
      const candidate = resolvePath(root, path);
      const rel = relative(resolvePath(root), candidate);
      if (!rel || rel.startsWith("..") || isAbsolute(rel)) {
        continue;
      }
      try {
        const content = await this.readBoundedText(candidate);
        if (content !== null) {
          files.push({ path, content });
        }
      } catch {
        // A path that does not exist locally simply has no line-level scope.
      }
    }
    return files;
  }

  /**
   * Developer-confirmed authorship for specific lines (human or AI agent).
   * Records an authorship_confirmed evidence event; only the confirmed lines
   * receive attribution, never the rest of the file.
   */
  /** Prompts for the path, attribution and line ranges to confirm. */
  private async promptAuthorshipConfirmation(): Promise<{
    path: string;
    attribution: string;
    agentName?: string;
    modelId?: string;
    ranges: NonNullable<ReturnType<typeof parseLineRanges>>;
  } | null> {
    const pathPick = await vscode.window.showInputBox({
      title: "Code Passport: Confirm code authorship",
      prompt:
        "Repository-relative path of the file. Never paste source content.",
      ignoreFocusOut: true,
    });
    if (!pathPick?.trim()) {
      return null;
    }
    const attributionPick = await vscode.window.showQuickPick(
      [
        { label: "human", detail: "A developer wrote these lines" },
        { label: "ai_agent", detail: "An AI coding agent produced these lines" },
      ],
      {
        placeHolder: "Whose authorship are you confirming for these lines?",
        ignoreFocusOut: true,
      },
    );
    if (!attributionPick) {
      return null;
    }
    let agentName: string | undefined;
    let modelId: string | undefined;
    if (attributionPick.label === "ai_agent") {
      const agentPick = await vscode.window.showQuickPick(
        this.agentRegistry.list().map((adapter) => ({
          label: adapter.declaration.agentName,
        })),
        {
          placeHolder: "Which coding agent produced these lines?",
          ignoreFocusOut: true,
        },
      );
      if (!agentPick) {
        return null;
      }
      agentName = agentPick.label;
      const modelPick = await vscode.window.showInputBox({
        title: "Model identifier (optional)",
        prompt:
          "Provider-reported model id, or leave empty. Only supply what the agent actually reported.",
        ignoreFocusOut: true,
      });
      modelId = modelPick?.trim() || undefined;
    }
    const rangePick = await vscode.window.showInputBox({
      title: "Code Passport: Confirmed line range(s)",
      prompt:
        "Line range(s) such as 12-40, 55-60. Only these lines are confirmed; the rest of the file is not assumed.",
      ignoreFocusOut: true,
    });
    const ranges = rangePick ? parseLineRanges(rangePick) : null;
    if (!ranges) {
      void vscode.window.showWarningMessage(
        "Code Passport: Line ranges must look like 12-40 or 55.",
      );
      return null;
    }
    return {
      path: pathPick.trim().replaceAll("\\", "/"),
      attribution: attributionPick.label,
      agentName,
      modelId,
      ranges,
    };
  }

  async confirmAuthorship(): Promise<void> {
    const session = this.state.session;
    if (!session) {
      void vscode.window.showWarningMessage(
        "Code Passport: Start a development session before confirming authorship.",
      );
      return;
    }
    const confirmation = await this.promptAuthorshipConfirmation();
    if (!confirmation) {
      return;
    }
    const { path, attribution, agentName, modelId, ranges } = confirmation;
    const attributionPick = { label: attribution };
    const repo =
      this.state.repo ??
      (await this.repoService.detectRepository(readConfig().excludedPaths));
    if (!repo) {
      void vscode.window.showWarningMessage(
        "Code Passport: A Git repository is required to confirm authorship.",
      );
      return;
    }
    const files = await this.readConfirmedFiles(repo.root, [path]);
    if (files.length === 0) {
      void vscode.window.showWarningMessage(
        `Code Passport: Could not read ${path} (missing or too large).`,
      );
      return;
    }
    const content = files[0].content;
    const scopes = buildLineScopes(content, ranges);
    if (scopes.length === 0) {
      void vscode.window.showWarningMessage(
        `Code Passport: The confirmed range is outside ${path}.`,
      );
      return;
    }
    const digest = attributionFileDigest(content);
    const { branch, headSha } = await this.repoService.getBranchAndHead(repo.root);
    const scopeKey = scopes
      .map((scope) => `${scope.start_line}-${scope.end_line}:${scope.line_hashes.join(",")}`)
      .join(";");
    const event: EvidenceEventPayload = {
      event_id: `confirm-${createHash("sha256")
        .update(
          [session.id, path, attributionPick.label, scopeKey, digest].join("\u0000"),
          "utf8",
        )
        .digest("hex")
        .slice(0, 32)}`,
      session_id: session.id,
      repository_identifier: session.repositoryIdentifier,
      event_type: "authorship_confirmed",
      relative_path: path,
      occurred_at: new Date().toISOString(),
      evidence_source: "vscode-extension",
      details: {
        attribution: attributionPick.label,
        line_scopes: scopes,
        content_sha256: digest,
        ...(agentName ? { agent_name: agentName } : {}),
        ...(modelId ? { model_id: modelId } : {}),
      },
    };
    if (branch) {
      event.git_branch = branch;
    }
    const commitSha = headSha ?? session.startCommitSha;
    if (commitSha) {
      event.commit_sha = commitSha;
    }
    await this.queue.enqueue([event]);
    await this.recordLocalActivity([event]);
    const workingSession = { ...session, eventCount: session.eventCount + 1 };
    await this.saveActiveSession(workingSession);
    this.state = { ...this.state, session: workingSession };
    this.refreshEvidenceState();
    await this.enqueueAttributionRevisions(
      repo.root,
      [{ eventType: "file_modified", relativePath: path }],
      workingSession,
      {
        identifier: repo.identifier,
        branch: branch ?? session.branch,
        headSha: commitSha ?? null,
      },
    );
    void vscode.window.showInformationMessage(
      `Code Passport: Authorship confirmed for ${path} (${scopes.length} line range(s)) as ${
        attributionPick.label === "human" ? "human" : agentName
      }.`,
    );
    if (this.state.connection.status === "connected") {
      void this.attemptSync(false, false);
    }
  }

  async recordAgentActivity(): Promise<void> {
    const session = this.state.session;
    if (!session) {
      void vscode.window.showWarningMessage(
        "Code Passport: Start a development session before recording agent activity.",
      );
      return;
    }
    const pathPick = await vscode.window.showInputBox({
      title: "Code Passport: Confirm coding-agent activity",
      prompt:
        "Repository-relative file path(s) the agent modified (comma-separated). Never paste prompts, responses, or source content.",
      ignoreFocusOut: true,
    });
    if (!pathPick?.trim()) {
      return;
    }
    const agentPick = await vscode.window.showQuickPick(
      this.agentRegistry.list().map((adapter) => ({
        label: adapter.declaration.agentName,
        detail:
          adapter.declaration.integrationLimitations[0] ??
          "user-confirmed evidence only",
        adapter,
      })),
      {
        placeHolder: "Which coding agent performed this activity?",
        ignoreFocusOut: true,
      },
    );
    if (!agentPick) {
      return;
    }
    const modelPick = await vscode.window.showInputBox({
      title: "Model identifier (optional)",
      prompt:
        "Provider-reported model id, or leave empty. Only supply what the agent actually reported.",
      ignoreFocusOut: true,
    });
    const affectedPaths = pathPick
      .split(",")
      .map((path) => path.trim())
      .filter(Boolean);
    const lineRangesByPath: Record<
      string,
      Array<{ startLine: number; endLine: number }> | null
    > = {};
    for (const path of affectedPaths) {
      const rangePick = await vscode.window.showInputBox({
        title: `Code Passport: Lines the agent produced in ${path}`,
        prompt:
          "Line range(s) such as 12-40, 55-60. Leave empty to confirm the whole file. Hashes of those lines are recorded; content is never uploaded.",
        ignoreFocusOut: true,
      });
      if (rangePick === undefined) {
        return;
      }
      if (rangePick.trim()) {
        const parsed = parseLineRanges(rangePick);
        if (!parsed) {
          void vscode.window.showWarningMessage(
            "Code Passport: Line ranges must look like 12-40 or 55.",
          );
          return;
        }
        lineRangesByPath[path] = parsed;
      } else {
        lineRangesByPath[path] = null;
      }
    }
    await this.recordAgentActivityFromInput({
      agentName: agentPick.adapter.declaration.agentName,
      affectedPaths,
      modelId: modelPick?.trim() || undefined,
      lineRangesByPath,
      confirmationLabel: agentPick.label,
    });
  }

  /**
   * Core recording path shared by the UI command and the test-only seam.
   * Controlled inputs come only from the developer's explicit confirmation;
   * nothing here reads agent-internal state.
   */
  async recordAgentActivityFromInput(input: {
    agentName: string;
    affectedPaths: string[];
    modelId?: string;
    confirmationLabel?: string;
    completedAt?: string;
    lineRangesByPath?: Record<string, Array<{ startLine: number; endLine: number }> | null>;
  }): Promise<EvidenceEventPayload> {
    const session = this.state.session;
    if (!session) {
      throw new Error(
        "Start a development session before recording agent activity.",
      );
    }
    const adapter = this.agentRegistry.get(input.agentName);
    if (!adapter) {
      throw new Error(
        `No coding-agent adapter is registered for ${input.agentName}`,
      );
    }
    const repo =
      this.state.repo ??
      (await this.repoService.detectRepository(readConfig().excludedPaths));
    let branch = session.branch;
    let headSha: string | null = session.startCommitSha ?? null;
    if (repo) {
      const fresh = await this.repoService.getBranchAndHead(repo.root);
      branch = fresh.branch;
      headSha = fresh.headSha ?? headSha;
    }
    let lineScopesByPath:
      | Record<
          string,
          Array<{ start_line: number; end_line: number; line_hashes: string[] }>
        >
      | undefined;
    let affectedContentSha256: string | undefined;
    if (repo && input.lineRangesByPath) {
      const files = await this.readConfirmedFiles(repo.root, input.affectedPaths);
      const scope = buildConfirmedLineScope(files, input.lineRangesByPath);
      lineScopesByPath = scope?.lineScopesByPath;
      affectedContentSha256 = scope?.contentDigest;
    }
    const event = this.agentRegistry.normalizer.normalize(
      {
        agentName: input.agentName,
        eventKind: "file-edit-confirmed",
        affectedPaths: input.affectedPaths,
        classification: "USER_CONFIRMED_AGENT_ACTIVITY",
        completedAt: input.completedAt ?? new Date().toISOString(),
        modelId: input.modelId,
        lineScopesByPath,
        affectedContentSha256,
      },
      session,
      { branch, headSha },
    );
    await this.queue.enqueue([event]);
    await this.recordLocalActivity([event]);
    const workingSession = { ...session, eventCount: session.eventCount + 1 };
    await this.saveActiveSession(workingSession);
    this.state = { ...this.state, session: workingSession };
    this.refreshEvidenceState();
    if (repo) {
      // Queue attribution snapshots for the confirmed paths; they flush only
      // after the confirming evidence above has been persisted.
      await this.enqueueAttributionRevisions(
        repo.root,
        input.affectedPaths.map((path) => ({
          eventType: "file_modified",
          relativePath: path,
        })),
        workingSession,
        { identifier: session.repositoryIdentifier, branch: branch ?? session.branch, headSha },
      );
    }
    void vscode.window.showInformationMessage(
      `Code Passport: Agent activity recorded for ${
        input.confirmationLabel ?? input.agentName
      } as user-confirmed evidence.`,
    );
    if (this.state.connection.status === "connected") {
      void this.attemptSync(false, false);
    }
    return event;
  }

  /** Updates the sidebar state with current agent-integration views. */
  private refreshAgentIntegrationState(emit = true): void {
    this.state = {
      ...this.state,
      agentIntegrations: this.agentIntegrationManager.getViews(),
    };
    if (emit) {
      this.emit();
    }
  }

  /** Polls hook-backed agent integrations for newly captured activity. */
  private async pollAgentIntegrations(): Promise<void> {
    if (this.disposed || !this.state.session) {
      return;
    }
    try {
      await this.agentIntegrationManager.pollAll();
    } catch (error) {
      this.logger.warn("Agent integration polling failed", error);
    }
  }

  /**
   * Records an automatically captured, authorized agent event through the
   * existing evidence and attribution pipeline. Only adapters with a real
   * authorized event interface reach this path.
   */
  private async recordAutomaticAgentActivity(
    input: AgentActivityInput,
    adapter: AgentAdapter,
  ): Promise<void> {
    const session = this.state.session;
    if (!session) {
      throw new Error("No active development session");
    }
    const repo =
      this.state.repo ??
      (await this.repoService.detectRepository(readConfig().excludedPaths));
    let branch = session.branch;
    let headSha: string | null = session.startCommitSha ?? null;
    if (repo) {
      if (repo.identifier !== session.repositoryIdentifier) {
        throw new Error(
          "Workspace repository does not match the active development session",
        );
      }
      const fresh = await this.repoService.getBranchAndHead(repo.root);
      branch = fresh.branch;
      headSha = fresh.headSha ?? headSha;
    }
    const event = this.agentRegistry.normalizer.normalize(
      input,
      session,
      { branch, headSha },
      { directEventAuthorized: typeof adapter.poll === "function" },
    );
    await this.queue.enqueue([event]);
    await this.recordLocalActivity([event]);
    const workingSession = { ...session, eventCount: session.eventCount + 1 };
    await this.saveActiveSession(workingSession);
    this.state = { ...this.state, session: workingSession };
    this.refreshEvidenceState();
    if (repo && input.affectedPaths.length > 0) {
      await this.enqueueAttributionRevisions(
        repo.root,
        input.affectedPaths.map((path) => ({
          eventType: "file_modified",
          relativePath: path,
        })),
        workingSession,
        { identifier: session.repositoryIdentifier, branch: branch ?? session.branch, headSha },
      );
    }
    this.refreshAgentIntegrationState();
    if (this.state.connection.status === "connected") {
      void this.attemptSync(false, false);
    }
  }

  /** Opens a lightweight management view for detected coding agents. */
  async manageAgentIntegrations(): Promise<void> {
    const views = this.agentIntegrationManager.getViews();
    if (!views.length) {
      void vscode.window.showInformationMessage(
        "Code Passport: No AI coding-agent integrations are registered.",
      );
      return;
    }
    const pick = await vscode.window.showQuickPick(
      views.map((view) => ({
        label: view.displayName,
        description: `${view.mode} · ${view.health.status}`,
        detail: [
          view.health.detail,
          `captured ${view.capturedEvents}, pending ${view.pendingEvents}`,
          view.lastError ? `error: ${view.lastError}` : null,
        ]
          .filter(Boolean)
          .join(" · "),
        view,
      })),
      {
        placeHolder: "Code Passport: AI agent integrations (select to manage)",
        ignoreFocusOut: true,
      },
    );
    if (!pick) {
      return;
    }
    const view = pick.view;
    const adapter = this.agentRegistry.get(view.agentName);
    const actions: Array<{
      label: string;
      action: "toggle" | "configure" | "refresh";
    }> = [
      {
        label: view.enabled ? "Disable integration" : "Enable integration",
        action: "toggle",
      },
    ];
    if (adapter?.installHooks) {
      actions.push({ label: "Configure hooks for this workspace", action: "configure" });
    }
    actions.push({ label: "Refresh status", action: "refresh" });
    const actionPick = await vscode.window.showQuickPick(actions, {
      placeHolder: `${view.displayName}: choose an action`,
      ignoreFocusOut: true,
    });
    if (!actionPick) {
      return;
    }
    if (actionPick.action === "toggle") {
      await this.agentIntegrationManager.setEnabled(view.agentName, !view.enabled);
      this.refreshAgentIntegrationState();
      return;
    }
    if (actionPick.action === "configure") {
      await this.configureAgentIntegration(view.agentName);
      return;
    }
    await this.agentIntegrationManager.refresh();
    this.refreshAgentIntegrationState();
    void vscode.window.showInformationMessage(
      `Code Passport: ${view.displayName} status refreshed.`,
    );
  }

  /** Installs the documented opt-in hooks for a hook-capable agent. */
  async configureAgentIntegration(agentName?: string): Promise<void> {
    const candidates = this.agentRegistry
      .list()
      .filter((adapter) => Boolean(adapter.installHooks));
    if (!candidates.length) {
      void vscode.window.showInformationMessage(
        "Code Passport: No AI agent integration in this build supports hook setup.",
      );
      return;
    }
    let selected = agentName;
    if (!selected) {
      const pick = await vscode.window.showQuickPick(
        candidates.map((adapter) => ({
          label: adapter.declaration.agentName,
          detail: adapter.declaration.permissionRequirements[0] ?? "",
        })),
        {
          placeHolder: "Which AI coding agent integration should be configured?",
          ignoreFocusOut: true,
        },
      );
      if (!pick) {
        return;
      }
      selected = pick.label;
    }
    const adapter = this.agentRegistry.get(selected);
    if (!adapter?.installHooks) {
      throw new Error(`Integration ${selected} has no hook setup`);
    }
    const repo = this.state.repo ?? (await this.refreshRepository());
    const root =
      repo?.root ??
      vscode.workspace.workspaceFolders?.[0]?.uri.fsPath ??
      undefined;
    if (!root) {
      throw new Error("Open a repository workspace to configure hooks.");
    }
    const result = await this.agentIntegrationManager.installHooks(selected, root);
    this.refreshAgentIntegrationState();
    void vscode.window.showInformationMessage(`Code Passport: ${result.detail}`);
  }

  /**
   * Test-only seam (mirrors connectWithTestCredentials): injects controlled
   * inputs into the real recording path so the Extension Host E2E can verify
   * deterministic event ids and backend persistence. Refuses to run unless
   * the explicit test flag is enabled; production behavior is unchanged.
   */
  async recordAgentActivityWithTestInput(
    payload: unknown,
  ): Promise<EvidenceEventPayload | undefined> {
    if (!readConfig().e2eTestMode) {
      throw new Error("Test-only command; enable codePassport.e2eTestMode");
    }
    const input = (payload ?? {}) as {
      agentName?: unknown;
      affectedPaths?: unknown;
      modelId?: unknown;
      completedAt?: unknown;
    };
    if (
      typeof input.agentName !== "string" ||
      !Array.isArray(input.affectedPaths)
    ) {
      throw new Error(
        "Controlled test input requires agentName and affectedPaths",
      );
    }
    return this.recordAgentActivityFromInput({
      agentName: input.agentName,
      affectedPaths: input.affectedPaths.map(String),
      modelId: typeof input.modelId === "string" ? input.modelId : undefined,
      confirmationLabel: "e2e-test-adapter",
      completedAt:
        typeof input.completedAt === "string" ? input.completedAt : undefined,
    });
  }

  async createDevelopmentPassport(): Promise<void> {
    const token = await this.auth.getValidToken();
    if (!token) {
      void vscode.window.showWarningMessage(
        "Code Passport: Connect to your account to create a development passport.",
      );
      return;
    }
    const api = this.auth.createApiClient();
    try {
      const sessions = await api.listSessions(token, { limit: 50 });
      const eligible = sessions.items.filter((item) => item.status !== "active");
      if (eligible.length === 0) {
        void vscode.window.showInformationMessage(
          "Code Passport: Complete or pause a development session first — active sessions cannot be included.",
        );
        return;
      }
      const picks = await vscode.window.showQuickPick(
        eligible.map((item) => ({
          label: `${item.repository_identifier} · ${item.git_branch ?? "?"}`,
          detail: `${item.status} · started ${item.started_at} · ${item.event_count} event(s)`,
          id: item.id,
        })),
        {
          canPickMany: true,
          placeHolder:
            "Select the development sessions to include in the passport",
          ignoreFocusOut: true,
        },
      );
      if (!picks || picks.length === 0) {
        return;
      }
      const title = await vscode.window.showInputBox({
        title: "Code Passport: Development passport title",
        prompt: "A short, non-sensitive title for this unit of development work.",
        value: `Development work · ${new Date().toISOString().slice(0, 10)}`,
        ignoreFocusOut: true,
      });
      if (!title?.trim()) {
        return;
      }
      const submit = await vscode.window.showInformationMessage(
        "Submit the development passport for independent review immediately after creating it?",
        { modal: true },
        "Submit for review",
      );
      await this.createDevelopmentPassportFromInput({
        sessionIds: picks.map((pick) => pick.id),
        title: title.trim(),
        submit: submit === "Submit for review",
      });
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) {
        await this.auth.handleUnauthorized();
      }
      this.logger.error("Could not create development passport", error);
      void vscode.window.showErrorMessage(
        `Code Passport: Could not create the development passport — ${errorMessage(error)}.`,
      );
    }
  }

  /**
   * Core creation/submission path shared by the UI command and the test
   * seam. Submission goes through the same API client and confirmation flag
   * the production flow uses; the backend owns all validation.
   */
  async createDevelopmentPassportFromInput(input: {
    sessionIds: string[];
    title: string;
    submit?: boolean;
  }): Promise<DevelopmentPassportRecord> {
    const token = await this.auth.getValidToken();
    if (!token) {
      throw new Error(
        "Connect to Code Passport to create a development passport.",
      );
    }
    const api = this.auth.createApiClient();
    try {
      const created = await api.createDevelopmentPassport(token, {
        title: input.title,
        session_ids: input.sessionIds,
      });
      if (input.submit) {
        await api.submitDevelopmentPassport(token, created.id);
        void vscode.window.showInformationMessage(
          "Code Passport: Development passport submitted. Track its review in the Code Passport web application.",
        );
      }
      await this.refresh();
      return created;
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) {
        await this.auth.handleUnauthorized();
      }
      throw error;
    }
  }

  /**
   * Test-only seam (mirrors connectWithTestCredentials): creates a
   * development passport from controlled inputs, or submits an existing one
   * with ``passportId`` + ``submit: true``. Refuses without the explicit
   * test flag; production behavior is unchanged.
   */
  async createDevelopmentPassportWithTestInput(
    payload: unknown,
  ): Promise<DevelopmentPassportRecord> {
    if (!readConfig().e2eTestMode) {
      throw new Error("Test-only command; enable codePassport.e2eTestMode");
    }
    const input = (payload ?? {}) as {
      passportId?: unknown;
      sessionIds?: unknown;
      title?: unknown;
      submit?: unknown;
    };
    if (typeof input.passportId === "string") {
      if (input.submit !== true) {
        throw new Error("Submit-only test input requires submit: true");
      }
      const token = await this.auth.getValidToken();
      if (!token) {
        throw new Error("Connect to Code Passport first.");
      }
      const api = this.auth.createApiClient();
      const submitted = await api.submitDevelopmentPassport(
        token,
        input.passportId,
      );
      await this.refresh();
      return submitted;
    }
    if (!Array.isArray(input.sessionIds) || typeof input.title !== "string") {
      throw new Error("Controlled test input requires sessionIds and title");
    }
    return this.createDevelopmentPassportFromInput({
      sessionIds: input.sessionIds.map(String),
      title: input.title,
      submit: input.submit === true,
    });
  }

  async refresh(): Promise<void> {
    await this.refreshRepository();
    this.refreshEvidenceState();
    await this.refreshTimeline();
  }

  dispose(): void {
    this.disposed = true;
    if (this.debounceTimer) {
      clearTimeout(this.debounceTimer);
    }
    for (const timer of this.timers) {
      clearInterval(timer);
    }
    for (const disposable of this.disposables) {
      disposable.dispose();
    }
    this.watcher?.dispose();
    this.agentIntegrationManager.dispose();
    this.emitter.dispose();
    this.auth.dispose();
  }
}
