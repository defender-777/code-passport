import {
  DevelopmentPassportRecord,
  DevelopmentSessionRecord,
  EvidenceEventList,
  EvidenceEventPayload,
  EvidenceSubmitResult,
  IntegritySummary,
  LoginResponse,
  SessionActivity,
  SessionCompleteRequest,
  SessionCreateRequest,
  SessionList,
  SessionTimeline,
  UserInfo,
} from "./types";
import type { AttributionRevisionPayload } from "./attribution";
import { normalizeBackendBaseUrl } from "./url";

export interface AttributionRevisionRecord {
  revision_id: string;
  repository_identifier: string;
  relative_path: string;
  revision_label: string;
  commit_sha: string | null;
  parent_commit_sha: string | null;
  line_count: number;
  summary: {
    classification: string;
    provenance: string;
    coverage: { total_lines: number; attributed_lines: number; unknown_lines: number };
    contribution_lines: Record<string, number>;
  };
  regions: Array<{
    id: string;
    start_line: number;
    end_line: number;
    contribution_type: string;
    contributor_type: string;
    provenance: string;
    confidence: number;
    basis: string;
    agent_identity: string | null;
    model_identifier: string | null;
  }>;
  uncertain_regions: number;
}

export class ApiError extends Error {
  readonly status: number;
  readonly code?: string;
  readonly details?: unknown;

  constructor(status: number, message: string, code?: string, details?: unknown) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

interface ApiErrorBody {
  error?: { code?: string; message?: string; details?: unknown };
  detail?: string;
}

interface ApiEnvelope<T> {
  data: T;
}

type FetchLike = typeof fetch;

const REQUEST_TIMEOUT_MS = 15_000;

export class CodePassportApiClient {
  private readonly baseUrl: string;
  private readonly fetchImpl: FetchLike;

  constructor(baseUrl: string, fetchImpl: FetchLike = fetch) {
    this.baseUrl = normalizeBackendBaseUrl(baseUrl);
    this.fetchImpl = fetchImpl;
  }

  getBaseUrl(): string {
    return this.baseUrl;
  }

  private async request<T>(
    path: string,
    options: {
      method?: string;
      token?: string;
      body?: unknown;
      query?: Record<string, string | number | undefined>;
    } = {},
  ): Promise<T> {
    const url = new URL(`${this.baseUrl}${path}`);
    if (options.query) {
      for (const [key, value] of Object.entries(options.query)) {
        if (value !== undefined) {
          url.searchParams.set(key, String(value));
        }
      }
    }
    const headers: Record<string, string> = { Accept: "application/json" };
    if (options.body !== undefined) {
      headers["Content-Type"] = "application/json";
    }
    if (options.token) {
      headers.Authorization = `Bearer ${options.token}`;
    }
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
    let response: Response;
    try {
      response = await this.fetchImpl(url.toString(), {
        method: options.method ?? "GET",
        headers,
        body: options.body === undefined ? undefined : JSON.stringify(options.body),
        signal: controller.signal,
      });
    } catch (error) {
      clearTimeout(timeout);
      const message =
        error instanceof Error && error.name === "AbortError"
          ? "Request timed out"
          : "Could not reach the Code Passport backend";
      throw new ApiError(0, message, "network_error");
    }
    clearTimeout(timeout);

    let parsed: unknown = undefined;
    const text = await response.text();
    if (text) {
      try {
        parsed = JSON.parse(text);
      } catch {
        parsed = undefined;
      }
    }
    if (!response.ok) {
      const errorBody = (parsed ?? {}) as ApiErrorBody;
      const message =
        errorBody.error?.message ??
        errorBody.detail ??
        `Request failed with status ${response.status}`;
      throw new ApiError(
        response.status,
        message,
        errorBody.error?.code,
        errorBody.error?.details,
      );
    }
    if (parsed === undefined) {
      throw new ApiError(
        response.status,
        "The backend returned an unreadable response",
        "invalid_response",
      );
    }
    return (parsed as ApiEnvelope<T>).data;
  }

  async login(email: string, password: string): Promise<LoginResponse> {
    return this.request<LoginResponse>("/api/auth/login", {
      method: "POST",
      body: { email, password },
    });
  }

  async getCurrentUser(token: string): Promise<UserInfo> {
    return this.request<UserInfo>("/api/auth/me", { token });
  }

  async createSession(
    token: string,
    payload: SessionCreateRequest,
  ): Promise<DevelopmentSessionRecord> {
    return this.request<DevelopmentSessionRecord>("/api/development-sessions", {
      method: "POST",
      token,
      body: payload,
    });
  }

  async listSessions(
    token: string,
    params: {
      status?: "active" | "paused" | "completed";
      limit?: number;
      offset?: number;
    } = {},
  ): Promise<SessionList> {
    return this.request<SessionList>("/api/development-sessions", {
      token,
      query: params,
    });
  }

  async getSession(
    token: string,
    sessionId: string,
  ): Promise<DevelopmentSessionRecord> {
    return this.request<DevelopmentSessionRecord>(
      `/api/development-sessions/${encodeURIComponent(sessionId)}`,
      { token },
    );
  }

  async completeSession(
    token: string,
    sessionId: string,
    payload: SessionCompleteRequest = {},
  ): Promise<DevelopmentSessionRecord> {
    return this.request<DevelopmentSessionRecord>(
      `/api/development-sessions/${encodeURIComponent(sessionId)}/complete`,
      { method: "POST", token, body: payload },
    );
  }

  async submitEvidence(
    token: string,
    sessionId: string,
    events: EvidenceEventPayload[],
  ): Promise<EvidenceSubmitResult> {
    return this.request<EvidenceSubmitResult>(
      `/api/development-sessions/${encodeURIComponent(sessionId)}/evidence`,
      { method: "POST", token, body: { events } },
    );
  }

  async getSessionActivity(
    token: string,
    sessionId: string,
    params: { limit?: number; offset?: number } = {},
  ): Promise<SessionActivity> {
    return this.request<SessionActivity>(
      `/api/development-sessions/${encodeURIComponent(sessionId)}/activity`,
      { token, query: params },
    );
  }

  async getSessionEvidence(
    token: string,
    sessionId: string,
    params: {
      event_type?: string;
      commit_sha?: string;
      limit?: number;
      offset?: number;
    } = {},
  ): Promise<EvidenceEventList> {
    return this.request<EvidenceEventList>(
      `/api/development-sessions/${encodeURIComponent(sessionId)}/evidence`,
      { token, query: params },
    );
  }

  async getSessionTimeline(
    token: string,
    sessionId: string,
    params: { limit?: number; offset?: number } = {},
  ): Promise<SessionTimeline> {
    return this.request<SessionTimeline>(
      `/api/development-sessions/${encodeURIComponent(sessionId)}/timeline`,
      { token, query: params },
    );
  }

  async getSessionIntegrity(
    token: string,
    sessionId: string,
  ): Promise<IntegritySummary> {
    return this.request<IntegritySummary>(
      `/api/development-sessions/${encodeURIComponent(sessionId)}/integrity`,
      { token },
    );
  }

  async pauseSession(
    token: string,
    sessionId: string,
  ): Promise<DevelopmentSessionRecord> {
    return this.request<DevelopmentSessionRecord>(
      `/api/development-sessions/${encodeURIComponent(sessionId)}/pause`,
      { method: "POST", token },
    );
  }

  async resumeSession(
    token: string,
    sessionId: string,
  ): Promise<DevelopmentSessionRecord> {
    return this.request<DevelopmentSessionRecord>(
      `/api/development-sessions/${encodeURIComponent(sessionId)}/resume`,
      { method: "POST", token },
    );
  }

  async createDevelopmentPassport(
    token: string,
    payload: { title: string; session_ids: string[] },
  ): Promise<DevelopmentPassportRecord> {
    return this.request<DevelopmentPassportRecord>("/api/development-passports", {
      method: "POST",
      token,
      body: payload,
    });
  }

  async listDevelopmentPassports(
    token: string,
    params: { limit?: number; offset?: number } = {},
  ): Promise<{ items: DevelopmentPassportRecord[]; total: number }> {
    return this.request<{ items: DevelopmentPassportRecord[]; total: number }>(
      "/api/development-passports",
      { token, query: params },
    );
  }

  async submitDevelopmentPassport(
    token: string,
    passportId: string,
  ): Promise<DevelopmentPassportRecord> {
    return this.request<DevelopmentPassportRecord>(
      `/api/development-passports/${encodeURIComponent(passportId)}/submit`,
      { method: "POST", token },
    );
  }

  async submitAttributionRevision(
    token: string,
    payload: AttributionRevisionPayload,
  ): Promise<AttributionRevisionRecord> {
    return this.request<AttributionRevisionRecord>(
      "/api/attribution/revisions",
      { method: "POST", token, body: payload },
    );
  }
}
