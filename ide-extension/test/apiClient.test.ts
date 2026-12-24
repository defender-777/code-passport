import { describe, expect, it } from "vitest";

import { ApiError, CodePassportApiClient } from "../src/core/apiClient";
import { EvidenceEventPayload } from "../src/core/types";

interface RecordedCall {
  url: string;
  init: RequestInit | undefined;
}

function mockFetch(
  handler: (url: string, init: RequestInit | undefined) => {
    status: number;
    body: unknown;
  },
): { fetchImpl: typeof fetch; calls: RecordedCall[] } {
  const calls: RecordedCall[] = [];
  const fetchImpl = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    calls.push({ url, init });
    const { status, body } = handler(url, init);
    return new Response(JSON.stringify(body), {
      status,
      headers: { "Content-Type": "application/json" },
    });
  }) as typeof fetch;
  return { fetchImpl, calls };
}

function trimUrl(baseUrl: string): CodePassportApiClient {
  return new CodePassportApiClient(baseUrl, mockFetch(() => ({
    status: 200,
    body: { data: {} },
  })).fetchImpl);
}

describe("CodePassportApiClient", () => {
  it("logs in with JSON credentials and unwraps data", async () => {
    const { fetchImpl, calls } = mockFetch(() => ({
      status: 200,
      body: {
        data: { access_token: "token-123", token_type: "bearer", expires_in: 1800 },
      },
    }));
    const client = new CodePassportApiClient("http://localhost:8000/", fetchImpl);
    const result = await client.login("dev@example.com", "secret-password");
    expect(result.access_token).toBe("token-123");
    expect(calls[0].url).toBe("http://localhost:8000/api/auth/login");
    expect(calls[0].init?.method).toBe("POST");
    expect(calls[0].init?.body).toBe(
      JSON.stringify({ email: "dev@example.com", password: "secret-password" }),
    );
    expect((calls[0].init?.headers as Record<string, string>).Authorization).toBeUndefined();
  });

  it("sends bearer tokens on session endpoints and encodes ids", async () => {
    const { fetchImpl, calls } = mockFetch((url, _init) => {
      if (url.endsWith("/activity")) {
        return {
          status: 200,
          body: { data: { events: [], total_events: 0, event_counts: {} } },
        };
      }
      if (url.includes("/evidence")) {
        return {
          status: 201,
          body: { data: { accepted: 1, duplicates: 0, total_events: 1 } },
        };
      }
      return { status: 200, body: { data: { items: [], total: 0 } } };
    });
    const client = new CodePassportApiClient("http://localhost:8000", fetchImpl);
    const list = await client.listSessions("tok", { status: "active", limit: 5 });
    expect(list.total).toBe(0);
    expect(calls[0].url).toBe(
      "http://localhost:8000/api/development-sessions?status=active&limit=5",
    );
    expect((calls[0].init?.headers as Record<string, string>).Authorization).toBe(
      "Bearer tok",
    );

    const event: EvidenceEventPayload = {
      event_id: "event-1",
      session_id: "session-1",
      repository_identifier: "acme/passport",
      event_type: "file_modified",
      relative_path: "src/index.ts",
      occurred_at: "2026-12-24T10:00:00.000Z",
      evidence_source: "vscode-extension",
    };
    const submitted = await client.submitEvidence("tok", "session-1", [event]);
    expect(submitted.accepted).toBe(1);
    expect(calls[1].url).toBe(
      "http://localhost:8000/api/development-sessions/session-1/evidence",
    );
    expect(JSON.parse(String(calls[1].init?.body))).toEqual({ events: [event] });

    await client.getSessionActivity("tok", "session 1", { limit: 10 });
    expect(calls[2].url).toBe(
      "http://localhost:8000/api/development-sessions/session%201/activity?limit=10",
    );
  });

  it("throws ApiError with backend error message and status", async () => {
    const { fetchImpl } = mockFetch(() => ({
      status: 401,
      body: { error: { code: "http_error", message: "Authentication required" } },
    }));
    const client = new CodePassportApiClient("http://localhost:8000", fetchImpl);
    await expect(client.getCurrentUser("bad-token")).rejects.toMatchObject({
      name: "ApiError",
      status: 401,
      message: "Authentication required",
      code: "http_error",
    });
  });

  it("maps network failures to ApiError status 0", async () => {
    const failingFetch = (async () => {
      throw new TypeError("fetch failed");
    }) as unknown as typeof fetch;
    const client = new CodePassportApiClient("http://localhost:8000", failingFetch);
    try {
      await client.login("a@b.c", "pw");
      throw new Error("expected login to fail");
    } catch (error) {
      expect(error).toBeInstanceOf(ApiError);
      expect((error as ApiError).status).toBe(0);
      expect((error as ApiError).code).toBe("network_error");
    }
  });

  it("rejects unreadable success responses", async () => {
    const fetchImpl = (async () => new Response("", { status: 200 })) as typeof fetch;
    const client = new CodePassportApiClient("http://localhost:8000", fetchImpl);
    await expect(client.getCurrentUser("tok")).rejects.toMatchObject({
      status: 200,
      code: "invalid_response",
    });
  });

  it("builds clients from a trailing-slash base URL", () => {
    const client = new CodePassportApiClient("http://localhost:8000///");
    expect(client.getBaseUrl()).toBe("http://localhost:8000");
    expect(trimUrl("https://example.test/").getBaseUrl()).toBe("https://example.test");
  });

  it("fetches evidence timeline, paginated evidence and integrity with bearer auth", async () => {
    const { fetchImpl, calls } = mockFetch((url) => {
      if (url.includes("/timeline")) {
        return {
          status: 200,
          body: {
            data: {
              entries: [],
              commits: [],
              operations: [],
              linked_artifacts: [],
              total_entries: 0,
              limit: 200,
              offset: 0,
            },
          },
        };
      }
      if (url.includes("/integrity")) {
        return {
          status: 200,
          body: {
            data: {
              status: "valid",
              verified_events: 1,
              unverifiable_events: 0,
              tampered_events: 0,
              missing_sequences: [],
              issues: [],
              checked_at: "2026-12-24T10:00:00Z",
            },
          },
        };
      }
      return {
        status: 200,
        body: {
          data: { items: [], total: 0, limit: 50, offset: 0, event_counts: {} },
        },
      };
    });
    const client = new CodePassportApiClient("https://passport.example.com", fetchImpl);
    const timeline = await client.getSessionTimeline("tok", "session-1", {
      limit: 200,
    });
    expect(timeline.total_entries).toBe(0);
    expect(calls[0].url).toBe(
      "https://passport.example.com/api/development-sessions/session-1/timeline?limit=200",
    );
    expect((calls[0].init?.headers as Record<string, string>).Authorization).toBe(
      "Bearer tok",
    );
    const evidence = await client.getSessionEvidence("tok", "session-1", {
      event_type: "commit_created",
      limit: 50,
    });
    expect(evidence.total).toBe(0);
    expect(calls[1].url).toContain(
      "/api/development-sessions/session-1/evidence?event_type=commit_created&limit=50",
    );
    const integrity = await client.getSessionIntegrity("tok", "session-1");
    expect(integrity.status).toBe("valid");
    expect(calls[2].url).toBe(
      "https://passport.example.com/api/development-sessions/session-1/integrity",
    );
  });
});
