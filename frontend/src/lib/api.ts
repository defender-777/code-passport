const API_BASE_URL = (process.env.NEXT_PUBLIC_API_URL ?? "http://localhost:8000").replace(/\/$/, "");

export type ApiAuthorshipType = "human_only" | "ai_assisted" | "ai_autonomous" | "inconclusive";
export type ApprovalStatus = "not_required" | "pending" | "approved" | "rejected";
export type RiskClass = "low" | "medium" | "high";

export interface ApiArtifact {
  id: string;
  passport_id: string;
  source_code: string;
  language: string;
  authorship_type: ApiAuthorshipType;
  human_author: string | null;
  ai_model: string | null;
  prompt_hash: string | null;
  content_hash: string;
  risk_class: RiskClass;
  approval_status: ApprovalStatus;
  created_at: string;
}

export interface ApiPassport {
  passport_id: string;
  artifact: ApiArtifact;
  attestations: Array<{
    id: string;
    predicate_type: string;
    rekor_log_index: number | null;
    created_at: string;
  }>;
}

interface ApiEnvelope<T> {
  data: T;
}

export class ApiError extends Error {
  readonly status: number;

  constructor(message: string, status: number) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  let response: Response;
  try {
    response = await fetch(`${API_BASE_URL}${path}`, {
      ...init,
      headers: (() => {
        const headers = new Headers(init?.headers);
        headers.set("Accept", "application/json");
        if (init?.body) headers.set("Content-Type", "application/json");
        return headers;
      })(),
      cache: "no-store",
    });
  } catch {
    throw new ApiError(
      "Cannot reach the Code Passport API. Start the FastAPI server and check NEXT_PUBLIC_API_URL.",
      0,
    );
  }

  const payload: unknown = await response.json().catch(() => null);
  if (!response.ok) {
    const errorPayload =
      typeof payload === "object" && payload !== null && "error" in payload
        ? (payload as { error?: { message?: unknown } }).error
        : null;
    const detail =
      typeof payload === "object" && payload !== null && "detail" in payload
        ? (payload as { detail?: unknown }).detail
        : null;
    const message =
      typeof errorPayload?.message === "string"
        ? errorPayload.message
        : typeof detail === "string"
          ? detail
          : response.status === 422
            ? "The API rejected the submitted data. Check the required fields."
            : `API request failed (${response.status}).`;
    throw new ApiError(message, response.status);
  }

  if (typeof payload !== "object" || payload === null || !("data" in payload)) {
    throw new ApiError("The API returned an unexpected response.", response.status);
  }
  return (payload as ApiEnvelope<T>).data;
}

export async function checkApiHealth(): Promise<boolean> {
  const result = await request<{ status: string; database: string }>("/health");
  return result.status === "ok" && result.database === "ok";
}

export async function createArtifact(input: {
  source_code: string;
  language: string;
  authorship_type: ApiAuthorshipType;
  human_author?: string | null;
  ai_model?: string | null;
  prompt?: string | null;
}): Promise<{ id: string; passport_id: string }> {
  return request("/api/artifacts", {
    method: "POST",
    body: JSON.stringify(input),
  });
}

export async function listArtifacts(limit = 50): Promise<{
  items: ApiArtifact[];
  total: number;
  limit: number;
  offset: number;
}> {
  return request(`/api/artifacts?limit=${limit}&offset=0`);
}

export async function getPassport(passportId: string): Promise<ApiPassport> {
  return request(`/api/passports/${encodeURIComponent(passportId)}`);
}


export interface GeneratedCodeResult {
  source_code: string;
  language: string;
  ai_model: string | null;
  prompt_hash: string;
  content_hash: string;
}

export async function generateCode(input: {
  prompt: string;
  language: string;
  ai_model: string;
}): Promise<GeneratedCodeResult> {
  return request("/api/generate", {
    method: "POST",
    body: JSON.stringify(input),
  });
}

export async function analyzeProvenance(source_code: string): Promise<{
  attribution: string;
  confidence: number;
  basis: string;
  content_hash: string;
  evidence: Array<{ kind: string; status: string; note: string }>;
  limitations: string[];
  next_evidence_required: string[];
}> {
  return request("/api/provenance/analyze", {
    method: "POST",
    body: JSON.stringify({ source_code }),
  });
}
