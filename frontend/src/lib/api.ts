const API_BASE_URL = (process.env.NEXT_PUBLIC_API_URL ?? "http://localhost:8000").replace(/\/$/, "");
const AUTHORIZATION_HEADER = "Authorization";
const JSON_CONTENT_TYPE = "application/json";

let bearerToken: string | null = null;
let bearerExpiresAt = 0;
const sessionExpiryListeners = new Set<() => void>();

export type ApiAuthorshipType = "human_only" | "ai_assisted" | "ai_autonomous" | "inconclusive";
export type ApprovalStatus = "not_required" | "pending" | "approved" | "rejected";
export type RiskClass = "low" | "medium" | "high";
export type UserRole = "user" | "reviewer" | "admin";

export interface ApiArtifact {
  id: string;
  passport_id: string;
  owner_id: string | null;
  source_code: string;
  language: string;
  authorship_type: ApiAuthorshipType;
  human_author: string | null;
  ai_model: string | null;
  prompt_hash: string | null;
  content_hash: string;
  risk_class: RiskClass;
  source_origin: "server_generated" | "user_submitted";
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
    rekor_verified: boolean;
    created_at: string;
  }>;
}

export interface ApiUser {
  id: string;
  email: string;
  username: string;
  role: UserRole;
  created_at: string;
}

export interface ApiSession {
  access_token: string;
  token_type: string;
  expires_in: number;
}

export interface ArtifactPage {
  items: ApiArtifact[];
  total: number;
  limit: number;
  offset: number;
}

export interface ApprovalAudit {
  id: string;
  artifact_id: string;
  reviewer_id: string;
  decision: "approved" | "rejected";
  reason: string | null;
  created_at: string;
}

export interface ProvenanceAnalysis {
  attribution: string;
  confidence: number;
  basis: string;
  content_hash: string;
  evidence: Array<{ kind: string; status: string; note: string }>;
  limitations: string[];
  next_evidence_required: string[];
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

export function setAccessToken(token: string, expiresInSeconds: number): void {
  bearerToken = token;
  bearerExpiresAt = Date.now() + Math.max(0, expiresInSeconds) * 1000;
}

export function clearAccessToken(): void {
  bearerToken = null;
  bearerExpiresAt = 0;
  sessionExpiryListeners.forEach((listener) => listener());
}

export function subscribeToSessionExpiry(listener: () => void): () => void {
  sessionExpiryListeners.add(listener);
  return () => sessionExpiryListeners.delete(listener);
}

function getActiveToken(): string | null {
  if (bearerToken && Date.now() >= bearerExpiresAt) {
    clearAccessToken();
    return null;
  }
  return bearerToken;
}

function readErrorMessage(payload: unknown, status: number): string {
  if (typeof payload === "object" && payload !== null) {
    if ("error" in payload) {
      const error = payload.error;
      if (typeof error === "object" && error !== null && "message" in error && typeof error.message === "string") {
        return error.message;
      }
    }
    if ("detail" in payload && typeof payload.detail === "string") return payload.detail;
  }
  if (status === 422) return "The API rejected the submitted data. Check the required fields.";
  return `API request failed (${status}).`;
}

async function request<T>(path: string, init?: RequestInit, authenticated = true): Promise<T> {
  let response: Response;
  try {
    const headers = new Headers(init?.headers);
    headers.set("Accept", JSON_CONTENT_TYPE);
    if (init?.body) headers.set("Content-Type", JSON_CONTENT_TYPE);
    const token = authenticated ? getActiveToken() : null;
    if (token) headers.set(AUTHORIZATION_HEADER, `Bearer ${token}`);
    response = await fetch(`${API_BASE_URL}${path}`, { ...init, headers, cache: "no-store" });
  } catch {
    throw new ApiError("Cannot reach the Code Passport API. Start the FastAPI server and check NEXT_PUBLIC_API_URL.", 0);
  }

  const payload: unknown = await response.json().catch(() => null);
  if (!response.ok) {
    if (response.status === 401 && authenticated) clearAccessToken();
    throw new ApiError(readErrorMessage(payload, response.status), response.status);
  }
  if (typeof payload !== "object" || payload === null || !("data" in payload)) {
    throw new ApiError("The API returned an unexpected response.", response.status);
  }
  return (payload as ApiEnvelope<T>).data;
}

export async function registerAccount(input: { email: string; username: string; password: string }): Promise<ApiUser> {
  return request("/api/auth/register", { method: "POST", body: JSON.stringify(input) }, false);
}

export async function loginAccount(input: { email: string; password: string; expected_role?: LoginSection }): Promise<ApiSession> {
  return request("/api/auth/login", { method: "POST", body: JSON.stringify(input) }, false);
}

export async function getCurrentUser(): Promise<ApiUser> {
  return request("/api/auth/me");
}

export async function probeReviewerAccess(): Promise<boolean> {
  await request<ArtifactPage>("/api/review/queue?limit=1&offset=0");
  return true;
}

export async function createArtifact(input: { source_code: string; language: string; generation_id?: string }): Promise<{ id: string; passport_id: string }> {
  return request("/api/artifacts", { method: "POST", body: JSON.stringify(input) });
}

export async function listArtifacts(limit = 50, offset = 0): Promise<ArtifactPage> {
  return request(`/api/artifacts?limit=${limit}&offset=${offset}`);
}

export async function getArtifact(artifactId: string): Promise<ApiArtifact> {
  return request(`/api/artifacts/${encodeURIComponent(artifactId)}`);
}

export async function getPassport(passportId: string): Promise<ApiPassport> {
  return request(`/api/passports/${encodeURIComponent(passportId)}`);
}

export async function attestArtifact(artifactId: string): Promise<ApiPassport["attestations"][number]> {
  return request(`/api/artifacts/${encodeURIComponent(artifactId)}/attest`, { method: "POST" });
}

export interface RekorVerificationResult {
  valid: boolean;
  log_index?: number | null;
  uuid?: string | null;
  error?: string | null;
}

export async function verifyRekorEvidence(passportId: string): Promise<RekorVerificationResult> {
  return request(`/api/passports/${encodeURIComponent(passportId)}/rekor/verify`);
}

export async function downloadPassportBundle(passportId: string): Promise<void> {
  const token = getActiveToken();
  let response: Response;
  try {
    const headers = new Headers({ Accept: JSON_CONTENT_TYPE });
    if (token) headers.set(AUTHORIZATION_HEADER, `Bearer ${token}`);
    response = await fetch(`${API_BASE_URL}/api/passports/${encodeURIComponent(passportId)}/bundle`, { headers, cache: "no-store" });
  } catch {
    throw new ApiError("Cannot reach the Code Passport API. Start the FastAPI server and check NEXT_PUBLIC_API_URL.", 0);
  }
  const payload: unknown = await response.json().catch(() => null);
  if (!response.ok) {
    if (response.status === 401) clearAccessToken();
    throw new ApiError(readErrorMessage(payload, response.status), response.status);
  }
  const blob = new Blob([JSON.stringify(payload, null, 2)], { type: JSON_CONTENT_TYPE });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = `${passportId}-bundle.json`;
  document.body.appendChild(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
}

export interface GeneratedCodeResult {
  source_code: string;
  language: string;
  generation_id: string;
  ai_model: string | null;
  requested_model?: string | null;
  provider?: string | null;
  provider_response_id?: string | null;
  temperature?: number | null;
  generation_timestamp?: string | null;
  prompt_hash: string;
  content_hash: string;
}

export async function generateCode(input: { prompt: string; language: string }): Promise<GeneratedCodeResult> {
  return request("/api/generate", { method: "POST", body: JSON.stringify(input) });
}

export async function analyzeProvenance(source_code: string): Promise<ProvenanceAnalysis> {
  return request("/api/provenance/analyze", { method: "POST", body: JSON.stringify({ source_code }) });
}

export async function listReviewQueue(limit = 50, offset = 0): Promise<ArtifactPage> {
  return request(`/api/review/queue?limit=${limit}&offset=${offset}`);
}

export async function decideArtifact(artifactId: string, decision: "approve" | "reject", reason?: string): Promise<ApiArtifact> {
  const payload = reason?.trim() ? { reason: reason.trim() } : {};
  const result = await request<{ artifact: ApiArtifact }>(`/api/artifacts/${encodeURIComponent(artifactId)}/${decision}`, {
    method: "POST",
    body: JSON.stringify(payload),
  });
  return result.artifact;
}

export async function listAuditLogs(limit = 100, offset = 0): Promise<ApprovalAudit[]> {
  return request(`/api/audit-logs?limit=${limit}&offset=${offset}`);
}


export interface DevelopmentSessionRead {
  id: string;
  repository_identifier: string;
  repository_name: string | null;
  git_branch: string | null;
  start_commit_sha: string | null;
  end_commit_sha: string | null;
  status: "active" | "completed";
  started_at: string;
  ended_at: string | null;
  created_at: string;
  event_count: number;
}

export interface DevelopmentSessionPage {
  items: DevelopmentSessionRead[];
  total: number;
  limit: number;
  offset: number;
}

export interface VerificationFinding {
  code: string;
  severity: string;
  message: string;
}

export interface SessionVerificationReport {
  session_id: string;
  repository_identifier: string;
  session_status: string;
  attribution: "INCONCLUSIVE" | string;
  verification_status: "invalid" | "review_required" | "evidence_consistent" | string;
  integrity: {
    status: string;
    verified_events?: number;
    unverifiable_events?: number;
    tampered_events?: number;
    missing_sequences?: number[];
  } | null;
  validation: {
    total_events?: number;
    valid_events?: number;
    invalid_events?: number;
    unverifiable_events?: number;
  } | null;
  counts: {
    total_events: number;
    commit_events: number;
    file_events: number;
    test_events: number;
    build_events: number;
    commit_paths: number;
    observed_file_paths: number;
    unmatched_commit_paths: number;
    uncommitted_activity_paths: number;
  };
  correlation: {
    unmatched_commit_paths: string[];
    uncommitted_activity_paths: string[];
    path_lists_truncated: boolean;
  };
  findings: VerificationFinding[];
  limitations: string[];
  review_required: boolean;
  signing_allowed: boolean;
}

export async function listDevelopmentSessions(limit = 50, offset = 0): Promise<DevelopmentSessionPage> {
  return request(`/api/development-sessions?limit=${limit}&offset=${offset}`);
}

export async function getSessionVerification(sessionId: string): Promise<SessionVerificationReport> {
  return request(`/api/development-sessions/${encodeURIComponent(sessionId)}/verification`);
}

export type LoginSection = "owner" | "reviewer" | "admin";

export function roleLabel(role: UserRole | null | undefined): string {
  if (role === "user") return "owner";
  return role ?? "";
}

export interface ApiAdminUser {
  id: string;
  email: string;
  username: string;
  role: UserRole;
  is_active: boolean;
  created_at: string;
}

export interface AdminUserPage {
  items: ApiAdminUser[];
  total: number;
}

export interface RoleAuditEntry {
  id: string;
  admin_id: string | null;
  target_user_id: string;
  previous_role: string;
  new_role: string;
  reason: string | null;
  created_at: string;
}

export async function listAdminUsers(query = "", limit = 100, offset = 0): Promise<AdminUserPage> {
  const params = new URLSearchParams({ limit: String(limit), offset: String(offset) });
  if (query.trim()) params.set("query", query.trim());
  return request(`/api/admin/users?${params.toString()}`);
}

export async function changeUserRole(userId: string, role: "user" | "reviewer", reason?: string): Promise<ApiAdminUser> {
  return request(`/api/admin/users/${encodeURIComponent(userId)}/role`, {
    method: "POST",
    body: JSON.stringify({ role, reason: reason?.trim() ? reason.trim() : null }),
  });
}

export async function listRoleAudit(limit = 100, offset = 0): Promise<RoleAuditEntry[]> {
  return request(`/api/admin/role-audit?limit=${limit}&offset=${offset}`);
}

export interface DevelopmentPassport {
  id: string;
  passport_id: string;
  title: string;
  repository_identifier: string;
  git_branch: string | null;
  session_ids: string[];
  evidence_digest: string;
  event_count: number;
  commit_count: number;
  agent_event_count: number;
  attribution_classification: string;
  artifact_id: string | null;
  submitted_at: string | null;
  created_at: string;
}

export interface DevelopmentPassportPage {
  items: DevelopmentPassport[];
  total: number;
}

export async function listDevelopmentPassports(limit = 20, offset = 0): Promise<DevelopmentPassportPage> {
  return request(`/api/development-passports?limit=${limit}&offset=${offset}`);
}

export async function createDevelopmentPassport(input: { title: string; session_ids: string[] }): Promise<DevelopmentPassport> {
  return request("/api/development-passports", { method: "POST", body: JSON.stringify(input) });
}

export async function submitDevelopmentPassport(passportId: string): Promise<DevelopmentPassport> {
  return request(`/api/development-passports/${encodeURIComponent(passportId)}/submit`, { method: "POST" });
}

export interface AttributionSummary {
  classification: string;
  provenance: string;
  coverage: { total_lines: number; attributed_lines: number; unknown_lines: number };
  contribution_lines: Record<string, number>;
  noted_limitations: string[];
}

export interface AttributionRegion {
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
  session_id: string | null;
  evidence_event_ids: string[];
  source_attribution_id: string | null;
  commit_sha: string | null;
  parent_commit_sha: string | null;
}

export interface AttributionHistoryEvent {
  id: string;
  event_type: string;
  relative_path: string;
  attribution_id: string | null;
  from_commit_sha: string | null;
  to_commit_sha: string | null;
  detail: Record<string, unknown> | null;
  occurred_at: string;
}

export interface AttributionFileSummary {
  repository_identifier: string;
  relative_path: string;
  revision_label: string;
  commit_sha: string | null;
  parent_commit_sha: string | null;
  file_digest: string;
  line_count: number;
  summary: AttributionSummary;
  updated_at: string;
}

export interface AttributionGraphBucket {
  contribution_type: string;
  lines: number;
  regions: number;
}

export interface AttributionCommitChange {
  commit_sha: string | null;
  relative_path: string;
  event_type: string;
  detail: Record<string, unknown> | null;
  occurred_at: string;
}

export interface AttributionGraph {
  repository_identifier: string | null;
  session_id: string | null;
  total_files: number;
  total_lines: number;
  attributed_lines: number;
  unknown_lines: number;
  buckets: AttributionGraphBucket[];
  file_classifications: Record<string, number>;
  files: AttributionFileSummary[];
  commit_changes: AttributionCommitChange[];
  provenance_counts: Record<string, number>;
  noted_limitations: string[];
}

export interface AttributionFileDetail {
  file: AttributionFileSummary;
  regions: AttributionRegion[];
  history: AttributionHistoryEvent[];
  revisions: Array<{
    revision_id: string;
    revision_label: string;
    commit_sha: string | null;
    parent_commit_sha: string | null;
    file_digest: string;
    line_count: number;
    change_kind: string | null;
    created_at: string;
  }>;
}

export async function getAttributionGraph(params: { repository_identifier?: string; session_id?: string; passport_id?: string } = {}): Promise<AttributionGraph> {
  const query = new URLSearchParams();
  if (params.repository_identifier) query.set("repository_identifier", params.repository_identifier);
  if (params.session_id) query.set("session_id", params.session_id);
  if (params.passport_id) query.set("passport_id", params.passport_id);
  const suffix = query.toString() ? `?${query.toString()}` : "";
  return request(`/api/attribution/graph${suffix}`);
}

export async function getAttributionFile(input: { repository_identifier: string; relative_path: string; revision_label?: string }): Promise<AttributionFileDetail> {
  const query = new URLSearchParams({
    repository_identifier: input.repository_identifier,
    relative_path: input.relative_path,
  });
  if (input.revision_label) query.set("revision_label", input.revision_label);
  return request(`/api/attribution/file?${query.toString()}`);
}
