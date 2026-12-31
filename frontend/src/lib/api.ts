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

export interface ScorecardEvidenceReference {
  kind: string;
  reference: string;
  detail: string;
}

export interface ScorecardCriterion {
  key: string;
  title: string;
  score: number;
  max_score: number;
  status: string;
  reason: string;
  evidence: ScorecardEvidenceReference[];
  missing_requirements: string[];
}

export interface ScorecardDimension {
  key: string;
  title: string;
  weight: number;
  score: number;
  max_score: number;
  provenance_status: string;
  reason: string;
  evidence: ScorecardEvidenceReference[];
  missing_requirements: string[];
  criteria_with_evidence: number;
  criteria_total: number;
  criteria: ScorecardCriterion[];
}

export interface ScorecardOverall {
  score: number | null;
  max_score: number;
  classification: string;
  evidence_completeness: {
    criteria_total: number;
    criteria_with_evidence: number;
    dimensions_with_evidence: number;
    dimensions_total: number;
    ratio: number;
  };
  insufficient_evidence: boolean;
  insufficient_reasons: string[];
  gating_failures: string[];
}

export interface ScorecardWarning {
  code: string;
  severity: string;
  message: string;
}

export interface ScorecardAction {
  code: string;
  action: string;
  reason: string;
}

export interface ScorecardResult {
  schema_version: string;
  scoring_definition_version: string;
  snapshot_digest: string;
  result_digest: string;
  evaluated_at: string;
  overall: ScorecardOverall;
  dimensions: ScorecardDimension[];
  warnings: ScorecardWarning[];
  recommended_actions: ScorecardAction[];
  attribution: {
    claim: "human_authored" | "agent_assisted" | "ai_generated" | "unknown";
    basis: string;
    verified: boolean;
    notes: string[];
    agent_activity: {
      total_events: number;
      linked_events: number;
      unlinked_events: number;
      direct_events: number;
      user_confirmed_events: number;
      inferred_events: number;
    };
    model: { known: boolean; id: string | null; source: string | null };
    file_activity_recorded: boolean;
    human_authorship_declared: boolean;
    artifact_linkage: {
      bound_generation_record: boolean;
      linked_agent_events: number;
      artifact_linked_events: number;
    };
    line_attribution?: {
      present: boolean;
      classification: string;
      provenance: string;
      coverage: { total_lines: number; attributed_lines: number; unknown_lines: number };
      contribution_lines: Record<string, number>;
      provenance_counts: Record<string, number>;
      evidence_event_ids: string[];
      verified: boolean;
    };
  };
  test_summary: {
    relevant_runs: number;
    unrelated_runs: number;
    failed_relevant_runs: number;
    untrusted_runs: number;
    invalid_runs: number;
    unverifiable_runs: number;
    untrusted_event_ids: string[];
    unrelated_reasons: Record<string, number>;
    contribution_basis: string;
    contribution_commit_shas: string[];
  };
  navigation: {
    artifact_id: string | null;
    passport_id: string | null;
    development_passport_id: string | null;
    session_ids: string[];
    commit_shas: string[];
    test_event_ids: string[];
    agent_event_ids: string[];
    attestation_id: string | null;
    reviewer_id: string | null;
    generation_record_id: string | null;
  };
  limitations: string[];
}

export interface Scorecard {
  id: string;
  subject_key: string;
  artifact_id: string | null;
  development_passport_id: string | null;
  requested_by: string;
  snapshot_digest: string;
  overall_score: number | null;
  classification: string;
  evidence_completeness: number;
  scoring_definition_version: string;
  created_at: string;
  result: ScorecardResult;
  evidence_changed: boolean;
  current_snapshot_digest: string | null;
  reused: boolean;
}

export interface ScorecardSummary {
  id: string;
  snapshot_digest: string;
  overall_score: number | null;
  classification: string;
  evidence_completeness: number;
  scoring_definition_version: string;
  created_at: string;
}

export interface ScorecardPage {
  items: ScorecardSummary[];
  total: number;
  limit: number;
  offset: number;
}

export async function generateArtifactScorecard(artifactId: string): Promise<Scorecard> {
  return request(`/api/artifacts/${encodeURIComponent(artifactId)}/scorecard`, { method: "POST" });
}

export async function getArtifactScorecard(artifactId: string): Promise<Scorecard> {
  return request(`/api/artifacts/${encodeURIComponent(artifactId)}/scorecard`);
}

export async function recalculateArtifactScorecard(artifactId: string): Promise<Scorecard> {
  return request(`/api/artifacts/${encodeURIComponent(artifactId)}/scorecard/recalculate`, { method: "POST" });
}

export async function listArtifactScorecards(artifactId: string, limit = 20, offset = 0): Promise<ScorecardPage> {
  return request(`/api/artifacts/${encodeURIComponent(artifactId)}/scorecard/history?limit=${limit}&offset=${offset}`);
}

export async function generateDevelopmentPassportScorecard(passportId: string): Promise<Scorecard> {
  return request(`/api/development-passports/${encodeURIComponent(passportId)}/scorecard`, { method: "POST" });
}

export async function getDevelopmentPassportScorecard(passportId: string): Promise<Scorecard> {
  return request(`/api/development-passports/${encodeURIComponent(passportId)}/scorecard`);
}

export async function recalculateDevelopmentPassportScorecard(passportId: string): Promise<Scorecard> {
  return request(`/api/development-passports/${encodeURIComponent(passportId)}/scorecard/recalculate`, { method: "POST" });
}

export async function listDevelopmentPassportScorecards(passportId: string, limit = 20, offset = 0): Promise<ScorecardPage> {
  return request(`/api/development-passports/${encodeURIComponent(passportId)}/scorecard/history?limit=${limit}&offset=${offset}`);
}

export async function getScorecard(scorecardId: string): Promise<Scorecard> {
  return request(`/api/scorecards/${encodeURIComponent(scorecardId)}`);
}

export interface ScorecardDimensionExplanation {
  scorecard_id: string;
  snapshot_digest: string;
  scoring_definition_version: string;
  dimension: ScorecardDimension;
}

export async function getScorecardDimension(scorecardId: string, dimensionKey: string): Promise<ScorecardDimensionExplanation> {
  return request(`/api/scorecards/${encodeURIComponent(scorecardId)}/dimensions/${encodeURIComponent(dimensionKey)}`);
}

export type InvestigationType = "commit" | "file" | "bug_description" | "regression";

export interface InvestigationRequest {
  investigation_type: InvestigationType;
  commit_sha?: string;
  base_commit?: string;
  head_commit?: string;
  file_path?: string;
  bug_description?: string;
  error_message?: string;
  stack_trace?: string;
  repository_identifier?: string;
}

export interface InvestigationEvidenceRef {
  kind: string;
  id: string;
  detail?: string | null;
}

export interface InvestigationAffectedFile {
  path: string;
  change_types: string[];
  commit_shas: string[];
  evidence_event_ids: string[];
  matched_by: string[];
}

export interface InvestigationCommit {
  commit_sha: string;
  short_sha: string;
  relation:
    | "requested"
    | "ancestor"
    | "regression_range"
    | "changed_file"
    | "file_activity_reference"
    | "shared_file"
    | "keyword_match"
    | "base_commit";
  certainty: "confirmed" | "probable" | "unknown";
  evidence_status:
    | "independently_recorded"
    | "event_referenced"
    | "parent_reference"
    | "session_boundary_reference"
    | "unknown";
  basis: string;
  git_branch: string | null;
  occurred_at: string | null;
  parent_shas: string[];
  changed_paths: Array<{ path: string; change_type: string; previous_path: string | null }>;
  stats: { files_changed: number; insertions: number; deletions: number } | null;
  evidence_event_ids: string[];
  parent_reference_child_shas: string[];
  parent_reference_event_ids: string[];
  session_ids: string[];
}

export interface InvestigationCodeChange {
  commit_sha: string;
  path: string;
  previous_path: string | null;
  change_type: string;
  description: string;
  certainty: "confirmed" | "probable";
  basis: string;
  diff_available: boolean;
  evidence_event_ids: string[];
}

export interface InvestigationSessionOrigin {
  session: DevelopmentSessionRead;
  certainty: "confirmed" | "probable";
  file_activity_confirmed: boolean;
  code_introduction_established: false;
  correlation_basis: Array<{ basis: string; description: string; certainty: string; establishes: "commit_link" | "file_activity" | "keyword_activity" | "ancestry"; commit_sha: string | null; evidence_event_ids: string[] }>;
  related_commits: string[];
  evidence: Array<{ event_id: string; event_type: string; occurred_at: string; summary: string; relative_path: string | null; commit_sha: string | null }>;
  total_events: number;
  integrity_status: string;
}

export interface InvestigationAgentEntry {
  evidence_event_id: string;
  session_id: string;
  agent_name: string;
  agent_version: string | null;
  event_kind: string;
  classification: string;
  classification_basis: string;
  directly_observed: boolean;
  user_confirmed: boolean;
  model_id: string | null;
  model_identification_provenance: string;
  affected_paths: string[];
  overlapping_changed_paths: string[];
  occurred_at: string;
  link_basis: string;
  link_certainty: "confirmed" | "probable";
}

export interface InvestigationTestExecution {
  evidence_event_id: string;
  session_id: string;
  command_label: string | null;
  task_id: string | null;
  occurred_at: string;
  exit_status: number | null;
  success: boolean;
  commit_sha: string | null;
  git_branch: string | null;
  association: "same_commit" | "linked_session";
  association_certainty: "confirmed" | "probable";
  subsequent_to_target_commit: boolean | null;
  coverage_certainty: "unknown";
}

export interface InvestigationReviewRecord {
  artifact_id: string;
  passport_id: string;
  language: string | null;
  content_hash: string;
  authorship_type: string;
  approval_status: string;
  link_basis: string[];
  linked_session_ids: string[];
  review_decisions: Array<{ audit_id: string; decision: string; reviewer_username: string | null; reason: string | null; created_at: string }>;
  reviewer_approval_status: string;
  owner_attestation_status: "attested" | "not_attested";
  attestations: Array<{ attestation_id: string; created_at: string; rekor_status: string; rekor_verified: boolean }>;
  artifact_verification_status: string;
  separation_note: string;
}

export interface InvestigationResult {
  investigation_id: string;
  generated_at: string;
  input: {
    investigation_type: InvestigationType;
    commit_sha: string | null;
    resolved_commit_sha: string | null;
    commit_resolution_kind: string | null;
    base_commit: string | null;
    resolved_base_commit: string | null;
    base_resolution_kind: string | null;
    head_commit: string | null;
    resolved_head_commit: string | null;
    head_resolution_kind: string | null;
    file_path: string | null;
    bug_description: string | null;
    error_message: string | null;
    stack_trace: string | null;
    repository_identifier: string | null;
    extracted_path_hints: string[];
    extracted_keywords: string[];
  };
  overview: {
    input_summary: string;
    repository_identifiers: string[];
    affected_files: InvestigationAffectedFile[];
    relevant_commits: InvestigationCommit[];
    regression_range_complete: boolean | null;
    regression_incomplete_reasons: string[];
  };
  code_changes: InvestigationCodeChange[];
  code_change_limitations: string[];
  development_origin: {
    linkage_status: "linked_confirmed" | "linked_probable" | "not_linked";
    sessions: InvestigationSessionOrigin[];
    limitations: string[];
  };
  ai_contribution: {
    entries: InvestigationAgentEntry[];
    agent_identities: string[];
    model_evidence: Array<{ model_id: string; identification_provenance: string; agent_names: string[]; evidence_event_ids: string[] }>;
    entries_without_model: number;
    human_ai_attribution: string;
    attribution_note: string;
    limitations: string[];
  };
  tests: {
    executions: InvestigationTestExecution[];
    missing_test_evidence: boolean;
    notes: string[];
  };
  review: {
    artifacts: InvestigationReviewRecord[];
    development_passports: Array<{ development_passport_id: string; passport_id: string; title: string; submitted_at: string | null; artifact_id: string | null; session_ids: string[] }>;
    limitations: string[];
  };
  evidence_gaps: Array<{ code: string; message: string; severity: string; related: InvestigationEvidenceRef[] }>;
  conclusion: {
    confirmed_findings: Array<{ statement: string; certainty: "confirmed"; basis: string; evidence_refs: InvestigationEvidenceRef[] }>;
    probable_correlations: Array<{ statement: string; certainty: "probable"; basis: string; evidence_refs: InvestigationEvidenceRef[] }>;
    unresolved_questions: string[];
  };
  graph: {
    nodes: Array<{ node_id: string; kind: string; label: string; certainty: string; attributes: Record<string, unknown>; navigation: Record<string, unknown> }>;
    edges: Array<{ source: string; target: string; relationship: string; certainty: string; basis: string; establishes: string | null; evidence_event_ids: string[] }>;
    reused_evidence_identifiers: string[];
    notes: string[];
  };
}

export async function investigateBugOrigin(input: InvestigationRequest): Promise<InvestigationResult> {
  return request("/api/investigations", { method: "POST", body: JSON.stringify(input) });
}
