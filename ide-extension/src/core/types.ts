export type EvidenceEventType =
  | "file_created"
  | "file_modified"
  | "file_deleted"
  | "file_renamed"
  | "session_started"
  | "session_stopped"
  | "branch_changed"
  | "commit_created"
  | "repository_changed"
  | "test_run"
  | "build_run"
  | "agent_activity"
  | "session_paused"
  | "session_resumed"
  | "authorship_confirmed";

export interface EvidenceEventPayload {
  event_id: string;
  session_id: string;
  repository_identifier: string;
  event_type: EvidenceEventType;
  relative_path: string;
  previous_relative_path?: string;
  content_sha256?: string;
  git_branch?: string;
  commit_sha?: string;
  parent_sha?: string;
  artifact_id?: string;
  details?: Record<string, unknown>;
  occurred_at: string;
  evidence_source: string;
}

export interface DevelopmentPassportRecord {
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

export interface DevelopmentSessionRecord {
  id: string;
  repository_identifier: string;
  repository_name: string | null;
  git_branch: string | null;
  start_commit_sha: string | null;
  end_commit_sha: string | null;
  status: "active" | "paused" | "completed";
  started_at: string;
  ended_at: string | null;
  created_at: string;
  event_count: number;
}

export interface EvidenceEventRecord {
  id: string;
  event_id: string;
  session_id: string;
  event_type: EvidenceEventType;
  relative_path: string;
  previous_relative_path: string | null;
  content_sha256: string | null;
  git_branch: string | null;
  commit_sha: string | null;
  parent_sha?: string | null;
  repository_identifier?: string | null;
  artifact_id?: string | null;
  details?: Record<string, unknown> | null;
  sequence?: number | null;
  prev_hash?: string | null;
  event_hash?: string | null;
  evidence_source: string;
  occurred_at: string;
  created_at: string;
  validation?: EventValidation | null;
}

export interface ValidationIssue {
  code: string;
  message: string;
  severity: "warning" | "error";
}

export interface EventValidation {
  status: "valid" | "warning" | "invalid" | "unverifiable";
  issues: ValidationIssue[];
}

export interface IntegritySummary {
  status: "valid" | "partial" | "broken" | "tampered" | "empty";
  verified_events: number;
  unverifiable_events: number;
  tampered_events: number;
  missing_sequences: number[];
  issues: ValidationIssue[];
  checked_at: string;
}

export interface CommitChangedPathRecord {
  path: string;
  change_type: "created" | "modified" | "deleted" | "renamed";
  previous_path?: string | null;
}

export interface CommitSummaryRecord {
  event_id: string;
  commit_sha: string;
  parent_sha: string | null;
  git_branch: string | null;
  occurred_at: string;
  changed_paths: CommitChangedPathRecord[];
  changed_paths_truncated: boolean;
  stats: {
    files_changed: number;
    insertions: number;
    deletions: number;
  } | null;
  is_merge: boolean;
  validation: EventValidation;
}

export interface FileActivitySummaryRecord {
  total_events: number;
  unique_paths: number;
  created: number;
  modified: number;
  deleted: number;
  renamed: number;
}

export interface OperationSummaryRecord {
  event_id: string;
  operation_type: "test" | "build";
  command_label: string | null;
  task_id: string | null;
  started_at: string | null;
  completed_at: string | null;
  exit_status: number | null;
  success: boolean;
  commit_sha: string | null;
  git_branch: string | null;
  source: string | null;
  validation: EventValidation;
}

export interface LinkedArtifactRecord {
  id: string;
  passport_id: string;
  language: string;
  content_hash: string;
  authorship_type: string;
  link_basis: "artifact_id" | "content_hash_match";
  note: string;
}

export interface TimelineEntryRecord {
  kind:
    | "session"
    | "commit"
    | "branch"
    | "file_activity"
    | "test"
    | "build"
    | "repository"
    | "other";
  timestamp: string;
  event_id: string;
  event_type: EvidenceEventType;
  summary: string;
  relative_path: string | null;
  previous_relative_path: string | null;
  commit_sha: string | null;
  git_branch: string | null;
  validation: EventValidation;
}

export interface TimelineValidationSummaryRecord {
  status: "valid" | "warning" | "invalid" | "unverifiable";
  total_events: number;
  valid_events: number;
  warning_events: number;
  invalid_events: number;
  unverifiable_events: number;
  issue_counts: Record<string, number>;
  issues: ValidationIssue[];
}

export interface SessionTimeline {
  session: DevelopmentSessionRecord;
  entries: TimelineEntryRecord[];
  commits: CommitSummaryRecord[];
  file_activity_summary: FileActivitySummaryRecord;
  operations: OperationSummaryRecord[];
  linked_artifacts: LinkedArtifactRecord[];
  validation: TimelineValidationSummaryRecord;
  integrity: IntegritySummary;
  total_entries: number;
  limit: number;
  offset: number;
}

export interface EvidenceEventList {
  items: EvidenceEventRecord[];
  total: number;
  limit: number;
  offset: number;
  event_counts: Record<string, number>;
}

export interface EvidenceSubmitResult {
  accepted: number;
  duplicates: number;
  total_events: number;
}

export interface SessionActivity {
  session: DevelopmentSessionRecord;
  events: EvidenceEventRecord[];
  total_events: number;
  event_counts: Record<string, number>;
  limit: number;
  offset: number;
}

export interface SessionList {
  items: DevelopmentSessionRecord[];
  total: number;
  limit: number;
  offset: number;
}

export interface LoginResponse {
  access_token: string;
  token_type: string;
  expires_in: number;
}

export interface UserInfo {
  id: string;
  email: string;
  username: string;
  role: string;
  created_at: string;
}

export interface SessionCreateRequest {
  repository_identifier: string;
  repository_name?: string;
  git_branch?: string;
  start_commit_sha?: string;
  started_at?: string;
}

export interface SessionCompleteRequest {
  end_commit_sha?: string;
  ended_at?: string;
}

export type WorkingTreeChangeKind = "created" | "modified" | "deleted" | "renamed";

export interface SnapshotEntry {
  path: string;
  kind: WorkingTreeChangeKind;
  previousPath?: string;
  sha256?: string;
}

export interface FileChange {
  eventType: EvidenceEventType;
  relativePath: string;
  previousRelativePath?: string;
  sha256?: string;
}

export interface RepoInfo {
  name: string;
  root: string;
  identifier: string;
  branch: string;
  headSha: string | null;
  remoteUrl: string | null;
  dirtyCount: number;
  changeSummary: {
    created: number;
    modified: number;
    deleted: number;
    renamed: number;
  };
}

export interface ActiveSession {
  id: string;
  repositoryIdentifier: string;
  repositoryName: string;
  branch: string;
  startCommitSha: string | null;
  startedAt: string;
  eventCount: number;
  status: "active";
}

export interface LocalActivityItem {
  eventId: string;
  eventType: EvidenceEventType;
  relativePath: string;
  timestamp: string;
  sha256?: string;
  synced: boolean;
  validationStatus?: string;
  validationIssue?: string;
}

export interface LocalCommitItem {
  sha: string;
  parentSha: string | null;
  branch: string;
  timestamp: string;
  filesChanged: number;
  insertions: number;
  deletions: number;
  changedPaths: number;
  isMerge: boolean;
}

export interface OperationStatusItem {
  operationType: "test" | "build";
  commandLabel: string;
  timestamp: string;
  exitStatus: number | null;
  success: boolean;
  source: string;
  commitSha: string | null;
}

export interface ConnectionState {
  status: "connected" | "disconnected" | "expired";
  email?: string;
  username?: string;
  baseUrl: string;
}

export interface EvidenceState {
  pending: number;
  failed: number;
  synced: number;
  lastSyncAt: string | null;
  syncState: "idle" | "syncing" | "error";
  lastError: string | null;
  recent: LocalActivityItem[];
}

export interface TimelineUiState {
  loading: boolean;
  error: string | null;
  fetchedAt: string | null;
  sessionId: string | null;
  entries: TimelineEntryRecord[];
  commits: CommitSummaryRecord[];
  operations: OperationSummaryRecord[];
  validation: TimelineValidationSummaryRecord | null;
  integrity: IntegritySummary | null;
  fileSummary: FileActivitySummaryRecord | null;
  linkedArtifacts: LinkedArtifactRecord[];
}

export interface GitEvidenceUiState {
  commits: LocalCommitItem[];
  lastError: string | null;
}

export interface OperationsUiState {
  test: OperationStatusItem | null;
  build: OperationStatusItem | null;
  lastError: string | null;
}


export interface AgentIntegrationView {
  agentName: string;
  displayName: string;
  enabled: boolean;
  detected: boolean;
  mode: "automatic" | "confirmation" | "unsupported" | "disabled";
  health: {
    status: "ready" | "needs_setup" | "unavailable" | "error";
    detail?: string;
  };
  supportedEventTypes: string[];
  eventCapture: "authorized_hook" | "developer_confirmed" | "unsupported";
  lineAttribution:
    | "observed_line_scopes"
    | "developer_confirmed_only"
    | "unsupported";
  validatedScopeEvents: number;
  capturedEvents: number;
  pendingEvents: number;
  activeSessions: string[];
  lastCapturedAt: string | null;
  lastError: string | null;
  limitations: string[];
  setupDetail: string | null;
}

export interface PassportState {
  connection: ConnectionState;
  repo: RepoInfo | null;
  session: ActiveSession | null;
  evidence: EvidenceState;
  timeline: TimelineUiState;
  gitEvidence: GitEvidenceUiState;
  operations: OperationsUiState;
  excludedPatternCount: number;
  sourceContentCaptureEnabled: boolean;
  agentIntegrations?: AgentIntegrationView[];
}
