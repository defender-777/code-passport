export type EvidenceEventType =
  | "file_created"
  | "file_modified"
  | "file_deleted"
  | "file_renamed"
  | "session_started"
  | "session_stopped"
  | "branch_changed";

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
  occurred_at: string;
  evidence_source: string;
}

export interface DevelopmentSessionRecord {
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
  evidence_source: string;
  occurred_at: string;
  created_at: string;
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

export interface PassportState {
  connection: ConnectionState;
  repo: RepoInfo | null;
  session: ActiveSession | null;
  evidence: EvidenceState;
  excludedPatternCount: number;
  sourceContentCaptureEnabled: boolean;
}
