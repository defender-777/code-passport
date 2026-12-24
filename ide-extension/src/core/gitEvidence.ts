/**
 * Pure parsers and helpers for git commit evidence.
 *
 * Only metadata is extracted: commit SHA, parent SHAs, commit timestamp,
 * changed paths with change types, and diff stats. Commit messages, diffs and
 * file contents are never read or uploaded.
 */

export type CommitChangeType = "created" | "modified" | "deleted" | "renamed";

export interface CommitChangedPath {
  path: string;
  changeType: CommitChangeType;
  previousPath?: string;
}

export interface CommitStats {
  filesChanged: number;
  insertions: number;
  deletions: number;
}

export interface ParsedCommitHeader {
  sha: string;
  parentShas: string[];
  timestamp: string;
}

export interface GitCommitEvidence {
  sha: string;
  parentSha: string | null;
  parentShas: string[];
  timestamp: string;
  changedPaths: CommitChangedPath[];
  changedPathsTruncated: boolean;
  stats: CommitStats;
  isMerge: boolean;
}

export interface ExcludedPathFilter {
  isExcluded(path: string): boolean;
}

export const MAX_COMMIT_PATHS = 200;
const COMMIT_SHA_PATTERN = /^[a-f0-9]{40}([a-f0-9]{24})?$/i;

export function isValidCommitSha(value: string): boolean {
  return COMMIT_SHA_PATTERN.test(value.trim());
}

/**
 * Parses output of:
 * `git log --format=%x1e%H%x1f%P%x1f%cI <range>`
 * (`%x1e` = record separator, `%x1f` = field separator).
 */
export function parseCommitLogOutput(output: string): ParsedCommitHeader[] {
  const commits: ParsedCommitHeader[] = [];
  for (const record of output.split("\x1e")) {
    const trimmed = record.trim();
    if (!trimmed) {
      continue;
    }
    const lines = trimmed.split(/\r?\n/);
    const fields = lines[0].split("\x1f");
    if (fields.length < 3) {
      continue;
    }
    const sha = fields[0].trim().toLowerCase();
    if (!isValidCommitSha(sha)) {
      continue;
    }
    const parentShas = fields[1]
      .trim()
      .split(/\s+/)
      .filter((item) => item && isValidCommitSha(item))
      .map((item) => item.toLowerCase());
    const timestampRaw = fields[2].trim();
    const parsed = new Date(timestampRaw);
    if (Number.isNaN(parsed.getTime())) {
      continue;
    }
    commits.push({
      sha,
      parentShas,
      timestamp: parsed.toISOString(),
    });
  }
  return commits;
}

function mapStatusLetter(letter: string): CommitChangeType {
  switch (letter.toUpperCase()) {
    case "A":
    case "C":
      return "created";
    case "D":
      return "deleted";
    case "R":
      return "renamed";
    default:
      return "modified";
  }
}

/**
 * Parses output of `git diff-tree --no-commit-id --name-status -r -M --root <sha>`.
 */
export function parseNameStatusOutput(output: string): CommitChangedPath[] {
  const changed: CommitChangedPath[] = [];
  for (const rawLine of output.split(/\r?\n/)) {
    const line = rawLine.trimEnd();
    if (!line) {
      continue;
    }
    const fields = line.split("\t");
    if (fields.length < 2) {
      continue;
    }
    const letter = fields[0][0] ?? "M";
    const changeType = mapStatusLetter(letter);
    if (changeType === "renamed" && fields.length >= 3) {
      const previousPath = fields[1].trim();
      const path = fields[2].trim();
      if (path && previousPath) {
        changed.push({ path, changeType, previousPath });
      }
      continue;
    }
    const path = fields[fields.length - 1].trim();
    if (!path) {
      continue;
    }
    if (changeType === "created" && fields.length >= 3 && letter.toUpperCase() === "C") {
      changed.push({
        path,
        changeType,
        previousPath: fields[1].trim() || undefined,
      });
      continue;
    }
    changed.push({ path, changeType });
  }
  return changed;
}

/**
 * Parses output of `git diff-tree --no-commit-id --numstat -r -M --root <sha>`.
 */
export function parseNumstatOutput(output: string): CommitStats {
  let filesChanged = 0;
  let insertions = 0;
  let deletions = 0;
  for (const rawLine of output.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) {
      continue;
    }
    const fields = line.split("\t");
    if (fields.length < 3) {
      continue;
    }
    filesChanged += 1;
    const added = Number.parseInt(fields[0], 10);
    const removed = Number.parseInt(fields[1], 10);
    if (Number.isFinite(added) && added > 0) {
      insertions += added;
    }
    if (Number.isFinite(removed) && removed > 0) {
      deletions += removed;
    }
  }
  return { filesChanged, insertions, deletions };
}

export function filterCommitPaths(
  paths: CommitChangedPath[],
  filter: ExcludedPathFilter,
  maxPaths: number = MAX_COMMIT_PATHS,
): { changedPaths: CommitChangedPath[]; truncated: boolean } {
  const kept = paths.filter(
    (entry) =>
      !filter.isExcluded(entry.path) &&
      (!entry.previousPath || !filter.isExcluded(entry.previousPath)),
  );
  if (kept.length <= maxPaths) {
    return { changedPaths: kept, truncated: false };
  }
  return { changedPaths: kept.slice(0, maxPaths), truncated: true };
}

export function buildCommitEvidence(
  header: ParsedCommitHeader,
  nameStatus: string,
  numstat: string,
  filter: ExcludedPathFilter,
  maxPaths: number = MAX_COMMIT_PATHS,
): GitCommitEvidence {
  const filtered = filterCommitPaths(
    parseNameStatusOutput(nameStatus),
    filter,
    maxPaths,
  );
  return {
    sha: header.sha,
    parentSha: header.parentShas[0] ?? null,
    parentShas: header.parentShas,
    timestamp: header.timestamp,
    changedPaths: filtered.changedPaths,
    changedPathsTruncated: filtered.truncated,
    stats: parseNumstatOutput(numstat),
    isMerge: header.parentShas.length > 1,
  };
}

/** Details payload sent to the backend (snake_case, metadata only). */
export function toCommitEventDetails(evidence: GitCommitEvidence): Record<string, unknown> {
  return {
    changed_paths: evidence.changedPaths.map((entry) => {
      const item: Record<string, string> = {
        path: entry.path,
        change_type: entry.changeType,
      };
      if (entry.previousPath) {
        item.previous_path = entry.previousPath;
      }
      return item;
    }),
    changed_paths_truncated: evidence.changedPathsTruncated,
    stats: {
      files_changed: evidence.stats.filesChanged,
      insertions: evidence.stats.insertions,
      deletions: evidence.stats.deletions,
    },
    is_merge: evidence.isMerge,
  };
}
