import {
  FileChange,
  SnapshotEntry,
  WorkingTreeChangeKind,
} from "./types";

export interface ParsedStatusLine {
  path: string;
  previousPath?: string;
  kind: WorkingTreeChangeKind;
  rawStatus: string;
}

function classifyStatus(status: string): WorkingTreeChangeKind {
  const index = status[0] ?? " ";
  const worktree = status[1] ?? " ";
  if (index === "?" || worktree === "?") {
    return "created";
  }
  if (index === "R") {
    return "renamed";
  }
  if (index === "C") {
    return "created";
  }
  if (index === "A") {
    return "created";
  }
  if (index === "D" || worktree === "D") {
    return "deleted";
  }
  return "modified";
}

/**
 * Parses `git status --porcelain=v1 -z --untracked-files=all` output.
 * With -z, renamed/copied entries are emitted as "XY NEW\0OLD\0".
 */
export function parseGitStatusPorcelain(output: string): ParsedStatusLine[] {
  const tokens = output.split("\0");
  const entries: ParsedStatusLine[] = [];
  let index = 0;
  while (index < tokens.length) {
    const token = tokens[index];
    index += 1;
    if (!token) {
      continue;
    }
    const rawStatus = token.slice(0, 2);
    if (token.length < 4 || token[2] !== " ") {
      continue;
    }
    const path = token.slice(3);
    let previousPath: string | undefined;
    const isRenameOrCopy = rawStatus[0] === "R" || rawStatus[0] === "C";
    if (isRenameOrCopy) {
      previousPath = tokens[index];
      index += 1;
      if (!previousPath) {
        previousPath = undefined;
      }
    }
    entries.push({
      path,
      previousPath,
      kind: classifyStatus(rawStatus),
      rawStatus,
    });
  }
  return entries;
}

export function toSnapshotMap(entries: SnapshotEntry[]): Map<string, SnapshotEntry> {
  const map = new Map<string, SnapshotEntry>();
  for (const entry of entries) {
    map.set(entry.path, entry);
  }
  return map;
}

function sameEntry(previous: SnapshotEntry, next: SnapshotEntry): boolean {
  return (
    previous.kind === next.kind &&
    previous.previousPath === next.previousPath &&
    previous.sha256 === next.sha256
  );
}

export interface DiffOptions {
  fileExists?: (relativePath: string) => boolean;
}

/**
 * Compares two working-tree snapshots and returns the file activity changes.
 * Snapshot maps contain only non-excluded changed paths.
 */
export function diffWorkingTreeSnapshots(
  previous: Map<string, SnapshotEntry>,
  next: Map<string, SnapshotEntry>,
  options: DiffOptions = {},
): FileChange[] {
  const changes: FileChange[] = [];
  const renamedFrom = new Set<string>();

  for (const entry of next.values()) {
    const prior = previous.get(entry.path);
    if (entry.kind === "renamed" && entry.previousPath) {
      renamedFrom.add(entry.previousPath);
      if (prior && sameEntry(prior, entry)) {
        continue;
      }
      if (
        prior &&
        prior.kind === "renamed" &&
        prior.previousPath === entry.previousPath
      ) {
        // The file was already reported as renamed; a later edit is a modification.
        changes.push({
          eventType: "file_modified",
          relativePath: entry.path,
          ...(entry.sha256 ? { sha256: entry.sha256 } : {}),
        });
        continue;
      }
      changes.push({
        eventType: "file_renamed",
        relativePath: entry.path,
        previousRelativePath: entry.previousPath,
        ...(entry.sha256 ? { sha256: entry.sha256 } : {}),
      });
      continue;
    }
    if (!prior) {
      const eventType =
        entry.kind === "deleted"
          ? "file_deleted"
          : entry.kind === "created"
            ? "file_created"
            : "file_modified";
      changes.push({
        eventType,
        relativePath: entry.path,
        ...(entry.sha256 ? { sha256: entry.sha256 } : {}),
      });
      continue;
    }
    if (sameEntry(prior, entry)) {
      continue;
    }
    if (entry.kind === "deleted") {
      changes.push({
        eventType: "file_deleted",
        relativePath: entry.path,
        ...(entry.sha256 ? { sha256: entry.sha256 } : {}),
      });
      continue;
    }
    if (prior.kind === "deleted" || prior.kind === "renamed") {
      changes.push({
        eventType: entry.kind === "created" ? "file_created" : "file_modified",
        relativePath: entry.path,
        ...(entry.sha256 ? { sha256: entry.sha256 } : {}),
      });
      continue;
    }
    changes.push({
      eventType: "file_modified",
      relativePath: entry.path,
      ...(entry.sha256 ? { sha256: entry.sha256 } : {}),
    });
  }

  for (const [path, prior] of previous.entries()) {
    if (next.has(path) || renamedFrom.has(path)) {
      continue;
    }
    if (prior.kind === "deleted") {
      continue;
    }
    if (options.fileExists && !options.fileExists(path)) {
      changes.push({
        eventType: "file_deleted",
        relativePath: path,
      });
    }
  }
  return changes;
}

export function summarizeKinds(
  entries: Iterable<SnapshotEntry>,
): { created: number; modified: number; deleted: number; renamed: number } {
  const summary = { created: 0, modified: 0, deleted: 0, renamed: 0 };
  for (const entry of entries) {
    summary[entry.kind] += 1;
  }
  return summary;
}
