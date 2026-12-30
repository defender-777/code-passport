import { createHash } from "node:crypto";

/**
 * Human–AI code attribution helpers.
 *
 * Only SHA-256 digests ever leave the machine: a digest per normalized line and
 * a digest of the whole file. No source content is sent, stored or logged.
 * Attribution is never inferred here — the backend derives it from recorded
 * evidence (session file events, developer-confirmed agent activity, verified
 * generation records).
 */

export interface AttributionRevisionPayload {
  repository_identifier: string;
  relative_path: string;
  revision_label?: string;
  commit_sha?: string;
  parent_commit_sha?: string;
  git_branch?: string;
  session_id?: string;
  file_digest: string;
  line_hashes: string[];
  previous_relative_path?: string;
  change_kind?: "created" | "modified" | "renamed" | "deleted";
}

export interface AttributionRevisionInput {
  repositoryIdentifier: string;
  relativePath: string;
  content: string | null;
  sessionId?: string;
  commitSha?: string | null;
  parentCommitSha?: string | null;
  gitBranch?: string | null;
  previousRelativePath?: string;
  changeKind?: "created" | "modified" | "renamed" | "deleted";
}

const EMPTY_FILE_DIGEST = createHash("sha256").update("", "utf8").digest("hex");

function sha256Hex(value: string): string {
  return createHash("sha256").update(value, "utf8").digest("hex");
}

/**
 * Normalizes one line before hashing: CR is dropped and trailing spaces/tabs
 * are ignored so a whitespace-only edit does not look like new code.
 * Indentation is preserved because it is a real (human-originated) edit.
 */
export function normalizeAttributionLine(line: string): string {
  return line.replace(/\r$/, "").replace(/[ \t]+$/, "");
}

/** One SHA-256 digest per normalized line; a trailing newline adds no line. */
export function attributionLineHashes(content: string): string[] {
  const lines = content.split("\n");
  if (lines.length > 0 && lines[lines.length - 1] === "") {
    lines.pop();
  }
  return lines.map((line) => sha256Hex(normalizeAttributionLine(line)));
}

export function attributionFileDigest(content: string): string {
  return sha256Hex(content);
}

/** Line hashes for an inclusive 1-based line range of a file, when known. */
export function lineHashesForRange(
  content: string,
  startLine?: number,
  endLine?: number,
): string[] {
  const hashes = attributionLineHashes(content);
  if (startLine === undefined || endLine === undefined) {
    return hashes;
  }
  const start = Math.max(1, Math.floor(startLine));
  const end = Math.min(hashes.length, Math.floor(endLine));
  if (end < start) {
    return [];
  }
  return hashes.slice(start - 1, end);
}

/** Parses developer-supplied ranges such as "12-40, 55-60" (never guessed). */
export function parseLineRanges(
  value: string,
): Array<{ startLine: number; endLine: number }> | null {
  const trimmed = value.trim();
  if (!trimmed) {
    return null;
  }
  const ranges: Array<{ startLine: number; endLine: number }> = [];
  for (const part of trimmed.split(",")) {
    const match = /^\s*(\d+)\s*(?:-\s*(\d+)\s*)?$/.exec(part);
    if (!match) {
      return null;
    }
    const startLine = Number(match[1]);
    const endLine = match[2] ? Number(match[2]) : startLine;
    if (startLine < 1 || endLine < startLine) {
      return null;
    }
    ranges.push({ startLine, endLine });
  }
  return ranges.length > 0 ? ranges : null;
}

/**
 * Builds the hash-only revision snapshot for one file change. A deleted file
 * is represented by an empty line list so the backend records the deletion in
 * attribution history instead of silently dropping it.
 */
export function buildAttributionRevision(
  input: AttributionRevisionInput,
): AttributionRevisionPayload {
  const deleted = input.changeKind === "deleted" || input.content === null;
  const content = deleted ? "" : (input.content ?? "");
  const payload: AttributionRevisionPayload = {
    repository_identifier: input.repositoryIdentifier,
    relative_path: input.relativePath,
    file_digest: deleted ? EMPTY_FILE_DIGEST : attributionFileDigest(content),
    line_hashes: deleted ? [] : attributionLineHashes(content),
  };
  if (input.sessionId) {
    payload.session_id = input.sessionId;
  }
  if (input.commitSha) {
    payload.commit_sha = input.commitSha;
  }
  if (input.parentCommitSha) {
    payload.parent_commit_sha = input.parentCommitSha;
  }
  if (input.gitBranch) {
    payload.git_branch = input.gitBranch;
  }
  if (input.previousRelativePath) {
    payload.previous_relative_path = input.previousRelativePath;
  }
  if (input.changeKind) {
    payload.change_kind = input.changeKind;
  }
  return payload;
}

/**
 * Collects the line-hash scope a developer confirmed for an agent activity.
 * Returns undefined when nothing could be located (the claim then falls back to
 * the content digest, and the backend keeps unattributed lines unknown).
 */
export function buildConfirmedLineScope(
  files: ReadonlyArray<{ path: string; content: string }>,
  rangesByPath: Record<string, Array<{ startLine: number; endLine: number }> | null> = {},
): { lineHashesByPath: Record<string, string[]>; contentDigest?: string } | undefined {
  const lineHashesByPath: Record<string, string[]> = {};
  for (const file of files) {
    const ranges = rangesByPath[file.path] ?? null;
    const hashes: string[] = [];
    if (!ranges || ranges.length === 0) {
      hashes.push(...attributionLineHashes(file.content));
    } else {
      for (const range of ranges) {
        hashes.push(...lineHashesForRange(file.content, range.startLine, range.endLine));
      }
    }
    if (hashes.length > 0) {
      lineHashesByPath[file.path] = hashes;
    }
  }
  if (Object.keys(lineHashesByPath).length === 0) {
    return undefined;
  }
  if (files.length === 1) {
    return {
      lineHashesByPath,
      contentDigest: attributionFileDigest(files[0].content),
    };
  }
  return { lineHashesByPath };
}
