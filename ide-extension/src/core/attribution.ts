import { createHash } from "node:crypto";

/**
 * Human–AI code attribution helpers.
 *
 * Only SHA-256 digests ever leave the machine: one digest per normalized line
 * plus a digest of the whole file. No source content is sent, stored or
 * logged. Attribution is never inferred here — the backend derives it from
 * recorded evidence and validates every supplied line position against the
 * recorded line digests.
 */

export interface LineScope {
  start_line: number;
  end_line: number;
  line_hashes: string[];
}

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
  revisionLabel?: string;
  commitSha?: string | null;
  parentCommitSha?: string | null;
  gitBranch?: string | null;
  previousRelativePath?: string;
  changeKind?: "created" | "modified" | "renamed" | "deleted";
}

export interface LineRange {
  startLine: number;
  endLine: number;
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
  return line.trimEnd();
}

/** One SHA-256 digest per normalized line; a trailing newline adds no line. */
export function attributionLineHashes(content: string): string[] {
  const lines = content.split("\n");
  if (lines.at(-1) === "") {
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
export function parseLineRanges(value: string): LineRange[] | null {
  const trimmed = value.trim();
  if (!trimmed) {
    return null;
  }
  const ranges: LineRange[] = [];
  for (const part of trimmed.split(",")) {
    const token = part.trim();
    const dashIndex = token.indexOf("-");
    if (dashIndex === -1) {
      if (!/^\d+$/.test(token)) {
        return null;
      }
      const startLine = Number(token);
      if (startLine < 1) {
        return null;
      }
      ranges.push({ startLine, endLine: startLine });
      continue;
    }
    const startToken = token.slice(0, dashIndex).trim();
    const endToken = token.slice(dashIndex + 1).trim();
    if (!/^\d+$/.test(startToken) || !/^\d+$/.test(endToken)) {
      return null;
    }
    const startLine = Number(startToken);
    const endLine = Number(endToken);
    if (startLine < 1 || endLine < startLine) {
      return null;
    }
    ranges.push({ startLine, endLine });
  }
  return ranges.length > 0 ? ranges : null;
}

/**
 * Builds occurrence-aware line scopes: each scope carries the 1-based range and
 * one digest per line, so identical lines in different positions are never
 * conflated. Out-of-range lines are clipped to the file (never guessed).
 */
export function buildLineScopes(
  content: string,
  ranges: readonly LineRange[],
): LineScope[] {
  const hashes = attributionLineHashes(content);
  const scopes: LineScope[] = [];
  for (const range of ranges) {
    const start = Math.max(1, Math.floor(range.startLine));
    const end = Math.min(hashes.length, Math.floor(range.endLine));
    if (end < start) {
      continue;
    }
    scopes.push({
      start_line: start,
      end_line: end,
      line_hashes: hashes.slice(start - 1, end),
    });
  }
  return scopes;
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
  if (input.revisionLabel) {
    payload.revision_label = input.revisionLabel;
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
 * Collects the validated line scopes a developer confirmed for agent activity.
 * Returns undefined when nothing could be located (the claim then needs an
 * exact content digest, and unattributed lines stay unknown).
 */
export function buildConfirmedLineScope(
  files: ReadonlyArray<{ path: string; content: string }>,
  rangesByPath: Record<string, readonly LineRange[] | null> = {},
): { lineScopesByPath: Record<string, LineScope[]>; contentDigest?: string } | undefined {
  const lineScopesByPath: Record<string, LineScope[]> = {};
  for (const file of files) {
    const ranges = rangesByPath[file.path] ?? null;
    let scopes: LineScope[] = [];
    if (ranges && ranges.length > 0) {
      scopes = buildLineScopes(file.content, ranges);
    } else {
      const hashes = attributionLineHashes(file.content);
      if (hashes.length > 0) {
        scopes = [{ start_line: 1, end_line: hashes.length, line_hashes: hashes }];
      }
    }
    if (scopes.length > 0) {
      lineScopesByPath[file.path] = scopes;
    }
  }
  if (Object.keys(lineScopesByPath).length === 0) {
    return undefined;
  }
  if (files.length === 1) {
    return {
      lineScopesByPath,
      contentDigest: attributionFileDigest(files[0].content),
    };
  }
  return { lineScopesByPath };
}
