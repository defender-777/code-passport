import { promises as fs } from "node:fs";
import path from "node:path";

/**
 * Shared helpers for documented coding-agent hooks.
 *
 * Hooks run inside the agent and write a sanitized, hash-only JSONL spool
 * record (event metadata, relative paths and optional validated line-hash
 * scopes). They never write prompts, model output or source content. The
 * extension reads new lines from the spool and feeds them into the existing
 * agent normalizer and evidence pipeline.
 */

export function toWorkspaceRelativePath(
  workspaceRoot: string,
  rawPath: string,
): string | null {
  if (!rawPath || rawPath.includes("\u0000")) {
    return null;
  }
  const normalized = rawPath.replaceAll("\\", "/");
  const absolute = path.isAbsolute(normalized)
    ? path.resolve(normalized)
    : path.resolve(workspaceRoot, normalized);
  const relative = path.relative(workspaceRoot, absolute).replaceAll("\\", "/");
  if (!relative || relative === "." || relative.startsWith("..") || path.isAbsolute(relative)) {
    return null;
  }
  return relative;
}

export function spoolPath(workspaceRoot: string, agentFile: string): string {
  return path.join(workspaceRoot, ".code-passport", "agent-events", agentFile);
}

export function hookScriptPath(workspaceRoot: string, scriptName: string): string {
  return path.join(workspaceRoot, ".code-passport", "hooks", scriptName);
}

export class JsonlSpoolReader {
  private offset = 0;

  constructor(private readonly filePath: string) {}

  reset(): void {
    this.offset = 0;
  }

  async readNew(): Promise<Array<Record<string, unknown>>> {
    let content: string;
    try {
      content = await fs.readFile(this.filePath, "utf8");
    } catch {
      return [];
    }
    if (content.length < this.offset) {
      // The spool was truncated or replaced: start from the beginning.
      this.offset = 0;
    }
    let chunk = content.slice(this.offset);
    if (!chunk) {
      return [];
    }
    let complete = chunk;
    if (!chunk.endsWith("\n")) {
      const lastBreak = chunk.lastIndexOf("\n");
      if (lastBreak < 0) {
        return [];
      }
      complete = chunk.slice(0, lastBreak + 1);
    }
    chunk = complete;
    this.offset += chunk.length;
    const records: Array<Record<string, unknown>> = [];
    for (const line of chunk.split("\n")) {
      const trimmed = line.trim();
      if (!trimmed) {
        continue;
      }
      try {
        const parsed: unknown = JSON.parse(trimmed);
        if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
          records.push(parsed as Record<string, unknown>);
        }
      } catch {
        // A malformed hook line must never block later valid records.
      }
    }
    return records;
  }
}

export async function readJsonConfig(
  configPath: string,
): Promise<Record<string, unknown>> {
  try {
    const raw = await fs.readFile(configPath, "utf8");
    const parsed: unknown = JSON.parse(raw);
    return parsed && typeof parsed === "object" && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : {};
  } catch {
    return {};
  }
}

function hookGroupHasCommand(group: unknown, command: string): boolean {
  if (!group || typeof group !== "object") {
    return false;
  }
  const hooks = (group as { hooks?: unknown }).hooks;
  if (!Array.isArray(hooks)) {
    return false;
  }
  return hooks.some(
    (handler) =>
      Boolean(handler) &&
      typeof handler === "object" &&
      (handler as { command?: unknown }).command === command,
  );
}

function hookGroupCommand(group: Record<string, unknown>): string {
  const hooks = group.hooks;
  if (!Array.isArray(hooks) || hooks.length === 0) {
    return "";
  }
  const first = hooks[0] as { command?: unknown } | null;
  return typeof first?.command === "string" ? first.command : "";
}

function mergeEventGroups(
  current: unknown[],
  groups: Array<Record<string, unknown>>,
): unknown[] {
  const merged = [...current];
  for (const group of groups) {
    const command = hookGroupCommand(group);
    if (!merged.some((item) => hookGroupHasCommand(item, command))) {
      merged.push(group);
    }
  }
  return merged;
}

function hooksRecord(config: Record<string, unknown>): Record<string, unknown> {
  if (
    config.hooks &&
    typeof config.hooks === "object" &&
    !Array.isArray(config.hooks)
  ) {
    return config.hooks as Record<string, unknown>;
  }
  return {};
}

/**
 * Merge hook entries into an existing JSON config without removing unrelated
 * keys or hooks. Existing matching command entries are kept idempotently.
 */
export async function mergeHookConfig(
  configPath: string,
  additions: Record<string, Array<Record<string, unknown>>>,
): Promise<void> {
  const config = await readJsonConfig(configPath);
  const hooks = hooksRecord(config);
  for (const [eventName, groups] of Object.entries(additions)) {
    const current = Array.isArray(hooks[eventName]) ? (hooks[eventName] as unknown[]) : [];
    hooks[eventName] = mergeEventGroups(current, groups);
  }
  config.hooks = hooks;
  await fs.mkdir(path.dirname(configPath), { recursive: true });
  await fs.writeFile(configPath, `${JSON.stringify(config, null, 2)}\n`, "utf8");
}

export async function writeHookScript(
  workspaceRoot: string,
  scriptName: string,
  content: string,
): Promise<string> {
  const scriptPath = hookScriptPath(workspaceRoot, scriptName);
  await fs.mkdir(path.dirname(scriptPath), { recursive: true });
  await fs.writeFile(scriptPath, content, "utf8");
  return scriptPath;
}

export function asString(value: unknown): string | undefined {
  return typeof value === "string" && value.trim() ? value : undefined;
}

export function collectRawPaths(record: Record<string, unknown>): string[] {
  const rawPaths: string[] = [];
  if (Array.isArray(record.affected_paths)) {
    for (const item of record.affected_paths) {
      if (typeof item === "string") {
        rawPaths.push(item);
      }
    }
  }
  if (typeof record.file_path === "string") {
    rawPaths.push(record.file_path);
  }
  const toolInput = record.tool_input;
  if (!toolInput || typeof toolInput !== "object") {
    return rawPaths;
  }
  const input = toolInput as Record<string, unknown>;
  for (const key of ["file_path", "notebook_path"]) {
    if (typeof input[key] === "string") {
      rawPaths.push(input[key] as string);
    }
  }
  return rawPaths;
}

export function normalizeWorkspacePaths(
  rawPaths: readonly string[],
  workspaceRoot: string,
): string[] {
  const result: string[] = [];
  for (const raw of rawPaths) {
    const relative = toWorkspaceRelativePath(workspaceRoot, raw);
    if (relative && !result.includes(relative)) {
      result.push(relative);
    }
  }
  return result.sort((a, b) => a.localeCompare(b));
}

export function hookEventKind(
  eventName: string,
  affectedPaths: readonly string[],
  failureKind: string | null = null,
): string | null {
  if (eventName === "SessionStart") {
    return "session-start";
  }
  if (eventName === "SessionEnd") {
    return "session-end";
  }
  if (eventName === "Stop") {
    return "turn-complete";
  }
  if (eventName === "PostToolUse") {
    return affectedPaths.length ? "file-edit" : null;
  }
  if (eventName === "PostToolUseFailure" && failureKind) {
    return affectedPaths.length ? failureKind : null;
  }
  return null;
}

export function hookSourceEventId(
  record: Record<string, unknown>,
  eventName: string,
  toolName: string | undefined,
  affectedPaths: readonly string[],
  eventKind: string,
  extra: string,
): string {
  const sessionId = asString(record.session_id);
  const toolUseId = asString(record.tool_use_id);
  if (toolUseId) {
    return `${sessionId ?? "session"}:${toolUseId}`;
  }
  const recordedAt = asString(record.recorded_at) ?? "";
  return [
    sessionId ?? "session",
    eventName,
    toolName ?? "",
    affectedPaths.join("|"),
    extra,
    eventKind === "file-edit" ? recordedAt : "",
  ].join(":");
}

export function configHasHookCommand(
  config: Record<string, unknown>,
  command: string,
): boolean {
  const hooks = hooksRecord(config);
  return Object.values(hooks).some(
    (groups) =>
      Array.isArray(groups) &&
      groups.some((group) => hookGroupHasCommand(group, command)),
  );
}

export const HOOK_SCRIPT_COMMON = String.raw`"use strict";
const fs = require("fs");
const path = require("path");

function relativePath(raw) {
  if (typeof raw !== "string" || !raw || raw.includes("\u0000")) return null;
  const absolute = path.resolve(root, raw);
  const rel = path.relative(root, absolute).replace(/\\/g, "/");
  if (!rel || rel === "." || rel.startsWith("..") || path.isAbsolute(rel)) return null;
  return rel;
}

function writeSpoolRecord(fileName, record) {
  const dir = path.join(root, ".code-passport", "agent-events");
  fs.mkdirSync(dir, { recursive: true });
  fs.appendFileSync(path.join(dir, fileName), JSON.stringify(record) + "\n");
}
`;
