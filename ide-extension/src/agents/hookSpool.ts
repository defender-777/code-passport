import { createHash, randomUUID } from "node:crypto";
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

function sha256Text(value: string): string {
  return createHash("sha256").update(value, "utf8").digest("hex");
}

export interface SpoolReadResult {
  records: Array<Record<string, unknown>>;
  completeRecords: number;
}

export class JsonlSpoolReader {
  private offset = 0;
  private prefixHash = "";
  private pendingEndOffset: number | null = null;
  private lastContent = "";

  constructor(private readonly filePath: string) {}

  reset(): void {
    this.offset = 0;
    this.prefixHash = "";
    this.pendingEndOffset = null;
    this.lastContent = "";
  }

  /**
   * Reads complete JSONL records after the committed offset without
   * advancing it. Call commit() only after every returned record has been
   * safely handed to the durable queue (or deliberately ignored as
   * malformed/non-event data).
   */
  private resetIfReplaced(content: string): void {
    if (content.length < this.offset) {
      this.offset = 0;
      this.prefixHash = "";
      return;
    }
    if (
      this.offset > 0 &&
      sha256Text(content.slice(0, this.offset)) !== this.prefixHash
    ) {
      this.offset = 0;
      this.prefixHash = "";
    }
  }

  private parseRecords(complete: string): Array<Record<string, unknown>> {
    const records: Array<Record<string, unknown>> = [];
    for (const line of complete.split("\n")) {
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
        // A malformed record must not prevent later valid records.
      }
    }
    return records;
  }

  async readNew(): Promise<Array<Record<string, unknown>>> {
    let content: string;
    try {
      content = await fs.readFile(this.filePath, "utf8");
    } catch {
      return [];
    }
    this.resetIfReplaced(content);
    this.pendingEndOffset = null;
    const chunk = content.slice(this.offset);
    if (!chunk) {
      return [];
    }
    const complete = chunk.endsWith("\n")
      ? chunk
      : chunk.slice(0, chunk.lastIndexOf("\n") + 1);
    if (!complete) {
      return [];
    }
    this.pendingEndOffset = this.offset + complete.length;
    this.lastContent = content;
    return this.parseRecords(complete);
  }

  /** Advances the durable offset past the records returned by readNew(). */
  commit(): void {
    if (this.pendingEndOffset === null) {
      return;
    }
    this.offset = this.pendingEndOffset;
    this.prefixHash = sha256Text(this.lastContent.slice(0, this.offset));
    this.pendingEndOffset = null;
  }
}

export class HookConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "HookConfigError";
  }
}

interface RawConfigState {
  exists: boolean;
  raw: string | null;
  config: Record<string, unknown>;
}

function parseConfigObject(raw: string, configPath: string): Record<string, unknown> {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new HookConfigError(
      `${configPath} is not valid JSON; fix or remove it before configuring hooks`,
    );
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new HookConfigError(
      `${configPath} must contain a JSON object; fix it before configuring hooks`,
    );
  }
  const config = parsed as Record<string, unknown>;
  if (config.hooks !== undefined) {
    if (
      !config.hooks ||
      typeof config.hooks !== "object" ||
      Array.isArray(config.hooks)
    ) {
      throw new HookConfigError(
        `${configPath} has an unsupported "hooks" structure; fix it before configuring hooks`,
      );
    }
    for (const [eventName, groups] of Object.entries(
      config.hooks as Record<string, unknown>,
    )) {
      if (!Array.isArray(groups)) {
        throw new HookConfigError(
          `${configPath} has an unsupported hooks.${eventName} structure; fix it before configuring hooks`,
        );
      }
    }
  }
  return config;
}

export async function readJsonConfig(
  configPath: string,
): Promise<Record<string, unknown> | null> {
  let raw: string;
  try {
    raw = await fs.readFile(configPath, "utf8");
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") {
      return null;
    }
    throw new HookConfigError(
      `Could not read ${configPath}: ${(error as Error).message}`,
    );
  }
  return parseConfigObject(raw, configPath);
}

async function readRawConfigState(configPath: string): Promise<RawConfigState> {
  let raw: string;
  try {
    raw = await fs.readFile(configPath, "utf8");
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") {
      return { exists: false, raw: null, config: {} };
    }
    throw new HookConfigError(
      `Could not read ${configPath}: ${(error as Error).message}`,
    );
  }
  return {
    exists: true,
    raw,
    config: parseConfigObject(raw, configPath),
  };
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

async function atomicWriteConfig(
  configPath: string,
  content: string,
  mode: number,
): Promise<void> {
  const dir = path.dirname(configPath);
  await fs.mkdir(dir, { recursive: true });
  const tempPath = path.join(
    dir,
    `.${path.basename(configPath)}.${process.pid}.${randomUUID()}.tmp`,
  );
  try {
    await fs.writeFile(tempPath, content, { encoding: "utf8", mode });
    await fs.rename(tempPath, configPath);
  } catch (error) {
    try {
      await fs.unlink(tempPath);
    } catch {
      // Best-effort cleanup; original configuration stays intact.
    }
    throw new HookConfigError(
      `Could not write ${configPath}: ${(error as Error).message}`,
    );
  }
}

async function withConfigLock<T>(
  configPath: string,
  action: () => Promise<T>,
): Promise<T> {
  const lockPath = `${configPath}.code-passport.lock`;
  await fs.mkdir(path.dirname(configPath), { recursive: true });
  let acquired = false;
  for (let attempt = 0; attempt < 20 && !acquired; attempt += 1) {
    try {
      const handle = await fs.open(lockPath, "wx");
      await handle.close();
      acquired = true;
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "EEXIST") {
        throw new HookConfigError(
          `Could not lock ${configPath}: ${(error as Error).message}`,
        );
      }
      await new Promise((resolve) => setTimeout(resolve, 25));
    }
  }
  if (!acquired) {
    throw new HookConfigError(
      `Timed out waiting for the hook configuration lock on ${configPath}`,
    );
  }
  try {
    return await action();
  } finally {
    try {
      await fs.unlink(lockPath);
    } catch {
      // Lock cleanup is best effort.
    }
  }
}

/**
 * Merge hook entries into an existing JSON config without removing unrelated
 * keys, groups, matchers or handlers. Invalid JSON or unsupported structures
 * are reported instead of being overwritten. Writes are atomic and detect
 * concurrent modification before replacing the file.
 */
export async function mergeHookConfig(
  configPath: string,
  additions: Record<string, Array<Record<string, unknown>>>,
): Promise<void> {
  await withConfigLock(configPath, async () => {
    for (let attempt = 0; attempt < 3; attempt += 1) {
      const before = await readRawConfigState(configPath);
      const config = before.config;
      const hooks = hooksRecord(config);
      for (const [eventName, groups] of Object.entries(additions)) {
        const current = Array.isArray(hooks[eventName])
          ? (hooks[eventName] as unknown[])
          : [];
        hooks[eventName] = mergeEventGroups(current, groups);
      }
      config.hooks = hooks;
      const nextContent = `${JSON.stringify(config, null, 2)}\n`;
      const current = await readRawConfigState(configPath);
      if (current.exists !== before.exists || current.raw !== before.raw) {
        continue;
      }
      let mode = 0o644;
      if (before.exists) {
        try {
          mode = (await fs.stat(configPath)).mode & 0o777;
        } catch {
          mode = 0o644;
        }
      }
      await atomicWriteConfig(configPath, nextContent, mode);
      return;
    }
    throw new HookConfigError(
      `The hook configuration ${configPath} changed while Code Passport was updating it; try again`,
    );
  });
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
    // tool_use_id identifies one tool invocation; event name and tool name
    // also distinguish operation types sharing similar metadata.
    return `${sessionId ?? "session"}:${eventName}:${toolName ?? ""}:${toolUseId}`;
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
