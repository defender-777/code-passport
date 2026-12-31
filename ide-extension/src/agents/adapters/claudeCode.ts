import { existsSync } from "node:fs";
import { homedir } from "node:os";
import path from "node:path";

import {
  JsonlSpoolReader,
  mergeHookConfig,
  readJsonConfig,
  spoolPath,
  toWorkspaceRelativePath,
  hookScriptPath,
  writeHookScript,
} from "../hookSpool";
import type {
  AgentActivityInput,
  AgentAdapter,
  AgentAdapterContext,
  AgentCapabilityDeclaration,
  AgentDetectionResult,
  AgentHookSetupResult,
  AgentIntegrationHealth,
} from "../types";

const HOOK_SCRIPT_NAME = "claude-code-hook.cjs";
const SPOOL_FILE = "claude-code.jsonl";
export const CLAUDE_CODE_HOOK_COMMAND =
  'node "$CLAUDE_PROJECT_DIR/.code-passport/hooks/claude-code-hook.cjs"';

export const CLAUDE_CODE_HOOK_SCRIPT = String.raw`#!/usr/bin/env node
"use strict";
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const root = process.env.CLAUDE_PROJECT_DIR || path.resolve(__dirname, "..", "..");

function sha256(text) {
  return crypto.createHash("sha256").update(String(text), "utf8").digest("hex");
}

function relativePath(raw) {
  if (typeof raw !== "string" || !raw || raw.includes("\u0000")) return null;
  const absolute = path.resolve(root, raw);
  const rel = path.relative(root, absolute).replace(/\\/g, "/");
  if (!rel || rel === "." || rel.startsWith("..") || path.isAbsolute(rel)) return null;
  return rel;
}

function lineScopeFor(filePath, text) {
  if (typeof text !== "string" || !text) return null;
  try {
    const content = fs.readFileSync(path.resolve(root, filePath), "utf8");
    const fileLines = content.split("\n");
    const targetLines = text.split("\n");
    if (!targetLines.length) return null;
    let match = -1;
    for (let i = 0; i + targetLines.length <= fileLines.length; i++) {
      if (targetLines.every((line, j) => fileLines[i + j] === line)) {
        if (match !== -1) return null;
        match = i;
      }
    }
    if (match < 0) return null;
    return [{
      start_line: match + 1,
      end_line: match + targetLines.length,
      line_hashes: targetLines.map(sha256),
    }];
  } catch (error) {
    return null;
  }
}

function writeRecord(record) {
  const dir = path.join(root, ".code-passport", "agent-events");
  fs.mkdirSync(dir, { recursive: true });
  fs.appendFileSync(path.join(dir, "claude-code.jsonl"), JSON.stringify(record) + "\n");
}

let raw = "";
process.stdin.setEncoding("utf8");
process.stdin.on("data", (chunk) => { raw += chunk; });
process.stdin.on("end", () => {
  try {
    const payload = JSON.parse(raw || "{}");
    const eventName = String(payload.hook_event_name || "");
    const toolName = String(payload.tool_name || "");
    const toolInput = payload.tool_input && typeof payload.tool_input === "object" ?
      payload.tool_input : {};
    const rawPath = typeof toolInput.file_path === "string" ? toolInput.file_path :
      (typeof toolInput.notebook_path === "string" ? toolInput.notebook_path : null);
    const rel = rawPath ? relativePath(rawPath) : null;
    const record = {
      hook_event_name: eventName,
      session_id: payload.session_id || null,
      cwd: payload.cwd || null,
      tool_name: toolName || null,
      tool_use_id: payload.tool_use_id || null,
      model: payload.model || null,
      source: payload.source || null,
      reason: payload.reason || null,
      affected_paths: rel ? [rel] : [],
      recorded_at: new Date().toISOString(),
    };
    if (rel && ["Write", "Edit", "MultiEdit", "NotebookEdit"].includes(toolName)) {
      let scopes = [];
      if (toolName === "Write" && typeof toolInput.content === "string") {
        const lines = toolInput.content.split("\n");
        if (lines.length) {
          scopes.push({ start_line: 1, end_line: lines.length, line_hashes: lines.map(sha256) });
        }
      } else if (toolName === "Edit" && typeof toolInput.new_string === "string") {
        const scope = lineScopeFor(rel, toolInput.new_string);
        if (scope) scopes = scope;
      } else if (toolName === "MultiEdit" && Array.isArray(toolInput.edits)) {
        for (const edit of toolInput.edits) {
          if (edit && typeof edit.new_string === "string") {
            const scope = lineScopeFor(rel, edit.new_string);
            if (scope) scopes.push(...scope);
          }
        }
      }
      const byRange = new Map();
      for (const scope of scopes) {
        byRange.set(scope.start_line + ":" + scope.end_line, scope);
      }
      const unique = [...byRange.values()];
      if (unique.length) {
        record.line_scopes_by_path = { [rel]: unique };
      }
    }
    writeRecord(record);
  } catch (error) {
    // Hooks must never block or fail the coding agent.
  }
  process.exit(0);
});
`;

function asString(value: unknown): string | undefined {
  return typeof value === "string" && value.trim() ? value : undefined;
}

function collectRawPaths(record: Record<string, unknown>): string[] {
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
  if (toolInput && typeof toolInput === "object") {
    const input = toolInput as Record<string, unknown>;
    for (const key of ["file_path", "notebook_path"]) {
      if (typeof input[key] === "string") {
        rawPaths.push(input[key] as string);
      }
    }
  }
  return rawPaths;
}

function normalizePaths(rawPaths: readonly string[], workspaceRoot: string): string[] {
  const result: string[] = [];
  for (const raw of rawPaths) {
    const relative = toWorkspaceRelativePath(workspaceRoot, raw);
    if (relative && !result.includes(relative)) {
      result.push(relative);
    }
  }
  return result.sort((a, b) => a.localeCompare(b));
}

function extractPaths(
  record: Record<string, unknown>,
  workspaceRoot: string,
): string[] {
  return normalizePaths(collectRawPaths(record), workspaceRoot);
}

type LineScopeShape = {
  start_line: number;
  end_line: number;
  line_hashes: string[];
};

function parseScopeEntries(scopes: unknown): LineScopeShape[] {
  if (!Array.isArray(scopes)) {
    return [];
  }
  const parsed: LineScopeShape[] = [];
  for (const scope of scopes) {
    if (!scope || typeof scope !== "object") {
      continue;
    }
    const item = scope as Record<string, unknown>;
    if (
      typeof item.start_line === "number" &&
      typeof item.end_line === "number" &&
      Array.isArray(item.line_hashes)
    ) {
      parsed.push({
        start_line: item.start_line,
        end_line: item.end_line,
        line_hashes: item.line_hashes.filter(
          (hash): hash is string => typeof hash === "string",
        ),
      });
    }
  }
  return parsed;
}

function normalizeLineScopes(
  record: Record<string, unknown>,
  affectedPaths: readonly string[],
): AgentActivityInput["lineScopesByPath"] | undefined {
  const raw = record.line_scopes_by_path;
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    return undefined;
  }
  const output: Record<string, LineScopeShape[]> = {};
  for (const [rawPath, scopes] of Object.entries(raw as Record<string, unknown>)) {
    const relative = rawPath.replaceAll("\\", "/");
    if (!affectedPaths.includes(relative)) {
      continue;
    }
    const parsed = parseScopeEntries(scopes);
    if (parsed.length) {
      output[relative] = parsed;
    }
  }
  return Object.keys(output).length ? output : undefined;
}

export function parseClaudeCodeHookRecord(
  record: Record<string, unknown>,
  workspaceRoot: string,
): AgentActivityInput | null {
  const eventName = asString(record.hook_event_name);
  if (!eventName) {
    return null;
  }
  const affectedPaths = extractPaths(record, workspaceRoot);
  const sessionId = asString(record.session_id);
  const toolName = asString(record.tool_name);
  const model = asString(record.model);
  const recordedAt = asString(record.recorded_at) ?? new Date().toISOString();
  const toolUseId = asString(record.tool_use_id);

  let eventKind: string;
  if (eventName === "SessionStart") {
    eventKind = "session-start";
  } else if (eventName === "SessionEnd") {
    eventKind = "session-end";
  } else if (eventName === "Stop") {
    eventKind = "turn-complete";
  } else if (eventName === "PostToolUseFailure") {
    if (!affectedPaths.length) {
      return null;
    }
    eventKind = "tool-failed";
  } else if (eventName === "PostToolUse") {
    if (!affectedPaths.length) {
      return null;
    }
    eventKind = "file-edit";
  } else {
    return null;
  }

  const sourceEventId = toolUseId
    ? `${sessionId ?? "session"}:${toolUseId}`
    : [
        sessionId ?? "session",
        eventName,
        toolName ?? "",
        affectedPaths.join("|"),
        asString(record.source) ?? asString(record.reason) ?? "",
        eventKind === "file-edit" ? recordedAt : "",
      ].join(":");

  return {
    agentName: "claude-code",
    agentVersion: asString(record.agent_version),
    agentSessionId: sessionId,
    conversationId: asString(record.conversation_id),
    eventKind,
    sourceEventId,
    affectedPaths,
    startedAt: recordedAt,
    completedAt: recordedAt,
    modelId: model,
    classification: "DIRECT_AGENT_EVENT",
    lineScopesByPath: normalizeLineScopes(record, affectedPaths),
    notes: toolName ? `claude-code hook: ${eventName} (${toolName})` : `claude-code hook: ${eventName}`,
  };
}

interface ClaudeCodeAdapterOptions {
  workspaceRoot?: string | null;
  claudeHome?: string;
}

export class ClaudeCodeAdapter implements AgentAdapter {
  readonly declaration: AgentCapabilityDeclaration = {
    agentName: "claude-code",
    detectionMethod: "claude-code configuration (~/.claude or workspace .claude)",
    supportedEventTypes: [
      "SessionStart",
      "PostToolUse",
      "PostToolUseFailure",
      "Stop",
      "SessionEnd",
    ],
    availableEvidence: [
      "direct agent activity via Claude Code hooks (file paths and optional validated line-hash scopes)",
      "developer-confirmed agent activity",
    ],
    permissionRequirements: [
      "opt-in hook installation into workspace .claude/settings.local.json",
    ],
    attributionConfidence: "high",
    integrationLimitations: [
      "automatic capture requires installing the documented Claude Code hooks for this workspace",
      "hook events report file edits, not human intent; without validated line scopes attribution stays unknown",
      "prompt and response content is never collected",
    ],
    evidenceModes: ["automatic", "confirmation"],
  };

  private workspaceRoot: string | null;
  private reader?: JsonlSpoolReader;
  private readonly claudeHome: string;

  constructor(options: ClaudeCodeAdapterOptions = {}) {
    this.workspaceRoot = options.workspaceRoot ?? null;
    this.claudeHome = options.claudeHome ?? path.join(homedir(), ".claude");
  }

  async detect(): Promise<AgentDetectionResult> {
    const detected =
      existsSync(this.claudeHome) ||
      (this.workspaceRoot
        ? existsSync(path.join(this.workspaceRoot, ".claude"))
        : false);
    return detected
      ? {
          detected: true,
          detail: "Claude Code configuration detected; hook capture requires opt-in setup",
        }
      : {
          detected: false,
          detail: "Claude Code configuration was not found on this machine",
        };
  }

  initialize(context: AgentAdapterContext): void {
    this.workspaceRoot = context.workspaceRoot;
    this.reader = this.workspaceRoot
      ? new JsonlSpoolReader(spoolPath(this.workspaceRoot, SPOOL_FILE))
      : undefined;
  }

  async poll(): Promise<AgentActivityInput[]> {
    if (!this.workspaceRoot || !this.reader) {
      return [];
    }
    const records = await this.reader.readNew();
    const inputs: AgentActivityInput[] = [];
    for (const record of records) {
      try {
        const input = parseClaudeCodeHookRecord(record, this.workspaceRoot);
        if (input) {
          inputs.push(input);
        }
      } catch {
        // A malformed hook record must not block the rest of the spool.
      }
    }
    return inputs;
  }

  async health(): Promise<AgentIntegrationHealth> {
    const detection = await this.detect();
    if (!detection.detected) {
      return { status: "unavailable", detail: detection.detail };
    }
    if (!this.workspaceRoot) {
      return { status: "needs_setup", detail: "Open a repository workspace to configure hooks" };
    }
    const config = await readJsonConfig(
      path.join(this.workspaceRoot, ".claude", "settings.local.json"),
    );
    const hooks = config.hooks as Record<string, unknown> | undefined;
    const configured =
      Boolean(hooks) &&
      existsSync(hookScriptPath(this.workspaceRoot, HOOK_SCRIPT_NAME)) &&
      Object.values(hooks ?? {}).some(
        (groups) =>
          Array.isArray(groups) &&
          groups.some((group) => {
            const handlers = (group as { hooks?: unknown[] }).hooks;
            return (
              Array.isArray(handlers) &&
              handlers.some(
                (handler) =>
                  (handler as { command?: string })?.command === CLAUDE_CODE_HOOK_COMMAND,
              )
            );
          }),
      );
    return configured
      ? { status: "ready", detail: "Claude Code hooks are installed for this workspace" }
      : {
          status: "needs_setup",
          detail: "Run 'Code Passport: Configure AI Agent Integration' to install Claude Code hooks",
        };
  }

  async installHooks(workspaceRoot: string): Promise<AgentHookSetupResult> {
    const scriptPath = await writeHookScript(
      workspaceRoot,
      HOOK_SCRIPT_NAME,
      CLAUDE_CODE_HOOK_SCRIPT,
    );
    const command = CLAUDE_CODE_HOOK_COMMAND;
    const handler = { type: "command", command, timeout: 5 };
    const configPath = path.join(workspaceRoot, ".claude", "settings.local.json");
    await mergeHookConfig(configPath, {
      SessionStart: [{ hooks: [handler] }],
      PostToolUse: [
        {
          matcher: "Write|Edit|MultiEdit|NotebookEdit",
          hooks: [{ ...handler }],
        },
      ],
      PostToolUseFailure: [
        {
          matcher: "Write|Edit|MultiEdit|NotebookEdit",
          hooks: [{ ...handler }],
        },
      ],
      Stop: [{ hooks: [{ ...handler }] }],
      SessionEnd: [{ hooks: [{ ...handler }] }],
    });
    this.workspaceRoot = workspaceRoot;
    this.reader = new JsonlSpoolReader(spoolPath(workspaceRoot, SPOOL_FILE));
    return {
      configured: true,
      configPath,
      scriptPath,
      detail: `Claude Code hooks configured in ${configPath}`,
    };
  }

  dispose(): void {
    this.reader?.reset();
  }
}
