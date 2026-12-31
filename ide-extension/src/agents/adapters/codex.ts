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

const HOOK_SCRIPT_NAME = "codex-hook.cjs";
const SPOOL_FILE = "codex.jsonl";
export const CODEX_HOOK_COMMAND =
  'node "$(git rev-parse --show-toplevel)/.code-passport/hooks/codex-hook.cjs"';

export const CODEX_HOOK_SCRIPT = String.raw`#!/usr/bin/env node
"use strict";
const fs = require("fs");
const path = require("path");

const root = process.env.CODEX_PROJECT_DIR || path.resolve(__dirname, "..", "..");

function relativePath(raw) {
  if (typeof raw !== "string" || !raw || raw.includes("\u0000")) return null;
  const absolute = path.resolve(root, raw);
  const rel = path.relative(root, absolute).replace(/\\/g, "/");
  if (!rel || rel === "." || rel.startsWith("..") || path.isAbsolute(rel)) return null;
  return rel;
}

function extractPaths(toolInput) {
  const paths = [];
  if (!toolInput || typeof toolInput !== "object") return paths;
  for (const key of ["file_path", "notebook_path"]) {
    if (typeof toolInput[key] === "string") {
      const rel = relativePath(toolInput[key]);
      if (rel) paths.push(rel);
    }
  }
  const patch = typeof toolInput.command === "string" ? toolInput.command :
    (typeof toolInput.patch === "string" ? toolInput.patch : null);
  if (patch) {
    for (const line of patch.split(/\r?\n/)) {
      const match = line.match(/^\*\*\* (?:Add|Update|Delete) File: (.+)$/);
      const move = line.match(/^\*\*\* Move to: (.+)$/);
      if (match || move) {
        const rel = relativePath((match || move)[1].trim());
        if (rel) paths.push(rel);
      }
    }
  }
  return [...new Set(paths)].sort();
}

let raw = "";
process.stdin.setEncoding("utf8");
process.stdin.on("data", (chunk) => { raw += chunk; });
process.stdin.on("end", () => {
  try {
    const payload = JSON.parse(raw || "{}");
    const toolInput = payload.tool_input && typeof payload.tool_input === "object" ?
      payload.tool_input : {};
    const record = {
      hook_event_name: String(payload.hook_event_name || ""),
      session_id: payload.session_id || null,
      cwd: payload.cwd || null,
      tool_name: payload.tool_name || null,
      tool_use_id: payload.tool_use_id || null,
      turn_id: payload.turn_id || null,
      model: payload.model || null,
      source: payload.source || null,
      reason: payload.reason || null,
      affected_paths: extractPaths(toolInput),
      recorded_at: new Date().toISOString(),
    };
    const dir = path.join(root, ".code-passport", "agent-events");
    fs.mkdirSync(dir, { recursive: true });
    fs.appendFileSync(path.join(dir, "codex.jsonl"), JSON.stringify(record) + "\n");
  } catch (error) {
    // Hooks must never block or fail the coding agent.
  }
  process.exit(0);
});
`;

function asString(value: unknown): string | undefined {
  return typeof value === "string" && value.trim() ? value : undefined;
}

const PATCH_FILE_RE = /^\*\*\* (?:Add|Update|Delete) File: (.+)$/;
const PATCH_MOVE_RE = /^\*\*\* Move to: (.+)$/;

function extractPatchPaths(text: string): string[] {
  const paths: string[] = [];
  for (const line of text.split(/\r?\n/)) {
    const fileMatch = PATCH_FILE_RE.exec(line);
    const moveMatch = PATCH_MOVE_RE.exec(line);
    const target = fileMatch?.[1] ?? moveMatch?.[1];
    if (target) {
      paths.push(target.trim());
    }
  }
  return paths;
}

function collectCodexRawPaths(record: Record<string, unknown>): string[] {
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
  let patch: string | null = null;
  if (typeof input.command === "string") {
    patch = input.command;
  } else if (typeof input.patch === "string") {
    patch = input.patch;
  }
  if (patch) {
    rawPaths.push(...extractPatchPaths(patch));
  }
  return rawPaths;
}

function extractPaths(
  record: Record<string, unknown>,
  workspaceRoot: string,
): string[] {
  const result: string[] = [];
  for (const raw of collectCodexRawPaths(record)) {
    const relative = toWorkspaceRelativePath(workspaceRoot, raw);
    if (relative && !result.includes(relative)) {
      result.push(relative);
    }
  }
  return result.sort((a, b) => a.localeCompare(b));
}

export function parseCodexHookRecord(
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
        asString(record.turn_id) ?? asString(record.source) ?? asString(record.reason) ?? "",
        eventKind === "file-edit" ? recordedAt : "",
      ].join(":");

  return {
    agentName: "openai-codex",
    agentSessionId: sessionId,
    conversationId: asString(record.turn_id),
    eventKind,
    sourceEventId,
    affectedPaths,
    startedAt: recordedAt,
    completedAt: recordedAt,
    modelId: model,
    classification: "DIRECT_AGENT_EVENT",
    notes: toolName ? `codex hook: ${eventName} (${toolName})` : `codex hook: ${eventName}`,
  };
}

interface CodexAdapterOptions {
  workspaceRoot?: string | null;
  codexHome?: string;
}

export class CodexAdapter implements AgentAdapter {
  readonly declaration: AgentCapabilityDeclaration = {
    agentName: "openai-codex",
    detectionMethod: "codex configuration ($CODEX_HOME/~/.codex or workspace .codex)",
    supportedEventTypes: ["SessionStart", "PostToolUse", "Stop", "SessionEnd"],
    availableEvidence: [
      "direct agent activity via documented Codex hooks (affected file paths)",
      "developer-confirmed agent activity",
    ],
    permissionRequirements: [
      "opt-in hook installation into workspace .codex/hooks.json and Codex hook trust review",
    ],
    attributionConfidence: "medium",
    integrationLimitations: [
      "automatic capture requires installing .codex/hooks.json and trusting the hook in Codex",
      "Codex hooks report affected paths without line positions, so line-level attribution remains unknown unless the developer confirms line scopes",
      "prompt and response content is never collected",
    ],
    evidenceModes: ["automatic", "confirmation"],
  };

  private workspaceRoot: string | null;
  private reader?: JsonlSpoolReader;
  private readonly codexHome: string;

  constructor(options: CodexAdapterOptions = {}) {
    this.workspaceRoot = options.workspaceRoot ?? null;
    this.codexHome =
      options.codexHome ??
      process.env.CODEX_HOME ??
      path.join(homedir(), ".codex");
  }

  async detect(): Promise<AgentDetectionResult> {
    const detected =
      existsSync(this.codexHome) ||
      (this.workspaceRoot
        ? existsSync(path.join(this.workspaceRoot, ".codex"))
        : false);
    return detected
      ? {
          detected: true,
          detail: "Codex configuration detected; hook capture requires opt-in setup and trust review",
        }
      : {
          detected: false,
          detail: "Codex configuration was not found on this machine",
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
        const input = parseCodexHookRecord(record, this.workspaceRoot);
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
      path.join(this.workspaceRoot, ".codex", "hooks.json"),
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
                  (handler as { command?: string })?.command === CODEX_HOOK_COMMAND,
              )
            );
          }),
      );
    return configured
      ? {
          status: "ready",
          detail: "Codex hooks are configured for this workspace; trust them with /hooks in Codex",
        }
      : {
          status: "needs_setup",
          detail: "Run 'Code Passport: Configure AI Agent Integration' to configure Codex hooks",
        };
  }

  async installHooks(workspaceRoot: string): Promise<AgentHookSetupResult> {
    const scriptPath = await writeHookScript(
      workspaceRoot,
      HOOK_SCRIPT_NAME,
      CODEX_HOOK_SCRIPT,
    );
    const command = CODEX_HOOK_COMMAND;
    const handler = { type: "command", command, timeout: 5 };
    const configPath = path.join(workspaceRoot, ".codex", "hooks.json");
    await mergeHookConfig(configPath, {
      SessionStart: [{ hooks: [handler] }],
      PostToolUse: [
        {
          matcher: "apply_patch|Write|Edit|MultiEdit",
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
      detail: `Codex hooks configured in ${configPath}; review and trust them with /hooks in Codex`,
    };
  }

  dispose(): void {
    this.reader?.reset();
  }
}
