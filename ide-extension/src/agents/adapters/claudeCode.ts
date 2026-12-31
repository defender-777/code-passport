import { existsSync } from "node:fs";
import { homedir } from "node:os";
import path from "node:path";

import {
  asString,
  collectRawPaths,
  hookEventKind,
  hookSourceEventId,
  HOOK_SCRIPT_COMMON,
  normalizeWorkspacePaths,
} from "../hookSpool";
import type { AgentActivityInput, AgentCapabilityDeclaration } from "../types";
import { HookSpoolAdapter } from "./hookAdapter";

const HOOK_SCRIPT_NAME = "claude-code-hook.cjs";
const SPOOL_FILE = "claude-code.jsonl";
export const CLAUDE_CODE_HOOK_COMMAND =
  'node "$CLAUDE_PROJECT_DIR/.code-passport/hooks/claude-code-hook.cjs"';

export const CLAUDE_CODE_HOOK_SCRIPT =
  "#!/usr/bin/env node\n" +
  HOOK_SCRIPT_COMMON +
  String.raw`
const crypto = require("crypto");
const root = process.env.CLAUDE_PROJECT_DIR || path.resolve(__dirname, "..", "..");

function sha256(text) {
  return crypto.createHash("sha256").update(String(text), "utf8").digest("hex");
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

function lineScopeForWrite(content) {
  if (typeof content !== "string") return [];
  const lines = content.split("\n");
  return lines.length ? [{ start_line: 1, end_line: lines.length, line_hashes: lines.map(sha256) }] : [];
}

function lineScopesForTool(toolName, toolInput, rel) {
  if (!rel) return [];
  if (toolName === "Write") return lineScopeForWrite(toolInput.content);
  if (toolName === "Edit") return lineScopeFor(rel, toolInput.new_string) || [];
  if (toolName === "MultiEdit" && Array.isArray(toolInput.edits)) {
    const scopes = [];
    for (const edit of toolInput.edits) {
      if (edit && typeof edit.new_string === "string") {
        scopes.push(...(lineScopeFor(rel, edit.new_string) || []));
      }
    }
    return scopes;
  }
  return [];
}

let raw = "";
process.stdin.setEncoding("utf8");
process.stdin.on("data", (chunk) => { raw += chunk; });
process.stdin.on("end", () => {
  try {
    const payload = JSON.parse(raw || "{}");
    const eventName = String(payload.hook_event_name || "");
    const toolName = String(payload.tool_name || "");
    const toolInput = payload.tool_input && typeof payload.tool_input === "object" ? payload.tool_input : {};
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
      const byRange = new Map();
      for (const scope of lineScopesForTool(toolName, toolInput, rel)) {
        byRange.set(scope.start_line + ":" + scope.end_line, scope);
      }
      const unique = [...byRange.values()];
      if (unique.length) record.line_scopes_by_path = { [rel]: unique };
    }
    writeSpoolRecord("claude-code.jsonl", record);
  } catch (error) {
    // Hooks must never block or fail the coding agent.
  }
  process.exit(0);
});
`;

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
  const affectedPaths = normalizeWorkspacePaths(collectRawPaths(record), workspaceRoot);
  const eventKind = hookEventKind(eventName, affectedPaths, "tool-failed");
  if (!eventKind) {
    return null;
  }
  const toolName = asString(record.tool_name);
  const recordedAt = asString(record.recorded_at) ?? new Date().toISOString();
  return {
    agentName: "claude-code",
    agentVersion: asString(record.agent_version),
    agentSessionId: asString(record.session_id),
    conversationId: asString(record.conversation_id),
    eventKind,
    sourceEventId: hookSourceEventId(
      record,
      eventName,
      toolName,
      affectedPaths,
      eventKind,
      asString(record.source) ?? asString(record.reason) ?? "",
    ),
    affectedPaths,
    startedAt: recordedAt,
    completedAt: recordedAt,
    modelId: asString(record.model),
    classification: "DIRECT_AGENT_EVENT",
    lineScopesByPath: normalizeLineScopes(record, affectedPaths),
    notes: toolName
      ? `claude-code hook: ${eventName} (${toolName})`
      : `claude-code hook: ${eventName}`,
  };
}

interface ClaudeCodeAdapterOptions {
  workspaceRoot?: string | null;
  claudeHome?: string;
}

export class ClaudeCodeAdapter extends HookSpoolAdapter {
  constructor(options: ClaudeCodeAdapterOptions = {}) {
    const claudeHome = options.claudeHome ?? path.join(homedir(), ".claude");
    const declaration: AgentCapabilityDeclaration = {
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
    const command = CLAUDE_CODE_HOOK_COMMAND;
    const handler = { type: "command", command, timeout: 5 };
    super({
      declaration,
      scriptName: HOOK_SCRIPT_NAME,
      spoolFile: SPOOL_FILE,
      hookCommand: command,
      script: CLAUDE_CODE_HOOK_SCRIPT,
      configRelativePath: path.join(".claude", "settings.local.json"),
      readyDetail: "Claude Code hooks are installed for this workspace",
      needsSetupDetail:
        "Run 'Code Passport: Configure AI Agent Integration' to install Claude Code hooks",
      workspaceRoot: options.workspaceRoot ?? null,
      missingDetail: "Claude Code configuration was not found on this machine",
      detect: async (workspaceRoot) => {
        const detected =
          existsSync(claudeHome) ||
          (workspaceRoot
            ? existsSync(path.join(workspaceRoot, ".claude"))
            : false);
        return detected
          ? {
              detected: true,
              detail:
                "Claude Code configuration detected; hook capture requires opt-in setup",
            }
          : {
              detected: false,
              detail: "Claude Code configuration was not found on this machine",
            };
      },
      hookAdditions: () => ({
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
      }),
      parseRecord: parseClaudeCodeHookRecord,
    });
  }
}
