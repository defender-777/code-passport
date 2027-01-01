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
  String.raw`const crypto = require("crypto");
const root = process.env.CLAUDE_PROJECT_DIR || path.resolve(__dirname, "..", "..");

function sha256(text) {
  return crypto.createHash("sha256").update(String(text), "utf8").digest("hex");
}

function lineNumberAt(content, index) {
  let line = 1;
  for (let i = 0; i < index; i++) {
    if (content.charCodeAt(i) === 10) line += 1;
  }
  return line;
}

function countOccurrences(content, needle) {
  if (!needle) return 0;
  let count = 0;
  let pos = content.indexOf(needle);
  while (pos !== -1) {
    count += 1;
    pos = content.indexOf(needle, pos + needle.length);
  }
  return count;
}

function reverseReplacement(content, oldString, newString) {
  if (!oldString || !newString || oldString === newString) return null;
  const candidates = [];
  let pos = content.indexOf(newString);
  while (pos !== -1) {
    const pre = content.slice(0, pos) + oldString + content.slice(pos + newString.length);
    if (countOccurrences(pre, oldString) === 1) {
      candidates.push({ pre, pos });
    }
    pos = content.indexOf(newString, pos + 1);
  }
  return candidates.length === 1 ? candidates[0] : null;
}

function normalizedLines(text) {
  const lines = text.split("\n");
  if (lines.length && lines[lines.length - 1] === "") lines.pop();
  return lines;
}

function linesForText(text) {
  return normalizedLines(text).map((line) => sha256(line.trimEnd()));
}

function newlineCount(text) {
  return (text.match(/\n/g) || []).length;
}

function singleEditScopes(finalContent, toolInput) {
  if (toolInput.replace_all === true) return [];
  const oldString = typeof toolInput.old_string === "string" ? toolInput.old_string : "";
  const newString = typeof toolInput.new_string === "string" ? toolInput.new_string : "";
  if (!newString) return [];
  const match = reverseReplacement(finalContent, oldString, newString);
  if (!match) return [];
  const startLine = lineNumberAt(match.pre, match.pre.indexOf(oldString));
  const hashes = linesForText(newString);
  return [{ start_line: startLine, end_line: startLine + hashes.length - 1, line_hashes: hashes }];
}

function multiEditScopes(finalContent, edits) {
  if (!Array.isArray(edits) || edits.length === 0) return [];
  let content = finalContent;
  for (let i = edits.length - 1; i >= 0; i--) {
    const edit = edits[i];
    if (!edit || typeof edit.old_string !== "string" || typeof edit.new_string !== "string" || edit.replace_all === true) {
      return [];
    }
    const reversed = reverseReplacement(content, edit.old_string, edit.new_string);
    if (!reversed) return [];
    content = reversed.pre;
  }
  let current = content;
  const scopes = [];
  for (const edit of edits) {
    const oldString = edit.old_string;
    const newString = edit.new_string;
    if (!oldString || !newString || oldString === newString) return [];
    const pos = current.indexOf(oldString);
    if (pos === -1 || current.indexOf(oldString, pos + oldString.length) !== -1) return [];
    const startLine = lineNumberAt(current, pos);
    const oldLines = normalizedLines(oldString).length;
    const newHashes = linesForText(newString);
    const oldEnd = startLine + oldLines - 1;
    const newEnd = startLine + newHashes.length - 1;
    const delta = newlineCount(newString) - newlineCount(oldString);
    for (const scope of scopes) {
      if (scope.end_line < startLine) continue;
      if (scope.start_line <= oldEnd) return [];
      scope.start_line += delta;
      scope.end_line += delta;
    }
    scopes.push({ start_line: startLine, end_line: newEnd, line_hashes: newHashes });
    current = current.slice(0, pos) + newString + current.slice(pos + oldString.length);
  }
  if (current !== finalContent) return [];
  return scopes;
}

function lineScopesForTool(toolName, toolInput, rel, finalContent) {
  if (!rel) return [];
  if (toolName === "Write" && typeof toolInput.content === "string") {
    try {
      const written = fs.readFileSync(path.resolve(root, rel), "utf8");
      if (written !== toolInput.content) return [];
    } catch (error) {
      return [];
    }
    const hashes = linesForText(toolInput.content);
    return hashes.length ? [{ start_line: 1, end_line: hashes.length, line_hashes: hashes }] : [];
  }
  if (finalContent === null) return [];
  if (toolName === "Edit") return singleEditScopes(finalContent, toolInput);
  if (toolName === "MultiEdit") return multiEditScopes(finalContent, toolInput.edits);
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
    if (rel && ["Write", "Edit", "MultiEdit"].includes(toolName)) {
      let finalContent = null;
      if (toolName !== "Write") {
        try {
          finalContent = fs.readFileSync(path.resolve(root, rel), "utf8");
        } catch (error) {
          finalContent = null;
        }
      }
      const scopes = lineScopesForTool(toolName, toolInput, rel, finalContent);
      if (scopes.length) record.line_scopes_by_path = { [rel]: scopes };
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
      // Event receipt is authorized, but lineage-level attribution only
      // exists when validated line scopes are present.
      attributionConfidence: "medium",
      confidence: {
        eventCapture: "authorized_hook",
        lineAttribution: "observed_line_scopes",
        provenanceVerification: "server_verification_only",
      },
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
