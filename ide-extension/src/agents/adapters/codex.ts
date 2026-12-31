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

const HOOK_SCRIPT_NAME = "codex-hook.cjs";
const SPOOL_FILE = "codex.jsonl";
export const CODEX_HOOK_COMMAND =
  'node "$(git rev-parse --show-toplevel)/.code-passport/hooks/codex-hook.cjs"';

export const CODEX_HOOK_SCRIPT =
  "#!/usr/bin/env node\n" +
  HOOK_SCRIPT_COMMON +
  String.raw`
const root = process.env.CODEX_PROJECT_DIR || path.resolve(__dirname, "..", "..");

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
      const fileMatch = /^\*\*\* (?:Add|Update|Delete) File: (.+)$/.exec(line);
      const moveMatch = /^\*\*\* Move to: (.+)$/.exec(line);
      const target = (fileMatch && fileMatch[1]) || (moveMatch && moveMatch[1]);
      if (target) {
        const rel = relativePath(target.trim());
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
    const toolInput = payload.tool_input && typeof payload.tool_input === "object" ? payload.tool_input : {};
    writeSpoolRecord("codex.jsonl", {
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
    });
  } catch (error) {
    // Hooks must never block or fail the coding agent.
  }
  process.exit(0);
});
`;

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

function codexPatchPaths(record: Record<string, unknown>): string[] {
  const toolInput = record.tool_input;
  if (!toolInput || typeof toolInput !== "object") {
    return [];
  }
  const input = toolInput as Record<string, unknown>;
  if (typeof input.command === "string") {
    return extractPatchPaths(input.command);
  }
  return typeof input.patch === "string" ? extractPatchPaths(input.patch) : [];
}

export function parseCodexHookRecord(
  record: Record<string, unknown>,
  workspaceRoot: string,
): AgentActivityInput | null {
  const eventName = asString(record.hook_event_name);
  if (!eventName) {
    return null;
  }
  const affectedPaths = normalizeWorkspacePaths(
    [...collectRawPaths(record), ...codexPatchPaths(record)],
    workspaceRoot,
  );
  let eventKind = hookEventKind(eventName, affectedPaths);
  if (!eventKind && eventName === "PostToolUse") {
    // Tool activity without a documented affected path is recorded as
    // metadata only; no file-level claim is fabricated.
    eventKind = "tool-activity";
  }
  if (!eventKind) {
    return null;
  }
  const toolName = asString(record.tool_name);
  const recordedAt = asString(record.recorded_at) ?? new Date().toISOString();
  return {
    agentName: "openai-codex",
    agentSessionId: asString(record.session_id),
    conversationId: asString(record.turn_id),
    eventKind,
    sourceEventId: hookSourceEventId(
      record,
      eventName,
      toolName,
      affectedPaths,
      eventKind,
      asString(record.turn_id) ?? asString(record.source) ?? asString(record.reason) ?? "",
    ),
    affectedPaths,
    startedAt: recordedAt,
    completedAt: recordedAt,
    modelId: asString(record.model),
    classification: "DIRECT_AGENT_EVENT",
    notes: toolName
      ? `codex hook: ${eventName} (${toolName})`
      : `codex hook: ${eventName}`,
  };
}

interface CodexAdapterOptions {
  workspaceRoot?: string | null;
  codexHome?: string;
}

export class CodexAdapter extends HookSpoolAdapter {
  constructor(options: CodexAdapterOptions = {}) {
    const codexHome =
      options.codexHome ??
      process.env.CODEX_HOME ??
      path.join(homedir(), ".codex");
    const declaration: AgentCapabilityDeclaration = {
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
      attributionConfidence: "low",
      confidence: {
        eventCapture: "authorized_hook",
        lineAttribution: "developer_confirmed_only",
        provenanceVerification: "server_verification_only",
      },
      integrationLimitations: [
        "automatic capture requires installing .codex/hooks.json and trusting the hook in Codex",
        "Codex hooks report affected paths without line positions, so line-level attribution remains unknown unless the developer confirms line scopes",
        "prompt and response content is never collected",
      ],
      evidenceModes: ["automatic", "confirmation"],
    };
    const command = CODEX_HOOK_COMMAND;
    const handler = { type: "command", command, timeout: 5 };
    super({
      declaration,
      scriptName: HOOK_SCRIPT_NAME,
      spoolFile: SPOOL_FILE,
      hookCommand: command,
      script: CODEX_HOOK_SCRIPT,
      configRelativePath: path.join(".codex", "hooks.json"),
      readyDetail:
        "Codex hooks are configured for this workspace; trust them with /hooks in Codex",
      needsSetupDetail:
        "Run 'Code Passport: Configure AI Agent Integration' to configure Codex hooks",
      workspaceRoot: options.workspaceRoot ?? null,
      missingDetail: "Codex configuration was not found on this machine",
      detect: async (workspaceRoot) => {
        const detected =
          existsSync(codexHome) ||
          (workspaceRoot
            ? existsSync(path.join(workspaceRoot, ".codex"))
            : false);
        return detected
          ? {
              detected: true,
              detail:
                "Codex configuration detected; hook capture requires opt-in setup and trust review",
            }
          : {
              detected: false,
              detail: "Codex configuration was not found on this machine",
            };
      },
      hookAdditions: () => ({
        SessionStart: [{ hooks: [handler] }],
        PostToolUse: [
          {
            matcher: "apply_patch|Write|Edit|MultiEdit",
            hooks: [{ ...handler }],
          },
        ],
        Stop: [{ hooks: [{ ...handler }] }],
        SessionEnd: [{ hooks: [{ ...handler }] }],
      }),
      parseRecord: parseCodexHookRecord,
    });
  }
}
