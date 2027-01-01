import { execFileSync } from "node:child_process";
import { promises as fs } from "node:fs";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";

import { describe, expect, it, vi } from "vitest";

import {
  ClaudeCodeAdapter,
  parseClaudeCodeHookRecord,
} from "../src/agents/adapters/claudeCode";
import { CodexAdapter, parseCodexHookRecord } from "../src/agents/adapters/codex";
import { CursorAdapter } from "../src/agents/adapters/cursor";
import { CopilotAdapter } from "../src/agents/adapters/copilot";
import { ContinueAdapter } from "../src/agents/adapters/continue";
import { AgentIntegrationManager } from "../src/agents/manager";
import { AgentCapabilityRegistry } from "../src/agents/registry";
import type {
  AgentActivityInput,
  AgentAdapter,
  AgentCapabilityDeclaration,
} from "../src/agents/types";

class MemoryStorage {
  private data = new Map<string, unknown>();
  get<T>(key: string, defaultValue: T): T {
    return this.data.has(key) ? (this.data.get(key) as T) : defaultValue;
  }
  async set(key: string, value: unknown): Promise<void> {
    this.data.set(key, JSON.parse(JSON.stringify(value)) as unknown);
  }
}

async function tempRoot(): Promise<string> {
  return mkdtemp(path.join(tmpdir(), "code-passport-agents-"));
}

function makeInput(overrides: Partial<AgentActivityInput> = {}): AgentActivityInput {
  return {
    agentName: "claude-code",
    eventKind: "file-edit",
    sourceEventId: "evt-1",
    affectedPaths: ["src/app.ts"],
    startedAt: "2026-12-31T10:00:00.000Z",
    completedAt: "2026-12-31T10:00:01.000Z",
    classification: "DIRECT_AGENT_EVENT",
    ...overrides,
  };
}

function declaration(
  agentName: string,
  overrides: Partial<AgentCapabilityDeclaration> = {},
): AgentCapabilityDeclaration {
  return {
    agentName,
    detectionMethod: "test",
    supportedEventTypes: [],
    availableEvidence: ["test"],
    permissionRequirements: [],
    attributionConfidence: "low",
    integrationLimitations: ["test limitation"],
    ...overrides,
  };
}

class FakePollAdapter implements AgentAdapter {
  readonly declaration: AgentCapabilityDeclaration;
  inputs: AgentActivityInput[] = [];
  initialized: Array<string | null> = [];
  disposed = false;
  pollError: Error | null = null;
  healthStatus: "ready" | "needs_setup" | "unavailable" | "error" = "ready";
  installedRoot: string | null = null;

  constructor(agentName: string, inputs: AgentActivityInput[] = []) {
    this.declaration = declaration(agentName, {
      supportedEventTypes: ["PostToolUse"],
      evidenceModes: ["automatic", "confirmation"],
    });
    this.inputs = inputs;
  }

  async detect() {
    return { detected: true, detail: `${this.declaration.agentName} detected` };
  }

  initialize(context: { workspaceRoot: string | null }): void {
    this.initialized.push(context.workspaceRoot);
  }

  async poll(): Promise<AgentActivityInput[]> {
    if (this.pollError) {
      throw this.pollError;
    }
    const result = this.inputs;
    this.inputs = [];
    return result;
  }

  async health() {
    return { status: this.healthStatus, detail: "fake health" };
  }

  async installHooks(workspaceRoot: string) {
    this.installedRoot = workspaceRoot;
    return { configured: true, detail: "hooks configured", configPath: "cfg" };
  }

  dispose(): void {
    this.disposed = true;
  }
}

describe("Claude Code hook adapter", () => {
  it("detects configuration, installs merge-safe hooks and reports ready health", async () => {
    const root = await tempRoot();
    await fs.mkdir(path.join(root, ".claude"), { recursive: true });
    await fs.writeFile(
      path.join(root, ".claude", "settings.local.json"),
      JSON.stringify({ theme: "dark", hooks: { Stop: [{ hooks: [{ type: "command", command: "echo existing" }] }] } }),
    );
    const adapter = new ClaudeCodeAdapter({ workspaceRoot: root });
    expect((await adapter.detect()).detected).toBe(true);
    expect((await adapter.health()).status).toBe("needs_setup");

    const setup = await adapter.installHooks(root);
    expect(setup.configured).toBe(true);
    const config = JSON.parse(
      await fs.readFile(path.join(root, ".claude", "settings.local.json"), "utf8"),
    ) as { theme: string; hooks: Record<string, unknown[]> };
    expect(config.theme).toBe("dark");
    expect(config.hooks.Stop).toHaveLength(2);
    expect(config.hooks.PostToolUse).toHaveLength(1);
    expect(setup.scriptPath && (await fs.stat(setup.scriptPath)).isFile()).toBe(true);
    expect((await adapter.health()).status).toBe("ready");
  });

  it("parses documented PostToolUse payloads into direct file activity", () => {
    const root = "/workspace/repo";
    const parsed = parseClaudeCodeHookRecord(
      {
        hook_event_name: "PostToolUse",
        session_id: "claude-session-1",
        cwd: root,
        tool_name: "Edit",
        tool_use_id: "toolu_1",
        model: "claude-sonnet-4-5",
        tool_input: { file_path: "/workspace/repo/src/app.ts", old_string: "a", new_string: "b" },
        recorded_at: "2026-12-31T10:00:00.000Z",
      },
      root,
    );
    expect(parsed).not.toBeNull();
    expect(parsed?.classification).toBe("DIRECT_AGENT_EVENT");
    expect(parsed?.affectedPaths).toEqual(["src/app.ts"]);
    expect(parsed?.agentSessionId).toBe("claude-session-1");
    expect(parsed?.modelId).toBe("claude-sonnet-4-5");
    expect(parsed?.sourceEventId).toBe("claude-session-1:PostToolUse:Edit:toolu_1");
    expect(parsed?.eventKind).toBe("file-edit");

    expect(
      parseClaudeCodeHookRecord(
        {
          hook_event_name: "PostToolUse",
          session_id: "claude-session-1",
          tool_name: "Bash",
          tool_input: { command: "ls" },
        },
        root,
      ),
    ).toBeNull();
    expect(
      parseClaudeCodeHookRecord(
        {
          hook_event_name: "PostToolUse",
          tool_name: "Write",
          tool_input: { file_path: "/etc/passwd" },
        },
        root,
      ),
    ).toBeNull();
    expect(
      parseClaudeCodeHookRecord(
        { hook_event_name: "SessionStart", session_id: "claude-session-1", source: "startup" },
        root,
      )?.eventKind,
    ).toBe("session-start");
  });

  it("captures real hook payloads via the installed script without storing source text", async () => {
    const root = await tempRoot();
    const file = path.join(root, "src", "new.ts");
    await fs.mkdir(path.dirname(file), { recursive: true });
    const content = "export const one = 1;\nexport const two = 2;\n";
    await fs.writeFile(file, content);
    const adapter = new ClaudeCodeAdapter({ workspaceRoot: root });
    const setup = await adapter.installHooks(root);
    expect(setup.scriptPath).toBeTruthy();

    const payload = {
      hook_event_name: "PostToolUse",
      session_id: "claude-sess",
      cwd: root,
      tool_name: "Write",
      tool_use_id: "toolu_write_1",
      model: "claude-sonnet-4-5",
      tool_input: { file_path: file, content },
    };
    execFileSync(process.execPath, [setup.scriptPath!], {
      input: JSON.stringify(payload),
      env: { ...process.env, CLAUDE_PROJECT_DIR: root },
    });
    const spoolText = await fs.readFile(
      path.join(root, ".code-passport", "agent-events", "claude-code.jsonl"),
      "utf8",
    );
    expect(spoolText).not.toContain("export const one");
    const record = JSON.parse(spoolText.trim()) as Record<string, unknown>;
    expect(record.affected_paths).toEqual(["src/new.ts"]);
    expect(record.line_scopes_by_path).toBeTruthy();

    adapter.initialize({ workspaceRoot: root });
    const inputs = await adapter.poll();
    expect(inputs).toHaveLength(1);
    expect(inputs[0].classification).toBe("DIRECT_AGENT_EVENT");
    expect(inputs[0].affectedPaths).toEqual(["src/new.ts"]);
    // A trailing newline does not add a line: the scope must match the
    // revision line digests the backend validates against.
    expect(inputs[0].lineScopesByPath?.["src/new.ts"]?.[0]).toMatchObject({
      start_line: 1,
      end_line: 2,
    });
    expect(inputs[0].lineScopesByPath?.["src/new.ts"]?.[0].line_hashes).toHaveLength(2);
    // The spool offsets stay uncommitted until the manager acknowledges the
    // poll, so a crash before queue acceptance replays the same event.
    expect(await adapter.poll()).toHaveLength(1);
    adapter.acknowledgePoll();
    expect(await adapter.poll()).toEqual([]);
  });
});

describe("Codex hook adapter", () => {
  it("installs .codex/hooks.json and parses apply_patch affected paths without patch content", async () => {
    const root = await tempRoot();
    await fs.mkdir(path.join(root, ".codex"), { recursive: true });
    await fs.writeFile(
      path.join(root, ".codex", "hooks.json"),
      JSON.stringify({ description: "existing", hooks: {} }),
    );
    const adapter = new CodexAdapter({ workspaceRoot: root });
    expect((await adapter.detect()).detected).toBe(true);
    const setup = await adapter.installHooks(root);
    const config = JSON.parse(
      await fs.readFile(path.join(root, ".codex", "hooks.json"), "utf8"),
    ) as { description: string; hooks: Record<string, unknown[]> };
    expect(config.description).toBe("existing");
    expect(config.hooks.PostToolUse).toHaveLength(1);
    expect((await adapter.health()).status).toBe("ready");

    const patch = "*** Begin Patch\n*** Update File: src/codex.ts\n@@\n-old line\n+secret new line\n*** End Patch";
    const payload = {
      hook_event_name: "PostToolUse",
      session_id: "codex-sess",
      cwd: root,
      tool_name: "apply_patch",
      tool_use_id: "call_1",
      model: "gpt-5.1",
      tool_input: { command: patch },
    };
    execFileSync(process.execPath, [setup.scriptPath!], {
      input: JSON.stringify(payload),
    });
    const spoolText = await fs.readFile(
      path.join(root, ".code-passport", "agent-events", "codex.jsonl"),
      "utf8",
    );
    expect(spoolText).not.toContain("secret new line");
    const parsed = parseCodexHookRecord(JSON.parse(spoolText.trim()), root);
    expect(parsed?.agentName).toBe("openai-codex");
    expect(parsed?.affectedPaths).toEqual(["src/codex.ts"]);
    expect(parsed?.sourceEventId).toBe("codex-sess:PostToolUse:apply_patch:call_1");
    expect(parsed?.modelId).toBe("gpt-5.1");

    const metadataOnly = parseCodexHookRecord(
      {
        hook_event_name: "PostToolUse",
        session_id: "codex-sess",
        tool_name: "Bash",
        tool_input: { command: "echo hi" },
      },
      root,
    );
    expect(metadataOnly?.eventKind).toBe("tool-activity");
    expect(metadataOnly?.affectedPaths).toEqual([]);
  });
});

describe("confirmation-only and unsupported adapters", () => {
  it("declares modes honestly", () => {
    expect(CopilotAdapter.declaration.supportedEventTypes).toEqual([]);
    expect(CopilotAdapter.declaration.evidenceModes).toEqual(["confirmation"]);
    expect(ContinueAdapter.declaration.evidenceModes).toEqual(["confirmation"]);
    const cursor = new CursorAdapter();
    expect(cursor.declaration.evidenceModes).toEqual([]);
    expect(cursor.declaration.attributionConfidence).toBe("none");
  });
});

describe("AgentIntegrationManager", () => {
  it("reports each adapter's mode, health and detection honestly", async () => {
    const registry = new AgentCapabilityRegistry();
    const auto = new FakePollAdapter("agent-auto");
    registry.register(auto);
    const confirmation: AgentAdapter = {
      declaration: declaration("agent-confirm", { evidenceModes: ["confirmation"] }),
      detect: async () => ({ detected: true, detail: "installed" }),
    };
    const unsupported: AgentAdapter = {
      declaration: declaration("agent-none", { evidenceModes: [] }),
      detect: async () => ({ detected: false, detail: "no interface" }),
    };
    registry.register(confirmation);
    registry.register(unsupported);
    const captured: AgentActivityInput[] = [];
    const manager = new AgentIntegrationManager(registry, {
      storage: new MemoryStorage(),
      getWorkspaceRoot: () => "/repo",
      canCapture: () => true,
      record: async (input) => {
        captured.push(input);
      },
    });
    await manager.initialize();
    const views = manager.getViews();
    expect(views.find((v) => v.agentName === "agent-auto")).toMatchObject({
      mode: "automatic",
      detected: true,
      health: { status: "ready" },
    });
    expect(views.find((v) => v.agentName === "agent-confirm")?.mode).toBe("confirmation");
    expect(views.find((v) => v.agentName === "agent-none")?.mode).toBe("unsupported");
    expect(auto.initialized).toEqual(["/repo"]);
    expect(captured).toEqual([]);
  });

  it("captures automatic events, deduplicates by source event id and exposes session/file metadata", async () => {
    const registry = new AgentCapabilityRegistry();
    const input = makeInput({
      sourceEventId: "evt-1",
      affectedPaths: ["src/a.ts", "src/b.ts"],
      agentSessionId: "sess-1",
    });
    const adapter = new FakePollAdapter("agent-auto", [input, { ...input }]);
    registry.register(adapter);
    const captured: AgentActivityInput[] = [];
    let changes = 0;
    const manager = new AgentIntegrationManager(registry, {
      storage: new MemoryStorage(),
      getWorkspaceRoot: () => "/repo",
      canCapture: () => true,
      record: async (event) => {
        captured.push(event);
      },
      onChange: () => {
        changes += 1;
      },
    });
    await manager.initialize();
    const first = await manager.pollAll();
    expect(first).toBe(1);
    expect(captured).toHaveLength(1);
    expect(captured[0].affectedPaths).toEqual(["src/a.ts", "src/b.ts"]);
    const view = manager.getViews().find((v) => v.agentName === "agent-auto");
    expect(view?.capturedEvents).toBe(1);
    expect(view?.pendingEvents).toBe(0);
    expect(view?.activeSessions).toEqual(["sess-1"]);
    expect(view?.lastCapturedAt).toBe(input.completedAt);
    expect(changes).toBeGreaterThan(0);

    adapter.inputs = [{ ...input }];
    expect(await manager.pollAll()).toBe(0);
    expect(captured).toHaveLength(1);
  });

  it("does not poll when no development session is active", async () => {
    const registry = new AgentCapabilityRegistry();
    const adapter = new FakePollAdapter("agent-auto", [makeInput()]);
    const pollSpy = vi.spyOn(adapter, "poll");
    registry.register(adapter);
    let canCapture = false;
    const manager = new AgentIntegrationManager(registry, {
      storage: new MemoryStorage(),
      getWorkspaceRoot: () => "/repo",
      canCapture: () => canCapture,
      record: async () => undefined,
    });
    await manager.initialize();
    expect(await manager.pollAll()).toBe(0);
    expect(pollSpy).not.toHaveBeenCalled();
    canCapture = true;
    expect(await manager.pollAll()).toBe(1);
    expect(pollSpy).toHaveBeenCalledTimes(1);
  });

  it("persists enable/disable state and skips disabled adapters", async () => {
    const storage = new MemoryStorage();
    const registry = new AgentCapabilityRegistry();
    const adapter = new FakePollAdapter("agent-auto", [makeInput()]);
    registry.register(adapter);
    const manager = new AgentIntegrationManager(registry, {
      storage,
      getWorkspaceRoot: () => "/repo",
      canCapture: () => true,
      record: async () => undefined,
    });
    await manager.initialize();
    await manager.setEnabled("agent-auto", false);
    expect(manager.getViews()[0].mode).toBe("disabled");
    expect(await manager.pollAll()).toBe(0);

    const restarted = new AgentIntegrationManager(registry, {
      storage,
      getWorkspaceRoot: () => "/repo",
      canCapture: () => true,
      record: async () => undefined,
    });
    await restarted.initialize();
    expect(restarted.getViews()[0].enabled).toBe(false);
    expect(restarted.getViews()[0].mode).toBe("disabled");
  });

  it("isolates adapter polling and recording failures", async () => {
    const registry = new AgentCapabilityRegistry();
    const bad = new FakePollAdapter("agent-bad");
    bad.pollError = new Error("spool unreadable");
    const good = new FakePollAdapter("agent-good", [makeInput({ agentName: "agent-good", sourceEventId: "ok-1" })]);
    registry.register(bad);
    registry.register(good);
    const captured: AgentActivityInput[] = [];
    const manager = new AgentIntegrationManager(registry, {
      storage: new MemoryStorage(),
      getWorkspaceRoot: () => "/repo",
      canCapture: () => true,
      record: async (input) => {
        if (input.sourceEventId === "fail-1") {
          throw new Error("record failed");
        }
        captured.push(input);
      },
    });
    await manager.initialize();
    expect(await manager.pollAll()).toBe(1);
    expect(captured).toHaveLength(1);
    const badView = manager.getViews().find((v) => v.agentName === "agent-bad");
    expect(badView?.lastError).toContain("spool unreadable");

    // A failing record does not stop the next event from the same adapter.
    good.inputs = [
      makeInput({ agentName: "agent-good", sourceEventId: "fail-1" }),
      makeInput({ agentName: "agent-good", sourceEventId: "ok-2" }),
    ];
    expect(await manager.pollAll()).toBe(1);
    expect(captured).toHaveLength(2);
    expect(
      manager.getViews().find((v) => v.agentName === "agent-good")?.lastError,
    ).toContain("record failed");
  });

  it("captures activity from multiple agents and sessions across multiple files", async () => {
    const registry = new AgentCapabilityRegistry();
    const claude = new FakePollAdapter("claude-code", [
      makeInput({
        agentName: "claude-code",
        sourceEventId: "claude-1",
        agentSessionId: "claude-session-a",
        affectedPaths: ["src/a.ts", "src/b.ts"],
      }),
    ]);
    const codex = new FakePollAdapter("openai-codex", [
      makeInput({
        agentName: "openai-codex",
        sourceEventId: "codex-1",
        agentSessionId: "codex-session-b",
        affectedPaths: ["src/c.ts"],
      }),
    ]);
    registry.register(claude);
    registry.register(codex);
    const captured: AgentActivityInput[] = [];
    const manager = new AgentIntegrationManager(registry, {
      storage: new MemoryStorage(),
      getWorkspaceRoot: () => "/repo",
      canCapture: () => true,
      record: async (input) => {
        captured.push(input);
      },
    });
    await manager.initialize();
    expect(await manager.pollAll()).toBe(2);
    expect(captured.map((item) => item.agentSessionId).sort()).toEqual([
      "claude-session-a",
      "codex-session-b",
    ]);
    const claudeView = manager.getViews().find((v) => v.agentName === "claude-code");
    const codexView = manager.getViews().find((v) => v.agentName === "openai-codex");
    expect(claudeView?.capturedEvents).toBe(1);
    expect(claudeView?.activeSessions).toEqual(["claude-session-a"]);
    expect(codexView?.capturedEvents).toBe(1);
    expect(codexView?.activeSessions).toEqual(["codex-session-b"]);
  });

  it("ignores hook activity recorded before the active session began", async () => {
    const registry = new AgentCapabilityRegistry();
    const adapter = new FakePollAdapter("agent-auto", [
      makeInput({
        sourceEventId: "old-1",
        startedAt: "2026-12-31T09:00:00.000Z",
        completedAt: "2026-12-31T09:00:01.000Z",
      }),
      makeInput({
        sourceEventId: "new-1",
        startedAt: "2026-12-31T10:30:00.000Z",
        completedAt: "2026-12-31T10:30:01.000Z",
      }),
    ]);
    registry.register(adapter);
    const captured: AgentActivityInput[] = [];
    const manager = new AgentIntegrationManager(registry, {
      storage: new MemoryStorage(),
      getWorkspaceRoot: () => "/repo",
      canCapture: () => true,
      getCaptureWindowStart: () => Date.parse("2026-12-31T10:00:00.000Z"),
      record: async (input) => {
        captured.push(input);
      },
    });
    await manager.initialize();
    expect(await manager.pollAll()).toBe(1);
    expect(captured.map((item) => item.sourceEventId)).toEqual(["new-1"]);
  });

  it("installs hooks through the manager and disposes adapters", async () => {
    const registry = new AgentCapabilityRegistry();
    const adapter = new FakePollAdapter("agent-auto");
    registry.register(adapter);
    const manager = new AgentIntegrationManager(registry, {
      storage: new MemoryStorage(),
      getWorkspaceRoot: () => "/repo",
      canCapture: () => true,
      record: async () => undefined,
    });
    await manager.initialize();
    const result = await manager.installHooks("agent-auto", "/repo");
    expect(result.configured).toBe(true);
    expect(adapter.installedRoot).toBe("/repo");
    manager.dispose();
    expect(adapter.disposed).toBe(true);
  });
});
