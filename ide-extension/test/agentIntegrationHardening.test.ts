import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { promises as fs } from "node:fs";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { fileURLToPath } from "node:url";
import path from "node:path";

import { describe, expect, it } from "vitest";

import { ClaudeCodeAdapter, parseClaudeCodeHookRecord } from "../src/agents/adapters/claudeCode";
import { CodexAdapter, parseCodexHookRecord } from "../src/agents/adapters/codex";
import { CursorAdapter } from "../src/agents/adapters/cursor";
import { CopilotAdapter } from "../src/agents/adapters/copilot";
import { ContinueAdapter } from "../src/agents/adapters/continue";
import { AgentIntegrationManager } from "../src/agents/manager";
import { AgentCapabilityRegistry } from "../src/agents/registry";
import {
  HookConfigError,
  JsonlSpoolReader,
  mergeHookConfig,
} from "../src/agents/hookSpool";
import type { AgentActivityInput, AgentAdapter } from "../src/agents/types";
import { EvidenceQueue } from "../src/core/evidenceQueue";

class MemoryStorage {
  private data = new Map<string, unknown>();
  get<T>(key: string, defaultValue: T): T {
    return this.data.has(key) ? (this.data.get(key) as T) : defaultValue;
  }
  async set(key: string, value: unknown): Promise<void> {
    this.data.set(key, JSON.parse(JSON.stringify(value)) as unknown);
  }
}

function sha256(text: string): string {
  return createHash("sha256").update(text, "utf8").digest("hex");
}

async function tempRoot(): Promise<string> {
  return mkdtemp(path.join(tmpdir(), "code-passport-hardening-"));
}

async function writeWorkspaceFile(root: string, relative: string, content: string): Promise<string> {
  const absolute = path.join(root, relative);
  await fs.mkdir(path.dirname(absolute), { recursive: true });
  await fs.writeFile(absolute, content, "utf8");
  return absolute;
}

function runHook(scriptPath: string, input: string, env: NodeJS.ProcessEnv = {}): void {
  execFileSync(process.execPath, [scriptPath], {
    input,
    env: { ...process.env, ...env },
  });
}

async function readJsonl(filePath: string): Promise<Array<Record<string, unknown>>> {
  const raw = await fs.readFile(filePath, "utf8");
  return raw
    .split("\n")
    .filter((line) => line.trim())
    .map((line) => JSON.parse(line) as Record<string, unknown>);
}

async function claudeHook(root: string): Promise<string> {
  const adapter = new ClaudeCodeAdapter({ workspaceRoot: root });
  const setup = await adapter.installHooks(root);
  return setup.scriptPath!;
}

function claudePayload(
  root: string,
  toolName: string,
  toolInput: Record<string, unknown>,
  overrides: Record<string, unknown> = {},
): Record<string, unknown> {
  return {
    hook_event_name: "PostToolUse",
    session_id: "claude-session-1",
    cwd: root,
    tool_name: toolName,
    tool_use_id: "toolu_test_1",
    model: "claude-sonnet-4-5",
    tool_input: toolInput,
    ...overrides,
  };
}

async function latestClaudeRecord(root: string): Promise<Record<string, unknown>> {
  const records = await readJsonl(
    path.join(root, ".code-passport", "agent-events", "claude-code.jsonl"),
  );
  return records[records.length - 1];
}

describe("Claude Code deterministic line-scope mapping", () => {
  it("maps a unique Edit replacement to the exact final line", async () => {
    const root = await tempRoot();
    const script = await claudeHook(root);
    const finalContent = "alpha\nbeta2\ngamma\n";
    const filePath = await writeWorkspaceFile(root, "src/app.ts", finalContent);
    runHook(
      script,
      JSON.stringify(
        claudePayload(root, "Edit", {
          file_path: filePath,
          old_string: "beta",
          new_string: "beta2",
        }),
      ),
      { CLAUDE_PROJECT_DIR: root },
    );
    const record = await latestClaudeRecord(root);
    expect(record.affected_paths).toEqual(["src/app.ts"]);
    expect(record.line_scopes_by_path).toEqual({
      "src/app.ts": [
        { start_line: 2, end_line: 2, line_hashes: [sha256("beta2")] },
      ],
    });
  });

  it("refuses line scopes when new_string appears more than once in the final file", async () => {
    const root = await tempRoot();
    const script = await claudeHook(root);
    const filePath = await writeWorkspaceFile(root, "src/dup.ts", "same\nsame\n");
    runHook(
      script,
      JSON.stringify(
        claudePayload(root, "Edit", {
          file_path: filePath,
          old_string: "old",
          new_string: "same",
        }),
      ),
      { CLAUDE_PROJECT_DIR: root },
    );
    const record = await latestClaudeRecord(root);
    expect(record.affected_paths).toEqual(["src/dup.ts"]);
    expect(record.line_scopes_by_path).toBeUndefined();
    expect(record.session_id).toBe("claude-session-1");
    expect(record.model).toBe("claude-sonnet-4-5");
  });

  it("refuses line scopes when old_string is duplicated in the reconstructed file", async () => {
    const root = await tempRoot();
    const script = await claudeHook(root);
    const filePath = await writeWorkspaceFile(root, "src/old.ts", "dup\ndup\nNEW\n");
    runHook(
      script,
      JSON.stringify(
        claudePayload(root, "Edit", {
          file_path: filePath,
          old_string: "dup",
          new_string: "NEW",
        }),
      ),
      { CLAUDE_PROJECT_DIR: root },
    );
    expect((await latestClaudeRecord(root)).line_scopes_by_path).toBeUndefined();
  });

  it("maps a unique replacement even when the final file has other repeated lines", async () => {
    const root = await tempRoot();
    const script = await claudeHook(root);
    const filePath = await writeWorkspaceFile(root, "src/repeat.ts", "same\nchanged\nsame\n");
    runHook(
      script,
      JSON.stringify(
        claudePayload(root, "Edit", {
          file_path: filePath,
          old_string: "old",
          new_string: "changed",
        }),
      ),
      { CLAUDE_PROJECT_DIR: root },
    );
    expect((await latestClaudeRecord(root)).line_scopes_by_path).toEqual({
      "src/repeat.ts": [
        { start_line: 2, end_line: 2, line_hashes: [sha256("changed")] },
      ],
    });
  });

  it("maps independent MultiEdit operations to separate non-overlapping scopes", async () => {
    const root = await tempRoot();
    const script = await claudeHook(root);
    const filePath = await writeWorkspaceFile(root, "src/multi.ts", "ONE\ntwo\nTHREE\nfour\n");
    runHook(
      script,
      JSON.stringify(
        claudePayload(root, "MultiEdit", {
          file_path: filePath,
          edits: [
            { old_string: "one", new_string: "ONE" },
            { old_string: "three", new_string: "THREE" },
          ],
        }),
      ),
      { CLAUDE_PROJECT_DIR: root },
    );
    expect((await latestClaudeRecord(root)).line_scopes_by_path).toEqual({
      "src/multi.ts": [
        { start_line: 1, end_line: 1, line_hashes: [sha256("ONE")] },
        { start_line: 3, end_line: 3, line_hashes: [sha256("THREE")] },
      ],
    });
  });

  it("refuses all line scopes for overlapping MultiEdit operations", async () => {
    const root = await tempRoot();
    const script = await claudeHook(root);
    const filePath = await writeWorkspaceFile(root, "src/overlap.ts", "a\nb2\nc\n");
    runHook(
      script,
      JSON.stringify(
        claudePayload(root, "MultiEdit", {
          file_path: filePath,
          edits: [
            { old_string: "b", new_string: "b1" },
            { old_string: "b1", new_string: "b2" },
          ],
        }),
      ),
      { CLAUDE_PROJECT_DIR: root },
    );
    const record = await latestClaudeRecord(root);
    expect(record.affected_paths).toEqual(["src/overlap.ts"]);
    expect(record.line_scopes_by_path).toBeUndefined();
  });

  it("records activity but no line scope for an empty Edit replacement", async () => {
    const root = await tempRoot();
    const script = await claudeHook(root);
    const filePath = await writeWorkspaceFile(root, "src/delete.ts", "a\nc\n");
    runHook(
      script,
      JSON.stringify(
        claudePayload(root, "Edit", {
          file_path: filePath,
          old_string: "b",
          new_string: "",
        }),
      ),
      { CLAUDE_PROJECT_DIR: root },
    );
    const record = await latestClaudeRecord(root);
    expect(record.affected_paths).toEqual(["src/delete.ts"]);
    expect(record.line_scopes_by_path).toBeUndefined();
  });

  it("handles a missing file and stale content without inventing line scopes", async () => {
    const root = await tempRoot();
    const script = await claudeHook(root);
    runHook(
      script,
      JSON.stringify(
        claudePayload(root, "Edit", {
          file_path: path.join(root, "src", "missing.ts"),
          old_string: "old",
          new_string: "new",
        }),
      ),
      { CLAUDE_PROJECT_DIR: root },
    );
    expect((await latestClaudeRecord(root)).line_scopes_by_path).toBeUndefined();

    runHook(
      script,
      JSON.stringify(
        claudePayload(root, "Write", {
          file_path: path.join(root, "src", "missing-write.ts"),
          content: "not actually written\n",
        }),
      ),
      { CLAUDE_PROJECT_DIR: root },
    );
    expect((await latestClaudeRecord(root)).line_scopes_by_path).toBeUndefined();

    const stalePath = await writeWorkspaceFile(root, "src/stale.ts", "unrelated\n");
    runHook(
      script,
      JSON.stringify(
        claudePayload(root, "Edit", {
          file_path: stalePath,
          old_string: "never present",
          new_string: "never added",
        }),
      ),
      { CLAUDE_PROJECT_DIR: root },
    );
    expect((await latestClaudeRecord(root)).line_scopes_by_path).toBeUndefined();
  });

  it("hashes Write scopes with the same normalized line digests used for revisions", async () => {
    const root = await tempRoot();
    const script = await claudeHook(root);
    const content = "alpha  \nbeta\n";
    const filePath = await writeWorkspaceFile(root, "src/write.ts", content);
    runHook(
      script,
      JSON.stringify(
        claudePayload(root, "Write", {
          file_path: filePath,
          content,
        }),
      ),
      { CLAUDE_PROJECT_DIR: root },
    );
    expect((await latestClaudeRecord(root)).line_scopes_by_path).toEqual({
      "src/write.ts": [
        {
          start_line: 1,
          end_line: 2,
          line_hashes: [sha256("alpha"), sha256("beta")],
        },
      ],
    });
  });

  it("maps a newline-terminated Edit replacement to the exact replaced line", async () => {
    const root = await tempRoot();
    const script = await claudeHook(root);
    const filePath = await writeWorkspaceFile(root, "src/nl.ts", "one\nTWO\nthree\n");
    runHook(
      script,
      JSON.stringify(
        claudePayload(root, "Edit", {
          file_path: filePath,
          old_string: "two\n",
          new_string: "TWO\n",
        }),
      ),
      { CLAUDE_PROJECT_DIR: root },
    );
    expect((await latestClaudeRecord(root)).line_scopes_by_path).toEqual({
      "src/nl.ts": [
        { start_line: 2, end_line: 2, line_hashes: [sha256("TWO")] },
      ],
    });
  });

  it("keeps MultiEdit scopes aligned when newline-terminated edits shift later lines", async () => {
    const root = await tempRoot();
    const script = await claudeHook(root);
    const filePath = await writeWorkspaceFile(root, "src/nlmulti.ts", "A\nB\nbeta\nGAMMA\n");
    runHook(
      script,
      JSON.stringify(
        claudePayload(root, "MultiEdit", {
          file_path: filePath,
          edits: [
            { old_string: "alpha\n", new_string: "A\nB\n" },
            { old_string: "gamma\n", new_string: "GAMMA\n" },
          ],
        }),
      ),
      { CLAUDE_PROJECT_DIR: root },
    );
    expect((await latestClaudeRecord(root)).line_scopes_by_path).toEqual({
      "src/nlmulti.ts": [
        {
          start_line: 1,
          end_line: 2,
          line_hashes: [sha256("A"), sha256("B")],
        },
        { start_line: 4, end_line: 4, line_hashes: [sha256("GAMMA")] },
      ],
    });
  });

  it("keeps NotebookEdit as metadata only without line attribution", async () => {
    const root = await tempRoot();
    const script = await claudeHook(root);
    const filePath = await writeWorkspaceFile(root, "notebook.ipynb", "{}\n");
    runHook(
      script,
      JSON.stringify(
        claudePayload(root, "NotebookEdit", {
          notebook_path: filePath,
          edit_mode: "replace",
        }),
      ),
      { CLAUDE_PROJECT_DIR: root },
    );
    const record = await latestClaudeRecord(root);
    expect(record.affected_paths).toEqual(["notebook.ipynb"]);
    expect(record.line_scopes_by_path).toBeUndefined();
  });

  it("parses an ambiguous record as direct activity with no line scopes", () => {
    const parsed = parseClaudeCodeHookRecord(
      {
        hook_event_name: "PostToolUse",
        session_id: "claude-session-1",
        tool_name: "Edit",
        tool_use_id: "toolu_ambiguous",
        affected_paths: ["src/ambiguous.ts"],
        recorded_at: "2026-12-31T10:00:00.000Z",
      },
      "/workspace/demo",
    );
    expect(parsed?.classification).toBe("DIRECT_AGENT_EVENT");
    expect(parsed?.affectedPaths).toEqual(["src/ambiguous.ts"]);
    expect(parsed?.lineScopesByPath).toBeUndefined();
  });
});

async function claudeRootWithAdapter(): Promise<{ root: string; adapter: ClaudeCodeAdapter }> {
  const root = await tempRoot();
  const adapter = new ClaudeCodeAdapter({ workspaceRoot: root });
  await adapter.installHooks(root);
  adapter.initialize({ workspaceRoot: root });
  return { root, adapter };
}

async function appendClaudeSpool(root: string, record: Record<string, unknown>): Promise<void> {
  const dir = path.join(root, ".code-passport", "agent-events");
  await fs.mkdir(dir, { recursive: true });
  await fs.appendFile(path.join(dir, "claude-code.jsonl"), `${JSON.stringify(record)}\n`, "utf8");
}

function claudeSpoolRecord(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    hook_event_name: "PostToolUse",
    session_id: "claude-sess-1",
    tool_name: "Write",
    tool_use_id: "toolu_1",
    model: "claude-sonnet-4-5",
    affected_paths: ["src/a.ts"],
    recorded_at: "2026-12-31T10:00:00.000Z",
    ...overrides,
  };
}

describe("durable hook spool and replay", () => {
  it("ignores incomplete final lines and a malformed line does not block later records", async () => {
    const root = await tempRoot();
    const file = path.join(root, "spool.jsonl");
    await fs.writeFile(
      file,
      `${JSON.stringify({ id: 1 })}\nnot-json\n${JSON.stringify({ id: 2 })}\n{"id":3`,
      "utf8",
    );
    const reader = new JsonlSpoolReader(file);
    const first = await reader.readNew();
    expect(first).toEqual([{ id: 1 }, { id: 2 }]);
    reader.commit();
    expect(await reader.readNew()).toEqual([]);

    await fs.appendFile(file, "}\n");
    const rest = await reader.readNew();
    expect(rest).toEqual([{ id: 3 }]);
    reader.commit();
    expect(await reader.readNew()).toEqual([]);
  });

  it("resets safely after truncation or same-length replacement", async () => {
    const root = await tempRoot();
    const file = path.join(root, "spool.jsonl");
    await fs.writeFile(file, `${JSON.stringify({ v: "aaaa" })}\n`, "utf8");
    const reader = new JsonlSpoolReader(file);
    expect(await reader.readNew()).toEqual([{ v: "aaaa" }]);
    reader.commit();

    // Same length, different content: replacement is detected by prefix hash.
    await fs.writeFile(file, `${JSON.stringify({ v: "bbbb" })}\n`, "utf8");
    expect(await reader.readNew()).toEqual([{ v: "bbbb" }]);
    reader.commit();

    // Truncation back to a shorter complete record.
    await fs.writeFile(file, `${JSON.stringify({ v: "c" })}\n`, "utf8");
    expect(await reader.readNew()).toEqual([{ v: "c" }]);
  });

  it("reads a large spool without losing records", async () => {
    const root = await tempRoot();
    const file = path.join(root, "large.jsonl");
    const lines = Array.from({ length: 1500 }, (_, index) =>
      JSON.stringify({ id: index }),
    );
    await fs.writeFile(file, `${lines.join("\n")}\n`, "utf8");
    const reader = new JsonlSpoolReader(file);
    const records = await reader.readNew();
    expect(records).toHaveLength(1500);
    expect(records[1499]).toEqual({ id: 1499 });
    reader.commit();
    expect(await reader.readNew()).toEqual([]);
  });

  it("keeps spool records pending until delivery is acknowledged", async () => {
    const { root, adapter } = await claudeRootWithAdapter();
    await appendClaudeSpool(root, claudeSpoolRecord());
    const first = await adapter.poll();
    expect(first).toHaveLength(1);
    expect((await adapter.poll()).map((item) => item.sourceEventId)).toEqual([
      first[0].sourceEventId,
    ]);
    adapter.acknowledgePoll();
    expect(await adapter.poll()).toEqual([]);
  });

  it("replays a failed queue submission and succeeds on retry without losing the event", async () => {
    const { root, adapter } = await claudeRootWithAdapter();
    await appendClaudeSpool(root, claudeSpoolRecord());
    const registry = new AgentCapabilityRegistry();
    registry.register(adapter);
    const captured: AgentActivityInput[] = [];
    let fail = true;
    const manager = new AgentIntegrationManager(registry, {
      storage: new MemoryStorage(),
      getWorkspaceRoot: () => root,
      canCapture: () => true,
      record: async (input) => {
        if (fail) {
          fail = false;
          throw new Error("durable queue unavailable");
        }
        captured.push(input);
      },
    });
    await manager.initialize();
    expect(await manager.pollAll()).toBe(0);
    expect(manager.getViews()[0].lastError).toContain("durable queue unavailable");
    expect(await manager.pollAll()).toBe(1);
    expect(captured).toHaveLength(1);
    expect(await manager.pollAll()).toBe(0);
  });

  it("deduplicates duplicate tool events delivered in one spool batch", async () => {
    const { root, adapter } = await claudeRootWithAdapter();
    await appendClaudeSpool(root, claudeSpoolRecord({ tool_use_id: "toolu_dup" }));
    await appendClaudeSpool(root, claudeSpoolRecord({ tool_use_id: "toolu_dup" }));
    const registry = new AgentCapabilityRegistry();
    registry.register(adapter);
    const captured: AgentActivityInput[] = [];
    const manager = new AgentIntegrationManager(registry, {
      storage: new MemoryStorage(),
      getWorkspaceRoot: () => root,
      canCapture: () => true,
      record: async (input) => {
        captured.push(input);
      },
    });
    await manager.initialize();
    expect(await manager.pollAll()).toBe(1);
    expect(captured).toHaveLength(1);
    expect(await manager.pollAll()).toBe(0);
  });

  it("marks the spool acknowledged only after every event in the batch succeeds", async () => {
    const { root, adapter } = await claudeRootWithAdapter();
    await appendClaudeSpool(root, claudeSpoolRecord({ tool_use_id: "toolu_1" }));
    await appendClaudeSpool(root, claudeSpoolRecord({ tool_use_id: "toolu_2" }));
    const registry = new AgentCapabilityRegistry();
    registry.register(adapter);
    const captured: string[] = [];
    let failSecond = true;
    const manager = new AgentIntegrationManager(registry, {
      storage: new MemoryStorage(),
      getWorkspaceRoot: () => root,
      canCapture: () => true,
      record: async (input) => {
        if (input.sourceEventId?.endsWith("toolu_2") && failSecond) {
          failSecond = false;
          throw new Error("write failed");
        }
        captured.push(input.sourceEventId ?? "");
      },
    });
    await manager.initialize();
    expect(await manager.pollAll()).toBe(1);
    expect(captured).toHaveLength(1);
    // First event is remembered; replay retries only the failed one, then acks.
    expect(await manager.pollAll()).toBe(1);
    expect(captured).toHaveLength(2);
    expect(await manager.pollAll()).toBe(0);
  });

  it("keeps identifiers stable for replay and distinct across event types and operations", async () => {
    const root = "/workspace/demo";
    const start = parseClaudeCodeHookRecord(
      { hook_event_name: "SessionStart", session_id: "sess-1", source: "startup" },
      root,
    );
    const stop = parseClaudeCodeHookRecord(
      { hook_event_name: "Stop", session_id: "sess-1" },
      root,
    );
    const op1 = parseClaudeCodeHookRecord(
      {
        hook_event_name: "PostToolUse",
        session_id: "sess-1",
        tool_name: "Write",
        tool_use_id: "toolu_1",
        affected_paths: ["src/a.ts"],
      },
      root,
    );
    const op2 = parseClaudeCodeHookRecord(
      {
        hook_event_name: "PostToolUse",
        session_id: "sess-1",
        tool_name: "Write",
        tool_use_id: "toolu_2",
        affected_paths: ["src/a.ts"],
      },
      root,
    );
    const replay = parseClaudeCodeHookRecord(
      {
        hook_event_name: "PostToolUse",
        session_id: "sess-1",
        tool_name: "Write",
        tool_use_id: "toolu_1",
        affected_paths: ["src/a.ts"],
      },
      root,
    );
    expect(op1?.sourceEventId).toBe(replay?.sourceEventId);
    expect(new Set([
      start?.sourceEventId,
      stop?.sourceEventId,
      op1?.sourceEventId,
      op2?.sourceEventId,
    ]).size).toBe(4);
  });

  it("produces idempotent queue and backend-facing event ids after restart replay", async () => {
    const { root, adapter: firstAdapter } = await claudeRootWithAdapter();
    await appendClaudeSpool(root, claudeSpoolRecord({ tool_use_id: "toolu_replay" }));
    const firstInputs = await firstAdapter.poll();
    expect(firstInputs).toHaveLength(1);

    // Simulated restart: a fresh adapter/reader replays the same record.
    const restarted = new ClaudeCodeAdapter({ workspaceRoot: root });
    restarted.initialize({ workspaceRoot: root });
    const replayInputs = await restarted.poll();
    expect(replayInputs).toHaveLength(1);
    expect(replayInputs[0].sourceEventId).toBe(firstInputs[0].sourceEventId);

    const registry = new AgentCapabilityRegistry();
    const session = {
      id: "11111111-1111-1111-1111-111111111111",
      repositoryIdentifier: "repo-a",
    };
    const repo = { branch: "main", headSha: "a".repeat(40) };
    const eventA = registry.normalizer.normalize(firstInputs[0], session, repo, {
      directEventAuthorized: true,
    });
    const eventB = registry.normalizer.normalize(replayInputs[0], session, repo, {
      directEventAuthorized: true,
    });
    expect(eventA.event_id).toBe(eventB.event_id);

    const storage = new MemoryStorage();
    const queue = new EvidenceQueue(storage);
    expect(await queue.enqueue([eventA])).toBe(1);
    const replayQueue = new EvidenceQueue(storage);
    expect(await replayQueue.enqueue([eventB])).toBe(0);
    const synced = await queue.sync(async (events) => ({
      accepted: events.length,
      duplicates: 0,
      total_events: events.length,
    }));
    expect(synced.ok).toBe(true);
    const afterSync = new EvidenceQueue(storage);
    expect(await afterSync.enqueue([eventB])).toBe(0);
  });
});

function hookGroup(command: string, matcher = "Write|Edit"): Record<string, unknown> {
  return {
    matcher,
    hooks: [{ type: "command", command, timeout: 5 }],
  };
}

describe("safe hook configuration merging", () => {
  it("creates a missing configuration with the added hooks", async () => {
    const root = await tempRoot();
    const configPath = path.join(root, ".claude", "settings.local.json");
    await mergeHookConfig(configPath, {
      PostToolUse: [hookGroup("code-passport-hook")],
    });
    const config = JSON.parse(await fs.readFile(configPath, "utf8")) as {
      hooks: Record<string, unknown[]>;
    };
    expect(config.hooks.PostToolUse).toHaveLength(1);
  });

  it("preserves unrelated settings, groups, matchers and multiple handlers and is idempotent", async () => {
    const root = await tempRoot();
    const configPath = path.join(root, ".claude", "settings.local.json");
    const original = {
      theme: "dark",
      features: { nested: true },
      hooks: {
        PostToolUse: [
          {
            matcher: "Write",
            settings: { keep: "this" },
            hooks: [
              { type: "command", command: "other-tool --flag", timeout: 7 },
              { type: "command", command: "another-tool", timeout: 3 },
            ],
          },
        ],
        Stop: [{ hooks: [{ type: "command", command: "existing-stop-tool" }] }],
      },
    };
    await fs.mkdir(path.dirname(configPath), { recursive: true });
    await fs.writeFile(configPath, JSON.stringify(original, null, 2), "utf8");
    const additions = {
      PostToolUse: [hookGroup("code-passport-hook", "Edit|Write")],
      Stop: [hookGroup("code-passport-hook")],
    };
    await mergeHookConfig(configPath, additions);
    await mergeHookConfig(configPath, additions);
    const config = JSON.parse(await fs.readFile(configPath, "utf8")) as typeof original & {
      hooks: Record<string, unknown[]>;
    };
    expect(config.theme).toBe("dark");
    expect(config.features).toEqual({ nested: true });
    expect(config.hooks.Stop).toHaveLength(2);
    expect(config.hooks.PostToolUse).toHaveLength(2);
    expect(config.hooks.PostToolUse[0]).toEqual(original.hooks.PostToolUse[0]);
    expect(config.hooks.PostToolUse[1]).toMatchObject({
      matcher: "Edit|Write",
      hooks: [{ type: "command", command: "code-passport-hook" }],
    });
  });

  it("preserves a different command and treats it as distinct", async () => {
    const root = await tempRoot();
    const configPath = path.join(root, "hooks.json");
    await fs.writeFile(
      configPath,
      JSON.stringify({ hooks: { PostToolUse: [hookGroup("other-hook")] } }),
    );
    await mergeHookConfig(configPath, {
      PostToolUse: [hookGroup("code-passport-hook")],
    });
    const config = JSON.parse(await fs.readFile(configPath, "utf8")) as {
      hooks: { PostToolUse: unknown[] };
    };
    expect(config.hooks.PostToolUse).toHaveLength(2);
  });

  it("refuses invalid JSON and leaves the original file untouched", async () => {
    const root = await tempRoot();
    const configPath = path.join(root, "hooks.json");
    const original = "{ this is not json";
    await fs.writeFile(configPath, original, "utf8");
    await expect(
      mergeHookConfig(configPath, { PostToolUse: [hookGroup("code-passport-hook")] }),
    ).rejects.toThrow(HookConfigError);
    expect(await fs.readFile(configPath, "utf8")).toBe(original);
  });

  it("refuses unexpected configuration structures without overwriting them", async () => {
    const root = await tempRoot();
    const cases = [
      "[]",
      JSON.stringify({ hooks: [] }),
      JSON.stringify({ hooks: { PostToolUse: { hooks: [] } } }),
    ];
    for (const [index, original] of cases.entries()) {
      const configPath = path.join(root, `hooks-${index}.json`);
      await fs.writeFile(configPath, original, "utf8");
      await expect(
        mergeHookConfig(configPath, { PostToolUse: [hookGroup("code-passport-hook")] }),
      ).rejects.toThrow(HookConfigError);
      expect(await fs.readFile(configPath, "utf8")).toBe(original);
    }
  });

  it("serializes concurrent installations without losing either configuration", async () => {
    const root = await tempRoot();
    const configPath = path.join(root, "hooks.json");
    await Promise.all([
      mergeHookConfig(configPath, { PostToolUse: [hookGroup("code-passport-a")] }),
      mergeHookConfig(configPath, { Stop: [hookGroup("code-passport-b")] }),
      mergeHookConfig(configPath, { PostToolUse: [hookGroup("code-passport-a")] }),
    ]);
    const config = JSON.parse(await fs.readFile(configPath, "utf8")) as {
      hooks: Record<string, unknown[]>;
    };
    expect(config.hooks.PostToolUse).toHaveLength(1);
    expect(config.hooks.Stop).toHaveLength(1);
  });

  it("preserves the original configuration when the write cannot proceed", async () => {
    const root = await tempRoot();
    const dir = path.join(root, "hooks-dir");
    await fs.mkdir(dir);
    const configPath = path.join(dir, "hooks.json");
    const original = JSON.stringify({ hooks: { Stop: [hookGroup("keep")] } });
    await fs.writeFile(configPath, original, "utf8");
    await fs.chmod(dir, 0o500);
    try {
      await expect(
        mergeHookConfig(configPath, { PostToolUse: [hookGroup("code-passport-hook")] }),
      ).rejects.toThrow(HookConfigError);
      expect(await fs.readFile(configPath, "utf8")).toBe(original);
    } finally {
      await fs.chmod(dir, 0o700);
    }
  });

  it("reports invalid existing config as an adapter health error", async () => {
    const root = await tempRoot();
    await writeWorkspaceFile(root, ".claude/settings.local.json", "{ invalid");
    const adapter = new ClaudeCodeAdapter({ workspaceRoot: root });
    adapter.initialize({ workspaceRoot: root });
    const health = await adapter.health();
    expect(health.status).toBe("error");
    expect(health.detail).toContain("not valid JSON");
  });
});

describe("Codex documented hook payload compatibility", () => {
  const fixturePath = fileURLToPath(
    new URL("./fixtures/codex-hook-payloads.json", import.meta.url),
  );

  async function loadFixtures(): Promise<Record<string, Record<string, unknown>>> {
    return JSON.parse(await fs.readFile(fixturePath, "utf8")) as Record<
      string,
      Record<string, unknown>
    >;
  }

  it("parses documented SessionStart, Stop and SessionEnd payloads", async () => {
    const fixtures = await loadFixtures();
    const root = "/workspace/demo";
    const start = parseCodexHookRecord(fixtures.documented_session_start, root);
    expect(start?.eventKind).toBe("session-start");
    expect(start?.agentSessionId).toBe("codex-sess-001");
    expect(start?.modelId).toBe("gpt-5.1-codex");
    const stop = parseCodexHookRecord(fixtures.documented_stop, root);
    expect(stop?.eventKind).toBe("turn-complete");
    expect(stop?.conversationId).toBe("turn_2");
    const end = parseCodexHookRecord(fixtures.documented_session_end, root);
    expect(end?.eventKind).toBe("session-end");
  });

  it("captures apply_patch paths from tool_input.command without patch content", async () => {
    const root = await tempRoot();
    const adapter = new CodexAdapter({ workspaceRoot: root });
    const setup = await adapter.installHooks(root);
    const fixtures = await loadFixtures();
    const payload = fixtures.documented_post_tool_use_apply_patch;
    runHook(setup.scriptPath!, JSON.stringify(payload));
    const spoolPath = path.join(root, ".code-passport", "agent-events", "codex.jsonl");
    const spoolText = await fs.readFile(spoolPath, "utf8");
    expect(spoolText).not.toContain("placeholder");
    expect(spoolText).not.toContain("Success");
    const [record] = (await readJsonl(spoolPath)) as Record<string, unknown>[];
    expect(record.affected_paths).toEqual(["src/widget.ts"]);
    const parsed = parseCodexHookRecord(record, root);
    expect(parsed?.eventKind).toBe("file-edit");
    expect(parsed?.sourceEventId).toContain("call_apply_1");
    expect(parsed?.lineScopesByPath).toBeUndefined();
  });

  it("records tool metadata without fabricating paths when none are documented", async () => {
    const root = await tempRoot();
    const adapter = new CodexAdapter({ workspaceRoot: root });
    const setup = await adapter.installHooks(root);
    const fixtures = await loadFixtures();
    runHook(setup.scriptPath!, JSON.stringify(fixtures.documented_post_tool_use_without_paths));
    const spoolPath = path.join(root, ".code-passport", "agent-events", "codex.jsonl");
    const [record] = await readJsonl(spoolPath);
    expect(record.affected_paths).toEqual([]);
    const parsed = parseCodexHookRecord(record, root);
    expect(parsed?.eventKind).toBe("tool-activity");
    expect(parsed?.affectedPaths).toEqual([]);
  });

  it("does not store assistant response content from a Stop hook", async () => {
    const root = await tempRoot();
    const setup = await new CodexAdapter({ workspaceRoot: root }).installHooks(root);
    const fixtures = await loadFixtures();
    runHook(setup.scriptPath!, JSON.stringify(fixtures.documented_stop));
    const spoolText = await fs.readFile(
      path.join(root, ".code-passport", "agent-events", "codex.jsonl"),
      "utf8",
    );
    expect(spoolText).not.toContain("last_assistant_message");
    expect(spoolText).not.toContain("Done.");
  });

  it("ignores unexpected payloads and malformed JSON without blocking the agent", async () => {
    expect(parseCodexHookRecord({}, "/workspace/demo")).toBeNull();
    const root = await tempRoot();
    const setup = await new CodexAdapter({ workspaceRoot: root }).installHooks(root);
    expect(() => runHook(setup.scriptPath!, "{not json")).not.toThrow();
    const spoolPath = path.join(root, ".code-passport", "agent-events", "codex.jsonl");
    await expect(fs.readFile(spoolPath, "utf8")).rejects.toThrow();
  });

  it("exits cleanly when the hook cannot write its spool", async () => {
    const root = await tempRoot();
    const setup = await new CodexAdapter({ workspaceRoot: root }).installHooks(root);
    const blocker = path.join(root, "not-a-directory");
    await fs.writeFile(blocker, "file", "utf8");
    const fixtures = await loadFixtures();
    expect(() =>
      runHook(setup.scriptPath!, JSON.stringify(fixtures.documented_session_end), {
        CODEX_PROJECT_DIR: blocker,
      }),
    ).not.toThrow();
  });
});

describe("event-capture confidence is separate from authorship confidence", () => {
  it("declares distinct capture, line-attribution and provenance confidence", () => {
    const claude = new ClaudeCodeAdapter();
    expect(claude.declaration.confidence).toEqual({
      eventCapture: "authorized_hook",
      lineAttribution: "observed_line_scopes",
      provenanceVerification: "server_verification_only",
    });
    expect(claude.declaration.attributionConfidence).not.toBe("high");
    const codex = new CodexAdapter();
    expect(codex.declaration.confidence?.eventCapture).toBe("authorized_hook");
    expect(codex.declaration.confidence?.lineAttribution).toBe(
      "developer_confirmed_only",
    );
    expect(CopilotAdapter.declaration.confidence?.eventCapture).toBe(
      "developer_confirmed",
    );
    expect(ContinueAdapter.declaration.confidence?.lineAttribution).toBe(
      "developer_confirmed_only",
    );
    const cursor = new CursorAdapter();
    expect(cursor.declaration.confidence).toEqual({
      eventCapture: "unsupported",
      lineAttribution: "unsupported",
      provenanceVerification: "server_verification_only",
    });
  });

  it("tracks validated line-scope events separately from captured activity", async () => {
    const registry = new AgentCapabilityRegistry();
    const inputs: AgentActivityInput[] = [
      {
        agentName: "claude-code",
        eventKind: "file-edit",
        sourceEventId: "scoped-1",
        affectedPaths: ["src/a.ts"],
        completedAt: "2026-12-31T10:00:00.000Z",
        classification: "DIRECT_AGENT_EVENT",
        lineScopesByPath: {
          "src/a.ts": [
            { start_line: 1, end_line: 1, line_hashes: [sha256("x = 1")] },
          ],
        },
      },
      {
        agentName: "claude-code",
        eventKind: "file-edit",
        sourceEventId: "unscoped-1",
        affectedPaths: ["src/b.ts"],
        completedAt: "2026-12-31T10:01:00.000Z",
        classification: "DIRECT_AGENT_EVENT",
      },
    ];
    const adapter: AgentAdapter = {
      declaration: {
        agentName: "claude-code",
        detectionMethod: "test",
        supportedEventTypes: ["PostToolUse"],
        availableEvidence: ["test"],
        permissionRequirements: [],
        attributionConfidence: "medium",
        integrationLimitations: [],
        evidenceModes: ["automatic"],
        confidence: {
          eventCapture: "authorized_hook",
          lineAttribution: "observed_line_scopes",
          provenanceVerification: "server_verification_only",
        },
      },
      detect: async () => ({ detected: true }),
      poll: async () => inputs.splice(0, inputs.length),
    };
    registry.register(adapter);
    const manager = new AgentIntegrationManager(registry, {
      storage: new MemoryStorage(),
      getWorkspaceRoot: () => "/repo",
      canCapture: () => true,
      record: async () => undefined,
    });
    await manager.initialize();
    await manager.pollAll();
    const view = manager.getViews()[0];
    expect(view.eventCapture).toBe("authorized_hook");
    expect(view.lineAttribution).toBe("observed_line_scopes");
    expect(view.capturedEvents).toBe(2);
    expect(view.validatedScopeEvents).toBe(1);
  });
});
