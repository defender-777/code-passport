import { describe, expect, it } from "vitest";

import {
  buildOperationDetails,
  classifyOperation,
  deriveOperationOutcome,
  executeOperation,
  sanitizeCommandLabel,
  sanitizeTaskLabel,
} from "../src/core/operationEvidence";

describe("sanitizeCommandLabel", () => {
  it("keeps the program and safe script name", () => {
    expect(sanitizeCommandLabel("npm test -- --watch --reporter verbose")).toBe("npm test");
    expect(sanitizeCommandLabel("npm run build -- --minify")).toBe("npm run build");
    expect(sanitizeCommandLabel("pytest -q tests/test_api.py".replace("tests/test_api.py", ""))).toBe("pytest");
    expect(sanitizeCommandLabel("python -m pytest -q tests")).toBe("python -m pytest");
    expect(sanitizeCommandLabel("cargo test --all")).toBe("cargo test");
  });

  it("never records arguments, URLs, env assignments or secrets", () => {
    const label = sanitizeCommandLabel(
      "FOO=bar API_TOKEN=supersecret npm test --token abc123 --url https://user:pass@example.com",
    );
    expect(label).toBe("npm test");
    const sensitive = sanitizeCommandLabel("bash -c 'curl https://user:pass@example.com'");
    expect(sensitive).toBe("bash");
    const secretProgram = sanitizeCommandLabel("/usr/bin/my-token-runner --password hunter2");
    expect(secretProgram).toBe("command");
    expect(sanitizeCommandLabel("   ")).toBe("unknown");
  });

  it("drops sensitive task flags together with their following value", () => {
    const labels = [
      sanitizeTaskLabel("Run tests --token abc123secret"),
      sanitizeTaskLabel("Build --password hunter2 --verbose"),
      sanitizeTaskLabel("Unit tests --secret s3cr3t-value"),
      sanitizeTaskLabel("Lint --api-key key-123456 --format"),
      sanitizeTaskLabel("Test --TOKEN=inline-secret --mode"),
      sanitizeTaskLabel("test --password hunter2 --token abc123secret"),
    ];
    expect(labels[0]).toBe("Run tests");
    expect(labels[1]).toBe("Build --verbose");
    expect(labels[2]).toBe("Unit tests");
    expect(labels[3]).toBe("Lint --format");
    expect(labels[4]).toBe("Test --mode");
    for (const label of labels) {
      expect(label).not.toContain("abc123secret");
      expect(label).not.toContain("hunter2");
      expect(label).not.toContain("s3cr3t");
      expect(label).not.toContain("key-123456");
      expect(label).not.toContain("inline-secret");
      expect(label).not.toMatch(/--(token|password|secret|api-key)\b/i);
    }
  });

  it("handles a sensitive flag with no following value", () => {
    expect(sanitizeTaskLabel("Run tests --token")).toBe("Run tests");
  });

  it("truncates long labels and sanitizes task labels", () => {
    const longLabel = sanitizeCommandLabel(`npm run ${"a".repeat(200)}`);
    expect(longLabel.length).toBeLessThanOrEqual(120);
    expect(
      sanitizeTaskLabel("Run tests --token=abc https://example.com FOO=bar"),
    ).toBe("Run tests");
    expect(sanitizeTaskLabel("   ")).toBe("task");
  });
});

describe("classifyOperation", () => {
  it("classifies test and build tasks by name and honours explicit hints", () => {
    expect(classifyOperation("npm test")).toBe("test");
    expect(classifyOperation("vitest run")).toBe("test");
    expect(classifyOperation("npm run build")).toBe("build");
    expect(classifyOperation("tsc -p .")).toBe("build");
    expect(classifyOperation("say hello")).toBeNull();
    expect(classifyOperation("say hello", "test")).toBe("test");
  });
});

describe("deriveOperationOutcome", () => {
  it("reports success only for a real zero exit status", () => {
    expect(deriveOperationOutcome(0)).toEqual({ exitStatus: 0, success: true });
    expect(deriveOperationOutcome(1)).toEqual({ exitStatus: 1, success: false });
    expect(deriveOperationOutcome(2)).toEqual({ exitStatus: 2, success: false });
    expect(deriveOperationOutcome(null)).toEqual({ exitStatus: null, success: false });
    expect(deriveOperationOutcome(undefined)).toEqual({ exitStatus: null, success: false });
    expect(deriveOperationOutcome(Number.NaN)).toEqual({ exitStatus: null, success: false });
    expect(deriveOperationOutcome(1000)).toEqual({ exitStatus: null, success: false });
  });
});

describe("buildOperationDetails", () => {
  const startedAt = new Date("2026-12-24T10:00:00.000Z");

  it("records real exit status and never claims success without exit 0", () => {
    const success = buildOperationDetails({
      operationType: "test",
      commandLabel: "npm test",
      taskId: "test:unit",
      startedAt,
      completedAt: new Date("2026-12-24T10:01:00.000Z"),
      exitStatus: 0,
      source: "manual-command",
    });
    expect(success).toMatchObject({
      operation_type: "test",
      command_label: "npm test",
      task_id: "test:unit",
      exit_status: 0,
      success: true,
      source: "manual-command",
    });
    const missingExit = buildOperationDetails({
      operationType: "test",
      commandLabel: "npm test",
      startedAt,
      completedAt: new Date("2026-12-24T10:01:00.000Z"),
      exitStatus: null,
      source: "manual-command",
    });
    expect(missingExit.success).toBe(false);
    expect(missingExit.exit_status).toBeNull();
    expect(missingExit.task_id).toBeUndefined();
    const failed = buildOperationDetails({
      operationType: "build",
      commandLabel: "npm run build",
      startedAt,
      completedAt: new Date("2026-12-24T09:59:00.000Z"),
      exitStatus: 3,
      source: "vscode-task",
    });
    expect(failed.success).toBe(false);
    expect(failed.exit_status).toBe(3);
    expect(failed.completed_at).toBe(startedAt.toISOString());
    expect(JSON.stringify(failed)).not.toMatch(/output|stdout|stderr/i);
  });
});

describe("executeOperation", () => {
  it("returns real outcome for exit codes and timeouts", async () => {
    const ok = await executeOperation(async () => ({ exitCode: 0 }), "npm test", "/repo");
    expect(ok.outcome).toEqual({ exitStatus: 0, success: true });
    expect(ok.timedOut).toBe(false);
    const failed = await executeOperation(async () => ({ exitCode: 1 }), "npm test", "/repo");
    expect(failed.outcome).toEqual({ exitStatus: 1, success: false });
    const timedOut = await executeOperation(
      async () => ({ exitCode: null, error: "timeout" }),
      "npm test",
      "/repo",
    );
    expect(timedOut.timedOut).toBe(true);
    expect(timedOut.outcome.success).toBe(false);
    const spawnError = await executeOperation(
      async () => ({ exitCode: null, error: "ENOENT" }),
      "missing-cmd",
      "/repo",
    );
    expect(spawnError.outcome).toEqual({ exitStatus: null, success: false });
    expect(spawnError.error).toBe("ENOENT");
  });
});
