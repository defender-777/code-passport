import { describe, expect, it } from "vitest";

import type { EvidenceEventPayload } from "../src/core/types";
import { AgentCapabilityRegistry, deterministicAgentEventId } from "../src/agents/registry";
import type { AgentActivityInput, AgentAdapter, AgentDetectionResult } from "../src/agents/types";

function makeInput(overrides: Partial<AgentActivityInput> = {}): AgentActivityInput {
  return {
    agentName: "github-copilot",
    eventKind: "file-edit-confirmed",
    affectedPaths: ["src/b.ts", "src/a.ts"],
    startedAt: "2026-12-29T10:00:00.000Z",
    completedAt: "2026-12-29T10:01:00.000Z",
    classification: "USER_CONFIRMED_AGENT_ACTIVITY",
    ...overrides,
  };
}

const SESSION = { id: "0f0f0f0f-0000-0000-0000-000000000001", repositoryIdentifier: "repo-a" };
const REPO = { branch: "feat/x", headSha: "a".repeat(40) };

function fakeAdapter(
  agentName: string,
  supportedEventTypes: string[],
  detection: AgentDetectionResult = { detected: true },
): AgentAdapter {
  return {
    declaration: {
      agentName,
      detectionMethod: "test",
      supportedEventTypes,
      availableEvidence: ["test"],
      permissionRequirements: [],
      attributionConfidence: "low",
      integrationLimitations: ["test limitation"],
    },
    detect: async () => detection,
  };
}

describe("AgentEventNormalizer", () => {
  it("produces a deterministic, deduplicated event id for identical activity", () => {
    const registry = new AgentCapabilityRegistry();
    const first = registry.normalizer.normalize(makeInput(), SESSION, REPO);
    const second = registry.normalizer.normalize(makeInput(), SESSION, REPO);
    expect(first.event_id).toBe(second.event_id);
    expect(first.event_id).toBe(
      deterministicAgentEventId([
        SESSION.id,
        "github-copilot",
        "file-edit-confirmed",
        "src/a.ts|src/b.ts",
        "2026-12-29T10:00:00.000Z",
        "2026-12-29T10:01:00.000Z",
        "",
        "",
      ]),
    );
    expect(first.event_id.startsWith("agent-")).toBe(true);
  });

  it("sorts affected paths and never includes source content", () => {
    const registry = new AgentCapabilityRegistry();
    const event = registry.normalizer.normalize(makeInput(), SESSION, REPO);
    expect(event.event_type).toBe("agent_activity");
    expect(event.relative_path).toBe("src/a.ts");
    const details = event.details as Record<string, unknown>;
    expect(details.affected_paths).toEqual(["src/a.ts", "src/b.ts"]);
    expect(details.classification).toBe("USER_CONFIRMED_AGENT_ACTIVITY");
    expect(JSON.stringify(event)).not.toContain("prompt text");
  });

  it("binds branch and commit sha when available", () => {
    const registry = new AgentCapabilityRegistry();
    const event = registry.normalizer.normalize(makeInput(), SESSION, REPO);
    expect(event.git_branch).toBe("feat/x");
    expect(event.commit_sha).toBe("a".repeat(40));
  });

  it("uses the agent name in the evidence source", () => {
    const registry = new AgentCapabilityRegistry();
    const event = registry.normalizer.normalize(makeInput(), SESSION, REPO);
    expect(event.evidence_source).toBe("agent-adapter.github-copilot");
  });

  it("rejects DIRECT_AGENT_EVENT without an authorized event interface", () => {
    const registry = new AgentCapabilityRegistry();
    expect(() =>
      registry.normalizer.normalize(
        makeInput({ classification: "DIRECT_AGENT_EVENT" }),
        SESSION,
        REPO,
      ),
    ).toThrow(/DIRECT_AGENT_EVENT/);
  });

  it("allows DIRECT_AGENT_EVENT only for an authorized adapter and keeps source event ids deterministic", () => {
    const registry = new AgentCapabilityRegistry();
    const first = registry.normalizer.normalize(
      makeInput({
        classification: "DIRECT_AGENT_EVENT",
        sourceEventId: "hook-tool-1",
      }),
      SESSION,
      REPO,
      { directEventAuthorized: true },
    );
    const second = registry.normalizer.normalize(
      makeInput({
        classification: "DIRECT_AGENT_EVENT",
        sourceEventId: "hook-tool-1",
      }),
      SESSION,
      REPO,
      { directEventAuthorized: true },
    );
    const other = registry.normalizer.normalize(
      makeInput({
        classification: "DIRECT_AGENT_EVENT",
        sourceEventId: "hook-tool-2",
      }),
      SESSION,
      REPO,
      { directEventAuthorized: true },
    );
    expect(first.event_id).toBe(second.event_id);
    expect(first.event_id).not.toBe(other.event_id);
    expect((first.details as Record<string, unknown>).classification).toBe(
      "DIRECT_AGENT_EVENT",
    );
    expect(() =>
      registry.normalizer.normalize(
        makeInput({ classification: "DIRECT_AGENT_EVENT" }),
        SESSION,
        REPO,
        { directEventAuthorized: false },
      ),
    ).toThrow(/DIRECT_AGENT_EVENT/);
  });

  it("rejects unknown classifications", () => {
    const registry = new AgentCapabilityRegistry();
    expect(() =>
      registry.normalizer.normalize(
        makeInput({ classification: "MADE_UP" as AgentActivityInput["classification"] }),
        SESSION,
        REPO,
      ),
    ).toThrow(/classification/);
  });

  it("rejects non-hash prompt or response values", () => {
    const registry = new AgentCapabilityRegistry();
    expect(() =>
      registry.normalizer.normalize(makeInput({ promptHash: "not-a-hash" }), SESSION, REPO),
    ).toThrow(/promptHash/);
    expect(() =>
      registry.normalizer.normalize(
        makeInput({ responseHash: "G".repeat(64) }),
        SESSION,
        REPO,
      ),
    ).toThrow(/responseHash/);
  });

  it("drops paths outside the repository", () => {
    const registry = new AgentCapabilityRegistry();
    const event = registry.normalizer.normalize(
      makeInput({ affectedPaths: ["/etc/passwd", "../secrets.env", "src/ok.ts"] }),
      SESSION,
      REPO,
    );
    expect((event.details as Record<string, unknown>).affected_paths).toEqual(["src/ok.ts"]);
  });

  it("changes the event id when the session differs (no cross-session dedupe)", () => {
    const registry = new AgentCapabilityRegistry();
    const other = { id: "0f0f0f0f-0000-0000-0000-000000000002", repositoryIdentifier: "repo-a" };
    const a = registry.normalizer.normalize(makeInput(), SESSION, REPO);
    const b = registry.normalizer.normalize(makeInput(), other, REPO);
    expect(a.event_id).not.toBe(b.event_id);
  });
});

describe("AgentCapabilityRegistry", () => {
  it("registers adapters and reports detection", async () => {
    const registry = new AgentCapabilityRegistry();
    registry.register(
      fakeAdapter("test-agent", [], { detected: false, detail: "not installed" }),
    );
    registry.register(fakeAdapter("direct-agent", ["edit-completed"]));
    const results = await registry.detectAll();
    expect(results).toHaveLength(2);
    expect(results.find((r) => r.agentName === "direct-agent")?.detection.detected).toBe(true);
    expect(results.find((r) => r.agentName === "test-agent")?.detection.detected).toBe(false);
    expect(registry.get("direct-agent")?.declaration.supportedEventTypes).toEqual([
      "edit-completed",
    ]);
  });

  it("keeps evidence event payloads shaped like backend events", () => {
    const registry = new AgentCapabilityRegistry();
    const event: EvidenceEventPayload = registry.normalizer.normalize(
      makeInput(),
      SESSION,
      REPO,
    );
    expect(Object.keys(event).sort()).toEqual(
      [
        "details",
        "evidence_source",
        "event_id",
        "event_type",
        "git_branch",
        "commit_sha",
        "occurred_at",
        "relative_path",
        "repository_identifier",
        "session_id",
      ].sort(),
    );
  });
});
