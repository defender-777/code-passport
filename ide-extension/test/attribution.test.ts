import { createHash } from "node:crypto";

import { describe, expect, it } from "vitest";

import {
  attributionFileDigest,
  attributionLineHashes,
  buildAttributionRevision,
  buildConfirmedLineScope,
  buildLineScopes,
  lineHashesForRange,
  normalizeAttributionLine,
  parseLineRanges,
} from "../src/core/attribution";
import { AgentCapabilityRegistry } from "../src/agents/registry";
import type { AgentActivityInput } from "../src/agents/types";

function sha256(value: string): string {
  return createHash("sha256").update(value, "utf8").digest("hex");
}

const SESSION = {
  id: "0f0f0f0f-0000-0000-0000-000000000001",
  repositoryIdentifier: "repo-a",
};
const REPO = { branch: "main", headSha: "a".repeat(40) };

describe("attribution line hashing", () => {
  it("hashes one digest per normalized line and ignores a trailing newline", () => {
    const content = "def add(a, b):\n    return a + b\n";
    expect(attributionLineHashes(content)).toEqual([
      sha256("def add(a, b):"),
      sha256("    return a + b"),
    ]);
  });

  it("normalizes trailing whitespace and CR but keeps indentation", () => {
    expect(normalizeAttributionLine("    return 1  \r")).toBe("    return 1");
    expect(normalizeAttributionLine("\tindented")).toBe("\tindented");
    expect(attributionLineHashes("x = 1 \r\ny = 2")).toEqual([
      sha256("x = 1"),
      sha256("y = 2"),
    ]);
  });

  it("produces identical line hashes for an unchanged file", () => {
    const content = "alpha\nbeta\ngamma";
    expect(attributionLineHashes(content)).toEqual(attributionLineHashes(content));
    expect(attributionFileDigest(content)).toBe(sha256(content));
  });

  it("changes only the edited line hash after a human edit", () => {
    const before = attributionLineHashes("alpha\nbeta\ngamma");
    const after = attributionLineHashes("alpha\nbeta edited\ngamma");
    expect(after[0]).toBe(before[0]);
    expect(after[2]).toBe(before[2]);
    expect(after[1]).not.toBe(before[1]);
  });

  it("selects hashes for an inclusive line range", () => {
    const content = "one\ntwo\nthree\nfour";
    expect(lineHashesForRange(content, 2, 3)).toEqual([
      sha256("two"),
      sha256("three"),
    ]);
    expect(lineHashesForRange(content, 5, 8)).toEqual([]);
  });
});

describe("line range parsing", () => {
  it("parses single lines and ranges", () => {
    expect(parseLineRanges("12-40, 55")).toEqual([
      { startLine: 12, endLine: 40 },
      { startLine: 55, endLine: 55 },
    ]);
  });

  it("returns null for empty or invalid input rather than guessing", () => {
    expect(parseLineRanges("  ")).toBeNull();
    expect(parseLineRanges("abc")).toBeNull();
    expect(parseLineRanges("40-12")).toBeNull();
    expect(parseLineRanges("0-4")).toBeNull();
  });
});

describe("attribution revision payload", () => {
  it("builds a hash-only payload for a modified file", () => {
    const payload = buildAttributionRevision({
      repositoryIdentifier: "repo-a",
      relativePath: "src/app.ts",
      content: "line one\nline two\n",
      sessionId: "session-1",
      commitSha: "b".repeat(40),
      gitBranch: "main",
      changeKind: "modified",
    });
    expect(payload.relative_path).toBe("src/app.ts");
    expect(payload.file_digest).toBe(sha256("line one\nline two\n"));
    expect(payload.line_hashes).toHaveLength(2);
    expect(payload.change_kind).toBe("modified");
    expect(payload.session_id).toBe("session-1");
    expect(payload.git_branch).toBe("main");
    // No source content is ever part of the payload.
    expect(JSON.stringify(payload)).not.toContain("line one");
  });

  it("records a rename with the previous path", () => {
    const payload = buildAttributionRevision({
      repositoryIdentifier: "repo-a",
      relativePath: "src/new.ts",
      previousRelativePath: "src/old.ts",
      content: "x = 1",
      changeKind: "renamed",
    });
    expect(payload.previous_relative_path).toBe("src/old.ts");
    expect(payload.change_kind).toBe("renamed");
  });

  it("represents a deleted file as an empty snapshot", () => {
    const payload = buildAttributionRevision({
      repositoryIdentifier: "repo-a",
      relativePath: "src/gone.ts",
      content: null,
      changeKind: "deleted",
    });
    expect(payload.line_hashes).toEqual([]);
    expect(payload.file_digest).toBe(sha256(""));
    expect(payload.change_kind).toBe("deleted");
  });
});

describe("confirmed agent line scope", () => {
  it("collects occurrence-aware scopes for developer-confirmed ranges only", () => {
    const scope = buildConfirmedLineScope(
      [{ path: "src/app.ts", content: "a\nb\nc\nd" }],
      { "src/app.ts": [{ startLine: 2, endLine: 3 }] },
    );
    expect(scope?.lineScopesByPath["src/app.ts"]).toEqual([
      {
        start_line: 2,
        end_line: 3,
        line_hashes: [sha256("b"), sha256("c")],
      },
    ]);
    expect(scope?.contentDigest).toBe(sha256("a\nb\nc\nd"));
  });

  it("keeps identical lines in different positions as separate occurrences", () => {
    const content = "const value = 10;\nconst result = calculate();\nconst value = 10;";
    const scopes = buildLineScopes(content, [{ startLine: 1, endLine: 1 }]);
    expect(scopes).toEqual([
      {
        start_line: 1,
        end_line: 1,
        line_hashes: [sha256("const value = 10;")],
      },
    ]);
    const secondScopes = buildLineScopes(content, [{ startLine: 3, endLine: 3 }]);
    expect(secondScopes[0].start_line).toBe(3);
    expect(secondScopes[0].line_hashes).toEqual([sha256("const value = 10;")]);
  });

  it("clips ranges to the file and drops ranges beyond it", () => {
    const scopes = buildLineScopes("a\nb", [
      { startLine: 2, endLine: 9 },
      { startLine: 5, endLine: 8 },
    ]);
    expect(scopes).toEqual([
      { start_line: 2, end_line: 2, line_hashes: [sha256("b")] },
    ]);
  });

  it("falls back to the whole confirmed file when no ranges were given", () => {
    const scope = buildConfirmedLineScope(
      [{ path: "src/app.ts", content: "a\nb" }],
      { "src/app.ts": null },
    );
    expect(scope?.lineScopesByPath["src/app.ts"]).toEqual([
      {
        start_line: 1,
        end_line: 2,
        line_hashes: [sha256("a"), sha256("b")],
      },
    ]);
  });

  it("returns undefined when no file content could be read", () => {
    expect(buildConfirmedLineScope([], {})).toBeUndefined();
  });
});

describe("agent event normalizer attribution scope", () => {
  it("carries confirmed line hashes into the evidence event details", () => {
    const registry = new AgentCapabilityRegistry();
    const input: AgentActivityInput = {
      agentName: "github-copilot",
      eventKind: "file-edit-confirmed",
      affectedPaths: ["src/app.ts"],
      startedAt: "2026-12-29T10:00:00.000Z",
      completedAt: "2026-12-29T10:01:00.000Z",
      classification: "USER_CONFIRMED_AGENT_ACTIVITY",
      lineScopesByPath: {
        "src/app.ts": [
          { start_line: 1, end_line: 2, line_hashes: [sha256("a"), sha256("b")] },
        ],
      },
      affectedContentSha256: sha256("a\nb"),
    };
    const event = registry.normalizer.normalize(input, SESSION, REPO);
    const details = event.details as Record<string, unknown>;
    expect(details.line_scopes_by_path).toEqual({
      "src/app.ts": [
        { start_line: 1, end_line: 2, line_hashes: [sha256("a"), sha256("b")] },
      ],
    });
    expect(details.affected_content_sha256).toBe(sha256("a\nb"));
  });

  it("rejects malformed or out-of-scope attribution hashes", () => {
    const registry = new AgentCapabilityRegistry();
    const base: AgentActivityInput = {
      agentName: "github-copilot",
      eventKind: "file-edit-confirmed",
      affectedPaths: ["src/app.ts"],
      classification: "USER_CONFIRMED_AGENT_ACTIVITY",
    };
    expect(() =>
      registry.normalizer.normalize(
        {
          ...base,
          lineScopesByPath: {
            "src/app.ts": [{ start_line: 1, end_line: 1, line_hashes: ["bad"] }],
          },
        },
        SESSION,
        REPO,
      ),
    ).toThrow(/sha-256/);
    expect(() =>
      registry.normalizer.normalize(
        {
          ...base,
          lineScopesByPath: {
            "src/other.ts": [
              { start_line: 1, end_line: 1, line_hashes: [sha256("a")] },
            ],
          },
        },
        SESSION,
        REPO,
      ),
    ).toThrow(/affected paths/);
    expect(() =>
      registry.normalizer.normalize(
        {
          ...base,
          lineScopesByPath: {
            "src/app.ts": [
              { start_line: 1, end_line: 3, line_hashes: [sha256("a")] },
            ],
          },
        },
        SESSION,
        REPO,
      ),
    ).toThrow(/range/);
  });
});
