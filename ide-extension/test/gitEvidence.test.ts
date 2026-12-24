import { describe, expect, it } from "vitest";

import {
  buildCommitEvidence,
  parseCommitLogOutput,
  parseNameStatusOutput,
  parseNumstatOutput,
  toCommitEventDetails,
} from "../src/core/gitEvidence";

const noExclusions = { isExcluded: () => false };
const sha = (char: string) => char.repeat(40);

describe("parseCommitLogOutput", () => {
  it("parses commit sha, parent shas and timestamp records", () => {
    const output = [
      `\x1e${sha("b")}\x1f${sha("a")}\x1f2026-12-24T10:00:00+00:00`,
      `\x1e${sha("c")}\x1f${sha("b")} ${sha("d")}\x1f2026-12-24T11:30:00+02:00`,
      "",
    ].join("");
    const parsed = parseCommitLogOutput(output);
    expect(parsed).toEqual([
      {
        sha: sha("b"),
        parentShas: [sha("a")],
        timestamp: "2026-12-24T10:00:00.000Z",
      },
      {
        sha: sha("c"),
        parentShas: [sha("b"), sha("d")],
        timestamp: "2026-12-24T09:30:00.000Z",
      },
    ]);
  });

  it("ignores malformed records and invalid SHAs", () => {
    expect(parseCommitLogOutput("\x1enotasha\x1f\x1f2026-01-01T00:00:00Z")).toEqual([]);
    expect(parseCommitLogOutput("")).toEqual([]);
    expect(parseCommitLogOutput(`\x1e${sha("a")}\x1f\x1fnot-a-date`)).toEqual([]);
  });
});

describe("parseNameStatusOutput", () => {
  it("maps add, modify, delete, rename and copy entries", () => {
    const output = [
      `A\tsrc/new.ts`,
      `M\tsrc/app.ts`,
      `D\tsrc/old.ts`,
      `R100\tsrc/previous.ts\tsrc/renamed.ts`,
      `C90\tsrc/base.ts\tsrc/copy.ts`,
      "",
    ].join("\n");
    expect(parseNameStatusOutput(output)).toEqual([
      { path: "src/new.ts", changeType: "created" },
      { path: "src/app.ts", changeType: "modified" },
      { path: "src/old.ts", changeType: "deleted" },
      { path: "src/renamed.ts", changeType: "renamed", previousPath: "src/previous.ts" },
      { path: "src/copy.ts", changeType: "created", previousPath: "src/base.ts" },
    ]);
  });

  it("handles empty output and ignores malformed lines", () => {
    expect(parseNameStatusOutput("")).toEqual([]);
    expect(parseNameStatusOutput("garbage line\nM\tsrc/a.ts")).toEqual([
      { path: "src/a.ts", changeType: "modified" },
    ]);
  });
});

describe("parseNumstatOutput", () => {
  it("sums insertions and deletions and counts binary files", () => {
    const output = ["10\t2\tsrc/a.ts", "-\t-\timages/logo.png", "0\t5\tsrc/b.ts", ""].join(
      "\n",
    );
    expect(parseNumstatOutput(output)).toEqual({
      filesChanged: 3,
      insertions: 10,
      deletions: 7,
    });
  });

  it("handles empty output", () => {
    expect(parseNumstatOutput("")).toEqual({
      filesChanged: 0,
      insertions: 0,
      deletions: 0,
    });
  });
});

describe("buildCommitEvidence", () => {
  const header = {
    sha: sha("b"),
    parentShas: [sha("a")],
    timestamp: "2026-12-24T10:00:00.000Z",
  };

  it("combines name-status, numstat and parent metadata", () => {
    const evidence = buildCommitEvidence(
      header,
      `M\tsrc/app.ts\nR100\tsrc/old.ts\tsrc/new.ts\n`,
      `4\t1\tsrc/app.ts\n0\t0\tsrc/old.ts => src/new.ts\n`,
      noExclusions,
    );
    expect(evidence).toMatchObject({
      sha: sha("b"),
      parentSha: sha("a"),
      parentShas: [sha("a")],
      isMerge: false,
      changedPathsTruncated: false,
      stats: { filesChanged: 2, insertions: 4, deletions: 1 },
    });
    expect(evidence.changedPaths[1]).toEqual({
      path: "src/new.ts",
      changeType: "renamed",
      previousPath: "src/old.ts",
    });
  });

  it("filters excluded paths, truncates and flags merges", () => {
    const mergeHeader = {
      ...header,
      parentShas: [sha("a"), sha("d")],
    };
    const files = [
      "M\t.env",
      "M\tsrc/keep.ts",
      "A\tsrc/keep2.ts",
      "A\tsrc/keep3.ts",
    ].join("\n");
    const evidence = buildCommitEvidence(
      mergeHeader,
      files,
      "1\t0\tsrc/keep.ts\n",
      { isExcluded: (path) => path.startsWith(".env") },
      2,
    );
    expect(evidence.isMerge).toBe(true);
    expect(evidence.changedPaths.map((item) => item.path)).toEqual([
      "src/keep.ts",
      "src/keep2.ts",
    ]);
    expect(evidence.changedPathsTruncated).toBe(true);
  });

  it("builds metadata-only details without diffs or content", () => {
    const evidence = buildCommitEvidence(
      header,
      "M\tsrc/app.ts\n",
      "3\t2\tsrc/app.ts\n",
      noExclusions,
    );
    const details = toCommitEventDetails(evidence);
    expect(details).toEqual({
      changed_paths: [{ path: "src/app.ts", change_type: "modified" }],
      changed_paths_truncated: false,
      stats: { files_changed: 1, insertions: 3, deletions: 2 },
      is_merge: false,
    });
    expect(JSON.stringify(details)).not.toMatch(/diff|source|content\b|@@/i);
  });
});
