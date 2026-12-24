import { describe, expect, it } from "vitest";

import {
  diffWorkingTreeSnapshots,
  parseGitStatusPorcelain,
  summarizeKinds,
  toSnapshotMap,
} from "../src/core/snapshot";
import { SnapshotEntry } from "../src/core/types";

function snapshot(entries: SnapshotEntry[]): Map<string, SnapshotEntry> {
  return toSnapshotMap(entries);
}

describe("parseGitStatusPorcelain", () => {
  it("parses modified, created, deleted and rename entries from -z output", () => {
    const output = [
      " M src/app.ts",
      "?? src/new.ts",
      "A  src/staged.ts",
      " D src/deleted.ts",
      "RM src/new-name.ts",
      "src/old-name.ts",
      "",
    ].join("\0");
    const parsed = parseGitStatusPorcelain(output);
    expect(parsed).toEqual([
      { path: "src/app.ts", previousPath: undefined, kind: "modified", rawStatus: " M" },
      { path: "src/new.ts", previousPath: undefined, kind: "created", rawStatus: "??" },
      { path: "src/staged.ts", previousPath: undefined, kind: "created", rawStatus: "A " },
      {
        path: "src/deleted.ts",
        previousPath: undefined,
        kind: "deleted",
        rawStatus: " D",
      },
      {
        path: "src/new-name.ts",
        previousPath: "src/old-name.ts",
        kind: "renamed",
        rawStatus: "RM",
      },
    ]);
  });

  it("treats copies as created files", () => {
    const parsed = parseGitStatusPorcelain("C  src/copy.ts\0src/original.ts\0");
    expect(parsed[0]).toMatchObject({
      path: "src/copy.ts",
      previousPath: "src/original.ts",
      kind: "created",
    });
  });

  it("handles empty output", () => {
    expect(parseGitStatusPorcelain("")).toEqual([]);
  });
});

describe("diffWorkingTreeSnapshots", () => {
  it("reports created, modified and deleted files", () => {
    const previous = snapshot([
      { path: "src/modified.ts", kind: "modified", sha256: "aaa" },
      { path: "src/deleted.ts", kind: "modified", sha256: "bbb" },
    ]);
    const next = snapshot([
      { path: "src/modified.ts", kind: "modified", sha256: "ccc" },
      { path: "src/deleted.ts", kind: "deleted" },
      { path: "src/created.ts", kind: "created", sha256: "ddd" },
    ]);
    const changes = diffWorkingTreeSnapshots(previous, next);
    expect(changes).toEqual([
      {
        eventType: "file_modified",
        relativePath: "src/modified.ts",
        sha256: "ccc",
      },
      { eventType: "file_deleted", relativePath: "src/deleted.ts" },
      {
        eventType: "file_created",
        relativePath: "src/created.ts",
        sha256: "ddd",
      },
    ]);
  });

  it("does not repeat unchanged entries", () => {
    const previous = snapshot([
      { path: "src/modified.ts", kind: "modified", sha256: "aaa" },
    ]);
    const next = snapshot([
      { path: "src/modified.ts", kind: "modified", sha256: "aaa" },
    ]);
    expect(diffWorkingTreeSnapshots(previous, next)).toEqual([]);
  });

  it("emits rename once and does not report the old path as deleted", () => {
    const previous = snapshot([
      { path: "src/old.ts", kind: "modified", sha256: "aaa" },
    ]);
    const next = snapshot([
      {
        path: "src/new.ts",
        kind: "renamed",
        previousPath: "src/old.ts",
        sha256: "aaa",
      },
    ]);
    expect(diffWorkingTreeSnapshots(previous, next)).toEqual([
      {
        eventType: "file_renamed",
        relativePath: "src/new.ts",
        previousRelativePath: "src/old.ts",
        sha256: "aaa",
      },
    ]);
    expect(diffWorkingTreeSnapshots(next, next)).toEqual([]);
  });


  it("reports a modification after a rename instead of a second rename", () => {
    const previous = snapshot([
      {
        path: "src/new.ts",
        kind: "renamed",
        previousPath: "src/old.ts",
        sha256: "one",
      },
    ]);
    const next = snapshot([
      {
        path: "src/new.ts",
        kind: "renamed",
        previousPath: "src/old.ts",
        sha256: "two",
      },
    ]);
    expect(diffWorkingTreeSnapshots(previous, next)).toEqual([
      { eventType: "file_modified", relativePath: "src/new.ts", sha256: "two" },
    ]);
  });

  it("marks a modified untracked file correctly", () => {
    const previous = snapshot([
      { path: "src/new.ts", kind: "created", sha256: "one" },
    ]);
    const next = snapshot([
      { path: "src/new.ts", kind: "created", sha256: "two" },
    ]);
    expect(diffWorkingTreeSnapshots(previous, next)).toEqual([
      { eventType: "file_modified", relativePath: "src/new.ts", sha256: "two" },
    ]);
  });

  it("reports deleted files that vanished from the snapshot only when missing on disk", () => {
    const previous = snapshot([
      { path: "src/gone.ts", kind: "modified", sha256: "aaa" },
      { path: "src/reverted.ts", kind: "modified", sha256: "bbb" },
    ]);
    const next = snapshot([]);
    const changes = diffWorkingTreeSnapshots(previous, next, {
      fileExists: (path) => path !== "src/gone.ts",
    });
    expect(changes).toEqual([
      { eventType: "file_deleted", relativePath: "src/gone.ts" },
    ]);
  });

  it("summarizes snapshot kinds", () => {
    expect(
      summarizeKinds([
        { path: "a", kind: "created" },
        { path: "b", kind: "modified" },
        { path: "c", kind: "modified" },
        { path: "d", kind: "deleted" },
        { path: "e", kind: "renamed" },
      ]),
    ).toEqual({ created: 1, modified: 2, deleted: 1, renamed: 1 });
  });
});
