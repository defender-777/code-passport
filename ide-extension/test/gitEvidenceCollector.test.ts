import { describe, expect, it } from "vitest";

import {
  CommitStore,
  GitEvidenceCollector,
  GitRunner,
} from "../src/core/gitEvidenceCollector";

const sha = (char: string) => char.repeat(40);

class FakeStorage implements CommitStore {
  values = new Map<string, unknown>();
  get<T>(key: string, defaultValue: T): T {
    return this.values.has(key) ? (this.values.get(key) as T) : defaultValue;
  }
  async set(key: string, value: unknown): Promise<void> {
    this.values.set(key, value);
  }
}

interface FakeGitState {
  head: string;
  failHead?: boolean;
  revList?: string[];
  failRevList?: boolean;
  failShowFor?: string;
  commits?: Record<
    string,
    { parents: string; timestamp: string; nameStatus: string; numstat: string }
  >;
}

function fakeGit(state: FakeGitState): GitRunner {
  return {
    async runGit(args: string[]): Promise<string> {
      if (args[0] === "rev-parse" && args[1] === "HEAD") {
        if (state.failHead) {
          throw new Error("git not found");
        }
        return `${state.head}\n`;
      }
      if (args[0] === "rev-list") {
        if (state.failRevList) {
          throw new Error("fatal: bad revision");
        }
        return (state.revList ?? []).join("\n") + "\n";
      }
      if (args[0] === "show") {
        const target = args[args.length - 1];
        if (target === state.failShowFor) {
          throw new Error("fatal: cannot read commit");
        }
        const commit = state.commits?.[target];
        if (!commit) {
          throw new Error("missing commit fixture");
        }
        return `\x1e${target}\x1f${commit.parents}\x1f${commit.timestamp}\n`;
      }
      if (args[0] === "diff-tree") {
        const target = args[args.length - 1];
        const commit = state.commits?.[target];
        if (!commit) {
          throw new Error("missing commit fixture");
        }
        return args.includes("--name-status") ? commit.nameStatus : commit.numstat;
      }
      throw new Error(`unexpected git args: ${args.join(" ")}`);
    },
  };
}

function commitFixture(parent: string, name = "src/app.ts") {
  return {
    parents: parent,
    timestamp: "2026-12-24T10:00:00+00:00",
    nameStatus: `M\t${name}\n`,
    numstat: `5\t1\t${name}\n`,
  };
}

function makeCollector(
  git: GitRunner,
  storage: FakeStorage,
  isExcluded: (path: string) => boolean = () => false,
) {
  return new GitEvidenceCollector(git, storage, { isExcluded });
}

describe("GitEvidenceCollector", () => {
  it("detects a new commit after the baseline and deduplicates polls", async () => {
    const storage = new FakeStorage();
    const state: FakeGitState = {
      head: sha("b"),
      revList: [sha("b")],
      commits: { [sha("b")]: commitFixture(sha("a")) },
    };
    const collector = makeCollector(fakeGit(state), storage);
    await collector.reset(sha("a"));
    const result = await collector.collectNewCommits("/repo");
    expect(result.error).toBeNull();
    expect(result.commits).toHaveLength(1);
    expect(result.commits[0]).toMatchObject({
      sha: sha("b"),
      parentSha: sha("a"),
      stats: { filesChanged: 1, insertions: 5, deletions: 1 },
    });
    const again = await collector.collectNewCommits("/repo");
    expect(again.commits).toHaveLength(0);
    expect(again.error).toBeNull();
  });

  it("deduplicates commits across collector restarts", async () => {
    const storage = new FakeStorage();
    const state: FakeGitState = {
      head: sha("b"),
      revList: [sha("b")],
      commits: { [sha("b")]: commitFixture(sha("a")) },
    };
    const first = makeCollector(fakeGit(state), storage);
    await first.reset(sha("a"));
    expect((await first.collectNewCommits("/repo")).commits).toHaveLength(1);

    const restarted = makeCollector(fakeGit(state), storage);
    await restarted.restore("/repo", sha("a"));
    expect((await restarted.collectNewCommits("/repo")).commits).toHaveLength(0);
  });

  it("collects multiple commits and filters excluded files", async () => {
    const storage = new FakeStorage();
    const state: FakeGitState = {
      head: sha("d"),
      revList: [sha("b"), sha("c"), sha("d")],
      commits: {
        [sha("b")]: commitFixture(sha("a"), "src/one.ts"),
        [sha("c")]: commitFixture(sha("b"), ".env"),
        [sha("d")]: commitFixture(sha("c"), "src/detached.ts"),
      },
    };
    const collector = makeCollector(
      fakeGit(state),
      storage,
      (path) => path === ".env",
    );
    await collector.reset(sha("a"));
    const result = await collector.collectNewCommits("/repo");
    expect(result.commits.map((item) => item.sha)).toEqual([
      sha("b"),
      sha("c"),
      sha("d"),
    ]);
    expect(result.commits[1].changedPaths).toEqual([]);
    expect(result.commits[2].changedPaths[0].path).toBe("src/detached.ts");
  });

  it("handles missing git gracefully without throwing", async () => {
    const storage = new FakeStorage();
    const collector = makeCollector(fakeGit({ head: "", failHead: true }), storage);
    await collector.reset(sha("a"));
    const result = await collector.collectNewCommits("/repo");
    expect(result.commits).toEqual([]);
    expect(result.error).toContain("Git is unavailable");
  });

  it("works on a detached HEAD and discovers the baseline on restore", async () => {
    const storage = new FakeStorage();
    const state: FakeGitState = {
      head: sha("b"),
      revList: [sha("b")],
      commits: { [sha("b")]: commitFixture(sha("a")) },
    };
    const collector = makeCollector(fakeGit(state), storage);
    await collector.restore("/repo", null);
    expect((await collector.collectNewCommits("/repo")).commits).toEqual([]);
    state.head = sha("c");
    state.revList = [sha("c")];
    state.commits![sha("c")] = commitFixture(sha("b"));
    const result = await collector.collectNewCommits("/repo");
    expect(result.commits[0].sha).toBe(sha("c"));
  });

  it("resets the baseline safely after rewritten history", async () => {
    const storage = new FakeStorage();
    const state: FakeGitState = {
      head: sha("b"),
      revList: [sha("b")],
      failRevList: true,
      commits: { [sha("b")]: commitFixture(sha("a")) },
    };
    const collector = makeCollector(fakeGit(state), storage);
    await collector.reset(sha("a"));
    const result = await collector.collectNewCommits("/repo");
    expect(result.commits).toEqual([]);
    expect(result.error).toContain("Commit history changed");
    state.failRevList = false;
    state.head = sha("c");
    state.revList = [sha("c")];
    state.commits![sha("c")] = commitFixture(sha("b"));
    const next = await collector.collectNewCommits("/repo");
    expect(next.commits.map((item) => item.sha)).toEqual([sha("c")]);
  });

  it("retries a commit whose metadata could not be read", async () => {
    const storage = new FakeStorage();
    const state: FakeGitState = {
      head: sha("c"),
      revList: [sha("b"), sha("c")],
      failShowFor: sha("c"),
      commits: {
        [sha("b")]: commitFixture(sha("a")),
        [sha("c")]: commitFixture(sha("b")),
      },
    };
    const collector = makeCollector(fakeGit(state), storage);
    await collector.reset(sha("a"));
    const first = await collector.collectNewCommits("/repo");
    expect(first.commits.map((item) => item.sha)).toEqual([sha("b")]);
    expect(first.error).toContain("Could not read commit");
    state.failShowFor = undefined;
    const retry = await collector.collectNewCommits("/repo");
    expect(retry.commits.map((item) => item.sha)).toEqual([sha("c")]);
  });

  it("processes more commits than maxCommitsPerPoll chronologically across polls", async () => {
    const storage = new FakeStorage();
    const state: FakeGitState = {
      head: sha("6"),
      revList: [sha("1"), sha("2"), sha("3"), sha("4"), sha("5"), sha("6")],
      commits: {
        [sha("1")]: commitFixture(sha("0")),
        [sha("2")]: commitFixture(sha("1")),
        [sha("3")]: commitFixture(sha("2")),
        [sha("4")]: commitFixture(sha("3")),
        [sha("5")]: commitFixture(sha("4")),
        [sha("6")]: commitFixture(sha("5")),
      },
    };
    const collector = new GitEvidenceCollector(
      fakeGit(state),
      storage,
      { isExcluded: () => false },
      undefined,
      { maxCommitsPerPoll: 2 },
    );
    await collector.reset(sha("0"));

    const first = await collector.collectNewCommits("/repo");
    expect(first.error).toBeNull();
    expect(first.commits.map((item) => item.sha)).toEqual([sha("1"), sha("2")]);

    // git rev-list <baseline>..HEAD returns only the remaining commits next poll
    state.revList = [sha("3"), sha("4"), sha("5"), sha("6")];
    const second = await collector.collectNewCommits("/repo");
    expect(second.error).toBeNull();
    expect(second.commits.map((item) => item.sha)).toEqual([sha("3"), sha("4")]);

    state.revList = [sha("5"), sha("6")];
    const third = await collector.collectNewCommits("/repo");
    expect(third.commits.map((item) => item.sha)).toEqual([sha("5"), sha("6")]);

    const fourth = await collector.collectNewCommits("/repo");
    expect(fourth.commits).toEqual([]);
    expect(fourth.error).toBeNull();
  });

  it("keeps unprocessed commits after a parse failure and retries them in order", async () => {
    const storage = new FakeStorage();
    const state: FakeGitState = {
      head: sha("d"),
      revList: [sha("b"), sha("c"), sha("d")],
      failShowFor: sha("b"),
      commits: {
        [sha("b")]: commitFixture(sha("a")),
        [sha("c")]: commitFixture(sha("b")),
        [sha("d")]: commitFixture(sha("c")),
      },
    };
    const collector = new GitEvidenceCollector(
      fakeGit(state),
      storage,
      { isExcluded: () => false },
      undefined,
      { maxCommitsPerPoll: 1 },
    );
    await collector.reset(sha("a"));

    const failedFirst = await collector.collectNewCommits("/repo");
    expect(failedFirst.commits).toEqual([]);
    expect(failedFirst.error).toContain("Could not read commit");

    // Baseline did not advance past the failed commit, so it is retried.
    state.failShowFor = undefined;
    const retry = await collector.collectNewCommits("/repo");
    expect(retry.error).toBeNull();
    expect(retry.commits.map((item) => item.sha)).toEqual([sha("b")]);

    state.revList = [sha("c"), sha("d")];
    const second = await collector.collectNewCommits("/repo");
    expect(second.commits.map((item) => item.sha)).toEqual([sha("c")]);
    state.revList = [sha("d")];
    const third = await collector.collectNewCommits("/repo");
    expect(third.commits.map((item) => item.sha)).toEqual([sha("d")]);
  });

  it("stops at a mid-batch parse failure without skipping later commits", async () => {
    const storage = new FakeStorage();
    const state: FakeGitState = {
      head: sha("d"),
      revList: [sha("b"), sha("c"), sha("d")],
      failShowFor: sha("c"),
      commits: {
        [sha("b")]: commitFixture(sha("a")),
        [sha("c")]: commitFixture(sha("b")),
        [sha("d")]: commitFixture(sha("c")),
      },
    };
    const collector = new GitEvidenceCollector(
      fakeGit(state),
      storage,
      { isExcluded: () => false },
      undefined,
      { maxCommitsPerPoll: 2 },
    );
    await collector.reset(sha("a"));
    const first = await collector.collectNewCommits("/repo");
    expect(first.commits.map((item) => item.sha)).toEqual([sha("b")]);
    expect(first.error).toContain("Could not read commit");

    state.failShowFor = undefined;
    state.revList = [sha("c"), sha("d")];
    const retry = await collector.collectNewCommits("/repo");
    expect(retry.error).toBeNull();
    expect(retry.commits.map((item) => item.sha)).toEqual([sha("c"), sha("d")]);
  });
});
