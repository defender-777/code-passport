import {
  GitCommitEvidence,
  ExcludedPathFilter,
  buildCommitEvidence,
  isValidCommitSha,
  parseCommitLogOutput,
} from "./gitEvidence";

export interface GitRunner {
  runGit(args: string[], cwd: string): Promise<string>;
}

export interface CommitStore {
  get<T>(key: string, defaultValue: T): T;
  set(key: string, value: unknown): Promise<void>;
}

export interface CommitCollectorLogger {
  warn(message: string, error?: unknown): void;
}

export interface CommitCollectionResult {
  commits: GitCommitEvidence[];
  error: string | null;
}

interface StoredCommitState {
  lastSeenHead: string | null;
  seenShas: string[];
}

export interface CommitCollectorOptions {
  maxCommitsPerPoll?: number;
  maxSeenShas?: number;
  maxPathsPerCommit?: number;
}

const STORAGE_KEY = "codePassport.commitEvidence.v1";

/**
 * Detects commits created during an active development session.
 *
 * Works from a recorded HEAD baseline, advances only over commits that were
 * parsed successfully, deduplicates by commit SHA across polls and restarts,
 * tolerates detached HEAD and rewritten history, and returns an empty result
 * with a clear error (never throws) when Git is missing or unavailable.
 */
export class GitEvidenceCollector {
  private loaded = false;
  private lastSeenHead: string | null = null;
  private seenShas = new Set<string>();

  constructor(
    private readonly runner: GitRunner,
    private readonly store: CommitStore,
    private readonly filter: ExcludedPathFilter,
    private readonly logger?: CommitCollectorLogger,
    private readonly options: CommitCollectorOptions = {},
  ) {}

  private async load(): Promise<void> {
    if (this.loaded) {
      return;
    }
    const stored = this.store.get<StoredCommitState | undefined>(STORAGE_KEY, undefined);
    if (stored && Array.isArray(stored.seenShas)) {
      this.seenShas = new Set(stored.seenShas.filter((sha) => isValidCommitSha(sha)));
      this.lastSeenHead =
        typeof stored.lastSeenHead === "string" && isValidCommitSha(stored.lastSeenHead)
          ? stored.lastSeenHead.toLowerCase()
          : null;
    }
    this.loaded = true;
  }

  private async persist(): Promise<void> {
    const maxSeen = this.options.maxSeenShas ?? 1000;
    const seen = Array.from(this.seenShas).slice(-maxSeen);
    this.seenShas = new Set(seen);
    await this.store.set(STORAGE_KEY, {
      lastSeenHead: this.lastSeenHead,
      seenShas: seen,
    } satisfies StoredCommitState);
  }

  /** Starts a fresh baseline for a new development session. */
  async reset(startHeadSha: string | null): Promise<void> {
    this.loaded = true;
    this.seenShas = new Set();
    this.lastSeenHead =
      startHeadSha && isValidCommitSha(startHeadSha)
        ? startHeadSha.toLowerCase()
        : null;
    await this.persist();
  }

  /** Restores the baseline for a resumed session; discovers HEAD if unset. */
  async restore(root: string, fallbackHeadSha: string | null): Promise<void> {
    await this.load();
    if (this.lastSeenHead) {
      return;
    }
    const resolved =
      (await this.tryCurrentHead(root)) ??
      (fallbackHeadSha && isValidCommitSha(fallbackHeadSha)
        ? fallbackHeadSha.toLowerCase()
        : null);
    if (resolved) {
      this.lastSeenHead = resolved;
      await this.persist();
    }
  }

  hasSeen(sha: string): boolean {
    return this.seenShas.has(sha.toLowerCase());
  }

  private async tryCurrentHead(root: string): Promise<string | null> {
    try {
      const raw = (await this.runner.runGit(["rev-parse", "HEAD"], root)).trim();
      const sha = raw.toLowerCase();
      return isValidCommitSha(sha) ? sha : null;
    } catch {
      return null;
    }
  }

  private async parseCommitMetadata(root: string, sha: string): Promise<GitCommitEvidence> {
    const logOutput = await this.runner.runGit(
      ["show", "-s", "--format=%x1e%H%x1f%P%x1f%cI", sha],
      root,
    );
    const [header] = parseCommitLogOutput(logOutput);
    if (!header) {
      throw new Error(`Could not parse commit metadata for ${sha.slice(0, 12)}`);
    }
    const nameStatus = await this.runner.runGit(
      ["diff-tree", "--no-commit-id", "--name-status", "-r", "-M", "--root", sha],
      root,
    );
    const numstat = await this.runner.runGit(
      ["diff-tree", "--no-commit-id", "--numstat", "-r", "-M", "--root", sha],
      root,
    );
    return buildCommitEvidence(
      header,
      nameStatus,
      numstat,
      this.filter,
      this.options.maxPathsPerCommit,
    );
  }

  async collectNewCommits(root: string): Promise<CommitCollectionResult> {
    await this.load();
    const current = await this.tryCurrentHead(root);
    if (!current) {
      return {
        commits: [],
        error: "Git is unavailable or this repository has no HEAD commit",
      };
    }
    if (!this.lastSeenHead) {
      this.lastSeenHead = current;
      await this.persist();
      return { commits: [], error: null };
    }
    if (current === this.lastSeenHead) {
      return { commits: [], error: null };
    }
    let pendingShas: string[];
    try {
      const listOutput = await this.runner.runGit(
        ["rev-list", "--reverse", `${this.lastSeenHead}..${current}`],
        root,
      );
      pendingShas = listOutput
        .split(/\r?\n/)
        .map((line) => line.trim().toLowerCase())
        .filter((line) => isValidCommitSha(line));
    } catch (error) {
      // Rewritten history (rebase/force-push) or missing baseline commit:
      // reset the baseline safely rather than failing the session.
      this.logger?.warn("Could not list commits since the session baseline", error);
      this.lastSeenHead = current;
      await this.persist();
      return {
        commits: [],
        error: "Commit history changed since the session baseline; commit detection reset",
      };
    }
    if (pendingShas.length === 0) {
      // HEAD moved without linear descendants (for example a reset): rebase
      // the baseline so later commits are still detected.
      this.lastSeenHead = current;
      await this.persist();
      return { commits: [], error: null };
    }
    const maxCommits = this.options.maxCommitsPerPoll ?? 50;
    const capped = pendingShas.slice(-Math.max(1, maxCommits));
    const commits: GitCommitEvidence[] = [];
    let advanceTo = this.lastSeenHead;
    let error: string | null = null;
    for (const sha of capped) {
      if (this.seenShas.has(sha)) {
        advanceTo = sha;
        continue;
      }
      try {
        const evidence = await this.parseCommitMetadata(root, sha);
        commits.push(evidence);
        this.seenShas.add(sha);
        advanceTo = sha;
      } catch (parseError) {
        this.logger?.warn(`Could not read commit ${sha.slice(0, 12)}`, parseError);
        error = `Could not read commit ${sha.slice(0, 12)}; will retry on the next check`;
        break;
      }
    }
    if (capped.length < pendingShas.length) {
      error =
        error ??
        `More than ${maxCommits} commits were created; oldest unrecorded commits were skipped`;
    }
    this.lastSeenHead = advanceTo;
    await this.persist();
    return { commits, error };
  }
}
